//! SQLite schema initialization, pragmas, and safe private file preparation for `agent.db`.

use std::{
    fs,
    io::ErrorKind,
    path::Path,
    sync::{Mutex, PoisonError},
    thread,
    time::{Duration, Instant},
};

use oms_platform_user::private;
use rusqlite::{Connection, ErrorCode, TransactionBehavior};

use crate::error::AuthError;

/// Current SQLite schema version for `oms-auth` (`agent.db`).
pub(crate) const AUTH_SCHEMA_VERSION: u32 = 1;

/// SQLite busy timeout in milliseconds for cross-process contention.
const SQLITE_BUSY_TIMEOUT_MS: u32 = 5_000;

/// Total wait budget when retrying `PRAGMA journal_mode = WAL` against lock contention.
const WAL_RETRY_TIMEOUT: Duration = Duration::from_secs(5);

/// Pause between retries when switching a locked database into WAL mode.
const WAL_RETRY_PAUSE: Duration = Duration::from_millis(5);

/// Held while [`prepare_private_db_path`] creates a missing database file so no sibling thread can
/// open a SQLite connection on that path until the creation descriptor is closed (`CS-21`).
static CREATE_LOCK: Mutex<()> = Mutex::new(());

const SCHEMA_SQL: &str = r"
CREATE TABLE IF NOT EXISTS vault_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    row_uuid TEXT NOT NULL UNIQUE,
    provider TEXT NOT NULL,
    credential_kind TEXT NOT NULL,
    identity_key TEXT NOT NULL,
    sealed_data TEXT NOT NULL,
    salt TEXT NOT NULL,
    account_id TEXT,
    email TEXT,
    label TEXT,
    org_id TEXT,
    org_name TEXT,
    scopes_json TEXT NOT NULL DEFAULT '[]',
    custom_header_names_json TEXT NOT NULL DEFAULT '[]',
    expires_at_unix_ms INTEGER,
    disabled_reason TEXT,
    created_at_unix_ms INTEGER NOT NULL,
    updated_at_unix_ms INTEGER NOT NULL,
    UNIQUE(provider, identity_key)
);

CREATE INDEX IF NOT EXISTS idx_auth_credentials_provider
    ON auth_credentials(provider);

CREATE TABLE IF NOT EXISTS credential_blocks (
    credential_id INTEGER NOT NULL,
    provider TEXT NOT NULL,
    block_scope TEXT NOT NULL,
    blocked_until_unix_ms INTEGER NOT NULL,
    reason TEXT NOT NULL,
    provider_timed INTEGER NOT NULL DEFAULT 0,
    updated_at_unix_ms INTEGER NOT NULL,
    PRIMARY KEY (credential_id, provider, block_scope),
    FOREIGN KEY (credential_id) REFERENCES auth_credentials(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_credential_blocks_expiry
    ON credential_blocks(blocked_until_unix_ms);

CREATE TABLE IF NOT EXISTS session_affinity (
    provider TEXT NOT NULL,
    session_id INTEGER NOT NULL,
    credential_id INTEGER NOT NULL,
    explicit_pin INTEGER NOT NULL DEFAULT 0,
    pin_generation INTEGER NOT NULL DEFAULT 1,
    last_used_at_unix_ms INTEGER NOT NULL,
    PRIMARY KEY (provider, session_id),
    FOREIGN KEY (credential_id) REFERENCES auth_credentials(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS account_policies (
    provider TEXT NOT NULL,
    identity_key TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 0,
    reserve_pct REAL NOT NULL DEFAULT 10.0,
    disabled INTEGER NOT NULL DEFAULT 0,
    updated_at_unix_ms INTEGER NOT NULL,
    PRIMARY KEY (provider, identity_key)
);

CREATE TABLE IF NOT EXISTS account_usage_snapshots (
    credential_id INTEGER PRIMARY KEY,
    usage_pct REAL,
    primary_window_usage_pct REAL,
    secondary_window_usage_pct REAL,
    health_score REAL NOT NULL DEFAULT 1.0,
    resets_at_unix_ms INTEGER,
    measured_at_unix_ms INTEGER NOT NULL,
    FOREIGN KEY (credential_id) REFERENCES auth_credentials(id) ON DELETE CASCADE
);
";

/// Ensure the parent directory and database file exist with owner-only private permissions and
/// reject symlink targets fail-closed (`RFC-0002 §3.3.4`, `CS-21`).
pub(crate) fn prepare_private_db_path(path: &Path) -> Result<(), AuthError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            private::create_dir_all(parent).map_err(|source| AuthError::Io {
                context: "prepare private credential database directory",
                source,
            })?;
        }
    }

    // Refuse symlinked WAL/SHM sidecars before SQLite opens the database.
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = Path::new(&sidecar);
        if fs::symlink_metadata(sidecar_path).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Err(AuthError::Database {
                context: "open credential database",
                message: format!("refusing symlink sidecar `{suffix}` for credential database"),
            });
        }
    }

    let _guard = CREATE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    // Atomically create a missing file with `O_CREAT | O_EXCL` (Unix) / `CREATE_NEW` (Windows)
    // and close the descriptor BEFORE releasing `CREATE_LOCK`. If the file already exists,
    // `create_new_file` fails with `AlreadyExists` without opening any descriptor (preserving any
    // active POSIX `fcntl` SQLite locks held by other threads).
    match private::create_new_file(path).map(drop) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(path).map_err(|source| AuthError::Io {
                context: "inspect existing credential database path",
                source,
            })?;
            if meta.file_type().is_symlink() {
                return Err(AuthError::Database {
                    context: "open credential database",
                    message: "refusing symlink path for credential database".to_owned(),
                });
            }
            if !meta.is_file() {
                return Err(AuthError::Database {
                    context: "open credential database",
                    message: "credential database path must be a regular file".to_owned(),
                });
            }
            private::restrict_existing(path).map_err(|source| AuthError::Io {
                context: "restrict credential database permissions",
                source,
            })?;
            Ok(())
        }
        Err(source) => Err(AuthError::Io {
            context: "create private credential database file",
            source,
        }),
    }
}

/// Restrict the SQLite database file and any active `-wal` / `-shm` sidecar files to owner-only
/// permissions without following symlinks or opening file descriptors (`CS-21`).
pub(crate) fn harden_sqlite_db_files(path: &Path) -> Result<(), AuthError> {
    private::restrict_existing(path).map_err(|source| AuthError::Io {
        context: "restrict credential database permissions",
        source,
    })?;
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = Path::new(&sidecar);
        if let Ok(meta) = fs::symlink_metadata(sidecar_path) {
            if meta.file_type().is_symlink() {
                return Err(AuthError::Database {
                    context: "harden credential database sidecar",
                    message: format!("refusing symlink sidecar `{suffix}` for credential database"),
                });
            }
            if meta.is_file() {
                match private::restrict_existing(sidecar_path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == ErrorKind::NotFound => {}
                    Err(source) => {
                        return Err(AuthError::Io {
                            context: "restrict credential database sidecar permissions",
                            source,
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

/// Apply durability, concurrency, and security pragmas and initialize schema tables.
pub(crate) fn initialize_connection(
    connection: &mut Connection,
    is_file_backed: bool,
    key_fingerprint: &str,
) -> Result<(), AuthError> {
    connection
        .pragma_update(None, "foreign_keys", "ON")
        .map_err(|error| db_error("enable foreign_keys", &error))?;
    connection
        .pragma_update(None, "busy_timeout", SQLITE_BUSY_TIMEOUT_MS)
        .map_err(|error| db_error("set busy_timeout", &error))?;
    connection
        .pragma_update(None, "secure_delete", "ON")
        .map_err(|error| db_error("enable secure_delete", &error))?;
    if is_file_backed {
        enable_wal_with_retry(connection)?;
        connection
            .pragma_update(None, "synchronous", "FULL")
            .map_err(|error| db_error("set synchronous=FULL", &error))?;
    }

    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| db_error("begin schema initialization transaction", &error))?;

    let current_version: u32 = transaction
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|error| db_error("read schema user_version", &error))?;
    if current_version > AUTH_SCHEMA_VERSION {
        return Err(AuthError::Database {
            context: "check schema version",
            message: format!(
                "database schema version {current_version} is newer than supported version {AUTH_SCHEMA_VERSION}"
            ),
        });
    }

    transaction
        .execute_batch(SCHEMA_SQL)
        .map_err(|error| db_error("initialize credential schema", &error))?;

    if current_version < AUTH_SCHEMA_VERSION {
        transaction
            .pragma_update(None, "user_version", AUTH_SCHEMA_VERSION)
            .map_err(|error| db_error("set schema user_version", &error))?;
    }

    transaction
        .execute(
            "INSERT OR IGNORE INTO vault_meta (key, value) VALUES ('key_fingerprint', ?1)",
            [key_fingerprint],
        )
        .map_err(|error| db_error("record initial key fingerprint", &error))?;
    transaction
        .execute(
            "INSERT OR IGNORE INTO vault_meta (key, value) VALUES ('key_generation', '1')",
            [],
        )
        .map_err(|error| db_error("record initial key generation", &error))?;

    transaction
        .commit()
        .map_err(|error| db_error("commit schema initialization transaction", &error))?;

    Ok(())
}

/// Switch a file-backed SQLite database to WAL mode, retrying on `SQLITE_BUSY`/`SQLITE_LOCKED`
/// because SQLite ignores `busy_timeout` during journal-mode transitions.
fn enable_wal_with_retry(connection: &Connection) -> Result<(), AuthError> {
    let start = Instant::now();
    loop {
        match connection.query_row("PRAGMA journal_mode = WAL;", [], |row| {
            row.get::<_, String>(0)
        }) {
            Ok(mode) => {
                if !mode.eq_ignore_ascii_case("wal") {
                    return Err(AuthError::Database {
                        context: "enable WAL journal_mode",
                        message: format!("failed to enable WAL mode; got `{mode}`"),
                    });
                }
                return Ok(());
            }
            Err(error) if is_sqlite_locked(&error) && start.elapsed() < WAL_RETRY_TIMEOUT => {
                thread::sleep(WAL_RETRY_PAUSE);
            }
            Err(error) => return Err(db_error("enable WAL journal_mode", &error)),
        }
    }
}

fn is_sqlite_locked(error: &rusqlite::Error) -> bool {
    matches!(
        error.sqlite_error_code(),
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

pub(crate) fn db_error(context: &'static str, error: &rusqlite::Error) -> AuthError {
    AuthError::Database {
        context,
        message: error.to_string(),
    }
}
