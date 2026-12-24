//! SQLite schema initialization, pragmas, and safe private file preparation for `agent.db`.

use std::{fs, path::Path};

use oms_platform_user::private;
use rusqlite::Connection;

use crate::error::AuthError;

/// Current SQLite schema version for `oms-auth` (`agent.db`).
pub(crate) const AUTH_SCHEMA_VERSION: u32 = 1;

/// SQLite busy timeout in milliseconds for cross-process contention.
const SQLITE_BUSY_TIMEOUT_MS: u32 = 5_000;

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
/// reject symlink targets fail-closed.
pub(crate) fn prepare_private_db_path(path: &Path) -> Result<(), AuthError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            private::create_dir_all(parent).map_err(|source| AuthError::Io {
                context: "prepare private credential database directory",
                source,
            })?;
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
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
    } else {
        let file = private::open_or_create_file(path).map_err(|source| AuthError::Io {
            context: "create private credential database file",
            source,
        })?;
        drop(file);
    }
    Ok(())
}

/// Apply durability, concurrency, and security pragmas and initialize schema tables.
pub(crate) fn initialize_connection(
    connection: &Connection,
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
        connection
            .pragma_update(None, "journal_mode", "WAL")
            .map_err(|error| db_error("enable WAL journal_mode", &error))?;
        connection
            .pragma_update(None, "synchronous", "FULL")
            .map_err(|error| db_error("set synchronous=FULL", &error))?;
    }

    let current_version: u32 = connection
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

    connection
        .execute_batch(SCHEMA_SQL)
        .map_err(|error| db_error("initialize credential schema", &error))?;

    if current_version < AUTH_SCHEMA_VERSION {
        connection
            .pragma_update(None, "user_version", AUTH_SCHEMA_VERSION)
            .map_err(|error| db_error("set schema user_version", &error))?;
    }

    connection
        .execute(
            "INSERT OR IGNORE INTO vault_meta (key, value) VALUES ('key_fingerprint', ?1)",
            [key_fingerprint],
        )
        .map_err(|error| db_error("record initial key fingerprint", &error))?;
    connection
        .execute(
            "INSERT OR IGNORE INTO vault_meta (key, value) VALUES ('key_generation', '1')",
            [],
        )
        .map_err(|error| db_error("record initial key generation", &error))?;

    Ok(())
}

pub(crate) fn db_error(context: &'static str, error: &rusqlite::Error) -> AuthError {
    AuthError::Database {
        context,
        message: error.to_string(),
    }
}
