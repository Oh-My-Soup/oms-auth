//! Encrypted persistent SQLite credential store (`agent.db`) (`[P0-02]`).
//!
//! All credential secrets are sealed per row using AES-256-GCM + HKDF-SHA256 keyed via
//! [`oms_platform_user::vault::MasterKeyStore`]. Secrets are never written in plaintext to SQLite,
//! and callers can register stored credentials directly into
//! [`oms_security_runtime::ScopedHttpCredentialBroker`] receiving only opaque
//! [`oms_contracts::SecretHandleId`] handles.

mod broker;
mod bundle;
mod rows;
pub(crate) mod schema;

use std::{
    fmt,
    path::{Path, PathBuf},
    str::FromStr as _,
    sync::{Arc, Mutex, PoisonError, RwLock},
};

use oms_platform_user::vault::{
    DefaultMasterKeyStore, MasterKeyBytes, MasterKeyStore, PrivateFileKeyStore, VaultPolicy,
};
use oms_sdk::{Clock, SystemClock};
use oms_security_runtime::ScopedHttpCredentialBroker;
use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};

pub(crate) use self::rows::{i64_to_credential_id, i64_to_u64, u64_to_i64};
use self::{
    broker::register_credential_secret_in_broker,
    bundle::{BundleInnerEntry, open_bundle_entries, seal_bundle_entries},
    rows::{
        PlaintextPayload, existing_id_for_identity_locked, fetch_meta_by_id_locked,
        list_meta_locked, load_secret_locked, unseal_all_rows_locked, update_secret_locked,
        upsert_row_locked,
    },
    schema::{db_error, harden_sqlite_db_files, initialize_connection, prepare_private_db_path},
};
pub use self::{
    broker::revoke_brokered_handle,
    bundle::{
        BUNDLE_FORMAT_VERSION, EncryptedCredentialBundle, ImportMode, ImportReport,
        MAX_BUNDLE_CREDENTIALS,
    },
};
use crate::{
    crypto::{CredentialCipher, SealedPayload, row_aad},
    error::AuthError,
    secret::{CredentialKind, CredentialSecret, OAuthTokenSecret},
    types::{
        AccountIdentityKey, BrokerRegistrationSpec, BrokeredCredentialHandle, CredentialId,
        ProviderId, StoredCredentialMeta, derive_account_identity_key,
    },
};

/// Default OS vault service identifier for OMS master keys.
pub const DEFAULT_VAULT_SERVICE: &str = "sh.oms.agent";

/// Default OS vault account identifier for OMS credential master keys.
pub const DEFAULT_VAULT_ACCOUNT: &str = "credential-key";

/// Vault entry lookup coordinates inside a [`MasterKeyStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultKeyLocator {
    /// Vault service identifier (default: [`DEFAULT_VAULT_SERVICE`]).
    pub service: String,
    /// Vault account identifier (default: [`DEFAULT_VAULT_ACCOUNT`]).
    pub account: String,
}

impl Default for VaultKeyLocator {
    fn default() -> Self {
        Self {
            service: DEFAULT_VAULT_SERVICE.to_owned(),
            account: DEFAULT_VAULT_ACCOUNT.to_owned(),
        }
    }
}

/// Result summary returned by [`CredentialStore::rotate_master_key`] and
/// [`CredentialStore::rotate_master_key_to`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRotationReport {
    /// Number of credential rows re-sealed under the new master key with fresh per-row salts.
    pub resealed_rows: usize,
    /// Non-reversible 16-char hex fingerprint of the previous master key.
    pub previous_key_fingerprint: String,
    /// Non-reversible 16-char hex fingerprint of the newly active master key.
    pub new_key_fingerprint: String,
    /// Monotonic key generation counter persisted in `vault_meta`.
    pub key_generation: u64,
}

/// Encrypted SQLite credential store (`agent.db`) with AES-256-GCM + HKDF-SHA256 row sealing.
pub struct CredentialStore {
    connection: Mutex<Connection>,
    cipher: RwLock<CredentialCipher>,
    rekey_lock: Mutex<()>,
    key_store: Arc<dyn MasterKeyStore>,
    vault_locator: VaultKeyLocator,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for CredentialStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fingerprint = self
            .cipher
            .read()
            .ok()
            .and_then(|guard| guard.key_fingerprint().ok())
            .unwrap_or_else(|| "unavailable".to_owned());
        formatter
            .debug_struct("CredentialStore")
            .field("vault_locator", &self.vault_locator)
            .field("key_fingerprint", &fingerprint)
            .field("cipher", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl CredentialStore {
    /// Open or create a file-backed encrypted credential database at `db_path`, loading or
    /// creating its 256-bit master key from `key_store`.
    pub fn open(
        db_path: impl AsRef<Path>,
        key_store: Arc<dyn MasterKeyStore>,
        vault_locator: VaultKeyLocator,
    ) -> Result<Self, AuthError> {
        Self::open_with_clock(db_path, key_store, vault_locator, Arc::new(SystemClock))
    }

    /// Open or create a file-backed encrypted credential database using a custom [`Clock`].
    pub fn open_with_clock(
        db_path: impl AsRef<Path>,
        key_store: Arc<dyn MasterKeyStore>,
        vault_locator: VaultKeyLocator,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, AuthError> {
        let path = db_path.as_ref();
        prepare_private_db_path(path)?;
        let master_key =
            key_store.load_or_create_key(&vault_locator.service, &vault_locator.account)?;
        let cipher = CredentialCipher::new(master_key);
        let fingerprint = cipher.key_fingerprint()?;
        let mut connection =
            Connection::open(path).map_err(|error| db_error("open SQLite file", &error))?;
        initialize_connection(&mut connection, true, &fingerprint)?;
        harden_sqlite_db_files(path)?;
        Ok(Self {
            connection: Mutex::new(connection),
            cipher: RwLock::new(cipher),
            rekey_lock: Mutex::new(()),
            key_store,
            vault_locator,
            clock,
        })
    }

    /// Convenience constructor backed by [`DefaultMasterKeyStore`] (`OsKeychainKeyStore`) with an
    /// explicit [`VaultPolicy`] and optional private-file fallback directory.
    pub fn open_with_default_vault(
        db_path: impl AsRef<Path>,
        policy: VaultPolicy,
        fallback_vault_dir: Option<PathBuf>,
    ) -> Result<Self, AuthError> {
        let key_store = DefaultMasterKeyStore::new(policy, fallback_vault_dir)?;
        Self::open(db_path, Arc::new(key_store), VaultKeyLocator::default())
    }

    /// Convenience constructor backed directly by a hardened [`PrivateFileKeyStore`].
    pub fn open_with_private_file_vault(
        db_path: impl AsRef<Path>,
        vault_dir: PathBuf,
    ) -> Result<Self, AuthError> {
        let key_store = PrivateFileKeyStore::new(vault_dir);
        Self::open(db_path, Arc::new(key_store), VaultKeyLocator::default())
    }

    /// Open an in-memory encrypted SQLite store (ideal for isolated unit and integration tests).
    pub fn open_in_memory(
        key_store: Arc<dyn MasterKeyStore>,
        vault_locator: VaultKeyLocator,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, AuthError> {
        let master_key =
            key_store.load_or_create_key(&vault_locator.service, &vault_locator.account)?;
        let cipher = CredentialCipher::new(master_key);
        let fingerprint = cipher.key_fingerprint()?;
        let mut connection = Connection::open_in_memory()
            .map_err(|error| db_error("open in-memory SQLite", &error))?;
        initialize_connection(&mut connection, false, &fingerprint)?;
        Ok(Self {
            connection: Mutex::new(connection),
            cipher: RwLock::new(cipher),
            rekey_lock: Mutex::new(()),
            key_store,
            vault_locator,
            clock,
        })
    }

    /// Borrow the clock attached to this store.
    #[must_use]
    pub const fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// Return the non-reversible 16-char hex fingerprint of the currently active master key.
    pub fn active_key_fingerprint(&self) -> Result<String, AuthError> {
        let guard = self.cipher.read().unwrap_or_else(PoisonError::into_inner);
        guard.key_fingerprint()
    }

    /// Insert or update a credential for `provider`, sealing its secret payload with AES-256-GCM +
    /// HKDF-SHA256 before writing to SQLite.
    ///
    /// If a credential with the same `(provider, identity_key)` already exists, updates that row in
    /// place while keeping its immutable `row_uuid` and durable [`CredentialId`].
    pub fn upsert_credential(
        &self,
        provider: &ProviderId,
        secret: &CredentialSecret,
        org_scoped_identity: bool,
    ) -> Result<StoredCredentialMeta, AuthError> {
        secret.validate()?;
        let identity_key = derive_account_identity_key(org_scoped_identity, secret)?;
        self.upsert_credential_with_identity(provider, &identity_key, secret)
    }

    /// Insert or update a credential for `provider` under an explicit [`AccountIdentityKey`].
    pub fn upsert_credential_with_identity(
        &self,
        provider: &ProviderId,
        identity_key: &AccountIdentityKey,
        secret: &CredentialSecret,
    ) -> Result<StoredCredentialMeta, AuthError> {
        secret.validate()?;
        let now_ms = self.clock.now_unix_ms();
        let connection = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let cipher = self.cipher.read().unwrap_or_else(PoisonError::into_inner);
        upsert_row_locked(
            &connection,
            &cipher,
            provider,
            identity_key,
            secret,
            None,
            now_ms,
        )
    }

    /// Update an existing credential row by [`CredentialId`] (for example after an OAuth token
    /// refresh), sealing the updated secret with a fresh random salt while preserving `row_uuid`.
    pub fn update_credential_secret(
        &self,
        credential_id: CredentialId,
        secret: &CredentialSecret,
    ) -> Result<StoredCredentialMeta, AuthError> {
        secret.validate()?;
        let now_ms = self.clock.now_unix_ms();
        let connection = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let cipher = self.cipher.read().unwrap_or_else(PoisonError::into_inner);
        update_secret_locked(&connection, &cipher, credential_id, secret, now_ms)
    }

    /// Store the result of a refresh that was made with the tokens in `used`.
    ///
    /// While the request was running, a new login may have replaced those tokens, or the credential
    /// may have been disabled. Neither may be undone, so the row changes only if it still holds
    /// `used` and is active. After a new login, its metadata is returned.
    pub(crate) fn store_refreshed_oauth<F>(
        &self,
        credential_id: CredentialId,
        used: &OAuthTokenSecret,
        merge: F,
    ) -> Result<StoredCredentialMeta, AuthError>
    where
        F: FnOnce(&OAuthTokenSecret) -> OAuthTokenSecret,
    {
        let now_ms = self.clock.now_unix_ms();
        let mut connection = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let cipher = self.cipher.read().unwrap_or_else(PoisonError::into_inner);
        // A refresh is single-use. Retry only acquisition of the write transaction, never
        // the HTTP request. Each attempt already has SQLite's five-second busy timeout.
        let mut retried = false;
        let transaction = loop {
            match connection.transaction_with_behavior(TransactionBehavior::Immediate) {
                Ok(transaction) => break transaction,
                Err(error) if !retried && schema::is_sqlite_locked(&error) => {
                    retried = true;
                }
                Err(error) => return Err(db_error("begin refreshed token transaction", &error)),
            }
        };

        let (meta, secret) = load_secret_locked(&transaction, &cipher, credential_id)?;
        if let Some(reason) = &meta.disabled_reason {
            return Err(AuthError::InvalidCredential(format!(
                "credential {credential_id} was disabled ({reason}) during its refresh"
            )));
        }
        let CredentialSecret::OAuth(latest) = &secret else {
            return Ok(meta);
        };
        if latest.access_token != used.access_token || latest.refresh_token != used.refresh_token {
            return Ok(meta);
        }

        let merged = CredentialSecret::oauth(merge(latest));
        merged.validate()?;
        let updated = update_secret_locked(&transaction, &cipher, credential_id, &merged, now_ms)?;
        transaction
            .commit()
            .map_err(|error| db_error("commit refreshed token transaction", &error))?;
        Ok(updated)
    }

    /// Retrieve non-secret metadata for a single credential row by [`CredentialId`].
    pub fn get_metadata(
        &self,
        credential_id: CredentialId,
    ) -> Result<Option<StoredCredentialMeta>, AuthError> {
        let connection = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        fetch_meta_by_id_locked(&connection, credential_id)
    }

    /// List non-secret metadata for all active stored credentials, optionally filtered by
    /// `provider`.
    pub fn list_metadata(
        &self,
        provider: Option<&ProviderId>,
    ) -> Result<Vec<StoredCredentialMeta>, AuthError> {
        let connection = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        list_meta_locked(&connection, provider, false)
    }

    /// List non-secret metadata including soft-disabled credentials.
    pub fn list_all_metadata(
        &self,
        provider: Option<&ProviderId>,
    ) -> Result<Vec<StoredCredentialMeta>, AuthError> {
        let connection = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        list_meta_locked(&connection, provider, true)
    }

    /// Load and unseal a single credential secret from `agent.db`.
    ///
    /// Prefer [`Self::register_in_broker`] whenever a credential is headed for an HTTP provider
    /// request so raw secrets stay confined inside the host security broker (`R19`).
    pub fn load_secret(
        &self,
        credential_id: CredentialId,
    ) -> Result<(StoredCredentialMeta, CredentialSecret), AuthError> {
        let connection = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let cipher = self.cipher.read().unwrap_or_else(PoisonError::into_inner);
        load_secret_locked(&connection, &cipher, credential_id)
    }

    /// Soft-disable a credential row with a non-secret `reason`.
    pub fn disable_credential(
        &self,
        credential_id: CredentialId,
        reason: &str,
    ) -> Result<bool, AuthError> {
        let trimmed = reason.trim();
        let cause = if trimmed.is_empty() {
            "disabled"
        } else {
            trimmed
        };
        let now_ms = self.clock.now_unix_ms();
        let connection = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let updated = connection
            .execute(
                "UPDATE auth_credentials SET disabled_reason = ?1, updated_at_unix_ms = ?2 WHERE id = ?3",
                params![cause, u64_to_i64(now_ms), u64_to_i64(credential_id.as_u64())],
            )
            .map_err(|error| db_error("disable credential", &error))?;
        Ok(updated > 0)
    }

    /// Permanently delete a credential row (cascading blocks, affinity, and usage snapshots).
    pub fn delete_credential(&self, credential_id: CredentialId) -> Result<bool, AuthError> {
        let connection = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let deleted = connection
            .execute(
                "DELETE FROM auth_credentials WHERE id = ?1",
                [u64_to_i64(credential_id.as_u64())],
            )
            .map_err(|error| db_error("delete credential", &error))?;
        Ok(deleted > 0)
    }

    /// Unseal the credential identified by `credential_id` inside the host trust boundary and
    /// register it directly into [`ScopedHttpCredentialBroker`], returning ONLY opaque
    /// [`oms_contracts::SecretHandleId`] handles (`R19`, `CS-54`, `CS-56`).
    pub fn register_in_broker(
        &self,
        credential_id: CredentialId,
        broker: &ScopedHttpCredentialBroker,
        spec: &BrokerRegistrationSpec,
    ) -> Result<BrokeredCredentialHandle, AuthError> {
        let (meta, secret) = self.load_secret(credential_id)?;
        if meta.disabled_reason.is_some() {
            return Err(AuthError::InvalidCredential(format!(
                "credential {credential_id} is disabled and cannot be registered in broker"
            )));
        }
        register_credential_secret_in_broker(&meta, &secret, broker, spec)
    }

    /// Export all stored credentials as an encrypted [`EncryptedCredentialBundle`] sealed under
    /// `bundle_key` using AES-256-GCM + HKDF-SHA256.
    pub fn export_bundle(
        &self,
        bundle_key: &MasterKeyBytes,
    ) -> Result<EncryptedCredentialBundle, AuthError> {
        let now_ms = self.clock.now_unix_ms();
        let connection = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let cipher = self.cipher.read().unwrap_or_else(PoisonError::into_inner);

        let mut statement = connection
            .prepare(
                "SELECT row_uuid, provider, credential_kind, identity_key, sealed_data, salt, disabled_reason
                 FROM auth_credentials
                 ORDER BY id ASC",
            )
            .map_err(|error| db_error("prepare bundle export query", &error))?;

        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Option<String>>(6)?,
                ))
            })
            .map_err(|error| db_error("query credentials for export", &error))?;

        let mut entries = Vec::new();
        for row_result in rows {
            let (
                row_uuid,
                provider_raw,
                kind_raw,
                identity_raw,
                sealed_data,
                salt,
                disabled_reason,
            ) = row_result.map_err(|error| db_error("read export row", &error))?;
            let provider = ProviderId::new(provider_raw)?;
            let kind = CredentialKind::from_str(&kind_raw)?;
            let identity_key = AccountIdentityKey::new(identity_raw)?;
            let aad = row_aad(&row_uuid, provider.as_str(), kind.as_str());
            let sealed = SealedPayload {
                salt_b64: salt,
                ciphertext_b64: sealed_data,
            };
            let decrypted = cipher.unseal_row(&sealed, &aad)?;
            let payload: PlaintextPayload =
                serde_json::from_slice(decrypted.as_slice()).map_err(|_| {
                    AuthError::CryptoTampered {
                        context: "credential row payload",
                    }
                })?;
            drop(decrypted);

            entries.push(BundleInnerEntry {
                provider,
                kind,
                identity_key,
                disabled_reason,
                secret: payload,
            });
        }

        seal_bundle_entries(entries, bundle_key, now_ms)
    }

    /// Authenticate, decrypt, validate, and atomically import an [`EncryptedCredentialBundle`]
    /// into this store, re-sealing every row under this store's active master key.
    pub fn import_bundle(
        &self,
        bundle: &EncryptedCredentialBundle,
        bundle_key: &MasterKeyBytes,
        mode: ImportMode,
    ) -> Result<ImportReport, AuthError> {
        let decoded_entries = open_bundle_entries(bundle, bundle_key)?;
        let total_in_bundle = decoded_entries.len();
        let now_ms = self.clock.now_unix_ms();

        let mut connection = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let cipher = self.cipher.read().unwrap_or_else(PoisonError::into_inner);

        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| db_error("begin bundle import transaction", &error))?;

        let removed = if matches!(mode, ImportMode::ReplaceAll) {
            transaction
                .execute("DELETE FROM auth_credentials", [])
                .map_err(|error| db_error("clear credentials for replace import", &error))?
        } else {
            0
        };

        let mut inserted = 0_usize;
        let mut updated = 0_usize;
        for entry in decoded_entries {
            let existed = existing_id_for_identity_locked(
                &transaction,
                &entry.provider,
                &entry.identity_key,
            )?
            .is_some();
            upsert_row_locked(
                &transaction,
                &cipher,
                &entry.provider,
                &entry.identity_key,
                &entry.secret,
                entry.disabled_reason.as_deref(),
                now_ms,
            )?;
            if existed {
                updated = updated.saturating_add(1);
            } else {
                inserted = inserted.saturating_add(1);
            }
        }

        transaction
            .commit()
            .map_err(|error| db_error("commit bundle import transaction", &error))?;

        Ok(ImportReport {
            total_in_bundle,
            inserted,
            updated,
            removed,
        })
    }

    /// Generate a fresh 256-bit master key via [`MasterKeyBytes::generate`], persist it to the
    /// backing [`MasterKeyStore`], and atomically re-seal every credential row in `agent.db` with
    /// fresh per-row salts.
    pub fn rotate_master_key(&self) -> Result<KeyRotationReport, AuthError> {
        let fresh_key = MasterKeyBytes::generate()?;
        self.rotate_master_key_to(&fresh_key)
    }

    /// Rotate the store's master key to `new_key`, updating the backing [`MasterKeyStore`] outside
    /// any SQLite write lock and atomically re-sealing every row inside an `IMMEDIATE` transaction.
    ///
    /// If the SQLite transaction fails, restores the previous master key in [`MasterKeyStore`]
    /// so the vault and database stay consistent.
    pub fn rotate_master_key_to(
        &self,
        new_key: &MasterKeyBytes,
    ) -> Result<KeyRotationReport, AuthError> {
        let _rekey_guard = self
            .rekey_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        let previous_cipher = self
            .cipher
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let next_cipher = CredentialCipher::new(new_key.clone());
        let previous_key_fingerprint = previous_cipher.key_fingerprint()?;
        let new_key_fingerprint = next_cipher.key_fingerprint()?;

        // Pre-verify that every existing row opens under the current key BEFORE mutating the vault.
        {
            let connection = self
                .connection
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let _verified = unseal_all_rows_locked(&connection, &previous_cipher)?;
        }

        // Persist the new master key to the OS vault / key store OUTSIDE any SQLite transaction
        // so slow keychain prompts never hold the agent.db write lock.
        self.key_store.store_key(
            &self.vault_locator.service,
            &self.vault_locator.account,
            new_key,
        )?;

        let commit_result = (|| -> Result<(usize, u64), AuthError> {
            let mut connection = self
                .connection
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|error| db_error("begin master key rotation transaction", &error))?;

            let opened_rows = unseal_all_rows_locked(&transaction, &previous_cipher)?;
            let now_ms = self.clock.now_unix_ms();
            let resealed_count = opened_rows.len();

            for row in opened_rows {
                let aad = row_aad(&row.row_uuid, &row.provider, &row.credential_kind);
                let resealed = next_cipher.seal_row(row.plaintext.as_slice(), &aad)?;
                transaction
                    .execute(
                        "UPDATE auth_credentials
                         SET sealed_data = ?1, salt = ?2, updated_at_unix_ms = ?3
                         WHERE id = ?4",
                        params![
                            resealed.ciphertext_b64,
                            resealed.salt_b64,
                            u64_to_i64(now_ms),
                            row.id,
                        ],
                    )
                    .map_err(|error| db_error("update re-sealed row during rotation", &error))?;
            }

            let prev_gen: u64 = transaction
                .query_row(
                    "SELECT value FROM vault_meta WHERE key = 'key_generation'",
                    [],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .map_err(|error| db_error("read key_generation", &error))?
                .and_then(|raw| raw.parse::<u64>().ok())
                .unwrap_or(1);
            let next_gen = prev_gen.saturating_add(1);

            transaction
                .execute(
                    "INSERT INTO vault_meta (key, value) VALUES ('key_fingerprint', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    [&new_key_fingerprint],
                )
                .map_err(|error| db_error("update key_fingerprint", &error))?;
            transaction
                .execute(
                    "INSERT INTO vault_meta (key, value) VALUES ('key_generation', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    [next_gen.to_string()],
                )
                .map_err(|error| db_error("update key_generation", &error))?;

            transaction
                .commit()
                .map_err(|error| db_error("commit master key rotation transaction", &error))?;

            // Swap the active cipher BEFORE releasing `connection` (preserving global lock order
            // `connection` -> `cipher`) so no concurrent writer or reader can observe the committed
            // re-sealed DB while still using `previous_cipher`.
            *self.cipher.write().unwrap_or_else(PoisonError::into_inner) = next_cipher;

            Ok((resealed_count, next_gen))
        })();

        match commit_result {
            Ok((resealed_rows, key_generation)) => Ok(KeyRotationReport {
                resealed_rows,
                previous_key_fingerprint,
                new_key_fingerprint,
                key_generation,
            }),
            Err(error) => {
                // Best-effort rollback of the vault entry back to the previous master key.
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "returning the primary rotation failure after best-effort vault rollback"
                )]
                let _ = self.key_store.store_key(
                    &self.vault_locator.service,
                    &self.vault_locator.account,
                    previous_cipher.master_key(),
                );
                Err(error)
            }
        }
    }

    /// Execute an internal read/write closure holding the SQLite connection lock.
    pub(crate) fn with_connection<T, F>(&self, operation: F) -> Result<T, AuthError>
    where
        F: FnOnce(&Connection) -> Result<T, AuthError>,
    {
        let connection = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        operation(&connection)
    }

    /// Execute an internal mutating closure holding an `IMMEDIATE` SQLite transaction.
    pub(crate) fn with_transaction<T, F>(&self, operation: F) -> Result<T, AuthError>
    where
        F: FnOnce(&rusqlite::Transaction<'_>) -> Result<T, AuthError>,
    {
        let mut connection = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| db_error("begin SQLite transaction", &error))?;
        let output = operation(&transaction)?;
        transaction
            .commit()
            .map_err(|error| db_error("commit SQLite transaction", &error))?;
        Ok(output)
    }
}

#[cfg(test)]
mod refresh_write_tests {
    use std::cell::Cell;

    use rusqlite::Connection;

    use super::CredentialStore;
    use crate::{CredentialSecret, OAuthTokenSecret, ProviderId, SecretString};

    // SQLite accepts a function pointer, not a closure. Only this test thread owns the blocker.
    thread_local! {
        static BLOCKER: Cell<Option<Connection>> = const { Cell::new(None) };
    }

    #[test]
    fn refresh_retries_a_busy_write_without_repeating_the_exchange() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("agent.db");
        let store =
            CredentialStore::open_with_private_file_vault(&db, dir.path().join("vault")).unwrap();
        let old = OAuthTokenSecret::new(SecretString::new("test-access").unwrap())
            .with_refresh_token(SecretString::new("test-refresh").unwrap())
            .with_email("test@example.com");
        let id = store
            .upsert_credential(
                &ProviderId::anthropic(),
                &CredentialSecret::oauth(old.clone()),
                true,
            )
            .unwrap()
            .id;
        let blocker = Connection::open(db).unwrap();
        blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
        BLOCKER.set(Some(blocker));
        store
            .connection
            .lock()
            .unwrap()
            .busy_handler(Some(|_| {
                // End the competing transaction, but return BUSY for this attempt.
                drop(BLOCKER.take());
                false
            }))
            .unwrap();

        let next = old
            .clone()
            .with_refresh_token(SecretString::new("test-rotated").unwrap());
        store
            .store_refreshed_oauth(id, &old, |_| next.clone())
            .unwrap();
        assert!(BLOCKER.take().is_none());
        assert_eq!(
            store.load_secret(id).unwrap().1,
            CredentialSecret::oauth(next)
        );
    }
}
