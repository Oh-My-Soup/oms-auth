//! Persisted session-to-account affinity (`ProviderAccountAffinity`, `/session pin|unpin`) (`[P0-04]`).

use oms_contracts::{ProviderAccountAffinity, SessionId};
use rusqlite::{OptionalExtension as _, params};

use crate::{
    error::AuthError,
    store::{CredentialStore, i64_to_credential_id, i64_to_u64, schema::db_error, u64_to_i64},
    types::{AccountIdentityKey, CredentialId, ProviderId},
};

/// Durable session-to-account affinity record persisted in `agent.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionAffinityRecord {
    /// Canonical provider ID.
    pub provider: ProviderId,
    /// Typed `oms-contracts` session ID.
    pub session_id: SessionId,
    /// Pinned credential row ID.
    pub credential_id: CredentialId,
    /// Typed `oms-contracts` account affinity tag.
    pub account_affinity: ProviderAccountAffinity,
    /// Stable non-secret identity key of the pinned account.
    pub identity_key: AccountIdentityKey,
    /// `true` when installed explicitly by `/session pin` or `/rotateaccount`; `false` for warm
    /// automatic prompt-cache affinity.
    pub explicit_pin: bool,
    /// Monotonic pin generation incremented on every explicit pin replacement.
    pub pin_generation: u64,
    /// Last-used timestamp in Unix epoch milliseconds.
    pub last_used_at_unix_ms: u64,
}

struct ExistingAffinityRow {
    credential_id: i64,
    explicit_pin: i64,
    pin_generation: i64,
    last_used_at_unix_ms: i64,
    identity_key: Option<String>,
    disabled_reason: Option<String>,
}

/// Persist an explicit pin or warm automatic affinity for `(provider, session_id)` in SQLite.
///
/// Warm affinity (`explicit_pin == false`) never demotes or overwrites an active explicit
/// `/session pin`: if a different credential is passed with `explicit_pin == false`, the existing
/// explicit pin is preserved untouched and returned.
pub(super) fn upsert_session_affinity(
    store: &CredentialStore,
    provider: &ProviderId,
    session_id: SessionId,
    credential_id: CredentialId,
    explicit_pin: bool,
) -> Result<SessionAffinityRecord, AuthError> {
    let now_ms = store.clock().now_unix_ms();
    store.with_transaction(|transaction| {
        let existing: Option<ExistingAffinityRow> = transaction
            .query_row(
                "SELECT sa.credential_id, sa.explicit_pin, sa.pin_generation,
                        sa.last_used_at_unix_ms, ac.identity_key, ac.disabled_reason
                 FROM session_affinity sa
                 LEFT JOIN auth_credentials ac
                   ON ac.id = sa.credential_id AND ac.provider = sa.provider
                 WHERE sa.provider = ?1 AND sa.session_id = ?2",
                params![provider.as_str(), u64_to_i64(session_id.as_u64())],
                |row| {
                    Ok(ExistingAffinityRow {
                        credential_id: row.get(0)?,
                        explicit_pin: row.get(1)?,
                        pin_generation: row.get(2)?,
                        last_used_at_unix_ms: row.get(3)?,
                        identity_key: row.get(4)?,
                        disabled_reason: row.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(|error| db_error("read existing session affinity", &error))?;

        if let Some(prev) = &existing {
            if let (Some(prev_identity_raw), None) = (&prev.identity_key, &prev.disabled_reason) {
                let prev_explicit = prev.explicit_pin != 0;
                let prev_cred_id = i64_to_credential_id(prev.credential_id)?;
                if !explicit_pin && prev_explicit && prev_cred_id != credential_id {
                    let identity_key = AccountIdentityKey::new(prev_identity_raw.clone())?;
                    let account_affinity = identity_key.to_affinity()?;
                    return Ok(SessionAffinityRecord {
                        provider: provider.clone(),
                        session_id,
                        credential_id: prev_cred_id,
                        account_affinity,
                        identity_key,
                        explicit_pin: true,
                        pin_generation: i64_to_u64(prev.pin_generation),
                        last_used_at_unix_ms: i64_to_u64(prev.last_used_at_unix_ms),
                    });
                }
            }
        }

        let (effective_explicit, next_generation) = match existing {
            Some(prev) => {
                let same_cred = i64_to_u64(prev.credential_id) == credential_id.as_u64();
                let prev_explicit = prev.explicit_pin != 0 && prev.disabled_reason.is_none();
                let prev_gen = i64_to_u64(prev.pin_generation);
                if explicit_pin {
                    (true, prev_gen.saturating_add(1))
                } else if same_cred && prev_explicit {
                    (true, prev_gen)
                } else {
                    (false, prev_gen)
                }
            }
            None => (explicit_pin, 1),
        };

        transaction
            .execute(
                "INSERT INTO session_affinity (
                    provider, session_id, credential_id, explicit_pin, pin_generation, last_used_at_unix_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(provider, session_id) DO UPDATE SET
                    credential_id = excluded.credential_id,
                    explicit_pin = excluded.explicit_pin,
                    pin_generation = excluded.pin_generation,
                    last_used_at_unix_ms = excluded.last_used_at_unix_ms",
                params![
                    provider.as_str(),
                    u64_to_i64(session_id.as_u64()),
                    u64_to_i64(credential_id.as_u64()),
                    i64::from(effective_explicit),
                    u64_to_i64(next_generation),
                    u64_to_i64(now_ms),
                ],
            )
            .map_err(|error| db_error("upsert session affinity", &error))?;

        let identity_raw: String = transaction
            .query_row(
                "SELECT identity_key FROM auth_credentials WHERE id = ?1",
                [u64_to_i64(credential_id.as_u64())],
                |row| row.get(0),
            )
            .map_err(|error| db_error("read identity_key for session affinity", &error))?;
        let identity_key = AccountIdentityKey::new(identity_raw)?;
        let account_affinity = identity_key.to_affinity()?;

        Ok(SessionAffinityRecord {
            provider: provider.clone(),
            session_id,
            credential_id,
            account_affinity,
            identity_key,
            explicit_pin: effective_explicit,
            pin_generation: next_generation,
            last_used_at_unix_ms: now_ms,
        })
    })
}

/// Look up the persisted session affinity for `(provider, session_id)` if the referenced
/// credential is still present and not disabled.
pub(super) fn get_session_affinity(
    store: &CredentialStore,
    provider: &ProviderId,
    session_id: SessionId,
) -> Result<Option<SessionAffinityRecord>, AuthError> {
    store.with_connection(|connection| {
        let row = connection
            .query_row(
                "SELECT sa.credential_id, sa.explicit_pin, sa.pin_generation, sa.last_used_at_unix_ms,
                        ac.identity_key
                 FROM session_affinity sa
                 INNER JOIN auth_credentials ac ON ac.id = sa.credential_id
                 WHERE sa.provider = ?1
                   AND sa.session_id = ?2
                   AND ac.provider = ?1
                   AND ac.disabled_reason IS NULL",
                params![provider.as_str(), u64_to_i64(session_id.as_u64())],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| db_error("query session affinity", &error))?;

        match row {
            Some((cred_raw, explicit_raw, gen_raw, last_used_raw, identity_raw)) => {
                let credential_id = i64_to_credential_id(cred_raw)?;
                let identity_key = AccountIdentityKey::new(identity_raw)?;
                let account_affinity = identity_key.to_affinity()?;
                Ok(Some(SessionAffinityRecord {
                    provider: provider.clone(),
                    session_id,
                    credential_id,
                    account_affinity,
                    identity_key,
                    explicit_pin: explicit_raw != 0,
                    pin_generation: i64_to_u64(gen_raw),
                    last_used_at_unix_ms: i64_to_u64(last_used_raw),
                }))
            }
            None => Ok(None),
        }
    })
}

/// Remove any persisted session affinity for `(provider, session_id)` (`/session unpin`).
pub(super) fn delete_session_affinity(
    store: &CredentialStore,
    provider: &ProviderId,
    session_id: SessionId,
) -> Result<bool, AuthError> {
    store.with_connection(|connection| {
        let removed = connection
            .execute(
                "DELETE FROM session_affinity WHERE provider = ?1 AND session_id = ?2",
                params![provider.as_str(), u64_to_i64(session_id.as_u64())],
            )
            .map_err(|error| db_error("delete session affinity", &error))?;
        Ok(removed > 0)
    })
}
