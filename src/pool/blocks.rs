//! Cross-process safe persisted rate-limit, auth, and policy cooldown blocks in SQLite (`[P0-04]`).
//!
//! Uses SQLite `UPSERT` with `MAX(existing, incoming)` longest-wins merge so concurrent processes
//! sharing `agent.db` observe each other's cooldowns immediately and never truncate an active
//! server-timed backoff.

use std::{collections::BTreeMap, fmt};

use oms_provider_support::retry::{
    HARD_MAX_DELAY, RetryPolicy, parse_retry_after, parse_retry_after_ms,
};
use rusqlite::params;

use crate::{
    error::AuthError,
    store::{CredentialStore, i64_to_credential_id, i64_to_u64, schema::db_error, u64_to_i64},
    types::{CredentialId, ProviderId},
};

/// Default fallback rate-limit cooldown when upstream omits `Retry-After` (60 seconds).
pub const DEFAULT_RATE_LIMIT_COOLDOWN_MS: u64 = 60_000;

/// Default cooldown recorded after a 401 auth failure when token refresh fails or still 401s (5 min).
pub const DEFAULT_AUTH_FAILURE_COOLDOWN_MS: u64 = 5 * 60_000;

/// Default cooldown recorded after a 403 account/policy refusal (1 hour).
pub const DEFAULT_POLICY_DENIAL_COOLDOWN_MS: u64 = 60 * 60_000;

/// Absolute upper bound on any persisted cooldown duration (`CS-37`: 7 days).
pub const HARD_MAX_COOLDOWN_MS: u64 = 7 * 24 * 60 * 60 * 1_000;

/// Scope of a persisted cooldown block on a credential row.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BlockScope {
    /// Applies to all requests for this credential.
    Global,
    /// Rate-limit / quota exhaustion block (`429`).
    RateLimit,
    /// Authentication rejection block (`401` after failed refresh).
    Auth,
    /// Account / organization policy denial (`403`).
    AccountPolicy,
    /// Model-specific rate or policy limit.
    Model(String),
}

impl BlockScope {
    /// Canonical database key stored in `credential_blocks.block_scope`.
    #[must_use]
    pub fn as_db_key(&self) -> String {
        match self {
            Self::Global => "global".to_owned(),
            Self::RateLimit => "rate_limit".to_owned(),
            Self::Auth => "auth".to_owned(),
            Self::AccountPolicy => "account_policy".to_owned(),
            Self::Model(model_id) => format!("model:{model_id}"),
        }
    }

    /// Parse a stored database scope key back into [`Self`].
    #[must_use]
    pub fn from_db_key(raw: &str) -> Self {
        match raw {
            "global" | "" => Self::Global,
            "rate_limit" => Self::RateLimit,
            "auth" => Self::Auth,
            "account_policy" => Self::AccountPolicy,
            other => other
                .strip_prefix("model:")
                .map_or(Self::Global, |model| Self::Model(model.to_owned())),
        }
    }
}

impl fmt::Display for BlockScope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.as_db_key())
    }
}

/// Persisted cooldown block row read from `agent.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialBlockRecord {
    /// Blocked credential ID.
    pub credential_id: CredentialId,
    /// Provider owning this credential.
    pub provider: ProviderId,
    /// Scope of the block.
    pub scope: BlockScope,
    /// Block expiry timestamp in Unix epoch milliseconds.
    pub blocked_until_unix_ms: u64,
    /// Non-secret diagnostic reason (e.g. `"http_429_rate_limit"`).
    pub reason: String,
    /// `true` when `blocked_until_unix_ms` came from an upstream `Retry-After` / reset header.
    pub provider_timed: bool,
    /// Last update timestamp in Unix epoch milliseconds.
    pub updated_at_unix_ms: u64,
}

/// Persist (or extend, longest-wins) a cooldown block in SQLite (`credential_blocks`).
pub(super) fn record_cooldown_block(
    store: &CredentialStore,
    credential_id: CredentialId,
    provider: &ProviderId,
    scope: &BlockScope,
    duration_ms: u64,
    reason: &str,
    provider_timed: bool,
) -> Result<CredentialBlockRecord, AuthError> {
    let now_ms = store.clock().now_unix_ms();
    let clamped_duration = duration_ms.clamp(1, HARD_MAX_COOLDOWN_MS);
    let target_until = now_ms.saturating_add(clamped_duration);
    let scope_key = scope.as_db_key();
    let timed_int = i64::from(provider_timed);
    let sanitized_reason = reason.trim();
    let stored_reason = if sanitized_reason.is_empty() {
        "cooldown"
    } else {
        sanitized_reason
    };

    let (effective_until, effective_reason, effective_timed, effective_updated) =
        store.with_transaction(|transaction| {
            transaction
                .execute(
                    "INSERT INTO credential_blocks (
                        credential_id, provider, block_scope, blocked_until_unix_ms,
                        reason, provider_timed, updated_at_unix_ms
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(credential_id, provider, block_scope) DO UPDATE SET
                        blocked_until_unix_ms = MAX(
                            credential_blocks.blocked_until_unix_ms,
                            excluded.blocked_until_unix_ms
                        ),
                        reason = CASE
                            WHEN excluded.blocked_until_unix_ms >= credential_blocks.blocked_until_unix_ms
                            THEN excluded.reason
                            ELSE credential_blocks.reason
                        END,
                        provider_timed = CASE
                            WHEN excluded.blocked_until_unix_ms >= credential_blocks.blocked_until_unix_ms
                            THEN excluded.provider_timed
                            ELSE credential_blocks.provider_timed
                        END,
                        updated_at_unix_ms = excluded.updated_at_unix_ms",
                    params![
                        u64_to_i64(credential_id.as_u64()),
                        provider.as_str(),
                        &scope_key,
                        u64_to_i64(target_until),
                        stored_reason,
                        timed_int,
                        u64_to_i64(now_ms),
                    ],
                )
                .map_err(|error| db_error("upsert credential cooldown block", &error))?;

            let (merged_until, merged_reason, merged_timed, merged_updated): (
                i64,
                String,
                i64,
                i64,
            ) = transaction
                .query_row(
                    "SELECT blocked_until_unix_ms, reason, provider_timed, updated_at_unix_ms
                     FROM credential_blocks
                     WHERE credential_id = ?1 AND provider = ?2 AND block_scope = ?3",
                    params![
                        u64_to_i64(credential_id.as_u64()),
                        provider.as_str(),
                        &scope_key,
                    ],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .map_err(|error| db_error("read merged cooldown block", &error))?;
            Ok((
                i64_to_u64(merged_until),
                merged_reason,
                merged_timed != 0,
                i64_to_u64(merged_updated),
            ))
        })?;

    Ok(CredentialBlockRecord {
        credential_id,
        provider: provider.clone(),
        scope: scope.clone(),
        blocked_until_unix_ms: effective_until,
        reason: effective_reason,
        provider_timed: effective_timed,
        updated_at_unix_ms: effective_updated,
    })
}

/// Read all currently active (`blocked_until_unix_ms > now_unix_ms`) cooldown blocks for
/// `provider` directly from SQLite.
pub(super) fn list_active_blocks(
    store: &CredentialStore,
    provider: &ProviderId,
    now_unix_ms: u64,
) -> Result<Vec<CredentialBlockRecord>, AuthError> {
    store.with_connection(|connection| {
        let mut statement = connection
            .prepare(
                "SELECT credential_id, provider, block_scope, blocked_until_unix_ms,
                        reason, provider_timed, updated_at_unix_ms
                 FROM credential_blocks
                 WHERE provider = ?1 AND blocked_until_unix_ms > ?2
                 ORDER BY credential_id ASC, blocked_until_unix_ms DESC",
            )
            .map_err(|error| db_error("prepare active blocks query", &error))?;

        let rows = statement
            .query_map(params![provider.as_str(), u64_to_i64(now_unix_ms)], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            })
            .map_err(|error| db_error("query active blocks", &error))?;

        let mut records = Vec::new();
        for item in rows {
            let (cred_id_raw, provider_raw, scope_raw, until_raw, reason, timed_raw, updated_raw) =
                item.map_err(|error| db_error("read block row", &error))?;
            records.push(CredentialBlockRecord {
                credential_id: i64_to_credential_id(cred_id_raw)?,
                provider: ProviderId::new(provider_raw)?,
                scope: BlockScope::from_db_key(&scope_raw),
                blocked_until_unix_ms: i64_to_u64(until_raw),
                reason,
                provider_timed: timed_raw != 0,
                updated_at_unix_ms: i64_to_u64(updated_raw),
            });
        }
        Ok(records)
    })
}

/// Compute the maximum active block expiry per [`CredentialId`] for a given request's optional
/// `model_id` (combining `Global`, `RateLimit`, `Auth`, `AccountPolicy`, and matching `Model`).
pub(super) fn effective_block_deadlines(
    blocks: &[CredentialBlockRecord],
    model_id: Option<&str>,
) -> BTreeMap<CredentialId, u64> {
    let mut deadlines = BTreeMap::new();
    for block in blocks {
        let applies = match &block.scope {
            BlockScope::Global
            | BlockScope::RateLimit
            | BlockScope::Auth
            | BlockScope::AccountPolicy => true,
            BlockScope::Model(blocked_model) => model_id == Some(blocked_model.as_str()),
        };
        if applies {
            deadlines
                .entry(block.credential_id)
                .and_modify(|existing: &mut u64| {
                    *existing = (*existing).max(block.blocked_until_unix_ms);
                })
                .or_insert(block.blocked_until_unix_ms);
        }
    }
    deadlines
}

/// Clear a specific cooldown scope (or all scopes when `scope` is `None`) for `credential_id`.
pub(super) fn clear_blocks(
    store: &CredentialStore,
    credential_id: CredentialId,
    scope: Option<&BlockScope>,
) -> Result<usize, AuthError> {
    store.with_connection(|connection| {
        let removed = match scope {
            Some(target_scope) => connection
                .execute(
                    "DELETE FROM credential_blocks WHERE credential_id = ?1 AND block_scope = ?2",
                    params![u64_to_i64(credential_id.as_u64()), target_scope.as_db_key(),],
                )
                .map_err(|error| db_error("clear scoped credential block", &error))?,
            None => connection
                .execute(
                    "DELETE FROM credential_blocks WHERE credential_id = ?1",
                    [u64_to_i64(credential_id.as_u64())],
                )
                .map_err(|error| db_error("clear credential blocks", &error))?,
        };
        Ok(removed)
    })
}

/// Remove expired cooldown rows from SQLite (`blocked_until_unix_ms <= now_unix_ms`).
pub(super) fn prune_expired_blocks(
    store: &CredentialStore,
    now_unix_ms: u64,
) -> Result<usize, AuthError> {
    store.with_connection(|connection| {
        connection
            .execute(
                "DELETE FROM credential_blocks WHERE blocked_until_unix_ms <= ?1",
                [u64_to_i64(now_unix_ms)],
            )
            .map_err(|error| db_error("prune expired credential blocks", &error))
    })
}

/// Derive a bounded cooldown duration from HTTP response headers (`retry-after-ms`, `retry-after`)
/// validating syntax via [`oms_provider_support::retry::parse_retry_after_ms`] and
/// [`oms_provider_support::retry::parse_retry_after`], extending valid durations above the inline
/// retry cap (`120s`) up to [`HARD_MAX_COOLDOWN_MS`] (7 days), and falling back to `default_ms`.
///
/// Returns `(duration_ms, provider_timed)`.
#[must_use]
pub fn compute_rate_limit_cooldown_ms(
    headers: &BTreeMap<String, String>,
    now_unix_ms: u64,
    default_ms: u64,
) -> (u64, bool) {
    if let Some(raw_ms) = header_ignore_case(headers, "retry-after-ms") {
        if let Some(duration) = parse_retry_after_ms(raw_ms, HARD_MAX_DELAY) {
            let ms = if duration >= HARD_MAX_DELAY {
                raw_ms
                    .trim_matches([' ', '\t'])
                    .parse::<u64>()
                    .unwrap_or(u64::MAX)
                    .min(HARD_MAX_COOLDOWN_MS)
            } else {
                u64::try_from(duration.as_millis()).unwrap_or(HARD_MAX_COOLDOWN_MS)
            };
            if ms > 0 {
                return (ms.min(HARD_MAX_COOLDOWN_MS), true);
            }
        }
    }

    if let Some(retry_after_raw) = header_ignore_case(headers, "retry-after") {
        if let Some(duration) = parse_retry_after(retry_after_raw, now_unix_ms, HARD_MAX_DELAY) {
            let ms = if duration >= HARD_MAX_DELAY {
                parse_extended_retry_after_ms(retry_after_raw, now_unix_ms)
                    .unwrap_or_else(|| {
                        u64::try_from(duration.as_millis()).unwrap_or(HARD_MAX_COOLDOWN_MS)
                    })
                    .min(HARD_MAX_COOLDOWN_MS)
            } else {
                u64::try_from(duration.as_millis()).unwrap_or(HARD_MAX_COOLDOWN_MS)
            };
            if ms > 0 {
                return (ms.min(HARD_MAX_COOLDOWN_MS), true);
            }
        }
    }

    // Fallback: use RetryPolicy ceiling if caller passed 0.
    let fallback = if default_ms == 0 {
        u64::try_from(RetryPolicy::default().max_delay().as_millis())
            .unwrap_or(DEFAULT_RATE_LIMIT_COOLDOWN_MS)
    } else {
        default_ms
    };
    (fallback.clamp(1, HARD_MAX_COOLDOWN_MS), false)
}

/// Parse an already-validated RFC 9110 `Retry-After` header (`delta-seconds` or `IMF-fixdate`)
/// into milliseconds capped at [`HARD_MAX_COOLDOWN_MS`], without `oms-provider-support`'s 120s
/// inline retry ceiling.
fn parse_extended_retry_after_ms(header_value: &str, now_unix_ms: u64) -> Option<u64> {
    let trimmed = header_value.trim_matches([' ', '\t']);
    if trimmed.is_empty() {
        return None;
    }
    if let Some(delta_ms) = parse_delta_seconds_ms(trimmed) {
        return Some(delta_ms.min(HARD_MAX_COOLDOWN_MS));
    }
    let target_unix_ms = parse_imf_fixdate_unix_ms(trimmed)?;
    Some(
        target_unix_ms
            .saturating_sub(now_unix_ms)
            .min(HARD_MAX_COOLDOWN_MS),
    )
}

fn parse_delta_seconds_ms(trimmed: &str) -> Option<u64> {
    if trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        let secs = trimmed.parse::<u64>().unwrap_or(u64::MAX);
        return Some(secs.saturating_mul(1_000));
    }
    let (whole_str, frac_str) = trimmed.split_once('.')?;
    if whole_str.is_empty()
        || frac_str.is_empty()
        || !whole_str.bytes().all(|byte| byte.is_ascii_digit())
        || !frac_str.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let whole_secs = whole_str.parse::<u64>().unwrap_or(u64::MAX);
    let mut frac_ms: u64 = 0;
    let mut round_up = false;
    let mut places: u32 = 0;
    for byte in frac_str.bytes() {
        let digit = u64::from(byte.saturating_sub(b'0'));
        if places < 3 {
            frac_ms = frac_ms.saturating_mul(10).saturating_add(digit);
            places = places.saturating_add(1);
        } else if digit > 0 {
            round_up = true;
        }
    }
    while places < 3 {
        frac_ms = frac_ms.saturating_mul(10);
        places = places.saturating_add(1);
    }
    if round_up {
        frac_ms = frac_ms.saturating_add(1);
    }
    Some(whole_secs.saturating_mul(1_000).saturating_add(frac_ms))
}

fn parse_imf_fixdate_unix_ms(input: &str) -> Option<u64> {
    const IMF_FIXDATE_LEN: usize = 29;
    const SECS_PER_MINUTE: i64 = 60;
    const SECS_PER_HOUR: i64 = 3_600;
    const SECS_PER_DAY: i64 = 86_400;

    if input.len() != IMF_FIXDATE_LEN || !input.is_ascii() {
        return None;
    }
    let day = parse_ascii_u32(input.get(5..7)?)?;
    let month = parse_month_name(input.get(8..11)?)?;
    let year = parse_ascii_u32(input.get(12..16)?)?;
    let hour = parse_ascii_u32(input.get(17..19)?)?;
    let minute = parse_ascii_u32(input.get(20..22)?)?;
    let second = parse_ascii_u32(input.get(23..25)?)?;

    if year < 1970 || hour > 23 || minute > 59 || second > 59 || day == 0 {
        return None;
    }
    let days_since_epoch = days_from_civil(year, month, day)?;
    if days_since_epoch < 0 {
        return None;
    }
    let total_secs = days_since_epoch
        .checked_mul(SECS_PER_DAY)?
        .checked_add(i64::from(hour).checked_mul(SECS_PER_HOUR)?)?
        .checked_add(i64::from(minute).checked_mul(SECS_PER_MINUTE)?)?
        .checked_add(i64::from(second))?;
    u64::try_from(total_secs).ok()?.checked_mul(1_000)
}

fn parse_ascii_u32(segment: &str) -> Option<u32> {
    if segment.is_empty() || !segment.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    segment.parse::<u32>().ok()
}

fn parse_month_name(month: &str) -> Option<u32> {
    match month {
        "Jan" => Some(1),
        "Feb" => Some(2),
        "Mar" => Some(3),
        "Apr" => Some(4),
        "May" => Some(5),
        "Jun" => Some(6),
        "Jul" => Some(7),
        "Aug" => Some(8),
        "Sep" => Some(9),
        "Oct" => Some(10),
        "Nov" => Some(11),
        "Dec" => Some(12),
        _ => None,
    }
}

fn days_from_civil(year: u32, month: u32, day: u32) -> Option<i64> {
    let adjusted_year = i64::from(year).checked_sub(i64::from(month <= 2))?;
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year.rem_euclid(400);
    let shifted_month = if month > 2 {
        i64::from(month).checked_sub(3)?
    } else {
        i64::from(month).checked_add(9)?
    };
    let day_of_year = shifted_month
        .checked_mul(153)?
        .checked_add(2)?
        .checked_div(5)?
        .checked_add(i64::from(day))?
        .checked_sub(1)?;
    let day_of_era = year_of_era
        .checked_mul(365)?
        .checked_add(year_of_era.checked_div(4)?)?
        .checked_sub(year_of_era.checked_div(100)?)?
        .checked_add(day_of_year)?;
    era.checked_mul(146_097)?
        .checked_add(day_of_era)?
        .checked_sub(719_468)
}

fn header_ignore_case<'map>(
    headers: &'map BTreeMap<String, String>,
    target: &str,
) -> Option<&'map str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(target))
        .map(|(_, value)| value.as_str())
}
