//! Multi-account pool manager: usage-aware ranking, persisted cooldown blocks, session affinity
//! (`/session pin|unpin`, `/rotateaccount`), 401/403/429 recovery cascade, `dry_balance` preview,
//! and strictly attenuating subagent pool filters (`[P0-04]`).

pub mod affinity;
pub mod blocks;
pub mod cascade;
pub mod filter;
pub mod ranking;

use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
};

use oms_contracts::{ProviderAccountAffinity, SessionId};
use oms_security_runtime::ScopedHttpCredentialBroker;
use rusqlite::{OptionalExtension as _, params};

pub use self::{
    affinity::SessionAffinityRecord,
    blocks::{
        BlockScope, CredentialBlockRecord, DEFAULT_AUTH_FAILURE_COOLDOWN_MS,
        DEFAULT_POLICY_DENIAL_COOLDOWN_MS, DEFAULT_RATE_LIMIT_COOLDOWN_MS, HARD_MAX_COOLDOWN_MS,
        compute_rate_limit_cooldown_ms,
    },
    cascade::{
        AuthCascadeConfig, AuthFailureSignal, CascadeAttemptOutcome, CascadeError,
        CascadeExecutionResult, CascadeFailureAction, CascadeStepEvent,
        DEFAULT_MAX_CASCADE_ATTEMPTS, HARD_MAX_CASCADE_ATTEMPTS,
    },
    filter::{
        AccountPoolFilter, AgentAccountPools, MAX_ACCOUNTS_PER_PROVIDER_POOL,
        MAX_AGENT_POOL_ENTRIES, MAX_PROVIDERS_PER_AGENT_POOL,
    },
    ranking::{
        AccountRoutingPolicy, AccountUsageMetrics, DEFAULT_HEALTH_SCORE, DEFAULT_RESERVE_PCT,
        DryBalanceCandidate, DryBalanceOptions, DryBalanceReport, DryBalanceSelectionReason,
        HOT_PRIMARY_WINDOW_PCT, RankedAccountCandidate, SessionPinState, rank_candidates,
    },
};
use self::{
    affinity::{delete_session_affinity, get_session_affinity, upsert_session_affinity},
    blocks::{
        clear_blocks, effective_block_deadlines, list_active_blocks, prune_expired_blocks,
        record_cooldown_block,
    },
    ranking::{compute_headroom_weights, normalize_metric},
};
use crate::{
    error::AuthError,
    oauth::OAuthEngine,
    store::{CredentialStore, i64_to_credential_id, i64_to_u64, schema::db_error, u64_to_i64},
    types::{
        AccountIdentityKey, BrokerRegistrationSpec, BrokeredCredentialHandle, CredentialId,
        ProviderId, StoredCredentialMeta,
    },
};

/// Options controlling account selection for a provider turn.
#[derive(Debug, Clone, Default)]
pub struct SelectionOptions {
    /// Optional session ID for explicit `/session pin` and warm affinity.
    pub session_id: Option<SessionId>,
    /// Optional model ID for evaluating model-scoped rate/policy blocks.
    pub model_id: Option<String>,
    /// Optional active subagent account-pool filter (`task.agentAccountPools`).
    pub pool_filter: Option<AccountPoolFilter>,
    /// Optional override for default reserve percentage when an account has no policy row.
    pub default_reserve_pct: Option<f64>,
    /// When `true` (default), records warm session affinity for the selected account.
    pub record_affinity: bool,
    /// Exclude specific credentials (used internally during rotation cascades).
    pub exclude_credentials: HashSet<CredentialId>,
}

impl SelectionOptions {
    /// Construct default selection options bound to `session_id` with warm affinity recording
    /// enabled.
    #[must_use]
    pub fn for_session(session_id: SessionId) -> Self {
        Self {
            session_id: Some(session_id),
            model_id: None,
            pool_filter: None,
            default_reserve_pct: None,
            record_affinity: true,
            exclude_credentials: HashSet::new(),
        }
    }

    /// Attach a target model ID for model-scoped cooldown evaluation.
    pub fn with_model_id(mut self, model_id: impl Into<String>) -> Self {
        self.model_id = Some(model_id.into());
        self
    }

    /// Attach a strictly attenuating subagent [`AccountPoolFilter`].
    pub fn with_pool_filter(mut self, filter: AccountPoolFilter) -> Self {
        self.pool_filter = Some(filter);
        self
    }
}

/// Selected account returned by [`AccountPoolManager::select_account`] or
/// [`AccountPoolManager::rotate_session_account`].
#[derive(Debug, Clone, PartialEq)]
pub struct SelectedAccount {
    /// Non-secret metadata of the chosen credential row.
    pub meta: StoredCredentialMeta,
    /// Reason this account was selected.
    pub reason: DryBalanceSelectionReason,
    /// Snapshot of its ranking metrics at selection time.
    pub usage_pct: Option<f64>,
    /// Effective reserve threshold applied.
    pub reserve_pct: f64,
    /// Health score at selection time.
    pub health_score: f64,
    /// Priority at selection time.
    pub priority: i32,
}

/// Coordinates multi-account selection, usage-aware ranking, cross-process SQLite cooldowns,
/// session affinity pinning/rotation, `dry_balance`, subagent pool filtering, and 401/403/429
/// recovery cascades over a [`CredentialStore`].
pub struct AccountPoolManager {
    store: Arc<CredentialStore>,
    oauth: Option<Arc<OAuthEngine>>,
}

impl std::fmt::Debug for AccountPoolManager {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AccountPoolManager")
            .field("store", &self.store)
            .field("has_oauth_engine", &self.oauth.is_some())
            .finish()
    }
}

impl AccountPoolManager {
    /// Construct an [`AccountPoolManager`] backed by `store` (without an OAuth refresh engine).
    #[must_use]
    pub const fn new(store: Arc<CredentialStore>) -> Self {
        Self { store, oauth: None }
    }

    /// Construct an [`AccountPoolManager`] wired with an [`OAuthEngine`] for automatic 401
    /// same-account force-refresh during cascades.
    #[must_use]
    pub const fn with_oauth(store: Arc<CredentialStore>, oauth: Arc<OAuthEngine>) -> Self {
        Self {
            store,
            oauth: Some(oauth),
        }
    }

    /// Borrow the underlying encrypted [`CredentialStore`].
    #[must_use]
    pub const fn store(&self) -> &Arc<CredentialStore> {
        &self.store
    }

    /// Persist a routing policy (`priority`, `reserve_pct`, `disabled`) for `(provider,
    /// identity_key)` in SQLite.
    pub fn set_account_policy(
        &self,
        provider: &ProviderId,
        identity_key: &AccountIdentityKey,
        policy: AccountRoutingPolicy,
    ) -> Result<(), AuthError> {
        policy.validate()?;
        let now_ms = self.store.clock().now_unix_ms();
        self.store.with_connection(|connection| {
            connection
                .execute(
                    "INSERT INTO account_policies (
                        provider, identity_key, priority, reserve_pct, disabled, updated_at_unix_ms
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(provider, identity_key) DO UPDATE SET
                        priority = excluded.priority,
                        reserve_pct = excluded.reserve_pct,
                        disabled = excluded.disabled,
                        updated_at_unix_ms = excluded.updated_at_unix_ms",
                    params![
                        provider.as_str(),
                        identity_key.as_str(),
                        i64::from(policy.priority),
                        policy.reserve_pct,
                        i64::from(policy.disabled),
                        u64_to_i64(now_ms),
                    ],
                )
                .map_err(|error| db_error("upsert account routing policy", &error))?;
            Ok(())
        })
    }

    /// Load the configured [`AccountRoutingPolicy`] for `(provider, identity_key)`, or default.
    pub fn get_account_policy(
        &self,
        provider: &ProviderId,
        identity_key: &AccountIdentityKey,
    ) -> Result<AccountRoutingPolicy, AuthError> {
        self.store.with_connection(|connection| {
            let row: Option<(i64, f64, i64)> = connection
                .query_row(
                    "SELECT priority, reserve_pct, disabled
                     FROM account_policies
                     WHERE provider = ?1 AND identity_key = ?2",
                    params![provider.as_str(), identity_key.as_str()],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()
                .map_err(|error| db_error("query account routing policy", &error))?;

            match row {
                Some((priority_raw, reserve_pct, disabled_raw)) => Ok(AccountRoutingPolicy {
                    priority: i32::try_from(priority_raw).unwrap_or(0),
                    reserve_pct: normalize_metric(reserve_pct, 0.0, 100.0, DEFAULT_RESERVE_PCT),
                    disabled: disabled_raw != 0,
                }),
                None => Ok(AccountRoutingPolicy::default()),
            }
        })
    }

    /// Record observed usage and health metrics for `credential_id` in SQLite.
    pub fn record_usage_metrics(
        &self,
        credential_id: CredentialId,
        metrics: AccountUsageMetrics,
    ) -> Result<(), AuthError> {
        metrics.validate()?;
        let measured_at = if metrics.measured_at_unix_ms == 0 {
            self.store.clock().now_unix_ms()
        } else {
            metrics.measured_at_unix_ms
        };
        self.store.with_connection(|connection| {
            connection
                .execute(
                    "INSERT INTO account_usage_snapshots (
                        credential_id, usage_pct, primary_window_usage_pct,
                        secondary_window_usage_pct, health_score, resets_at_unix_ms,
                        measured_at_unix_ms
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(credential_id) DO UPDATE SET
                        usage_pct = excluded.usage_pct,
                        primary_window_usage_pct = excluded.primary_window_usage_pct,
                        secondary_window_usage_pct = excluded.secondary_window_usage_pct,
                        health_score = excluded.health_score,
                        resets_at_unix_ms = excluded.resets_at_unix_ms,
                        measured_at_unix_ms = excluded.measured_at_unix_ms",
                    params![
                        u64_to_i64(credential_id.as_u64()),
                        metrics.usage_pct,
                        metrics.primary_window_usage_pct,
                        metrics.secondary_window_usage_pct,
                        metrics.health_score,
                        metrics.resets_at_unix_ms.map(u64_to_i64),
                        u64_to_i64(measured_at),
                    ],
                )
                .map_err(|error| db_error("upsert account usage snapshot", &error))?;
            Ok(())
        })
    }

    /// Adjust the persisted `health_score` for `credential_id` by `delta` (clamped to `[0.0, 1.0]`).
    pub fn adjust_health_score(
        &self,
        credential_id: CredentialId,
        delta: f64,
    ) -> Result<f64, AuthError> {
        if !delta.is_finite() {
            return Err(AuthError::InvalidPolicy(
                "health score delta must be finite".to_owned(),
            ));
        }
        let now_ms = self.store.clock().now_unix_ms();
        self.store.with_transaction(|transaction| {
            let current: Option<f64> = transaction
                .query_row(
                    "SELECT health_score FROM account_usage_snapshots WHERE credential_id = ?1",
                    [u64_to_i64(credential_id.as_u64())],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|error| db_error("read health_score", &error))?;
            let base_health = current.map_or(DEFAULT_HEALTH_SCORE, |value| {
                normalize_metric(value, 0.0, 1.0, DEFAULT_HEALTH_SCORE)
            });
            let next = normalize_metric(base_health + delta, 0.0, 1.0, DEFAULT_HEALTH_SCORE);
            transaction
                .execute(
                    "INSERT INTO account_usage_snapshots (
                        credential_id, health_score, measured_at_unix_ms
                     ) VALUES (?1, ?2, ?3)
                     ON CONFLICT(credential_id) DO UPDATE SET
                        health_score = excluded.health_score,
                        measured_at_unix_ms = excluded.measured_at_unix_ms",
                    params![u64_to_i64(credential_id.as_u64()), next, u64_to_i64(now_ms)],
                )
                .map_err(|error| db_error("update health_score", &error))?;
            Ok(next)
        })
    }

    /// Persist a cross-process cooldown block for `credential_id` in SQLite (longest-wins).
    pub fn record_cooldown_block(
        &self,
        credential_id: CredentialId,
        provider: &ProviderId,
        scope: &BlockScope,
        duration_ms: u64,
        reason: &str,
        provider_timed: bool,
    ) -> Result<CredentialBlockRecord, AuthError> {
        record_cooldown_block(
            &self.store,
            credential_id,
            provider,
            scope,
            duration_ms,
            reason,
            provider_timed,
        )
    }

    /// List all currently active cooldown blocks for `provider` from SQLite.
    pub fn active_blocks(
        &self,
        provider: &ProviderId,
    ) -> Result<Vec<CredentialBlockRecord>, AuthError> {
        let now_ms = self.store.clock().now_unix_ms();
        list_active_blocks(&self.store, provider, now_ms)
    }

    /// Clear a specific cooldown scope (or all scopes when `None`) for `credential_id`.
    pub fn clear_cooldown_blocks(
        &self,
        credential_id: CredentialId,
        scope: Option<&BlockScope>,
    ) -> Result<usize, AuthError> {
        clear_blocks(&self.store, credential_id, scope)
    }

    /// Remove expired cooldown blocks from SQLite.
    pub fn prune_expired_blocks(&self) -> Result<usize, AuthError> {
        let now_ms = self.store.clock().now_unix_ms();
        prune_expired_blocks(&self.store, now_ms)
    }

    /// Explicitly pin `(provider, session_id)` to `account` (`/session pin`).
    ///
    /// Fails closed if `account` does not exist for `provider`, is disabled, or is forbidden by
    /// `pool_filter`.
    pub fn pin_session_account(
        &self,
        provider: &ProviderId,
        session_id: SessionId,
        account: &ProviderAccountAffinity,
        pool_filter: Option<&AccountPoolFilter>,
    ) -> Result<SessionAffinityRecord, AuthError> {
        let credentials = self.store.list_metadata(Some(provider))?;
        let target = credentials
            .into_iter()
            .find(|meta| &meta.account_affinity == account)
            .ok_or_else(|| AuthError::AccountNotFound {
                provider: provider.clone(),
                account: account.clone(),
            })?;

        if let Some(filter) = pool_filter {
            if !filter.allows(provider, &target.identity_key) {
                return Err(AuthError::PoolRestricted {
                    provider: provider.clone(),
                    reason: format!(
                        "account `{}` is outside the active subagent account pool",
                        target.identity_key
                    ),
                });
            }
        }

        let policy = self.get_account_policy(provider, &target.identity_key)?;
        if policy.disabled {
            return Err(AuthError::InvalidPolicy(format!(
                "account `{}` is disabled by routing policy",
                target.identity_key
            )));
        }

        upsert_session_affinity(&self.store, provider, session_id, target.id, true)
    }

    /// Remove any explicit or warm session pin for `(provider, session_id)` (`/session unpin`).
    pub fn unpin_session_account(
        &self,
        provider: &ProviderId,
        session_id: SessionId,
    ) -> Result<bool, AuthError> {
        delete_session_affinity(&self.store, provider, session_id)
    }

    /// Retrieve the persisted [`SessionAffinityRecord`] for `(provider, session_id)`.
    pub fn session_affinity(
        &self,
        provider: &ProviderId,
        session_id: SessionId,
    ) -> Result<Option<SessionAffinityRecord>, AuthError> {
        get_session_affinity(&self.store, provider, session_id)
    }

    /// Explicitly rotate `(provider, session_id)` to the next best eligible sibling account
    /// (`/rotateaccount`) and install an explicit pin on the newly chosen sibling.
    ///
    /// Does NOT penalize or block the previous account.
    pub fn rotate_session_account(
        &self,
        provider: &ProviderId,
        session_id: SessionId,
        options: &SelectionOptions,
    ) -> Result<SelectedAccount, AuthError> {
        let current_pin = get_session_affinity(&self.store, provider, session_id)?;
        let mut rotated_options = options.clone();
        rotated_options.session_id = Some(session_id);
        rotated_options.record_affinity = false;
        if let Some(pin) = &current_pin {
            rotated_options
                .exclude_credentials
                .insert(pin.credential_id);
        }

        let evaluation = self.evaluate_candidates(provider, &rotated_options)?;
        let next = evaluation
            .ranked
            .into_iter()
            .find(|candidate| !candidate.blocked)
            .ok_or_else(|| AuthError::RotationUnavailable {
                provider: provider.clone(),
                reason: "no other unblocked eligible sibling account is available".to_owned(),
            })?;

        upsert_session_affinity(&self.store, provider, session_id, next.meta.id, true)?;

        Ok(SelectedAccount {
            meta: next.meta,
            reason: DryBalanceSelectionReason::ExplicitSessionPin,
            usage_pct: next.usage_pct,
            reserve_pct: next.reserve_pct,
            health_score: next.health_score,
            priority: next.priority,
        })
    }

    /// Select the best eligible account for `provider` honoring subagent pool filters, explicit
    /// `/session pin`, warm session affinity, SQLite cooldown blocks, usage/reserve thresholds,
    /// health score, and priority.
    pub fn select_account(
        &self,
        provider: &ProviderId,
        options: &SelectionOptions,
    ) -> Result<SelectedAccount, AuthError> {
        let evaluation = self.evaluate_candidates(provider, options)?;
        let Some((chosen, reason)) = pick_winner(&evaluation.ranked, false) else {
            return Err(AuthError::PoolExhausted {
                provider: provider.clone(),
                earliest_retry_at_unix_ms: evaluation.earliest_blocked_until_unix_ms,
                last_status: None,
            });
        };

        if options.record_affinity && options.pool_filter.is_none() {
            if let Some(session_id) = options.session_id {
                upsert_session_affinity(&self.store, provider, session_id, chosen.meta.id, false)?;
            }
        }

        Ok(SelectedAccount {
            meta: chosen.meta,
            reason,
            usage_pct: chosen.usage_pct,
            reserve_pct: chosen.reserve_pct,
            health_score: chosen.health_score,
            priority: chosen.priority,
        })
    }

    /// Select the best account for `provider` and register its secret directly inside
    /// [`ScopedHttpCredentialBroker`], returning ONLY opaque [`oms_contracts::SecretHandleId`]
    /// handles (`R19`, `CS-54`, `CS-56`).
    pub fn select_and_register_in_broker(
        &self,
        provider: &ProviderId,
        options: &SelectionOptions,
        broker: &ScopedHttpCredentialBroker,
        spec: &BrokerRegistrationSpec,
    ) -> Result<(SelectedAccount, BrokeredCredentialHandle), AuthError> {
        let selected = self.select_account(provider, options)?;
        let handle = self
            .store
            .register_in_broker(selected.meta.id, broker, spec)?;
        Ok((selected, handle))
    }

    /// Read-only, side-effect-free multi-account routing preview (`dry_balance`).
    ///
    /// Never mutates session affinity, cooldown blocks, health scores, or OAuth tokens.
    pub fn dry_balance(
        &self,
        provider: &ProviderId,
        options: &DryBalanceOptions,
    ) -> Result<DryBalanceReport, AuthError> {
        let evaluated_at_unix_ms = self.store.clock().now_unix_ms();
        let selection_options = SelectionOptions {
            session_id: options.session_id,
            model_id: options.model_id.clone(),
            pool_filter: options.pool_filter.clone(),
            default_reserve_pct: options.default_reserve_pct,
            record_affinity: false,
            exclude_credentials: HashSet::new(),
        };
        let evaluation = self.evaluate_candidates(provider, &selection_options)?;
        let weights = compute_headroom_weights(&evaluation.ranked);

        let (selected_account, selected_credential_id, selection_reason) =
            match pick_winner(&evaluation.ranked, true) {
                Some((winner, reason)) => (
                    Some(winner.meta.account_affinity.clone()),
                    Some(winner.meta.id),
                    reason,
                ),
                None => (None, None, DryBalanceSelectionReason::NoEligibleAccounts),
            };

        let mut candidates = Vec::with_capacity(
            evaluation
                .ranked
                .len()
                .saturating_add(evaluation.filtered_out.len()),
        );
        for (idx, candidate) in evaluation.ranked.iter().enumerate() {
            let weight = weights.get(idx).copied().unwrap_or(0.0);
            candidates.push(DryBalanceCandidate {
                credential_id: candidate.meta.id,
                account_affinity: candidate.meta.account_affinity.clone(),
                identity_key: candidate.meta.identity_key.clone(),
                label: candidate.meta.label.clone(),
                rank: Some(idx.saturating_add(1)),
                blocked: candidate.blocked,
                blocked_until_unix_ms: candidate.blocked_until_unix_ms,
                in_reserve: candidate.in_reserve,
                usage_pct: candidate.usage_pct,
                reserve_pct: candidate.reserve_pct,
                health_score: candidate.health_score,
                priority: candidate.priority,
                pinned_for_session: candidate.pin_state.is_pinned(),
                filtered_out_reason: None,
                estimated_weight_pct: weight,
            });
        }
        candidates.extend(evaluation.filtered_out);

        Ok(DryBalanceReport {
            provider: provider.clone(),
            evaluated_at_unix_ms,
            selected_account,
            selected_credential_id,
            selection_reason,
            candidates,
        })
    }

    /// Compute the earliest recovery timestamp across all eligible blocked accounts matching
    /// `options` (honoring `pool_filter`, `model_id`, disabled policies, and per-account max across
    /// applicable block scopes).
    pub(crate) fn earliest_recovery_ms_for_options(
        &self,
        provider: &ProviderId,
        options: &SelectionOptions,
    ) -> Result<Option<u64>, AuthError> {
        let evaluation = self.evaluate_candidates(provider, options)?;
        Ok(evaluation.earliest_blocked_until_unix_ms)
    }

    fn evaluate_candidates(
        &self,
        provider: &ProviderId,
        options: &SelectionOptions,
    ) -> Result<CandidateEvaluation, AuthError> {
        let now_ms = self.store.clock().now_unix_ms();
        let all_credentials = self.store.list_metadata(Some(provider))?;
        let active_blocks = list_active_blocks(&self.store, provider, now_ms)?;
        let deadlines = effective_block_deadlines(&active_blocks, options.model_id.as_deref());
        let policies = load_provider_policies(&self.store, provider)?;
        let usages = load_provider_usages(&self.store, provider)?;
        let session_pin = match options.session_id {
            Some(sid) => get_session_affinity(&self.store, provider, sid)?,
            None => None,
        };
        let default_reserve = options
            .default_reserve_pct
            .filter(|val| val.is_finite())
            .map_or(DEFAULT_RESERVE_PCT, |val| val.clamp(0.0, 100.0));

        let mut ranked = Vec::new();
        let mut filtered_out = Vec::new();
        let mut earliest_blocked_until_unix_ms: Option<u64> = None;

        for meta in all_credentials {
            let policy =
                policies
                    .get(&meta.identity_key)
                    .copied()
                    .unwrap_or(AccountRoutingPolicy {
                        reserve_pct: default_reserve,
                        ..AccountRoutingPolicy::default()
                    });
            let usage = usages.get(&meta.id).copied().unwrap_or_default();
            let usage_pct = usage.effective_usage_pct();
            let in_reserve = usage.is_in_reserve(policy.reserve_pct);
            let hot_window = usage.is_hot_window();
            let blocked_until = deadlines.get(&meta.id).copied();
            let blocked = blocked_until.is_some();
            let pin_state = session_pin
                .as_ref()
                .filter(|pin| pin.credential_id == meta.id)
                .map_or(SessionPinState::None, |pin| {
                    if pin.explicit_pin {
                        SessionPinState::Explicit
                    } else {
                        SessionPinState::Warm
                    }
                });

            if let Some(filter) = &options.pool_filter {
                if !filter.allows(provider, &meta.identity_key) {
                    filtered_out.push(DryBalanceCandidate {
                        credential_id: meta.id,
                        account_affinity: meta.account_affinity,
                        identity_key: meta.identity_key,
                        label: meta.label,
                        rank: None,
                        blocked,
                        blocked_until_unix_ms: blocked_until,
                        in_reserve,
                        usage_pct,
                        reserve_pct: policy.reserve_pct,
                        health_score: usage.health_score,
                        priority: policy.priority,
                        pinned_for_session: pin_state.is_pinned(),
                        filtered_out_reason: Some("excluded_by_subagent_pool_filter".to_owned()),
                        estimated_weight_pct: 0.0,
                    });
                    continue;
                }
            }
            if policy.disabled {
                filtered_out.push(DryBalanceCandidate {
                    credential_id: meta.id,
                    account_affinity: meta.account_affinity,
                    identity_key: meta.identity_key,
                    label: meta.label,
                    rank: None,
                    blocked,
                    blocked_until_unix_ms: blocked_until,
                    in_reserve,
                    usage_pct,
                    reserve_pct: policy.reserve_pct,
                    health_score: usage.health_score,
                    priority: policy.priority,
                    pinned_for_session: pin_state.is_pinned(),
                    filtered_out_reason: Some("disabled_by_routing_policy".to_owned()),
                    estimated_weight_pct: 0.0,
                });
                continue;
            }
            if options.exclude_credentials.contains(&meta.id) {
                continue;
            }

            if let Some(until) = blocked_until {
                earliest_blocked_until_unix_ms = Some(
                    earliest_blocked_until_unix_ms.map_or(until, |existing| existing.min(until)),
                );
            }

            ranked.push(RankedAccountCandidate {
                meta,
                blocked,
                blocked_until_unix_ms: blocked_until,
                in_reserve,
                hot_window,
                usage_pct,
                reserve_pct: policy.reserve_pct,
                health_score: usage.health_score,
                priority: policy.priority,
                pin_state,
            });
        }

        rank_candidates(&mut ranked);

        Ok(CandidateEvaluation {
            ranked,
            filtered_out,
            earliest_blocked_until_unix_ms,
        })
    }
}

struct CandidateEvaluation {
    ranked: Vec<RankedAccountCandidate>,
    filtered_out: Vec<DryBalanceCandidate>,
    earliest_blocked_until_unix_ms: Option<u64>,
}

fn pick_winner(
    ranked: &[RankedAccountCandidate],
    allow_blocked_preview: bool,
) -> Option<(RankedAccountCandidate, DryBalanceSelectionReason)> {
    // 1. Explicit `/session pin` always wins while unblocked (even if inside reserve).
    if let Some(explicit) = ranked
        .iter()
        .find(|candidate| candidate.pin_state.is_explicit() && !candidate.blocked)
    {
        return Some((
            explicit.clone(),
            DryBalanceSelectionReason::ExplicitSessionPin,
        ));
    }

    // 2. Warm automatic session affinity stays sticky while unblocked and outside reserve (or if
    //    no non-reserve unblocked sibling exists).
    let has_unblocked_non_reserve = ranked
        .iter()
        .any(|candidate| !candidate.blocked && !candidate.in_reserve);
    if let Some(warm) = ranked.iter().find(|candidate| {
        candidate.pin_state.is_pinned()
            && !candidate.blocked
            && (!candidate.in_reserve || !has_unblocked_non_reserve)
    }) {
        return Some((warm.clone(), DryBalanceSelectionReason::WarmSessionAffinity));
    }

    // 3. Top-ranked unblocked candidate.
    if let Some(top) = ranked.iter().find(|candidate| !candidate.blocked) {
        return Some((top.clone(), DryBalanceSelectionReason::TopRankedCandidate));
    }

    // 4. For `dry_balance` preview only, surface the earliest-recovering blocked candidate.
    if allow_blocked_preview {
        return ranked
            .first()
            .cloned()
            .map(|first| (first, DryBalanceSelectionReason::AllBlockedEarliestRecovery));
    }

    None
}

fn load_provider_policies(
    store: &CredentialStore,
    provider: &ProviderId,
) -> Result<BTreeMap<AccountIdentityKey, AccountRoutingPolicy>, AuthError> {
    store.with_connection(|connection| {
        let mut statement = connection
            .prepare(
                "SELECT identity_key, priority, reserve_pct, disabled
                 FROM account_policies
                 WHERE provider = ?1",
            )
            .map_err(|error| db_error("prepare list account policies", &error))?;

        let rows = statement
            .query_map([provider.as_str()], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, f64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })
            .map_err(|error| db_error("query account policies", &error))?;

        let mut policies = BTreeMap::new();
        for item in rows {
            let (identity_raw, priority_raw, reserve_pct, disabled_raw) =
                item.map_err(|error| db_error("read account policy row", &error))?;
            let key = AccountIdentityKey::new(identity_raw)?;
            policies.insert(
                key,
                AccountRoutingPolicy {
                    priority: i32::try_from(priority_raw).unwrap_or(0),
                    reserve_pct: normalize_metric(reserve_pct, 0.0, 100.0, DEFAULT_RESERVE_PCT),
                    disabled: disabled_raw != 0,
                },
            );
        }
        Ok(policies)
    })
}

fn load_provider_usages(
    store: &CredentialStore,
    provider: &ProviderId,
) -> Result<BTreeMap<CredentialId, AccountUsageMetrics>, AuthError> {
    store.with_connection(|connection| {
        let mut statement = connection
            .prepare(
                "SELECT u.credential_id, u.usage_pct, u.primary_window_usage_pct,
                        u.secondary_window_usage_pct, u.health_score, u.resets_at_unix_ms,
                        u.measured_at_unix_ms
                 FROM account_usage_snapshots u
                 INNER JOIN auth_credentials c ON c.id = u.credential_id
                 WHERE c.provider = ?1",
            )
            .map_err(|error| db_error("prepare list usage snapshots", &error))?;

        let rows = statement
            .query_map([provider.as_str()], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<f64>>(1)?,
                    row.get::<_, Option<f64>>(2)?,
                    row.get::<_, Option<f64>>(3)?,
                    row.get::<_, f64>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            })
            .map_err(|error| db_error("query usage snapshots", &error))?;

        let mut usages = BTreeMap::new();
        for item in rows {
            let (
                cred_raw,
                usage_pct,
                primary_pct,
                secondary_pct,
                health_score,
                resets_raw,
                measured_raw,
            ) = item.map_err(|error| db_error("read usage snapshot row", &error))?;
            let cred_id = i64_to_credential_id(cred_raw)?;
            usages.insert(
                cred_id,
                AccountUsageMetrics {
                    usage_pct: usage_pct
                        .filter(|value| value.is_finite())
                        .map(|value| normalize_metric(value, 0.0, 100.0, 0.0)),
                    primary_window_usage_pct: primary_pct
                        .filter(|value| value.is_finite())
                        .map(|value| normalize_metric(value, 0.0, 100.0, 0.0)),
                    secondary_window_usage_pct: secondary_pct
                        .filter(|value| value.is_finite())
                        .map(|value| normalize_metric(value, 0.0, 100.0, 0.0)),
                    health_score: normalize_metric(health_score, 0.0, 1.0, DEFAULT_HEALTH_SCORE),
                    resets_at_unix_ms: resets_raw.map(i64_to_u64),
                    measured_at_unix_ms: i64_to_u64(measured_raw),
                },
            );
        }
        Ok(usages)
    })
}
