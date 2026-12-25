//! Automatic 401 same-account force-refresh and 403/429 sibling rotation cascade (`[P0-04]`).

use std::{
    collections::{BTreeMap, HashSet},
    future::Future,
};

use oms_contracts::{ProviderAccountAffinity, SessionId};
use oms_security_runtime::ScopedHttpCredentialBroker;

use crate::{
    error::AuthError,
    oauth::RefreshOutcome,
    pool::{
        AccountPoolManager, SelectionOptions,
        affinity::{delete_session_affinity, get_session_affinity, upsert_session_affinity},
        blocks::{
            BlockScope, DEFAULT_AUTH_FAILURE_COOLDOWN_MS, DEFAULT_POLICY_DENIAL_COOLDOWN_MS,
            DEFAULT_RATE_LIMIT_COOLDOWN_MS, compute_rate_limit_cooldown_ms, record_cooldown_block,
        },
    },
    secret::{CredentialKind, CredentialSecret, SecretString},
    store::revoke_brokered_handle,
    types::{
        BrokerRegistrationSpec, BrokeredCredentialHandle, CredentialId, ProviderId,
        StoredCredentialMeta,
    },
};

/// Hard upper bound on cascade attempts per logical request (`CS-37`).
pub const HARD_MAX_CASCADE_ATTEMPTS: u32 = 32;

/// Default maximum attempts across initial try, 401 refresh-same, and sibling rotations.
pub const DEFAULT_MAX_CASCADE_ATTEMPTS: u32 = 8;

/// Bounded configuration for the 401/403/429 auth recovery cascade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthCascadeConfig {
    /// Total attempts allowed (clamped to `1..=HARD_MAX_CASCADE_ATTEMPTS`).
    pub max_attempts: u32,
    /// Fallback cooldown for HTTP 429 when response omits `Retry-After`.
    pub default_rate_limit_cooldown_ms: u64,
    /// Cooldown recorded on an account whose 401 fails refresh or repeats after refresh.
    pub auth_failure_cooldown_ms: u64,
    /// Cooldown recorded on an account receiving an HTTP 403 policy refusal.
    pub policy_denial_cooldown_ms: u64,
    /// Health score penalty applied on auth/rate-limit failure (`0.0..=1.0`, fixed-point millis).
    pub health_penalty_millis: u16,
}

impl Default for AuthCascadeConfig {
    fn default() -> Self {
        Self {
            max_attempts: DEFAULT_MAX_CASCADE_ATTEMPTS,
            default_rate_limit_cooldown_ms: DEFAULT_RATE_LIMIT_COOLDOWN_MS,
            auth_failure_cooldown_ms: DEFAULT_AUTH_FAILURE_COOLDOWN_MS,
            policy_denial_cooldown_ms: DEFAULT_POLICY_DENIAL_COOLDOWN_MS,
            health_penalty_millis: 200,
        }
    }
}

impl AuthCascadeConfig {
    /// Effective bounded attempt cap (`1..=HARD_MAX_CASCADE_ATTEMPTS`).
    #[must_use]
    pub const fn clamped_max_attempts(self) -> u32 {
        if self.max_attempts == 0 {
            1
        } else if self.max_attempts > HARD_MAX_CASCADE_ATTEMPTS {
            HARD_MAX_CASCADE_ATTEMPTS
        } else {
            self.max_attempts
        }
    }

    /// Health score penalty in `[0.0, 1.0]`.
    #[must_use]
    pub fn health_penalty(self) -> f64 {
        f64::from(self.health_penalty_millis.min(1_000)) / 1_000.0
    }
}

/// HTTP authentication or rate-limit failure signal returned by an attempt closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthFailureSignal {
    /// Upstream HTTP status code (`401`, `403`, or `429`).
    pub status: u16,
    /// Upstream response headers (used to parse `Retry-After` / `retry-after-ms`).
    pub headers: BTreeMap<String, String>,
    /// When `true` on HTTP 403, indicates a transient concurrency cap rather than account denial.
    pub is_concurrency_cap: bool,
    /// Optional sanitized diagnostic description (never includes raw credentials).
    pub reason: Option<String>,
}

impl AuthFailureSignal {
    /// Construct an HTTP 401 Unauthorized signal.
    #[must_use]
    pub const fn unauthorized_401() -> Self {
        Self {
            status: 401,
            headers: BTreeMap::new(),
            is_concurrency_cap: false,
            reason: None,
        }
    }

    /// Construct an HTTP 403 Forbidden policy denial signal.
    #[must_use]
    pub const fn forbidden_403() -> Self {
        Self {
            status: 403,
            headers: BTreeMap::new(),
            is_concurrency_cap: false,
            reason: None,
        }
    }

    /// Construct an HTTP 429 Too Many Requests signal with optional response headers.
    #[must_use]
    pub const fn rate_limited_429(headers: BTreeMap<String, String>) -> Self {
        Self {
            status: 429,
            headers,
            is_concurrency_cap: false,
            reason: None,
        }
    }

    /// Attach a non-secret diagnostic reason.
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// Classify how the cascade should react to this failure.
    #[must_use]
    pub const fn classification(&self) -> CascadeFailureAction {
        match self.status {
            401 => CascadeFailureAction::RefreshSameThenRotate,
            403 if !self.is_concurrency_cap => CascadeFailureAction::RotatePolicyDenial,
            429 => CascadeFailureAction::RotateRateLimit,
            _ => CascadeFailureAction::NonAuthFailure,
        }
    }
}

/// Action taken by the cascade state machine for an [`AuthFailureSignal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CascadeFailureAction {
    /// HTTP 401: try one same-account force-refresh before rotating to a sibling.
    RefreshSameThenRotate,
    /// HTTP 403: skip refresh, block account policy scope, and rotate directly to a sibling.
    RotatePolicyDenial,
    /// HTTP 429: skip refresh, persist rate-limit cooldown, and rotate directly to a sibling.
    RotateRateLimit,
    /// Non-auth / transient non-rotation status: do not rotate credentials.
    NonAuthFailure,
}

/// Outcome returned by each attempt inside [`AccountPoolManager::execute_with_cascade`].
#[derive(Debug)]
pub enum CascadeAttemptOutcome<T, E> {
    /// Request succeeded with value `T`.
    Success(T),
    /// Upstream returned an auth/policy/rate-limit failure triggering cascade recovery.
    AuthFailure(AuthFailureSignal),
    /// Non-auth failure; propagate immediately without rotating accounts.
    Fatal(E),
}

/// Non-secret audit event emitted for each cascade transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CascadeStepEvent {
    /// Initial account selected for the first attempt.
    SelectedInitial {
        credential_id: CredentialId,
        account: ProviderAccountAffinity,
    },
    /// Same account force-refreshed after HTTP 401.
    ForceRefreshedSameAccount {
        credential_id: CredentialId,
        account: ProviderAccountAffinity,
    },
    /// Rotated from a failing account to a sibling account after 401/403/429.
    RotatedToSibling {
        from_credential_id: CredentialId,
        to_credential_id: CredentialId,
        to_account: ProviderAccountAffinity,
        trigger_status: u16,
    },
    /// Attempt succeeded on this account.
    Succeeded {
        credential_id: CredentialId,
        account: ProviderAccountAffinity,
        attempts: u32,
    },
}

/// Result returned when an auth cascade execution succeeds.
#[derive(Debug, Clone)]
pub struct CascadeExecutionResult<T> {
    /// Return value of the winning attempt.
    pub value: T,
    /// Final account metadata that served the successful request.
    pub final_meta: StoredCredentialMeta,
    /// Total number of attempts executed (including initial try).
    pub attempts: u32,
    /// Credentials that underwent a 401 force-refresh during this cascade.
    pub refreshed_credentials: Vec<CredentialId>,
    /// Credentials rotated away from during this cascade.
    pub rotated_from: Vec<CredentialId>,
    /// Chronological non-secret audit events.
    pub events: Vec<CascadeStepEvent>,
}

/// Error returned when an auth cascade fails.
#[derive(Debug)]
pub enum CascadeError<E> {
    /// Auth pool / store / OAuth failure (e.g. `PoolExhausted`, `PoolRestricted`).
    Auth(AuthError),
    /// Caller's attempt returned a non-auth fatal error.
    Fatal(E),
}

struct FailureCooldownUpdate<'ctx> {
    provider: &'ctx ProviderId,
    credential_id: CredentialId,
    scope: &'ctx BlockScope,
    duration_ms: u64,
    reason: &'ctx str,
    provider_timed: bool,
    health_penalty: f64,
    session_id: Option<SessionId>,
    pool_filtered: bool,
}

enum BrokerAttemptError<E> {
    Registration(AuthError),
    Caller(E),
}

impl AccountPoolManager {
    /// Execute an async operation through the automatic 401 same-account force-refresh + 403/429
    /// sibling rotation cascade (`[P0-04]`).
    ///
    /// - **HTTP 401**: performs at most one force-refresh on the SAME OAuth account (via
    ///   [`crate::OAuthEngine::force_refresh_token`]), retries once on the same account; if refresh
    ///   fails or the refreshed token still fails 401, persists an `Auth` cooldown block, lowers
    ///   health score, clears session pin on that account, and rotates to the next unattempted
    ///   sibling.
    /// - **HTTP 403**: skips refresh, persists an `AccountPolicy` cooldown block, clears session
    ///   pin, and rotates directly to the next unattempted sibling.
    /// - **HTTP 429**: skips refresh, parses `Retry-After` / `retry-after-ms`, persists a
    ///   cross-process `RateLimit` cooldown block in SQLite, clears session pin, and rotates
    ///   directly to the next unattempted sibling.
    pub async fn execute_with_cascade<T, E, F, Fut>(
        &self,
        provider: &ProviderId,
        options: &SelectionOptions,
        config: &AuthCascadeConfig,
        mut attempt_fn: F,
    ) -> Result<CascadeExecutionResult<T>, CascadeError<E>>
    where
        F: FnMut(StoredCredentialMeta, u32) -> Fut,
        Fut: Future<Output = CascadeAttemptOutcome<T, E>>,
    {
        let max_attempts = config.clamped_max_attempts();
        let mut working_options = options.clone();
        working_options.record_affinity = false;

        let initial = self
            .select_account(provider, &working_options)
            .map_err(CascadeError::Auth)?;
        let mut current_meta = initial.meta;

        let mut events = vec![CascadeStepEvent::SelectedInitial {
            credential_id: current_meta.id,
            account: current_meta.account_affinity.clone(),
        }];
        let mut refreshed_set: HashSet<CredentialId> = HashSet::new();
        let mut refreshed_credentials: Vec<CredentialId> = Vec::new();
        let mut rotated_from: Vec<CredentialId> = Vec::new();
        let mut attempted_siblings: HashSet<CredentialId> = HashSet::new();
        let mut attempts: u32 = 0;
        let mut last_status: Option<u16> = None;

        loop {
            if attempts >= max_attempts {
                return Err(CascadeError::Auth(AuthError::PoolExhausted {
                    provider: provider.clone(),
                    earliest_retry_at_unix_ms: self
                        .earliest_recovery_ms_for_options(provider, options)
                        .ok()
                        .flatten(),
                    last_status,
                }));
            }
            attempts = attempts.saturating_add(1);

            let used_token = self.stored_access_token(&current_meta);
            match attempt_fn(current_meta.clone(), attempts).await {
                CascadeAttemptOutcome::Success(value) => {
                    if options.record_affinity && options.pool_filter.is_none() {
                        if let Some(session_id) = options.session_id {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort warm affinity persistence after request succeeded"
                            )]
                            let _ = upsert_session_affinity(
                                &self.store,
                                provider,
                                session_id,
                                current_meta.id,
                                false,
                            );
                        }
                    }
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort health recovery after request succeeded"
                    )]
                    let _ = self.adjust_health_score(current_meta.id, 0.1);
                    events.push(CascadeStepEvent::Succeeded {
                        credential_id: current_meta.id,
                        account: current_meta.account_affinity.clone(),
                        attempts,
                    });
                    return Ok(CascadeExecutionResult {
                        value,
                        final_meta: current_meta,
                        attempts,
                        refreshed_credentials,
                        rotated_from,
                        events,
                    });
                }
                CascadeAttemptOutcome::Fatal(error) => return Err(CascadeError::Fatal(error)),
                CascadeAttemptOutcome::AuthFailure(signal) => {
                    last_status = Some(signal.status);
                    match signal.classification() {
                        CascadeFailureAction::RefreshSameThenRotate => {
                            let can_refresh_same = self.oauth.is_some()
                                && current_meta.kind == CredentialKind::OAuth
                                && !refreshed_set.contains(&current_meta.id)
                                && attempts < max_attempts;

                            if can_refresh_same {
                                if let Some(outcome) = self
                                    .replace_rejected_token(current_meta.id, used_token.as_ref())
                                    .await
                                {
                                    current_meta = outcome.meta;
                                    // A token that another caller has stored does not use up the
                                    // one refresh of this account.
                                    if outcome.refreshed {
                                        refreshed_set.insert(current_meta.id);
                                        refreshed_credentials.push(current_meta.id);
                                        events.push(CascadeStepEvent::ForceRefreshedSameAccount {
                                            credential_id: current_meta.id,
                                            account: current_meta.account_affinity.clone(),
                                        });
                                    }
                                    continue;
                                }
                            }

                            // Same-account refresh unavailable, failed, or refreshed token still 401ed:
                            // block failing account and rotate to an unattempted sibling.
                            self.record_failure_cooldown(&FailureCooldownUpdate {
                                provider,
                                credential_id: current_meta.id,
                                scope: &BlockScope::Auth,
                                duration_ms: config.auth_failure_cooldown_ms,
                                reason: signal.reason.as_deref().unwrap_or("http_401_unauthorized"),
                                provider_timed: false,
                                health_penalty: config.health_penalty(),
                                session_id: options.session_id,
                                pool_filtered: options.pool_filter.is_some(),
                            });
                        }
                        CascadeFailureAction::RotatePolicyDenial => {
                            self.record_failure_cooldown(&FailureCooldownUpdate {
                                provider,
                                credential_id: current_meta.id,
                                scope: &BlockScope::AccountPolicy,
                                duration_ms: config.policy_denial_cooldown_ms,
                                reason: signal.reason.as_deref().unwrap_or("http_403_forbidden"),
                                provider_timed: false,
                                health_penalty: config.health_penalty(),
                                session_id: options.session_id,
                                pool_filtered: options.pool_filter.is_some(),
                            });
                        }
                        CascadeFailureAction::RotateRateLimit => {
                            let now_ms = self.store.clock().now_unix_ms();
                            let (cooldown_ms, provider_timed) = compute_rate_limit_cooldown_ms(
                                &signal.headers,
                                now_ms,
                                config.default_rate_limit_cooldown_ms,
                            );
                            let scope = options
                                .model_id
                                .as_ref()
                                .map_or(BlockScope::RateLimit, |model| {
                                    BlockScope::Model(model.clone())
                                });
                            self.record_failure_cooldown(&FailureCooldownUpdate {
                                provider,
                                credential_id: current_meta.id,
                                scope: &scope,
                                duration_ms: cooldown_ms,
                                reason: signal.reason.as_deref().unwrap_or("http_429_rate_limited"),
                                provider_timed,
                                health_penalty: config.health_penalty() * 0.5,
                                session_id: options.session_id,
                                pool_filtered: options.pool_filter.is_some(),
                            });
                        }
                        CascadeFailureAction::NonAuthFailure => {
                            return Err(CascadeError::Auth(AuthError::PoolExhausted {
                                provider: provider.clone(),
                                earliest_retry_at_unix_ms: None,
                                last_status,
                            }));
                        }
                    }

                    // Mark current credential as attempted and select next unblocked sibling.
                    let failed_id = current_meta.id;
                    attempted_siblings.insert(failed_id);
                    rotated_from.push(failed_id);
                    working_options.exclude_credentials.insert(failed_id);

                    match self.select_account(provider, &working_options) {
                        Ok(next_account) => {
                            if attempted_siblings.contains(&next_account.meta.id) {
                                return Err(CascadeError::Auth(AuthError::PoolExhausted {
                                    provider: provider.clone(),
                                    earliest_retry_at_unix_ms: self
                                        .earliest_recovery_ms_for_options(provider, options)
                                        .ok()
                                        .flatten(),
                                    last_status,
                                }));
                            }
                            events.push(CascadeStepEvent::RotatedToSibling {
                                from_credential_id: failed_id,
                                to_credential_id: next_account.meta.id,
                                to_account: next_account.meta.account_affinity.clone(),
                                trigger_status: signal.status,
                            });
                            current_meta = next_account.meta;
                        }
                        Err(AuthError::PoolExhausted { .. }) => {
                            let earliest_retry = self
                                .earliest_recovery_ms_for_options(provider, options)
                                .ok()
                                .flatten();
                            return Err(CascadeError::Auth(AuthError::PoolExhausted {
                                provider: provider.clone(),
                                earliest_retry_at_unix_ms: earliest_retry,
                                last_status,
                            }));
                        }
                        Err(other) => return Err(CascadeError::Auth(other)),
                    }
                }
            }
        }
    }

    /// Access token that the next attempt with `meta` will use.
    fn stored_access_token(&self, meta: &StoredCredentialMeta) -> Option<SecretString> {
        if self.oauth.is_none() || meta.kind != CredentialKind::OAuth {
            return None;
        }

        match &self.store.load_secret(meta.id).ok()?.1 {
            CredentialSecret::OAuth(oauth) => Some(oauth.access_token.clone()),
            _ => None,
        }
    }

    /// Get a new token after the server has rejected `rejected`. `None` when that is not possible.
    async fn replace_rejected_token(
        &self,
        credential_id: CredentialId,
        rejected: Option<&SecretString>,
    ) -> Option<RefreshOutcome> {
        self.oauth
            .as_ref()?
            .force_refresh_token(credential_id, rejected)
            .await
            .ok()
    }

    /// Execute an async brokered operation through the 401/403/429 cascade, registering each
    /// selected or refreshed credential into [`ScopedHttpCredentialBroker`] and handing ONLY an
    /// opaque [`BrokeredCredentialHandle`] to `attempt_fn` (revoking rotated/stale handles).
    ///
    /// Broker registration errors (such as an invalid [`BrokerRegistrationSpec`], tampered row, or
    /// broker policy failure) fail fast as [`CascadeError::Auth`] without triggering spurious
    /// OAuth refreshes, cooldown blocks, or health penalties.
    pub async fn execute_brokered_with_cascade<T, E, F, Fut>(
        &self,
        provider: &ProviderId,
        options: &SelectionOptions,
        config: &AuthCascadeConfig,
        broker: &ScopedHttpCredentialBroker,
        spec: &BrokerRegistrationSpec,
        mut attempt_fn: F,
    ) -> Result<CascadeExecutionResult<T>, CascadeError<E>>
    where
        F: FnMut(BrokeredCredentialHandle, u32) -> Fut,
        Fut: Future<Output = CascadeAttemptOutcome<T, E>>,
    {
        let mut previous_handle: Option<BrokeredCredentialHandle> = None;
        let result = self
            .execute_with_cascade(provider, options, config, |meta, attempt| {
                // Always revoke any previous attempt's handle (including pre-refresh handles on
                // same-account 401 retries, since every registration mints a unique handle ID).
                if let Some(old_handle) = previous_handle.take() {
                    revoke_brokered_handle(broker, &old_handle);
                }
                let registration = self.store.register_in_broker(meta.id, broker, spec);
                if let Ok(ref handle) = registration {
                    previous_handle = Some(handle.clone());
                }
                let fut = match registration {
                    Ok(handle) => Ok(attempt_fn(handle, attempt)),
                    Err(error) => Err(error),
                };
                async move {
                    match fut {
                        Ok(future) => match future.await {
                            CascadeAttemptOutcome::Success(value) => {
                                CascadeAttemptOutcome::Success(value)
                            }
                            CascadeAttemptOutcome::AuthFailure(signal) => {
                                CascadeAttemptOutcome::AuthFailure(signal)
                            }
                            CascadeAttemptOutcome::Fatal(error) => {
                                CascadeAttemptOutcome::Fatal(BrokerAttemptError::Caller(error))
                            }
                        },
                        Err(error) => {
                            CascadeAttemptOutcome::Fatal(BrokerAttemptError::Registration(error))
                        }
                    }
                }
            })
            .await;

        if result.is_err() {
            if let Some(handle) = previous_handle {
                revoke_brokered_handle(broker, &handle);
            }
        }
        match result {
            Ok(outcome) => Ok(outcome),
            Err(
                CascadeError::Auth(error)
                | CascadeError::Fatal(BrokerAttemptError::Registration(error)),
            ) => Err(CascadeError::Auth(error)),
            Err(CascadeError::Fatal(BrokerAttemptError::Caller(error))) => {
                Err(CascadeError::Fatal(error))
            }
        }
    }

    fn record_failure_cooldown(&self, update: &FailureCooldownUpdate<'_>) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cooldown persistence during cascade recovery"
        )]
        let _ = record_cooldown_block(
            &self.store,
            update.credential_id,
            update.provider,
            update.scope,
            update.duration_ms,
            update.reason,
            update.provider_timed,
        );
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort health adjustment during cascade recovery"
        )]
        let _ = self.adjust_health_score(update.credential_id, -update.health_penalty);
        if update.pool_filtered {
            return;
        }
        if let Some(sid) = update.session_id {
            if let Ok(Some(pin)) = get_session_affinity(&self.store, update.provider, sid) {
                let preserve_explicit_for_model_scope =
                    pin.explicit_pin && matches!(update.scope, BlockScope::Model(_));
                if pin.credential_id == update.credential_id && !preserve_explicit_for_model_scope {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "clearing affinity on failed account before sibling rotation"
                    )]
                    let _ = delete_session_affinity(&self.store, update.provider, sid);
                }
            }
        }
    }
}
