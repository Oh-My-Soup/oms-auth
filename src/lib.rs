//! `oms-auth` — Encrypted persistent credential store (`agent.db`), OAuth 2.0 login & auto-refresh
//! engine, and multi-account routing pool for OMS (`[P0-02, P0-03, P0-04]`).
//!
//! # Security & Architectural Guarantees
//! - `#![forbid(unsafe_code)]`: pure-Rust implementation across all modules.
//! - **Encrypted at rest (`[P0-02]`)**: Every credential row in `agent.db` is sealed with
//!   AES-256-GCM + HKDF-SHA256 using a fresh 256-bit random salt and row-bound associated data
//!   (`AAD`), keyed via [`oms_platform_user::vault::MasterKeyStore`].
//! - **Zero raw secret leakage (`R19`, `CS-54`, `CS-56`)**: Every secret struct implements custom
//!   [`std::fmt::Debug`] printing `"<redacted>"` and zeroizes memory on [`Drop`]. Direct
//!   registration into [`oms_security_runtime::ScopedHttpCredentialBroker`] returns ONLY opaque
//!   [`oms_contracts::SecretHandleId`] handles.
//! - **OAuth 2.0 Login & Single-Flight Refresh (`[P0-03]`)**: Authorization Code + PKCE (`S256`)
//!   with `127.0.0.1` ephemeral loopback callback listener (constant-time `state` check + manual
//!   paste fallback), RFC 8628 Device-Code flow, per-account single-flight refresh locking, and
//!   built-in descriptors for `anthropic`, `openai-codex`, `github-copilot`, `google`,
//!   `openrouter`, and `xai`.
//! - **Multi-Account Pool & Affinity (`[P0-04]`)**: Usage-aware ranking (`usage_pct`,
//!   `reserve_pct`, health score, priority), cross-process SQLite rate-limit cooldowns, session
//!   pinning (`/session pin|unpin`, `/rotateaccount`), 401 same-account refresh + 403/429 sibling
//!   rotation cascade, read-only `dry_balance` preview, and strictly attenuating subagent account
//!   pool filters (`task.agentAccountPools`).

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

pub mod crypto;
pub mod error;
pub mod oauth;
pub mod pool;
pub mod secret;
pub mod store;
pub mod types;

pub use crypto::{
    CredentialCipher, MAX_BUNDLE_PLAINTEXT_BYTES, MAX_ROW_PLAINTEXT_BYTES, SALT_LEN, SealedPayload,
};
pub use error::AuthError;
pub use oauth::{
    CallbackAuthorizationCode, DEFAULT_CALLBACK_TIMEOUT, DEFAULT_DEVICE_POLL_INTERVAL_SECS,
    DEFAULT_OAUTH_HTTP_TIMEOUT, DEFAULT_REFRESH_WINDOW_MS, DeviceCodeFlowOptions, DeviceCodeGrant,
    DeviceCodePrompt, HARD_MAX_CALLBACK_TIMEOUT, HARD_MAX_DEVICE_EXPIRES_SECS,
    HARD_MAX_DEVICE_POLLS, HARD_MAX_POLL_INTERVAL_SECS, LoopbackCallbackConfig,
    LoopbackCallbackListener, MAX_CALLBACK_HTTP_BYTES, MAX_OAUTH_HTTP_RESPONSE_BYTES,
    MAX_PKCE_VERIFIER_LEN, MIN_PKCE_VERIFIER_LEN, OAuthEngine, OAuthGrantMode, OAuthHttpRequest,
    OAuthHttpResponse, OAuthHttpTransport, OAuthProviderDescriptor, OAuthRefreshCoordinator,
    OAuthSleeper, OAuthState, PendingPkceSession, PkcePair, PkceVerifier, RefreshOutcome,
    ReqwestOAuthTransport, SLOW_DOWN_INCREMENT_SECS, TokenRequestEncoding, TokioSleeper,
    builtin_oauth_descriptor, builtin_oauth_descriptors, parse_manual_callback_input,
    poll_device_token, start_device_authorization,
};
pub use pool::{
    AccountPoolFilter, AccountPoolManager, AccountRoutingPolicy, AccountUsageMetrics,
    AgentAccountPools, AuthCascadeConfig, AuthFailureSignal, BlockScope, CascadeAttemptOutcome,
    CascadeError, CascadeExecutionResult, CascadeFailureAction, CascadeStepEvent,
    CredentialBlockRecord, DEFAULT_AUTH_FAILURE_COOLDOWN_MS, DEFAULT_HEALTH_SCORE,
    DEFAULT_MAX_CASCADE_ATTEMPTS, DEFAULT_POLICY_DENIAL_COOLDOWN_MS,
    DEFAULT_RATE_LIMIT_COOLDOWN_MS, DEFAULT_RESERVE_PCT, DryBalanceCandidate, DryBalanceOptions,
    DryBalanceReport, DryBalanceSelectionReason, HARD_MAX_CASCADE_ATTEMPTS, HARD_MAX_COOLDOWN_MS,
    HOT_PRIMARY_WINDOW_PCT, MAX_ACCOUNTS_PER_PROVIDER_POOL, MAX_AGENT_POOL_ENTRIES,
    MAX_PROVIDERS_PER_AGENT_POOL, RankedAccountCandidate, SelectedAccount, SelectionOptions,
    SessionAffinityRecord, SessionPinState, compute_rate_limit_cooldown_ms, rank_candidates,
};
pub use secret::{
    ApiKeySecret, CredentialKind, CredentialSecret, CustomHeadersSecret, MAX_CUSTOM_HEADERS,
    MAX_METADATA_TOKEN_BYTES, MAX_OAUTH_SCOPES, MAX_SECRET_BYTES, OAuthTokenSecret, SecretString,
    ZeroizingBytes,
};
pub use store::{
    BUNDLE_FORMAT_VERSION, CredentialStore, DEFAULT_VAULT_ACCOUNT, DEFAULT_VAULT_SERVICE,
    EncryptedCredentialBundle, ImportMode, ImportReport, KeyRotationReport, MAX_BUNDLE_CREDENTIALS,
    VaultKeyLocator, revoke_brokered_handle,
};
pub use types::{
    AccountIdentityKey, BrokerRegistrationSpec, BrokeredCredentialHandle, CredentialId,
    MAX_PROVIDER_ID_LEN, ProviderId, StoredCredentialMeta, derive_account_identity_key,
};
