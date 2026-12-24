//! Error types for `oms-auth`.
//!
//! Error messages and `Debug` representations are strictly non-secret (`CS-54`, `CS-56`):
//! raw API keys, OAuth tokens, refresh tokens, PKCE verifiers, master keys, and custom header
//! secret values must never appear in any variant payload or formatted output.

use std::io;

use oms_contracts::{ContractError, ProviderAccountAffinity};
use oms_platform_user::vault::VaultError;
use oms_sdk::SdkError;
use thiserror::Error;

use crate::types::{CredentialId, ProviderId};

/// Unified error type returned by `oms-auth` operations.
#[derive(Debug, Error)]
pub enum AuthError {
    /// A typed identifier failed strict format or length validation.
    #[error("invalid {field}: {reason}")]
    InvalidIdentifier { field: &'static str, reason: String },

    /// An `oms-contracts` type validation error.
    #[error("contract validation error: {0}")]
    Contract(#[from] ContractError),

    /// Master-key vault error from `oms-platform-user`.
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),

    /// Broker or SDK error from `oms-sdk` / `oms-security-runtime`.
    #[error("credential broker error: {0}")]
    Sdk(#[from] SdkError),

    /// Cryptographic RNG, KDF, or cipher setup failure.
    #[error("cryptographic failure: {0}")]
    Crypto(String),

    /// Authenticated decryption failed because ciphertext, salt, tag, or associated data was
    /// altered, truncated, or sealed under a different master key.
    #[error("authenticated decryption failed for {context}: ciphertext tampered or wrong key")]
    CryptoTampered { context: &'static str },

    /// SQLite database operation failed (never includes bound secret parameters).
    #[error("credential database error ({context}): {message}")]
    Database {
        context: &'static str,
        message: String,
    },

    /// Encrypted export/import bundle failed structural, version, or size validation.
    #[error("invalid credential bundle: {0}")]
    InvalidBundle(String),

    /// Requested credential ID does not exist in the store.
    #[error("credential {credential_id} not found")]
    CredentialNotFound { credential_id: CredentialId },

    /// Requested provider account does not exist in the store.
    #[error("account `{account}` not found for provider `{provider}`")]
    AccountNotFound {
        provider: ProviderId,
        account: ProviderAccountAffinity,
    },

    /// Credential fields failed validation (e.g. empty secret or invalid header name).
    #[error("invalid credential: {0}")]
    InvalidCredential(String),

    /// Account routing policy, usage metric, or subagent pool filter failed validation.
    #[error("invalid routing policy: {0}")]
    InvalidPolicy(String),

    /// No built-in or registered OAuth descriptor exists for the requested provider.
    #[error("no OAuth descriptor registered for provider `{provider}`")]
    OAuthDescriptorNotFound { provider: ProviderId },

    /// OAuth callback `state` did not match the generated CSRF token.
    #[error("OAuth callback state mismatch (possible CSRF attack)")]
    OAuthStateMismatch,

    /// Upstream OAuth authorization server denied the login or device authorization request.
    #[error("OAuth authorization denied by provider ({error}){}", format_opt_desc(.description.as_deref()))]
    OAuthProviderDenied {
        error: String,
        description: Option<String>,
    },

    /// Loopback callback listener timed out before receiving a valid callback or manual input.
    #[error("OAuth callback timed out after {timeout_ms}ms")]
    OAuthCallbackTimeout { timeout_ms: u64 },

    /// OAuth callback HTTP request or manually pasted callback URL/code was malformed.
    #[error("invalid OAuth callback: {0}")]
    OAuthCallbackInvalid(String),

    /// OAuth token or device endpoint HTTP error (sanitized, never embeds secret tokens).
    #[error("OAuth HTTP request failed{}: {message}", format_opt_status(*.status))]
    OAuthHttp {
        status: Option<u16>,
        message: String,
    },

    /// OAuth refresh grant was permanently rejected by the upstream provider (e.g. `invalid_grant`).
    #[error("OAuth grant revoked for provider `{provider}`: {reason}")]
    OAuthGrantRevoked {
        provider: ProviderId,
        reason: String,
    },

    /// OAuth refresh cannot proceed because no refresh token or refresh endpoint is available.
    #[error("OAuth refresh unavailable for provider `{provider}`: {reason}")]
    OAuthRefreshUnavailable {
        provider: ProviderId,
        reason: String,
    },

    /// RFC 8628 device code expired before authorization completed.
    #[error("OAuth device code expired for provider `{provider}`")]
    DeviceCodeExpired { provider: ProviderId },

    /// RFC 8628 device polling hit its hard poll ceiling (`CS-37`).
    #[error("OAuth device code polling exceeded maximum of {max_polls} attempts for `{provider}`")]
    DeviceCodePollLimitExceeded {
        provider: ProviderId,
        max_polls: u32,
    },

    /// Account selection or pin was refused by an active subagent account-pool filter.
    #[error("account pool restriction denied access for provider `{provider}`: {reason}")]
    PoolRestricted {
        provider: ProviderId,
        reason: String,
    },

    /// All eligible accounts for a provider are unavailable, blocked, or exhausted during cascade.
    #[error("no eligible accounts available for provider `{provider}`")]
    PoolExhausted {
        provider: ProviderId,
        earliest_retry_at_unix_ms: Option<u64>,
        last_status: Option<u16>,
    },

    /// Explicit account rotation could not find another eligible sibling account.
    #[error("cannot rotate account for provider `{provider}`: {reason}")]
    RotationUnavailable {
        provider: ProviderId,
        reason: String,
    },

    /// Underlying filesystem or network I/O error.
    #[error("I/O error ({context}): {source}")]
    Io {
        context: &'static str,
        #[source]
        source: io::Error,
    },
}

fn format_opt_desc(description: Option<&str>) -> String {
    match description {
        Some(text) if !text.is_empty() => format!(": {text}"),
        _ => String::new(),
    }
}

fn format_opt_status(status: Option<u16>) -> String {
    match status {
        Some(code) => format!(" (HTTP {code})"),
        None => String::new(),
    }
}
