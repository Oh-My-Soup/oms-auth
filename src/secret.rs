//! Redacted, zeroizing secret wrappers and credential secret variants (`CS-54`, `CS-56`).
//!
//! Every secret struct in this module:
//! - Implements a custom [`fmt::Debug`] that outputs `"<redacted>"`.
//! - Zeroizes all secret material in memory on [`Drop`] via [`zeroize`].
//! - Compares secret bytes in constant time via [`subtle::ConstantTimeEq`].
//! - Deliberately omits public [`serde::Serialize`] to prevent accidental logging or telemetry
//!   serialization; persistence goes exclusively through authenticated AES-256-GCM sealing in
//!   `crate::crypto`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    str::FromStr,
};

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::AuthError;

/// Maximum UTF-8 byte length permitted for a single secret value (`CS-37`).
pub const MAX_SECRET_BYTES: usize = 32 * 1024;

/// Maximum number of custom headers stored on a single credential (`CS-37`).
pub const MAX_CUSTOM_HEADERS: usize = 32;

/// Maximum number of OAuth scopes stored on a single credential (`CS-37`).
pub const MAX_OAUTH_SCOPES: usize = 64;

/// Maximum byte length of a single custom header name or OAuth scope string (`CS-37`).
pub const MAX_METADATA_TOKEN_BYTES: usize = 256;

/// Heap-allocated UTF-8 secret string with redacted [`fmt::Debug`]/[`fmt::Display`], constant-time
/// equality, and automatic zeroization on [`Drop`].
#[derive(Clone)]
pub struct SecretString {
    inner: String,
}

impl SecretString {
    /// Validate and wrap `value` as a [`SecretString`].
    ///
    /// Rejects empty strings, strings containing NUL bytes, and values exceeding
    /// [`MAX_SECRET_BYTES`].
    pub fn new(value: impl Into<String>) -> Result<Self, AuthError> {
        let mut inner = value.into();
        if inner.is_empty() {
            return Err(AuthError::InvalidCredential(
                "secret value must not be empty".to_owned(),
            ));
        }
        if inner.len() > MAX_SECRET_BYTES {
            inner.zeroize();
            return Err(AuthError::InvalidCredential(format!(
                "secret value exceeds maximum length of {MAX_SECRET_BYTES} bytes"
            )));
        }
        if inner.bytes().any(|byte| byte == 0) {
            inner.zeroize();
            return Err(AuthError::InvalidCredential(
                "secret value must not contain NUL bytes".to_owned(),
            ));
        }
        Ok(Self { inner })
    }

    /// Explicitly borrow the underlying secret string slice.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.inner
    }

    /// Byte length of the underlying secret.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` when empty (unreachable for validated instances).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.inner.as_bytes().ct_eq(other.inner.as_bytes()))
    }
}

impl Eq for SecretString {}

impl Zeroize for SecretString {
    fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SecretString {}

/// Heap-allocated byte buffer that zeroizes on [`Drop`] and redacts in [`fmt::Debug`].
#[derive(Clone)]
pub struct ZeroizingBytes {
    inner: Vec<u8>,
}

impl ZeroizingBytes {
    /// Wrap `bytes` in a zeroizing container.
    #[must_use]
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self { inner: bytes }
    }

    /// Borrow the underlying bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.inner
    }

    /// Byte length of the buffer.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` when the buffer has zero bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl fmt::Debug for ZeroizingBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl PartialEq for ZeroizingBytes {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.inner.as_slice().ct_eq(other.inner.as_slice()))
    }
}

impl Eq for ZeroizingBytes {}

impl Zeroize for ZeroizingBytes {
    fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ZeroizingBytes {}

/// Discriminant identifying the kind of credential stored in a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    /// Static or login-minted API key credential.
    ApiKey,
    /// OAuth 2.0 access/refresh token credential.
    OAuth,
    /// Custom HTTP header map credential (e.g. gateway or enterprise headers).
    CustomHeaders,
}

impl CredentialKind {
    /// Canonical snake-case database and wire tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api_key",
            Self::OAuth => "oauth",
            Self::CustomHeaders => "custom_headers",
        }
    }
}

impl fmt::Display for CredentialKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for CredentialKind {
    type Err = AuthError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            "api_key" => Ok(Self::ApiKey),
            "oauth" => Ok(Self::OAuth),
            "custom_headers" => Ok(Self::CustomHeaders),
            _ => Err(AuthError::InvalidCredential(format!(
                "unknown credential kind `{raw}`"
            ))),
        }
    }
}

/// API-key credential secret with optional display label, base URL override, and custom headers.
///
/// Redacts all contents as `"<redacted>"` in [`fmt::Debug`] and zeroizes all secret strings on
/// [`Drop`].
#[derive(Clone, PartialEq, Eq)]
pub struct ApiKeySecret {
    /// Raw API key secret.
    pub api_key: SecretString,
    /// Optional non-secret operator label (e.g. `"prod-primary"`).
    pub label: Option<String>,
    /// Optional provider base URL override associated with this key.
    pub base_url: Option<String>,
    /// Optional additional secret HTTP headers associated with this API key.
    pub custom_headers: BTreeMap<String, SecretString>,
}

impl ApiKeySecret {
    /// Construct a new [`ApiKeySecret`] with no extra headers or label.
    #[must_use]
    pub const fn new(api_key: SecretString) -> Self {
        Self {
            api_key,
            label: None,
            base_url: None,
            custom_headers: BTreeMap::new(),
        }
    }

    /// Attach a non-secret display label.
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Attach a provider base URL override.
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = Some(base_url.into());
        self
    }

    /// Attach a custom secret header.
    pub fn with_custom_header(
        mut self,
        name: impl Into<String>,
        value: SecretString,
    ) -> Result<Self, AuthError> {
        let normalized = validate_header_name(&name.into())?;
        if self.custom_headers.len() >= MAX_CUSTOM_HEADERS
            && !self.custom_headers.contains_key(&normalized)
        {
            return Err(AuthError::InvalidCredential(format!(
                "custom header count exceeds maximum of {MAX_CUSTOM_HEADERS}"
            )));
        }
        self.custom_headers.insert(normalized, value);
        Ok(self)
    }

    /// Validate all fields fail-closed.
    pub fn validate(&self) -> Result<(), AuthError> {
        validate_optional_metadata("label", self.label.as_deref())?;
        validate_optional_metadata("base_url", self.base_url.as_deref())?;
        validate_custom_headers(&self.custom_headers)?;
        Ok(())
    }
}

impl fmt::Debug for ApiKeySecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl Drop for ApiKeySecret {
    fn drop(&mut self) {
        self.api_key.zeroize();
        for value in self.custom_headers.values_mut() {
            value.zeroize();
        }
    }
}

impl ZeroizeOnDrop for ApiKeySecret {}

/// OAuth 2.0 credential secret carrying access/refresh tokens, expiry, scopes, and account
/// identity metadata.
///
/// Redacts all contents as `"<redacted>"` in [`fmt::Debug`] and zeroizes all secret fields on
/// [`Drop`].
#[derive(Clone, PartialEq, Eq)]
pub struct OAuthTokenSecret {
    /// Bearer access token.
    pub access_token: SecretString,
    /// Optional refresh token used for automatic renewal.
    pub refresh_token: Option<SecretString>,
    /// Access token expiry timestamp in Unix epoch milliseconds, when known.
    pub expires_at_unix_ms: Option<u64>,
    /// Granted OAuth scopes.
    pub scopes: Vec<String>,
    /// Provider-assigned stable account identifier (e.g. UUID or `sub` claim).
    pub account_id: Option<String>,
    /// Normalized email address of the authenticated account, when available.
    pub email: Option<String>,
    /// Optional human-friendly label for multi-account disambiguation.
    pub label: Option<String>,
    /// Optional organization / workspace identifier for org-scoped providers.
    pub org_id: Option<String>,
    /// Optional organization / plan display name.
    pub org_name: Option<String>,
    /// Optional cloud project identifier (e.g. Google Cloud project ID).
    pub project_id: Option<String>,
    /// Optional enterprise hostname / URL (e.g. GitHub Enterprise domain).
    pub enterprise_url: Option<String>,
    /// Optional provider-discovered inference API endpoint.
    pub api_endpoint: Option<String>,
    /// Optional additional secret HTTP headers associated with this OAuth account.
    pub custom_headers: BTreeMap<String, SecretString>,
}

impl OAuthTokenSecret {
    /// Construct a new [`OAuthTokenSecret`] with the given `access_token`.
    #[must_use]
    pub const fn new(access_token: SecretString) -> Self {
        Self {
            access_token,
            refresh_token: None,
            expires_at_unix_ms: None,
            scopes: Vec::new(),
            account_id: None,
            email: None,
            label: None,
            org_id: None,
            org_name: None,
            project_id: None,
            enterprise_url: None,
            api_endpoint: None,
            custom_headers: BTreeMap::new(),
        }
    }

    /// Attach a refresh token.
    pub fn with_refresh_token(mut self, refresh_token: SecretString) -> Self {
        self.refresh_token = Some(refresh_token);
        self
    }

    /// Set access token expiry timestamp in Unix epoch milliseconds.
    pub const fn with_expires_at_unix_ms(mut self, expires_at_unix_ms: u64) -> Self {
        self.expires_at_unix_ms = Some(expires_at_unix_ms);
        self
    }

    /// Set granted OAuth scopes.
    pub fn with_scopes(mut self, scopes: Vec<String>) -> Self {
        self.scopes = scopes;
        self
    }

    /// Set the provider-assigned account ID.
    pub fn with_account_id(mut self, account_id: impl Into<String>) -> Self {
        self.account_id = Some(account_id.into());
        self
    }

    /// Set the account email address.
    pub fn with_email(mut self, email: impl Into<String>) -> Self {
        self.email = Some(email.into());
        self
    }

    /// Set a human-friendly account label.
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Set the organization / workspace identifier.
    pub fn with_org_id(mut self, org_id: impl Into<String>) -> Self {
        self.org_id = Some(org_id.into());
        self
    }

    /// Set the organization / workspace display name.
    pub fn with_org_name(mut self, org_name: impl Into<String>) -> Self {
        self.org_name = Some(org_name.into());
        self
    }

    /// Returns `true` when the access token is expired or within `skew_ms` of expiring at
    /// `now_unix_ms`.
    #[must_use]
    pub const fn needs_refresh(&self, now_unix_ms: u64, skew_ms: u64) -> bool {
        match self.expires_at_unix_ms {
            Some(expires_at) => now_unix_ms.saturating_add(skew_ms) >= expires_at,
            None => false,
        }
    }

    /// Validate all fields fail-closed.
    pub fn validate(&self) -> Result<(), AuthError> {
        if self.scopes.len() > MAX_OAUTH_SCOPES {
            return Err(AuthError::InvalidCredential(format!(
                "OAuth scope count {} exceeds maximum of {MAX_OAUTH_SCOPES}",
                self.scopes.len()
            )));
        }
        for scope in &self.scopes {
            if scope.is_empty()
                || scope.len() > MAX_METADATA_TOKEN_BYTES
                || scope
                    .bytes()
                    .any(|byte| byte == 0 || byte.is_ascii_control())
            {
                return Err(AuthError::InvalidCredential(
                    "invalid OAuth scope entry".to_owned(),
                ));
            }
        }
        validate_optional_metadata("account_id", self.account_id.as_deref())?;
        validate_optional_metadata("email", self.email.as_deref())?;
        validate_optional_metadata("label", self.label.as_deref())?;
        validate_optional_metadata("org_id", self.org_id.as_deref())?;
        validate_optional_metadata("org_name", self.org_name.as_deref())?;
        validate_optional_metadata("project_id", self.project_id.as_deref())?;
        validate_optional_metadata("enterprise_url", self.enterprise_url.as_deref())?;
        validate_optional_metadata("api_endpoint", self.api_endpoint.as_deref())?;
        validate_custom_headers(&self.custom_headers)?;
        Ok(())
    }
}

impl fmt::Debug for OAuthTokenSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl Drop for OAuthTokenSecret {
    fn drop(&mut self) {
        self.access_token.zeroize();
        if let Some(refresh_token) = &mut self.refresh_token {
            refresh_token.zeroize();
        }
        for value in self.custom_headers.values_mut() {
            value.zeroize();
        }
    }
}

impl ZeroizeOnDrop for OAuthTokenSecret {}

/// Standalone custom HTTP header credential secret (e.g. enterprise proxy or multi-header auth).
///
/// Redacts all contents as `"<redacted>"` in [`fmt::Debug`] and zeroizes all header values on
/// [`Drop`].
#[derive(Clone, PartialEq, Eq)]
pub struct CustomHeadersSecret {
    /// Non-empty map of validated HTTP header names to secret header values.
    pub headers: BTreeMap<String, SecretString>,
    /// Optional non-secret display label.
    pub label: Option<String>,
    /// Optional base URL associated with these headers.
    pub base_url: Option<String>,
}

impl CustomHeadersSecret {
    /// Construct a validated [`CustomHeadersSecret`] from a header map.
    pub fn new(headers: BTreeMap<String, SecretString>) -> Result<Self, AuthError> {
        if headers.is_empty() {
            return Err(AuthError::InvalidCredential(
                "custom headers credential must contain at least one header".to_owned(),
            ));
        }
        validate_custom_headers(&headers)?;
        let mut normalized = BTreeMap::new();
        for (name, value) in headers {
            normalized.insert(validate_header_name(&name)?, value);
        }
        Ok(Self {
            headers: normalized,
            label: None,
            base_url: None,
        })
    }

    /// Attach a non-secret display label.
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Attach a base URL override.
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = Some(base_url.into());
        self
    }

    /// Validate all fields fail-closed.
    pub fn validate(&self) -> Result<(), AuthError> {
        if self.headers.is_empty() {
            return Err(AuthError::InvalidCredential(
                "custom headers credential must contain at least one header".to_owned(),
            ));
        }
        validate_custom_headers(&self.headers)?;
        validate_optional_metadata("label", self.label.as_deref())?;
        validate_optional_metadata("base_url", self.base_url.as_deref())?;
        Ok(())
    }
}

impl fmt::Debug for CustomHeadersSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl Drop for CustomHeadersSecret {
    fn drop(&mut self) {
        for value in self.headers.values_mut() {
            value.zeroize();
        }
    }
}

impl ZeroizeOnDrop for CustomHeadersSecret {}

/// Unified credential secret payload stored encrypted in `agent.db`.
///
/// Always redacts to `"<redacted>"` in [`fmt::Debug`] and zeroizes all secrets on [`Drop`].
#[derive(Clone, PartialEq, Eq)]
pub enum CredentialSecret {
    /// Static or login-issued API key.
    ApiKey(ApiKeySecret),
    /// OAuth 2.0 access/refresh token pair and identity claims.
    OAuth(Box<OAuthTokenSecret>),
    /// Standalone custom HTTP header credential set.
    CustomHeaders(CustomHeadersSecret),
}

impl CredentialSecret {
    /// Construct an API-key [`CredentialSecret`].
    #[must_use]
    pub const fn api_key(secret: ApiKeySecret) -> Self {
        Self::ApiKey(secret)
    }

    /// Construct an OAuth [`CredentialSecret`].
    #[must_use]
    pub fn oauth(secret: OAuthTokenSecret) -> Self {
        Self::OAuth(Box::new(secret))
    }

    /// Construct a custom-headers [`CredentialSecret`].
    #[must_use]
    pub const fn custom_headers(secret: CustomHeadersSecret) -> Self {
        Self::CustomHeaders(secret)
    }

    /// Return the [`CredentialKind`] corresponding to this variant.
    #[must_use]
    pub const fn kind(&self) -> CredentialKind {
        match self {
            Self::ApiKey(_) => CredentialKind::ApiKey,
            Self::OAuth(_) => CredentialKind::OAuth,
            Self::CustomHeaders(_) => CredentialKind::CustomHeaders,
        }
    }

    /// Return the optional non-secret label on this credential.
    #[must_use]
    pub fn label(&self) -> Option<&str> {
        match self {
            Self::ApiKey(api_key) => api_key.label.as_deref(),
            Self::OAuth(oauth) => oauth.label.as_deref(),
            Self::CustomHeaders(custom) => custom.label.as_deref(),
        }
    }

    /// Return the optional access-token expiry timestamp in Unix epoch milliseconds.
    #[must_use]
    pub const fn expires_at_unix_ms(&self) -> Option<u64> {
        match self {
            Self::OAuth(oauth) => oauth.expires_at_unix_ms,
            Self::ApiKey(_) | Self::CustomHeaders(_) => None,
        }
    }

    /// Return the list of custom header names (never values).
    #[must_use]
    pub fn custom_header_names(&self) -> Vec<String> {
        match self {
            Self::ApiKey(api_key) => api_key.custom_headers.keys().cloned().collect(),
            Self::OAuth(oauth) => oauth.custom_headers.keys().cloned().collect(),
            Self::CustomHeaders(custom) => custom.headers.keys().cloned().collect(),
        }
    }

    /// Validate all fields fail-closed.
    pub fn validate(&self) -> Result<(), AuthError> {
        match self {
            Self::ApiKey(api_key) => api_key.validate(),
            Self::OAuth(oauth) => oauth.validate(),
            Self::CustomHeaders(custom) => custom.validate(),
        }
    }
}

impl fmt::Debug for CredentialSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl Drop for CredentialSecret {
    fn drop(&mut self) {
        // Explicit drop impl documents zeroization; inner variants also wipe on drop.
        match self {
            Self::ApiKey(api_key) => {
                api_key.api_key.zeroize();
                for value in api_key.custom_headers.values_mut() {
                    value.zeroize();
                }
            }
            Self::OAuth(oauth) => {
                oauth.access_token.zeroize();
                if let Some(refresh_token) = &mut oauth.refresh_token {
                    refresh_token.zeroize();
                }
                for value in oauth.custom_headers.values_mut() {
                    value.zeroize();
                }
            }
            Self::CustomHeaders(custom) => {
                for value in custom.headers.values_mut() {
                    value.zeroize();
                }
            }
        }
    }
}

impl ZeroizeOnDrop for CredentialSecret {}

/// Strictly validate an HTTP header name against RFC 9110 token characters and block forbidden
/// smuggling headers (`host`, `content-length`, `transfer-encoding`).
pub(crate) fn validate_header_name(name: &str) -> Result<String, AuthError> {
    let normalized = name.trim().to_ascii_lowercase();
    if normalized.is_empty() || normalized.len() > MAX_METADATA_TOKEN_BYTES {
        return Err(AuthError::InvalidCredential(
            "HTTP header name must be 1..=256 bytes".to_owned(),
        ));
    }
    if !normalized
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(AuthError::InvalidCredential(format!(
            "HTTP header name `{normalized}` contains invalid characters"
        )));
    }
    if matches!(
        normalized.as_str(),
        "host" | "content-length" | "transfer-encoding" | "connection" | "te" | "upgrade"
    ) {
        return Err(AuthError::InvalidCredential(format!(
            "HTTP header `{normalized}` is forbidden as a credential header"
        )));
    }
    Ok(normalized)
}

fn validate_custom_headers(headers: &BTreeMap<String, SecretString>) -> Result<(), AuthError> {
    if headers.len() > MAX_CUSTOM_HEADERS {
        return Err(AuthError::InvalidCredential(format!(
            "custom header count {} exceeds maximum of {MAX_CUSTOM_HEADERS}",
            headers.len()
        )));
    }
    let mut seen = BTreeSet::new();
    for (name, value) in headers {
        // Header names ignore case, so one of two spellings would silently win.
        if !seen.insert(validate_header_name(name)?) {
            return Err(AuthError::InvalidCredential(format!(
                "custom header `{name}` is given more than once"
            )));
        }
        if value
            .expose_secret()
            .bytes()
            .any(|byte| matches!(byte, b'\r' | b'\n' | 0))
        {
            return Err(AuthError::InvalidCredential(format!(
                "custom header `{name}` value must not contain CR, LF, or NUL bytes"
            )));
        }
    }
    Ok(())
}

fn validate_optional_metadata(field: &'static str, value: Option<&str>) -> Result<(), AuthError> {
    let Some(text) = value else {
        return Ok(());
    };
    if text.is_empty() || text.len() > MAX_METADATA_TOKEN_BYTES {
        return Err(AuthError::InvalidCredential(format!(
            "credential metadata `{field}` must be 1..={MAX_METADATA_TOKEN_BYTES} bytes"
        )));
    }
    if text
        .bytes()
        .any(|byte| byte == 0 || byte.is_ascii_control())
    {
        return Err(AuthError::InvalidCredential(format!(
            "credential metadata `{field}` must not contain control or NUL bytes"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_secret_structs_redact_in_debug_and_compare_in_constant_time() {
        let raw_api_key = "sk-super-secret-api-key-1234567890";
        let raw_access = "ya29.super-secret-access-token";
        let raw_refresh = "1//super-secret-refresh-token";
        let raw_header = "x-secret-header-value-9999";

        let secret_string = SecretString::new(raw_api_key).unwrap();
        assert_eq!(format!("{secret_string:?}"), "<redacted>");
        assert_eq!(format!("{secret_string}"), "<redacted>");
        assert_eq!(secret_string, SecretString::new(raw_api_key).unwrap());
        assert_ne!(secret_string, SecretString::new("sk-different").unwrap());

        let api_key = ApiKeySecret::new(secret_string.clone())
            .with_label("primary")
            .with_custom_header("X-Tenant-Secret", SecretString::new(raw_header).unwrap())
            .unwrap();
        assert_eq!(format!("{api_key:?}"), "<redacted>");

        let oauth = OAuthTokenSecret::new(SecretString::new(raw_access).unwrap())
            .with_refresh_token(SecretString::new(raw_refresh).unwrap())
            .with_email("alice@example.com");
        assert_eq!(format!("{oauth:?}"), "<redacted>");

        let custom = CustomHeadersSecret::new(BTreeMap::from([(
            "X-Gateway-Token".to_owned(),
            SecretString::new(raw_header).unwrap(),
        )]))
        .unwrap();
        assert_eq!(format!("{custom:?}"), "<redacted>");

        for cred in [
            CredentialSecret::api_key(api_key),
            CredentialSecret::oauth(oauth),
            CredentialSecret::custom_headers(custom),
        ] {
            let rendered = format!("{cred:?}");
            assert_eq!(rendered, "<redacted>");
            assert!(!rendered.contains(raw_api_key));
            assert!(!rendered.contains(raw_access));
            assert!(!rendered.contains(raw_refresh));
            assert!(!rendered.contains(raw_header));
        }

        let bytes = ZeroizingBytes::new(b"secret-bytes".to_vec());
        assert_eq!(format!("{bytes:?}"), "<redacted>");
    }

    #[test]
    fn header_validation_blocks_smuggling_headers_and_crlf_values() {
        assert!(
            ApiKeySecret::new(SecretString::new("sk-valid").unwrap())
                .with_custom_header("Host", SecretString::new("evil.example").unwrap())
                .is_err()
        );
        let crlf_secret = SecretString::new("val\r\nX-Injected: 1").unwrap();
        let bad = ApiKeySecret::new(SecretString::new("sk-valid").unwrap())
            .with_custom_header("X-Custom", crlf_secret)
            .unwrap();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn custom_headers_that_differ_only_in_case_are_rejected() {
        let headers = BTreeMap::from([
            ("X-Tenant".to_owned(), SecretString::new("one").unwrap()),
            ("x-tenant".to_owned(), SecretString::new("two").unwrap()),
        ]);
        assert!(CustomHeadersSecret::new(headers.clone()).is_err());

        let mut api_key = ApiKeySecret::new(SecretString::new("sk-valid").unwrap());
        api_key.custom_headers = headers;
        assert!(api_key.validate().is_err());
    }
}
