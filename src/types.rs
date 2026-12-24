//! Typed domain identities, non-secret metadata views, and broker handle DTOs (`CS-27`, `CS-82`).

use std::{collections::BTreeMap, fmt, str::FromStr};

use oms_contracts::{
    CredentialScope, MAX_BOUNDED_ID_LEN, ProviderAccountAffinity, RedirectPolicy, SecretHandleId,
};
use oms_security_runtime::{DEFAULT_CREDENTIAL_HEADER, account_tag};
use serde::{Deserialize, Deserializer, Serialize};

use crate::{
    error::AuthError,
    secret::{CredentialKind, CredentialSecret},
};

/// Maximum UTF-8 byte length of a canonical [`ProviderId`].
pub const MAX_PROVIDER_ID_LEN: usize = 64;

/// Validated canonical provider identifier (e.g. `"anthropic"`, `"openai-codex"`, `"xai"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ProviderId(String);

impl ProviderId {
    /// Validate and construct a canonical lowercase [`ProviderId`].
    pub fn new(raw: impl AsRef<str>) -> Result<Self, AuthError> {
        let trimmed = raw.as_ref().trim();
        if trimmed.is_empty() || trimmed.len() > MAX_PROVIDER_ID_LEN {
            return Err(AuthError::InvalidIdentifier {
                field: "provider_id",
                reason: format!("length must be 1..={MAX_PROVIDER_ID_LEN}"),
            });
        }
        let normalized = trimmed.to_ascii_lowercase();
        if normalized.starts_with(['-', '.'])
            || normalized.ends_with(['-', '.'])
            || normalized.contains("..")
        {
            return Err(AuthError::InvalidIdentifier {
                field: "provider_id",
                reason: "must not start/end with '-' or '.' or contain '..'".to_owned(),
            });
        }
        if !normalized.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
        }) {
            return Err(AuthError::InvalidIdentifier {
                field: "provider_id",
                reason: "may contain only ASCII lowercase letters, digits, '-', '_', and '.'"
                    .to_owned(),
            });
        }
        Ok(Self(normalized))
    }

    /// Borrow the underlying canonical provider slug.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Built-in Anthropic provider ID (`"anthropic"`).
    #[must_use]
    pub fn anthropic() -> Self {
        Self("anthropic".to_owned())
    }

    /// Built-in `OpenAI` Codex provider ID (`"openai-codex"`).
    #[must_use]
    pub fn openai_codex() -> Self {
        Self("openai-codex".to_owned())
    }

    /// Built-in GitHub Copilot provider ID (`"github-copilot"`).
    #[must_use]
    pub fn github_copilot() -> Self {
        Self("github-copilot".to_owned())
    }

    /// Built-in Google Gemini OAuth provider ID (`"google"`).
    #[must_use]
    pub fn google() -> Self {
        Self("google".to_owned())
    }

    /// Built-in `OpenRouter` provider ID (`"openrouter"`).
    #[must_use]
    pub fn openrouter() -> Self {
        Self("openrouter".to_owned())
    }

    /// Built-in xAI Grok OAuth provider ID (`"xai"`).
    #[must_use]
    pub fn xai() -> Self {
        Self("xai".to_owned())
    }
}

impl fmt::Display for ProviderId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for ProviderId {
    type Err = AuthError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::new(raw)
    }
}

impl<'de> Deserialize<'de> for ProviderId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

/// Checked non-zero durable credential row identifier inside `agent.db`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct CredentialId(u64);

impl CredentialId {
    /// Construct a validated non-zero [`CredentialId`].
    pub fn new(value: u64) -> Result<Self, AuthError> {
        if value == 0 {
            return Err(AuthError::InvalidIdentifier {
                field: "credential_id",
                reason: "must be non-zero".to_owned(),
            });
        }
        Ok(Self(value))
    }

    /// Return the underlying non-zero `u64` value.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for CredentialId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "cred:{}", self.0)
    }
}

impl<'de> Deserialize<'de> for CredentialId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = u64::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

/// Stable, non-secret account identity key used for deduplication, session affinity, and
/// `task.agentAccountPools` allow-lists (e.g. `"email:alice@example.com|org:org-1"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct AccountIdentityKey(String);

impl AccountIdentityKey {
    /// Validate and construct an [`AccountIdentityKey`].
    pub fn new(raw: impl Into<String>) -> Result<Self, AuthError> {
        let key = raw.into();
        if key.is_empty() || key.len() > MAX_BOUNDED_ID_LEN {
            return Err(AuthError::InvalidIdentifier {
                field: "account_identity_key",
                reason: format!("length must be 1..={MAX_BOUNDED_ID_LEN}"),
            });
        }
        if key.trim() != key {
            return Err(AuthError::InvalidIdentifier {
                field: "account_identity_key",
                reason: "must not contain leading or trailing whitespace".to_owned(),
            });
        }
        if key.bytes().any(|byte| byte == 0 || byte.is_ascii_control()) {
            return Err(AuthError::InvalidIdentifier {
                field: "account_identity_key",
                reason: "must not contain control or NUL bytes".to_owned(),
            });
        }
        Ok(Self(key))
    }

    /// Borrow the underlying identity key string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Convert this account identity key into an `oms-contracts` [`ProviderAccountAffinity`].
    pub fn to_affinity(&self) -> Result<ProviderAccountAffinity, AuthError> {
        ProviderAccountAffinity::new(self.0.clone()).map_err(AuthError::from)
    }
}

impl fmt::Display for AccountIdentityKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for AccountIdentityKey {
    type Err = AuthError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::new(raw)
    }
}

impl<'de> Deserialize<'de> for AccountIdentityKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

/// Derive a deterministic, non-secret [`AccountIdentityKey`] for a [`CredentialSecret`].
///
/// Raw tokens or API keys are NEVER placed into the returned key; when no explicit account
/// identifier or label exists, a one-way keyed tag from [`oms_security_runtime::account_tag()`] is
/// used instead.
pub fn derive_account_identity_key(
    org_scoped: bool,
    secret: &CredentialSecret,
) -> Result<AccountIdentityKey, AuthError> {
    match secret {
        CredentialSecret::OAuth(oauth) => {
            let email = oauth
                .email
                .as_deref()
                .map(|value| value.trim().to_ascii_lowercase())
                .filter(|value| !value.is_empty());
            let account = oauth
                .account_id
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty());
            let org = oauth
                .org_id
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty());
            let project = oauth
                .project_id
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty());
            let label = oauth
                .label
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty());

            let raw = if org_scoped {
                let base = email
                    .map(|value| format!("email:{value}"))
                    .or_else(|| account.map(|value| format!("account:{value}")))
                    .or_else(|| project.map(|value| format!("project:{value}")))
                    .or_else(|| label.map(|value| format!("label:{value}")));
                match (base, org) {
                    (Some(base_id), Some(org_id)) => format!("{base_id}|org:{org_id}"),
                    (Some(base_id), None) => base_id,
                    (None, Some(org_id)) => format!("org:{org_id}"),
                    (None, None) => {
                        format!("oauth:{}", account_tag(oauth.access_token.expose_secret()))
                    }
                }
            } else if let Some(account_id) = account {
                format!("account:{account_id}")
            } else if let Some(email_addr) = email {
                format!("email:{email_addr}")
            } else if let Some(project_id) = project {
                format!("project:{project_id}")
            } else if let Some(label_val) = label {
                format!("label:{label_val}")
            } else {
                format!("oauth:{}", account_tag(oauth.access_token.expose_secret()))
            };
            AccountIdentityKey::new(raw)
        }
        CredentialSecret::ApiKey(api_key) => {
            let tag = account_tag(api_key.api_key.expose_secret());
            let raw = match api_key
                .label
                .as_deref()
                .map(str::trim)
                .filter(|val| !val.is_empty())
            {
                Some(label) => format!("label:{label}|apikey:{tag}"),
                None => format!("apikey:{tag}"),
            };
            AccountIdentityKey::new(raw)
        }
        CredentialSecret::CustomHeaders(custom) => {
            let mut canonical = String::new();
            for (name, value) in &custom.headers {
                canonical.push_str(name);
                canonical.push(':');
                canonical.push_str(value.expose_secret());
                canonical.push('\0');
            }
            let tag = account_tag(&canonical);
            let raw = match custom
                .label
                .as_deref()
                .map(str::trim)
                .filter(|val| !val.is_empty())
            {
                Some(label) => format!("label:{label}|headers:{tag}"),
                None => format!("headers:{tag}"),
            };
            AccountIdentityKey::new(raw)
        }
    }
}

/// Non-secret metadata summary of a stored credential row in `agent.db`.
///
/// Safe to log, display in CLI tables, and serialize — contains ZERO secret bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCredentialMeta {
    /// Durable SQLite row identifier.
    pub id: CredentialId,
    /// Stable immutable row UUID cryptographically bound into AEAD associated data.
    pub row_uuid: String,
    /// Canonical provider identifier.
    pub provider: ProviderId,
    /// Kind of credential (`api_key`, `oauth`, `custom_headers`).
    pub kind: CredentialKind,
    /// Stable non-secret identity key (e.g. `email:alice@example.com|org:org-1`).
    pub identity_key: AccountIdentityKey,
    /// Typed `oms-contracts` account affinity tag for session pinning and broker scope binding.
    pub account_affinity: ProviderAccountAffinity,
    /// Provider-assigned account ID, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    /// Account email address, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Optional human-friendly label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Optional organization / workspace identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    /// Optional organization / workspace display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_name: Option<String>,
    /// Granted OAuth scopes (empty for non-OAuth credentials).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// Access token expiration timestamp in Unix epoch milliseconds, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
    /// Names of custom headers attached to this credential (never values).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_header_names: Vec<String>,
    /// Non-empty disable cause when the row has been soft-disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_reason: Option<String>,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at_unix_ms: u64,
    /// Last modification timestamp in Unix epoch milliseconds.
    pub updated_at_unix_ms: u64,
}

/// Security scope and header-injection specification used when registering a stored credential into
/// [`oms_security_runtime::ScopedHttpCredentialBroker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerRegistrationSpec {
    /// Module ID of the provider instance consuming the handle (e.g. `"oms/provider-anthropic"`).
    pub provider_instance: String,
    /// Canonical origins (`https://host[:port]`) authorized to receive this credential.
    pub allowed_origins: Vec<String>,
    /// Authorized URL path prefixes on those origins (empty permits any path on allowed origins).
    pub allowed_path_prefixes: Vec<String>,
    /// Authorized uppercase HTTP methods (e.g. `["POST", "GET"]`).
    pub allowed_methods: Vec<String>,
    /// Maximum HTTP redirect policy permitted for requests carrying this handle.
    pub max_redirect_policy: RedirectPolicy,
    /// HTTP header name into which the primary secret is injected (default `"authorization"`).
    pub credential_header: String,
    /// Optional prefix prepended by the broker (e.g. `Some("Bearer ")`).
    pub credential_prefix: Option<String>,
    /// Optional HTTP header name override used specifically for [`CredentialSecret::OAuth`]
    /// credentials (defaults to `None`, falling back to `credential_header`).
    pub oauth_credential_header: Option<String>,
    /// Optional value prefix override used specifically for [`CredentialSecret::OAuth`]
    /// credentials (defaults to `None`).
    ///
    /// When `oauth_credential_header` is set (for example via [`Self::with_oauth_header`]), this
    /// prefix applies directly to OAuth credentials (`None` sends no prefix). When
    /// `oauth_credential_header` is `None`, `Some(prefix)` overrides `credential_prefix` and
    /// `None` falls back to `credential_prefix`.
    pub oauth_credential_prefix: Option<String>,
    /// Optional opaque namespace prefix for generated [`SecretHandleId`]s.
    pub handle_namespace: Option<String>,
}

impl BrokerRegistrationSpec {
    /// Construct a fail-closed registration specification (`RedirectPolicy::DenyAll`, `POST`
    /// method only, `authorization: Bearer ` header).
    pub fn bearer(provider_instance: impl Into<String>, allowed_origins: Vec<String>) -> Self {
        Self {
            provider_instance: provider_instance.into(),
            allowed_origins,
            allowed_path_prefixes: Vec::new(),
            allowed_methods: vec!["POST".to_owned()],
            max_redirect_policy: RedirectPolicy::DenyAll,
            credential_header: DEFAULT_CREDENTIAL_HEADER.to_owned(),
            credential_prefix: Some("Bearer ".to_owned()),
            oauth_credential_header: None,
            oauth_credential_prefix: None,
            handle_namespace: None,
        }
    }

    /// Override authorized URL path prefixes.
    pub fn with_allowed_path_prefixes(mut self, prefixes: Vec<String>) -> Self {
        self.allowed_path_prefixes = prefixes;
        self
    }

    /// Override authorized HTTP methods.
    pub fn with_allowed_methods(mut self, methods: Vec<String>) -> Self {
        self.allowed_methods = methods;
        self
    }

    /// Override the maximum HTTP redirect policy.
    pub fn with_max_redirect_policy(mut self, policy: RedirectPolicy) -> Self {
        self.max_redirect_policy = policy;
        self
    }

    /// Override the primary HTTP credential header name and optional value prefix.
    pub fn with_credential_header(
        mut self,
        header: impl Into<String>,
        prefix: Option<String>,
    ) -> Self {
        self.credential_header = header.into();
        self.credential_prefix = prefix;
        self
    }

    /// Override the HTTP credential header name and optional value prefix used specifically for
    /// [`CredentialSecret::OAuth`] credentials.
    ///
    /// Non-OAuth credentials (such as [`CredentialSecret::ApiKey`]) continue to use
    /// `credential_header` and `credential_prefix`.
    pub fn with_oauth_header(
        mut self,
        header: impl Into<String>,
        prefix: Option<impl Into<String>>,
    ) -> Self {
        self.oauth_credential_header = Some(header.into());
        self.oauth_credential_prefix = prefix.map(Into::into);
        self
    }

    /// Override the namespace prefix used when constructing opaque [`SecretHandleId`]s.
    pub fn with_handle_namespace(mut self, namespace: impl Into<String>) -> Self {
        self.handle_namespace = Some(namespace.into());
        self
    }

    /// Resolve the effective `(header_name, prefix)` for a [`CredentialSecret::OAuth`] credential.
    pub(crate) fn effective_oauth_header(&self) -> (&str, Option<&str>) {
        match self.oauth_credential_header.as_deref() {
            Some(header) => (header, self.oauth_credential_prefix.as_deref()),
            None => (
                self.credential_header.as_str(),
                self.oauth_credential_prefix
                    .as_deref()
                    .or(self.credential_prefix.as_deref()),
            ),
        }
    }
}

/// Opaque handle bundle returned after registering a credential inside
/// [`oms_security_runtime::ScopedHttpCredentialBroker`] (`R19`, `CS-54`, `CS-56`).
///
/// Contains **ONLY** opaque [`SecretHandleId`]s and non-secret routing metadata — never raw
/// secret bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokeredCredentialHandle {
    /// Primary opaque broker handle (for API key, OAuth access token, or first custom header).
    pub secret_handle: SecretHandleId,
    /// Durable credential ID that produced this handle.
    pub credential_id: CredentialId,
    /// Canonical provider ID.
    pub provider: ProviderId,
    /// Typed account affinity tag bound into the broker's [`CredentialScope`].
    pub account_affinity: ProviderAccountAffinity,
    /// Non-secret account identity key.
    pub identity_key: AccountIdentityKey,
    /// Provider module instance bound into the broker's [`CredentialScope`].
    pub provider_instance: String,
    /// Header name into which the broker injects `secret_handle`.
    pub credential_header: String,
    /// Optional prefix prepended by the broker (e.g. `"Bearer "`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_prefix: Option<String>,
    /// Additional opaque handles for any custom headers registered alongside the credential.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub custom_header_handles: BTreeMap<String, SecretHandleId>,
    /// Optional credential expiry bound into the broker's `CredentialBounds`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
}

impl BrokeredCredentialHandle {
    /// Construct the [`CredentialScope`] required by [`oms_contracts::HttpBrokerRequest`].
    #[must_use]
    pub fn credential_scope(&self) -> CredentialScope {
        CredentialScope {
            provider_instance: self.provider_instance.clone(),
            account: self.account_affinity.clone(),
        }
    }

    /// Iterator over every opaque [`SecretHandleId`] registered for this credential (primary plus
    /// any custom headers).
    pub fn all_secret_handles(&self) -> impl Iterator<Item = &SecretHandleId> {
        std::iter::once(&self.secret_handle).chain(self.custom_header_handles.values())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::{ApiKeySecret, OAuthTokenSecret, SecretString};

    #[test]
    fn provider_id_normalizes_case_and_rejects_traversal() {
        assert_eq!(ProviderId::new("Anthropic").unwrap().as_str(), "anthropic");
        assert_eq!(
            ProviderId::new("openai-codex").unwrap().as_str(),
            "openai-codex"
        );
        assert!(ProviderId::new("").is_err());
        assert!(ProviderId::new("../etc").is_err());
        assert!(ProviderId::new("-leading").is_err());
        assert!(ProviderId::new("bad space").is_err());
    }

    #[test]
    fn derived_identity_keys_never_embed_raw_secrets() {
        let raw_key = "sk-ant-very-secret-key-999999999";
        let api_cred =
            CredentialSecret::ApiKey(ApiKeySecret::new(SecretString::new(raw_key).unwrap()));
        let key = derive_account_identity_key(false, &api_cred).unwrap();
        assert!(!key.as_str().contains(raw_key));
        assert!(key.as_str().starts_with("apikey:"));

        let raw_token = "eyJhbGciOiJIUzI1NiJ9.very-secret-payload.sig";
        let oauth_cred = CredentialSecret::oauth(
            OAuthTokenSecret::new(SecretString::new(raw_token).unwrap())
                .with_email("Alice@Example.com")
                .with_org_id("org-42"),
        );
        let org_key = derive_account_identity_key(true, &oauth_cred).unwrap();
        assert_eq!(org_key.as_str(), "email:alice@example.com|org:org-42");
        assert!(!org_key.as_str().contains(raw_token));
    }
}
