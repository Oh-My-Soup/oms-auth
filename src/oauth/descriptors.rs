//! Built-in OAuth provider descriptors (`anthropic`, `openai-codex`, `github-copilot`, `google`,
//! `openrouter`, `xai`) (`[P0-03]`).

use std::collections::BTreeMap;

use oms_security_runtime::DEFAULT_CREDENTIAL_HEADER;

use crate::types::ProviderId;

/// Default proactive OAuth access-token refresh skew window (60 seconds).
pub const DEFAULT_REFRESH_WINDOW_MS: u64 = 60_000;

/// Primary OAuth login grant flow used by a provider descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OAuthGrantMode {
    /// Authorization Code + PKCE (`S256`) with loopback callback + manual paste fallback.
    AuthorizationCodePkce,
    /// RFC 8628 Device Authorization Grant (`urn:ietf:params:oauth:grant-type:device_code`).
    DeviceCode,
}

/// Wire encoding for token and refresh endpoint POST bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TokenRequestEncoding {
    /// Standard OAuth 2.0 `application/x-www-form-urlencoded` body.
    FormUrlEncoded,
    /// JSON `application/json` body (e.g. Anthropic, `OpenRouter`).
    Json,
}

/// Complete declarative OAuth descriptor for one provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthProviderDescriptor {
    /// Canonical provider identifier.
    pub provider: ProviderId,
    /// Human-friendly display name.
    pub display_name: String,
    /// Primary login grant flow.
    pub grant_mode: OAuthGrantMode,
    /// Public OAuth client identifier.
    pub client_id: String,
    /// Authorization endpoint URL (for PKCE flows).
    pub authorize_url: Option<String>,
    /// Token exchange endpoint URL.
    pub token_url: String,
    /// Optional separate token refresh endpoint URL (falls back to `token_url` when `None`).
    pub refresh_url: Option<String>,
    /// Device authorization endpoint URL (for RFC 8628 device-code flows).
    pub device_authorization_url: Option<String>,
    /// Optional OIDC / account userinfo endpoint URL.
    pub userinfo_url: Option<String>,
    /// Default scopes requested during login.
    pub scopes: Vec<String>,
    /// Request body encoding used when posting to `token_url` / `refresh_url`.
    pub token_encoding: TokenRequestEncoding,
    /// Callback HTTP path registered on the loopback listener (e.g. `"/callback"`).
    pub callback_path: String,
    /// Preferred loopback callback port (`0` means OS-assigned ephemeral port on `127.0.0.1`).
    pub default_callback_port: u16,
    /// Refresh access tokens this many milliseconds before expiry.
    pub refresh_window_ms: u64,
    /// Whether account identity keys are scoped by organization (`email:<addr>|org:<id>`).
    pub org_scoped_identity: bool,
    /// Whether the provider echoes and validates `state` on the callback.
    pub requires_state: bool,
    /// Query parameter name carrying the callback URL on `authorize_url` (usually `"redirect_uri"`).
    pub redirect_param_name: String,
    /// Additional static query parameters appended to `authorize_url`.
    pub extra_authorize_params: BTreeMap<String, String>,
    /// Canonical destination origins authorized to receive minted credentials in the HTTP broker.
    pub default_allowed_origins: Vec<String>,
    /// Default HTTP credential header name (`"authorization"`).
    pub default_credential_header: String,
    /// Default HTTP credential header prefix (`Some("Bearer ")`).
    pub default_credential_prefix: Option<String>,
}

impl OAuthProviderDescriptor {
    /// Effective refresh endpoint URL (`refresh_url` when configured, else `token_url`).
    #[must_use]
    pub fn effective_refresh_url(&self) -> &str {
        self.refresh_url.as_deref().unwrap_or(&self.token_url)
    }
}

/// Look up a built-in OAuth descriptor by canonical [`ProviderId`].
///
/// Built-in providers: `anthropic`, `openai-codex`, `github-copilot`, `google`, `openrouter`,
/// and `xai`.
#[must_use]
pub fn builtin_oauth_descriptor(provider: &ProviderId) -> Option<OAuthProviderDescriptor> {
    match provider.as_str() {
        "anthropic" => Some(anthropic_descriptor()),
        "openai-codex" => Some(openai_codex_descriptor()),
        "github-copilot" => Some(github_copilot_descriptor()),
        "google" => Some(google_descriptor()),
        "openrouter" => Some(openrouter_descriptor()),
        "xai" => Some(xai_descriptor()),
        _ => None,
    }
}

/// Return all 6 built-in provider OAuth descriptors in canonical order.
#[must_use]
pub fn builtin_oauth_descriptors() -> Vec<OAuthProviderDescriptor> {
    vec![
        anthropic_descriptor(),
        openai_codex_descriptor(),
        github_copilot_descriptor(),
        google_descriptor(),
        openrouter_descriptor(),
        xai_descriptor(),
    ]
}

fn anthropic_descriptor() -> OAuthProviderDescriptor {
    OAuthProviderDescriptor {
        provider: ProviderId::anthropic(),
        display_name: "Anthropic (Claude Pro/Max)".to_owned(),
        grant_mode: OAuthGrantMode::AuthorizationCodePkce,
        client_id: "9d1c250a-e61b-44d9-88ed-5944d1962f5e".to_owned(),
        authorize_url: Some("https://claude.ai/oauth/authorize".to_owned()),
        token_url: "https://api.anthropic.com/v1/oauth/token".to_owned(),
        refresh_url: Some("https://platform.claude.com/v1/oauth/token".to_owned()),
        device_authorization_url: None,
        userinfo_url: Some("https://api.anthropic.com/api/claude_cli/bootstrap".to_owned()),
        scopes: vec![
            "org:create_api_key".to_owned(),
            "user:profile".to_owned(),
            "user:inference".to_owned(),
            "user:sessions:claude_code".to_owned(),
            "user:mcp_servers".to_owned(),
            "user:file_upload".to_owned(),
        ],
        token_encoding: TokenRequestEncoding::Json,
        callback_path: "/callback".to_owned(),
        default_callback_port: 0,
        refresh_window_ms: 300_000,
        org_scoped_identity: true,
        requires_state: true,
        redirect_param_name: "redirect_uri".to_owned(),
        extra_authorize_params: BTreeMap::from([("code".to_owned(), "true".to_owned())]),
        default_allowed_origins: vec!["https://api.anthropic.com".to_owned()],
        default_credential_header: DEFAULT_CREDENTIAL_HEADER.to_owned(),
        default_credential_prefix: Some("Bearer ".to_owned()),
    }
}

fn openai_codex_descriptor() -> OAuthProviderDescriptor {
    OAuthProviderDescriptor {
        provider: ProviderId::openai_codex(),
        display_name: "OpenAI Codex (ChatGPT OAuth)".to_owned(),
        grant_mode: OAuthGrantMode::AuthorizationCodePkce,
        client_id: "app_EMoamEEZ73f0CkXaXp7hrann".to_owned(),
        authorize_url: Some("https://auth.openai.com/oauth/authorize".to_owned()),
        token_url: "https://auth.openai.com/oauth/token".to_owned(),
        refresh_url: None,
        device_authorization_url: Some(
            "https://auth.openai.com/api/accounts/deviceauth/usercode".to_owned(),
        ),
        userinfo_url: None,
        scopes: vec![
            "openid".to_owned(),
            "profile".to_owned(),
            "email".to_owned(),
            "offline_access".to_owned(),
            "api.connectors.read".to_owned(),
            "api.connectors.invoke".to_owned(),
        ],
        token_encoding: TokenRequestEncoding::FormUrlEncoded,
        callback_path: "/auth/callback".to_owned(),
        default_callback_port: 0,
        refresh_window_ms: DEFAULT_REFRESH_WINDOW_MS,
        org_scoped_identity: true,
        requires_state: true,
        redirect_param_name: "redirect_uri".to_owned(),
        extra_authorize_params: BTreeMap::from([
            ("id_token_add_organizations".to_owned(), "true".to_owned()),
            ("codex_cli_simplified_flow".to_owned(), "true".to_owned()),
        ]),
        default_allowed_origins: vec![
            "https://chatgpt.com".to_owned(),
            "https://api.openai.com".to_owned(),
        ],
        default_credential_header: DEFAULT_CREDENTIAL_HEADER.to_owned(),
        default_credential_prefix: Some("Bearer ".to_owned()),
    }
}

fn github_copilot_descriptor() -> OAuthProviderDescriptor {
    OAuthProviderDescriptor {
        provider: ProviderId::github_copilot(),
        display_name: "GitHub Copilot".to_owned(),
        grant_mode: OAuthGrantMode::DeviceCode,
        client_id: "Ov23li8tweQw6odWQebz".to_owned(),
        authorize_url: None,
        token_url: "https://github.com/login/oauth/access_token".to_owned(),
        refresh_url: None,
        device_authorization_url: Some("https://github.com/login/device/code".to_owned()),
        userinfo_url: Some("https://api.github.com/user".to_owned()),
        scopes: vec!["read:user".to_owned()],
        token_encoding: TokenRequestEncoding::FormUrlEncoded,
        callback_path: "/callback".to_owned(),
        default_callback_port: 0,
        refresh_window_ms: DEFAULT_REFRESH_WINDOW_MS,
        org_scoped_identity: false,
        requires_state: true,
        redirect_param_name: "redirect_uri".to_owned(),
        extra_authorize_params: BTreeMap::new(),
        default_allowed_origins: vec![
            "https://api.githubcopilot.com".to_owned(),
            "https://api.github.com".to_owned(),
        ],
        default_credential_header: DEFAULT_CREDENTIAL_HEADER.to_owned(),
        default_credential_prefix: Some("Bearer ".to_owned()),
    }
}

fn google_descriptor() -> OAuthProviderDescriptor {
    OAuthProviderDescriptor {
        provider: ProviderId::google(),
        display_name: "Google (Gemini OAuth)".to_owned(),
        grant_mode: OAuthGrantMode::AuthorizationCodePkce,
        client_id: "oms-google-oauth-client".to_owned(),
        authorize_url: Some("https://accounts.google.com/o/oauth2/v2/auth".to_owned()),
        token_url: "https://oauth2.googleapis.com/token".to_owned(),
        refresh_url: None,
        device_authorization_url: Some("https://oauth2.googleapis.com/device/code".to_owned()),
        userinfo_url: Some("https://www.googleapis.com/oauth2/v2/userinfo".to_owned()),
        scopes: vec![
            "openid".to_owned(),
            "email".to_owned(),
            "profile".to_owned(),
            "https://www.googleapis.com/auth/generative-language.peruserquota".to_owned(),
        ],
        token_encoding: TokenRequestEncoding::FormUrlEncoded,
        callback_path: "/oauth2callback".to_owned(),
        default_callback_port: 0,
        refresh_window_ms: 300_000,
        org_scoped_identity: false,
        requires_state: true,
        redirect_param_name: "redirect_uri".to_owned(),
        extra_authorize_params: BTreeMap::from([
            ("access_type".to_owned(), "offline".to_owned()),
            ("prompt".to_owned(), "consent".to_owned()),
        ]),
        default_allowed_origins: vec!["https://generativelanguage.googleapis.com".to_owned()],
        default_credential_header: DEFAULT_CREDENTIAL_HEADER.to_owned(),
        default_credential_prefix: Some("Bearer ".to_owned()),
    }
}

fn openrouter_descriptor() -> OAuthProviderDescriptor {
    OAuthProviderDescriptor {
        provider: ProviderId::openrouter(),
        display_name: "OpenRouter".to_owned(),
        grant_mode: OAuthGrantMode::AuthorizationCodePkce,
        client_id: "openrouter-pkce".to_owned(),
        authorize_url: Some("https://openrouter.ai/auth".to_owned()),
        token_url: "https://openrouter.ai/api/v1/auth/keys".to_owned(),
        refresh_url: None,
        device_authorization_url: None,
        userinfo_url: Some("https://openrouter.ai/api/v1/auth/key".to_owned()),
        scopes: Vec::new(),
        token_encoding: TokenRequestEncoding::Json,
        callback_path: "/callback".to_owned(),
        default_callback_port: 0,
        refresh_window_ms: DEFAULT_REFRESH_WINDOW_MS,
        org_scoped_identity: false,
        requires_state: false,
        redirect_param_name: "callback_url".to_owned(),
        extra_authorize_params: BTreeMap::new(),
        default_allowed_origins: vec!["https://openrouter.ai".to_owned()],
        default_credential_header: DEFAULT_CREDENTIAL_HEADER.to_owned(),
        default_credential_prefix: Some("Bearer ".to_owned()),
    }
}

fn xai_descriptor() -> OAuthProviderDescriptor {
    OAuthProviderDescriptor {
        provider: ProviderId::xai(),
        display_name: "xAI Grok OAuth".to_owned(),
        grant_mode: OAuthGrantMode::DeviceCode,
        client_id: "b1a00492-073a-47ea-816f-4c329264a828".to_owned(),
        authorize_url: None,
        token_url: "https://auth.x.ai/oauth2/token".to_owned(),
        refresh_url: None,
        device_authorization_url: Some("https://auth.x.ai/oauth2/device/code".to_owned()),
        userinfo_url: Some("https://auth.x.ai/oauth2/userinfo".to_owned()),
        scopes: vec![
            "openid".to_owned(),
            "profile".to_owned(),
            "email".to_owned(),
            "offline_access".to_owned(),
            "grok-cli:access".to_owned(),
            "api:access".to_owned(),
        ],
        token_encoding: TokenRequestEncoding::FormUrlEncoded,
        callback_path: "/callback".to_owned(),
        default_callback_port: 0,
        refresh_window_ms: DEFAULT_REFRESH_WINDOW_MS,
        org_scoped_identity: false,
        requires_state: true,
        redirect_param_name: "redirect_uri".to_owned(),
        extra_authorize_params: BTreeMap::new(),
        default_allowed_origins: vec![
            "https://api.x.ai".to_owned(),
            "https://us-east-1.api.x.ai".to_owned(),
            "https://eu-west-1.api.x.ai".to_owned(),
        ],
        default_credential_header: DEFAULT_CREDENTIAL_HEADER.to_owned(),
        default_credential_prefix: Some("Bearer ".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_six_builtin_oauth_descriptors_are_registered_and_valid() {
        let all = builtin_oauth_descriptors();
        assert_eq!(all.len(), 6);
        for slug in [
            "anthropic",
            "openai-codex",
            "github-copilot",
            "google",
            "openrouter",
            "xai",
        ] {
            let id = ProviderId::new(slug).unwrap();
            let desc = builtin_oauth_descriptor(&id).expect("descriptor must exist");
            assert_eq!(desc.provider, id);
            assert!(desc.token_url.starts_with("https://"));
            assert_ne!(desc.default_allowed_origins.len(), 0);
        }
    }
}
