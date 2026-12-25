//! OAuth 2.0 login and auto-refresh engine (`[P0-03]`).
//!
//! Supports:
//! - Authorization Code + PKCE (`S256`) with `127.0.0.1` ephemeral loopback callback listener,
//!   strict constant-time `state` verification, bounded timeouts, and manual pasted callback
//!   URL/code fallback.
//! - RFC 8628 Device Authorization Grant with bounded polling interval, `slow_down` backoff, and
//!   expiry enforcement.
//! - Automatic refresh-token exchange with per-account single-flight locking and persisted token
//!   updates.
//! - Built-in descriptors for `anthropic`, `openai-codex`, `github-copilot`, `google`,
//!   `openrouter`, and `xai`, over an injectable [`OAuthHttpTransport`] for deterministic offline
//!   testing.

pub mod descriptors;
pub mod device_code;
pub mod loopback;
pub mod pkce;
pub mod refresh;

use std::{
    collections::BTreeMap,
    fmt,
    sync::{Arc, PoisonError, RwLock},
    time::Duration,
};

use async_trait::async_trait;
use serde_json::Value;
use tokio::sync::oneshot;
use url::Url;
use zeroize::{Zeroize as _, ZeroizeOnDrop};

use self::device_code::build_post_request;
pub use self::{
    descriptors::{
        DEFAULT_REFRESH_WINDOW_MS, OAuthGrantMode, OAuthProviderDescriptor, TokenRequestEncoding,
        builtin_oauth_descriptor, builtin_oauth_descriptors,
    },
    device_code::{
        DEFAULT_DEVICE_POLL_INTERVAL_SECS, DeviceCodeFlowOptions, DeviceCodeGrant,
        DeviceCodePrompt, HARD_MAX_DEVICE_EXPIRES_SECS, HARD_MAX_DEVICE_POLLS,
        HARD_MAX_POLL_INTERVAL_SECS, OAuthSleeper, SLOW_DOWN_INCREMENT_SECS, TokioSleeper,
        poll_device_token, start_device_authorization,
    },
    loopback::{
        CallbackAuthorizationCode, DEFAULT_CALLBACK_TIMEOUT, HARD_MAX_CALLBACK_TIMEOUT,
        LoopbackCallbackConfig, LoopbackCallbackListener, MAX_CALLBACK_HTTP_BYTES,
        parse_manual_callback_input,
    },
    pkce::{MAX_PKCE_VERIFIER_LEN, MIN_PKCE_VERIFIER_LEN, OAuthState, PkcePair, PkceVerifier},
    refresh::{OAuthRefreshCoordinator, RefreshOutcome},
};
use crate::{
    error::AuthError,
    secret::{CredentialSecret, OAuthTokenSecret, SecretString, ZeroizingBytes},
    store::CredentialStore,
    types::{CredentialId, ProviderId, StoredCredentialMeta},
};

/// Maximum OAuth HTTP response body size accepted by [`ReqwestOAuthTransport`] (`1 MiB`, `CS-37`).
pub const MAX_OAUTH_HTTP_RESPONSE_BYTES: usize = 1024 * 1024;

/// Default timeout for a single OAuth HTTP token or device request (`30s`).
pub const DEFAULT_OAUTH_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Outbound HTTP request sent by [`OAuthEngine`] through an [`OAuthHttpTransport`].
///
/// Redacts `body` and `headers` in [`fmt::Debug`] because POST bodies carry secret authorization
/// codes, PKCE verifiers, device codes, and refresh tokens (`CS-54`).
#[derive(Clone)]
pub struct OAuthHttpRequest {
    /// Uppercase HTTP method (e.g. `"POST"` or `"GET"`).
    pub method: String,
    /// Target HTTPS (or test) endpoint URL.
    pub url: String,
    /// Outbound HTTP headers.
    pub headers: BTreeMap<String, String>,
    /// Zeroizing request body bytes.
    pub body: ZeroizingBytes,
}

impl fmt::Debug for OAuthHttpRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OAuthHttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &"<redacted>")
            .field("body", &"<redacted>")
            .finish()
    }
}

/// HTTP response returned by an [`OAuthHttpTransport`].
///
/// Redacts `body` in [`fmt::Debug`] because responses contain raw access/refresh tokens (`CS-54`).
#[derive(Clone)]
pub struct OAuthHttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// Lowercased response headers.
    pub headers: BTreeMap<String, String>,
    /// Zeroizing response body bytes.
    pub body: ZeroizingBytes,
}

impl fmt::Debug for OAuthHttpResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OAuthHttpResponse")
            .field("status", &self.status)
            .field("headers", &"<redacted>")
            .field("body", &"<redacted>")
            .finish()
    }
}

/// Injectable async HTTP transport used by [`OAuthEngine`] and [`OAuthRefreshCoordinator`] so all
/// OAuth login, device-code, and refresh flows are 100% deterministically testable offline.
#[async_trait]
pub trait OAuthHttpTransport: Send + Sync {
    /// Execute one OAuth HTTP request without following redirects automatically.
    async fn send(&self, request: OAuthHttpRequest) -> Result<OAuthHttpResponse, AuthError>;
}

/// Production [`OAuthHttpTransport`] backed by `reqwest::Client` with redirects disabled, ambient
/// proxy hijacking disabled, bounded timeouts, and bounded response reads (`CS-37`).
#[derive(Debug, Clone)]
pub struct ReqwestOAuthTransport {
    client: reqwest::Client,
    max_response_bytes: usize,
}

impl ReqwestOAuthTransport {
    /// Construct a hardened [`ReqwestOAuthTransport`] with redirects disabled (`Policy::none()`).
    pub fn new(timeout: Duration) -> Result<Self, AuthError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(timeout)
            .build()
            .map_err(|error| AuthError::OAuthHttp {
                status: None,
                message: format!("failed to build OAuth HTTP client: {error}"),
            })?;
        Ok(Self {
            client,
            max_response_bytes: MAX_OAUTH_HTTP_RESPONSE_BYTES,
        })
    }

    /// Override the maximum response body size in bytes.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }
}

#[async_trait]
impl OAuthHttpTransport for ReqwestOAuthTransport {
    async fn send(&self, request: OAuthHttpRequest) -> Result<OAuthHttpResponse, AuthError> {
        let parsed_url = Url::parse(&request.url).map_err(|_| AuthError::OAuthHttp {
            status: None,
            message: "invalid OAuth endpoint URL".to_owned(),
        })?;
        if parsed_url.scheme() != "https"
            && !(parsed_url.scheme() == "http" && parsed_url.host_str() == Some("127.0.0.1"))
        {
            return Err(AuthError::OAuthHttp {
                status: None,
                message:
                    "OAuth transport only allows https:// endpoints (or 127.0.0.1 for local tests)"
                        .to_owned(),
            });
        }

        let method = reqwest::Method::from_bytes(request.method.as_bytes()).map_err(|_| {
            AuthError::OAuthHttp {
                status: None,
                message: "invalid HTTP method".to_owned(),
            }
        })?;
        let mut builder = self.client.request(method, parsed_url);
        for (name, value) in &request.headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        if !request.body.is_empty() {
            builder = builder.body(request.body.as_slice().to_vec());
        }

        let mut response = builder.send().await.map_err(|error| AuthError::OAuthHttp {
            status: None,
            message: format!("OAuth HTTP transport failure: {error}"),
        })?;
        let status = response.status().as_u16();
        let mut headers = BTreeMap::new();
        for (name, value) in response.headers() {
            if let Ok(text) = value.to_str() {
                headers.insert(name.as_str().to_ascii_lowercase(), text.to_owned());
            }
        }

        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| AuthError::OAuthHttp {
                status: Some(status),
                message: format!("failed reading OAuth HTTP response: {error}"),
            })?
        {
            if body.len().saturating_add(chunk.len()) > self.max_response_bytes {
                return Err(AuthError::OAuthHttp {
                    status: Some(status),
                    message: format!(
                        "OAuth HTTP response exceeded {} bytes",
                        self.max_response_bytes
                    ),
                });
            }
            body.extend_from_slice(&chunk);
        }

        Ok(OAuthHttpResponse {
            status,
            headers,
            body: ZeroizingBytes::new(body),
        })
    }
}

/// Prepared PKCE authorization session returned by [`OAuthEngine::prepare_pkce_authorization`].
///
/// Redacts completely to `"<redacted>"` in [`fmt::Debug`] because it holds the secret PKCE
/// verifier and CSRF state.
pub struct PendingPkceSession {
    /// Target provider identifier.
    pub provider: ProviderId,
    /// Full authorization URL to open in the user's browser.
    pub authorize_url: String,
    /// Exact redirect URI encoded into `authorize_url`.
    pub redirect_uri: String,
    /// Secret PKCE pair (`S256`).
    pub pkce: PkcePair,
    /// Expected CSRF `state` token (present when `descriptor.requires_state` is `true`).
    pub state: Option<OAuthState>,
}

impl fmt::Debug for PendingPkceSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl Drop for PendingPkceSession {
    fn drop(&mut self) {
        self.pkce.zeroize();
        if let Some(state) = &mut self.state {
            state.zeroize();
        }
    }
}

impl ZeroizeOnDrop for PendingPkceSession {}

/// Unified OAuth 2.0 login and auto-refresh engine.
pub struct OAuthEngine {
    store: Arc<CredentialStore>,
    transport: Arc<dyn OAuthHttpTransport>,
    sleeper: Arc<dyn OAuthSleeper>,
    descriptors: Arc<RwLock<BTreeMap<ProviderId, OAuthProviderDescriptor>>>,
    refresher: OAuthRefreshCoordinator,
}

impl fmt::Debug for OAuthEngine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let provider_count = self.descriptors.read().map_or(0, |guard| guard.len());
        formatter
            .debug_struct("OAuthEngine")
            .field("descriptor_count", &provider_count)
            .finish_non_exhaustive()
    }
}

impl OAuthEngine {
    /// Create a new [`OAuthEngine`] pre-populated with all 6 built-in provider descriptors
    /// (`anthropic`, `openai-codex`, `github-copilot`, `google`, `openrouter`, `xai`).
    pub fn new(store: Arc<CredentialStore>, transport: Arc<dyn OAuthHttpTransport>) -> Self {
        Self::with_sleeper(store, transport, Arc::new(TokioSleeper))
    }

    /// Create a new [`OAuthEngine`] with a custom [`OAuthSleeper`] (for deterministic offline
    /// device-code tests).
    pub fn with_sleeper(
        store: Arc<CredentialStore>,
        transport: Arc<dyn OAuthHttpTransport>,
        sleeper: Arc<dyn OAuthSleeper>,
    ) -> Self {
        let mut map = BTreeMap::new();
        for descriptor in builtin_oauth_descriptors() {
            map.insert(descriptor.provider.clone(), descriptor);
        }
        let descriptors = Arc::new(RwLock::new(map));
        let refresher = OAuthRefreshCoordinator::new(
            Arc::clone(&store),
            Arc::clone(&transport),
            Arc::clone(&descriptors),
        );
        Self {
            store,
            transport,
            sleeper,
            descriptors,
            refresher,
        }
    }

    /// Register or override an [`OAuthProviderDescriptor`].
    pub fn register_descriptor(&self, descriptor: OAuthProviderDescriptor) {
        self.descriptors
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(descriptor.provider.clone(), descriptor);
    }

    /// Look up the registered [`OAuthProviderDescriptor`] for `provider`.
    pub fn descriptor(&self, provider: &ProviderId) -> Result<OAuthProviderDescriptor, AuthError> {
        self.descriptors
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(provider)
            .cloned()
            .ok_or_else(|| AuthError::OAuthDescriptorNotFound {
                provider: provider.clone(),
            })
    }

    /// Borrow the underlying per-account single-flight [`OAuthRefreshCoordinator`].
    #[must_use]
    pub const fn refresher(&self) -> &OAuthRefreshCoordinator {
        &self.refresher
    }

    /// Build a PKCE `S256` authorization URL and [`PendingPkceSession`] for `provider` targeting
    /// `redirect_uri`.
    pub fn prepare_pkce_authorization(
        &self,
        provider: &ProviderId,
        redirect_uri: &str,
    ) -> Result<PendingPkceSession, AuthError> {
        let descriptor = self.descriptor(provider)?;
        let Some(authorize_base) = descriptor.authorize_url.as_deref() else {
            return Err(AuthError::OAuthHttp {
                status: None,
                message: format!(
                    "provider `{provider}` does not support Authorization Code + PKCE"
                ),
            });
        };

        let pkce = PkcePair::generate()?;
        let state = if descriptor.requires_state {
            Some(OAuthState::generate()?)
        } else {
            None
        };

        let mut url = Url::parse(authorize_base).map_err(|_| AuthError::OAuthHttp {
            status: None,
            message: format!("invalid authorize_url on descriptor `{provider}`"),
        })?;
        {
            let mut query = url.query_pairs_mut();
            if descriptor.redirect_param_name == "redirect_uri" {
                query.append_pair("response_type", "code");
                query.append_pair("client_id", &descriptor.client_id);
            }
            query.append_pair(&descriptor.redirect_param_name, redirect_uri);
            if !descriptor.scopes.is_empty() {
                query.append_pair("scope", &descriptor.scopes.join(" "));
            }
            query.append_pair("code_challenge", pkce.challenge());
            query.append_pair("code_challenge_method", pkce.method());
            if let Some(csrf_state) = &state {
                query.append_pair("state", csrf_state.as_str());
            }
            for (key, value) in &descriptor.extra_authorize_params {
                query.append_pair(key, value);
            }
        }

        Ok(PendingPkceSession {
            provider: provider.clone(),
            authorize_url: url.into(),
            redirect_uri: redirect_uri.to_owned(),
            pkce,
            state,
        })
    }

    /// Run a complete Authorization Code + PKCE (`S256`) login flow using a `127.0.0.1` loopback
    /// listener, optional manual pasted URL/code channel, token exchange, and encrypted persistence
    /// into [`CredentialStore`].
    ///
    /// `on_authorize_url` is invoked synchronously once the loopback listener is bound so the caller
    /// (UI, CLI, or test driver) can open or simulate the browser redirect.
    pub async fn login_with_pkce_loopback<F>(
        &self,
        provider: &ProviderId,
        mut callback_config: LoopbackCallbackConfig,
        manual_paste_rx: Option<oneshot::Receiver<String>>,
        on_authorize_url: F,
    ) -> Result<StoredCredentialMeta, AuthError>
    where
        F: FnOnce(&str, &str),
    {
        let descriptor = self.descriptor(provider)?;
        if callback_config.callback_path == "/callback" && descriptor.callback_path != "/callback" {
            callback_config
                .callback_path
                .clone_from(&descriptor.callback_path);
        }
        let listener = LoopbackCallbackListener::bind(callback_config).await?;
        let redirect_uri = listener.redirect_uri();
        let session = self.prepare_pkce_authorization(provider, &redirect_uri)?;

        on_authorize_url(&session.authorize_url, &session.redirect_uri);

        let callback = listener
            .wait_for_callback(session.state.as_ref(), manual_paste_rx)
            .await?;

        self.exchange_and_persist_code(&descriptor, &session, &callback)
            .await
    }

    /// Exchange a captured [`CallbackAuthorizationCode`] against the provider token endpoint and
    /// persist the resulting encrypted OAuth credential into [`CredentialStore`].
    pub async fn exchange_and_persist_code(
        &self,
        descriptor: &OAuthProviderDescriptor,
        session: &PendingPkceSession,
        callback: &CallbackAuthorizationCode,
    ) -> Result<StoredCredentialMeta, AuthError> {
        let mut fields = vec![
            ("code".to_owned(), callback.code.expose_secret().to_owned()),
            (
                "code_verifier".to_owned(),
                session.pkce.verifier().expose_secret().to_owned(),
            ),
        ];

        if descriptor.provider.as_str() == "openrouter" {
            fields.push((
                "code_challenge_method".to_owned(),
                PkcePair::METHOD.to_owned(),
            ));
        } else {
            fields.push(("grant_type".to_owned(), "authorization_code".to_owned()));
            fields.push(("client_id".to_owned(), descriptor.client_id.clone()));
            fields.push(("redirect_uri".to_owned(), session.redirect_uri.clone()));
            if let Some(state_val) = callback
                .state
                .as_deref()
                .or_else(|| session.state.as_ref().map(OAuthState::as_str))
            {
                if descriptor.token_encoding == TokenRequestEncoding::Json {
                    fields.push(("state".to_owned(), state_val.to_owned()));
                }
            }
        }

        let request =
            build_post_request(&descriptor.token_url, descriptor.token_encoding, &fields)?;
        let response = self.transport.send(request).await?;
        if !(200..=299).contains(&response.status) {
            return Err(parse_oauth_http_error(
                &descriptor.provider,
                response.status,
                response.body.as_slice(),
            ));
        }

        let token_secret = parse_token_response_body(
            &descriptor.provider,
            &descriptor.scopes,
            response.body.as_slice(),
            self.store.clock().now_unix_ms(),
        )?;

        self.store.upsert_credential(
            &descriptor.provider,
            &CredentialSecret::oauth(token_secret),
            descriptor.org_scoped_identity,
        )
    }

    /// Run a complete RFC 8628 Device Authorization Grant login flow and persist the resulting
    /// encrypted OAuth credential into [`CredentialStore`].
    pub async fn login_with_device_code<F>(
        &self,
        provider: &ProviderId,
        options: DeviceCodeFlowOptions,
        on_prompt: F,
    ) -> Result<StoredCredentialMeta, AuthError>
    where
        F: FnOnce(&DeviceCodePrompt),
    {
        let descriptor = self.descriptor(provider)?;
        let grant = start_device_authorization(
            &descriptor,
            self.transport.as_ref(),
            self.store.clock().as_ref(),
            options,
        )
        .await?;
        on_prompt(&grant.prompt);
        let token_secret = poll_device_token(
            &descriptor,
            &grant,
            self.transport.as_ref(),
            self.store.clock(),
            self.sleeper.as_ref(),
            options,
        )
        .await?;

        self.store.upsert_credential(
            &descriptor.provider,
            &CredentialSecret::oauth(token_secret),
            descriptor.org_scoped_identity,
        )
    }

    /// Ensure the stored OAuth token for `credential_id` is fresh, coalescing concurrent callers
    /// through the per-account single-flight lock.
    pub async fn ensure_fresh_token(
        &self,
        credential_id: CredentialId,
    ) -> Result<RefreshOutcome, AuthError> {
        self.refresher.ensure_fresh_token(credential_id).await
    }

    /// Force-refresh `credential_id` (e.g. on HTTP 401 recovery), coalescing concurrent callers
    /// through the per-account single-flight lock.
    pub async fn force_refresh_token(
        &self,
        credential_id: CredentialId,
        rejected_access_token: Option<&SecretString>,
    ) -> Result<RefreshOutcome, AuthError> {
        self.refresher
            .force_refresh_token(credential_id, rejected_access_token)
            .await
    }
}

/// Longest text from an OAuth server that is kept in an error, in characters (`CS-37`).
const MAX_REMOTE_TEXT_CHARS: usize = 256;

/// Make text from an OAuth server safe to show. Control characters could drive the terminal.
fn sanitize_remote_text(raw: &str) -> String {
    raw.chars()
        .filter(|character| !character.is_control())
        .take(MAX_REMOTE_TEXT_CHARS)
        .collect()
}

fn parse_token_response_body(
    provider: &ProviderId,
    fallback_scopes: &[String],
    body: &[u8],
    now_unix_ms: u64,
) -> Result<OAuthTokenSecret, AuthError> {
    let payload: Value = serde_json::from_slice(body).map_err(|_| AuthError::OAuthHttp {
        status: None,
        message: format!("OAuth token endpoint returned malformed JSON for `{provider}`"),
    })?;

    // OpenRouter returns `{ "key": "sk-or-..." }`; standard OAuth returns `{ "access_token": ... }`.
    let access_raw = payload
        .get("access_token")
        .or_else(|| payload.get("key"))
        .and_then(Value::as_str)
        .filter(|val| !val.is_empty())
        .ok_or_else(|| AuthError::OAuthHttp {
            status: None,
            message: format!("OAuth token response missing access_token for `{provider}`"),
        })?;

    let mut access_owned = access_raw.to_owned();
    let access_token = SecretString::new(std::mem::take(&mut access_owned))?;

    let refresh_token = payload
        .get("refresh_token")
        .and_then(Value::as_str)
        .filter(|val| !val.is_empty())
        .map(|val| SecretString::new(val.to_owned()))
        .transpose()?;

    let expires_at_unix_ms = payload
        .get("expires_in")
        .and_then(Value::as_u64)
        .map(|secs| now_unix_ms.saturating_add(secs.saturating_mul(1_000)));

    let scopes = payload
        .get("scope")
        .and_then(Value::as_str)
        .map(|raw| {
            raw.split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|parsed| !parsed.is_empty())
        .unwrap_or_else(|| fallback_scopes.to_vec());

    let account_id = payload
        .get("account_id")
        .or_else(|| payload.get("account").and_then(|obj| obj.get("uuid")))
        .or_else(|| payload.get("sub"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .map(str::to_owned);

    let email = payload
        .get("email")
        .or_else(|| {
            payload
                .get("account")
                .and_then(|obj| obj.get("email_address"))
        })
        .and_then(Value::as_str)
        .map(|val| val.trim().to_ascii_lowercase())
        .filter(|val| !val.is_empty());

    let org_id = payload
        .get("org_id")
        .or_else(|| payload.get("organization").and_then(|obj| obj.get("uuid")))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .map(str::to_owned);

    let org_name = payload
        .get("org_name")
        .or_else(|| payload.get("organization").and_then(|obj| obj.get("name")))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .map(str::to_owned);

    let mut token = OAuthTokenSecret::new(access_token);
    token.refresh_token = refresh_token;
    token.expires_at_unix_ms = expires_at_unix_ms;
    token.scopes = scopes;
    token.account_id = account_id;
    token.email = email;
    token.org_id = org_id;
    token.org_name = org_name;
    token.validate()?;
    Ok(token)
}

fn parse_oauth_http_error(provider: &ProviderId, status: u16, body: &[u8]) -> AuthError {
    let parsed: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    if let Some(error_code) = parsed.get("error").and_then(Value::as_str) {
        let description = parsed
            .get("error_description")
            .and_then(Value::as_str)
            .map(sanitize_remote_text);
        if matches!(
            error_code,
            "invalid_grant" | "invalid_client" | "unauthorized_client"
        ) {
            return AuthError::OAuthGrantRevoked {
                provider: provider.clone(),
                reason: description.unwrap_or_else(|| error_code.to_owned()),
            };
        }
        return AuthError::OAuthProviderDenied {
            error: sanitize_remote_text(error_code),
            description,
        };
    }
    AuthError::OAuthHttp {
        status: Some(status),
        message: format!("OAuth token request failed for `{provider}`"),
    }
}
