//! `127.0.0.1` ephemeral loopback OAuth callback listener with strict constant-time `state`
//! verification, bounded HTTP parsing, timeout, and manual pasted URL/code fallback (`[P0-03]`).

use std::{
    fmt,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};
use url::Url;
use zeroize::{Zeroize as _, ZeroizeOnDrop};

use crate::{error::AuthError, oauth::pkce::OAuthState, secret::SecretString};

/// Default loopback callback timeout (5 minutes).
pub const DEFAULT_CALLBACK_TIMEOUT: Duration = Duration::from_secs(300);

/// Absolute upper bound on callback wait timeout (`CS-37`: 10 minutes).
pub const HARD_MAX_CALLBACK_TIMEOUT: Duration = Duration::from_secs(600);

/// Maximum incoming HTTP request bytes read from a single loopback callback connection (`CS-37`).
pub const MAX_CALLBACK_HTTP_BYTES: usize = 16 * 1024;

/// Per-connection read timeout when receiving the HTTP request head on loopback (`CS-37`).
const CONNECTION_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum number of non-callback probe connections (e.g. `/favicon.ico`) tolerated before failing.
const MAX_IGNORED_CONNECTIONS: u32 = 32;

/// Configuration for [`LoopbackCallbackListener`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackCallbackConfig {
    /// Preferred loopback port (`0` requests an OS-assigned ephemeral port on `127.0.0.1`).
    pub preferred_port: u16,
    /// When `true` and `preferred_port != 0` is already occupied, bind an ephemeral port instead.
    pub allow_ephemeral_fallback: bool,
    /// Expected callback URL path (normalized to start with `'/'`).
    pub callback_path: String,
    /// Overall timeout waiting for browser callback or manual paste (clamped to
    /// [`HARD_MAX_CALLBACK_TIMEOUT`]).
    pub timeout: Duration,
    /// Allow pasting a bare authorization code without a `state` query parameter in manual mode.
    pub allow_bare_manual_code: bool,
}

impl Default for LoopbackCallbackConfig {
    fn default() -> Self {
        Self {
            preferred_port: 0,
            allow_ephemeral_fallback: true,
            callback_path: "/callback".to_owned(),
            timeout: DEFAULT_CALLBACK_TIMEOUT,
            allow_bare_manual_code: false,
        }
    }
}

/// Captured OAuth authorization code returned by either loopback HTTP callback or manual paste.
///
/// Redacts completely to `"<redacted>"` in [`fmt::Debug`] and zeroizes the code on [`Drop`].
#[derive(Clone, PartialEq, Eq)]
pub struct CallbackAuthorizationCode {
    /// Single-use authorization code to exchange at the token endpoint.
    pub code: SecretString,
    /// Verified `state` parameter echoed by the callback, when present.
    pub state: Option<String>,
    /// `true` if captured via manual pasted callback URL or code fallback.
    pub via_manual_paste: bool,
}

impl fmt::Debug for CallbackAuthorizationCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl Drop for CallbackAuthorizationCode {
    fn drop(&mut self) {
        self.code.zeroize();
        if let Some(state) = &mut self.state {
            state.zeroize();
        }
    }
}

impl ZeroizeOnDrop for CallbackAuthorizationCode {}

/// Ephemeral HTTP listener bound strictly to `127.0.0.1` awaiting an OAuth redirect callback.
#[derive(Debug)]
pub struct LoopbackCallbackListener {
    listener: TcpListener,
    local_addr: SocketAddr,
    callback_path: String,
    timeout: Duration,
    allow_bare_manual_code: bool,
}

impl LoopbackCallbackListener {
    /// Bind an ephemeral TCP listener strictly on `127.0.0.1`.
    pub async fn bind(config: LoopbackCallbackConfig) -> Result<Self, AuthError> {
        let normalized_path = normalize_callback_path(&config.callback_path)?;
        let requested_addr = SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            config.preferred_port,
        ));
        let listener = match TcpListener::bind(requested_addr).await {
            Ok(bound) => bound,
            Err(first_error) if config.preferred_port != 0 && config.allow_ephemeral_fallback => {
                let ephemeral = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
                TcpListener::bind(ephemeral)
                    .await
                    .map_err(|_| AuthError::Io {
                        context: "bind 127.0.0.1 OAuth loopback callback listener",
                        source: first_error,
                    })?
            }
            Err(source) => {
                return Err(AuthError::Io {
                    context: "bind 127.0.0.1 OAuth loopback callback listener",
                    source,
                });
            }
        };
        let local_addr = listener.local_addr().map_err(|source| AuthError::Io {
            context: "inspect loopback listener local address",
            source,
        })?;
        let timeout = config.timeout.min(HARD_MAX_CALLBACK_TIMEOUT);
        Ok(Self {
            listener,
            local_addr,
            callback_path: normalized_path,
            timeout,
            allow_bare_manual_code: config.allow_bare_manual_code,
        })
    }

    /// Return the bound `127.0.0.1:<port>` socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Return the bound loopback TCP port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.local_addr.port()
    }

    /// Return the full loopback `redirect_uri` advertised to the authorization server.
    #[must_use]
    pub fn redirect_uri(&self) -> String {
        format!("http://127.0.0.1:{}{}", self.port(), self.callback_path)
    }

    /// Wait for either a valid HTTP callback on `127.0.0.1` or a manual pasted URL/code via
    /// `manual_paste_rx`, bounded by the configured timeout.
    pub async fn wait_for_callback(
        self,
        expected_state: Option<&OAuthState>,
        manual_paste_rx: Option<oneshot::Receiver<String>>,
    ) -> Result<CallbackAuthorizationCode, AuthError> {
        let timeout_ms = u64::try_from(self.timeout.as_millis()).unwrap_or(u64::MAX);
        let allow_bare = self.allow_bare_manual_code;
        let wait_future = async move {
            match manual_paste_rx {
                Some(manual_rx) => {
                    tokio::pin!(manual_rx);
                    let mut ignored_count: u32 = 0;
                    loop {
                        tokio::select! {
                            accept_res = self.listener.accept() => {
                                let (stream, _peer) = accept_res.map_err(|source| AuthError::Io {
                                    context: "accept loopback OAuth callback connection",
                                    source,
                                })?;
                                match handle_loopback_connection(stream, &self.callback_path, expected_state).await {
                                    ConnectionOutcome::Captured(code) => return Ok(code),
                                    ConnectionOutcome::Rejected(error) => return Err(error),
                                    ConnectionOutcome::Ignored => {
                                        ignored_count = ignored_count.saturating_add(1);
                                        if ignored_count >= MAX_IGNORED_CONNECTIONS {
                                            return Err(AuthError::OAuthCallbackInvalid(
                                                "too many non-callback requests on loopback listener".to_owned(),
                                            ));
                                        }
                                    }
                                }
                            }
                            manual_res = &mut manual_rx => {
                                match manual_res {
                                    Ok(raw_input) => {
                                        return parse_manual_callback_input(
                                            &raw_input,
                                            expected_state,
                                            allow_bare,
                                        );
                                    }
                                    Err(_) => {
                                        // Manual channel closed without input; continue waiting on loopback.
                                        return accept_loop_only(
                                            &self.listener,
                                            &self.callback_path,
                                            expected_state,
                                            ignored_count,
                                        ).await;
                                    }
                                }
                            }
                        }
                    }
                }
                None => {
                    accept_loop_only(&self.listener, &self.callback_path, expected_state, 0).await
                }
            }
        };

        tokio::time::timeout(self.timeout, wait_future)
            .await
            .map_err(|_| AuthError::OAuthCallbackTimeout { timeout_ms })?
    }
}

/// Parse a manually pasted OAuth callback URL, `code#state` token, query string, or bare code.
///
/// Strictly verifies `state` in constant time whenever `expected_state` is `Some`:
/// - Full URLs (`http://...` or `https://...`), query strings (`code=...&state=...`), and
///   `code#state` strings MUST match `expected_state` or fail closed with
///   [`AuthError::OAuthStateMismatch`].
/// - Bare codes without a state parameter are accepted ONLY when `allow_bare_code` is `true` or
///   `expected_state` is `None`.
pub fn parse_manual_callback_input(
    raw_input: &str,
    expected_state: Option<&OAuthState>,
    allow_bare_code: bool,
) -> Result<CallbackAuthorizationCode, AuthError> {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
        return Err(AuthError::OAuthCallbackInvalid(
            "manual callback input must not be empty".to_owned(),
        ));
    }
    if trimmed.len() > MAX_CALLBACK_HTTP_BYTES {
        return Err(AuthError::OAuthCallbackInvalid(
            "manual callback input exceeds maximum length".to_owned(),
        ));
    }

    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let parsed = Url::parse(trimmed).map_err(|_| {
            AuthError::OAuthCallbackInvalid("pasted callback URL is malformed".to_owned())
        })?;
        return extract_callback_from_url(&parsed, expected_state, true);
    }

    if trimmed.starts_with('?') || trimmed.contains("code=") || trimmed.contains("error=") {
        let query = trimmed.strip_prefix('?').unwrap_or(trimmed);
        let synthetic = format!("http://127.0.0.1/callback?{query}");
        let parsed = Url::parse(&synthetic).map_err(|_| {
            AuthError::OAuthCallbackInvalid("pasted callback query string is malformed".to_owned())
        })?;
        return extract_callback_from_url(&parsed, expected_state, true);
    }

    if let Some((code_part, state_part)) = trimmed.split_once('#') {
        if let Some(expected) = expected_state {
            if !expected.matches(state_part) {
                return Err(AuthError::OAuthStateMismatch);
            }
        }
        let code = SecretString::new(code_part.trim().to_owned()).map_err(|_| {
            AuthError::OAuthCallbackInvalid(
                "pasted code#state omitted authorization code".to_owned(),
            )
        })?;
        let state_opt = (!state_part.is_empty()).then(|| state_part.to_owned());
        return Ok(CallbackAuthorizationCode {
            code,
            state: state_opt,
            via_manual_paste: true,
        });
    }

    // Bare authorization code without URL/query/state.
    if trimmed
        .bytes()
        .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
    {
        return Err(AuthError::OAuthCallbackInvalid(
            "pasted authorization code must not contain whitespace or control characters"
                .to_owned(),
        ));
    }
    if expected_state.is_some() && !allow_bare_code {
        return Err(AuthError::OAuthStateMismatch);
    }
    let code = SecretString::new(trimmed.to_owned())?;
    Ok(CallbackAuthorizationCode {
        code,
        state: None,
        via_manual_paste: true,
    })
}

enum ConnectionOutcome {
    Captured(CallbackAuthorizationCode),
    Rejected(AuthError),
    Ignored,
}

async fn accept_loop_only(
    listener: &TcpListener,
    callback_path: &str,
    expected_state: Option<&OAuthState>,
    mut ignored_count: u32,
) -> Result<CallbackAuthorizationCode, AuthError> {
    loop {
        let (stream, _peer) = listener.accept().await.map_err(|source| AuthError::Io {
            context: "accept loopback OAuth callback connection",
            source,
        })?;
        match handle_loopback_connection(stream, callback_path, expected_state).await {
            ConnectionOutcome::Captured(code) => return Ok(code),
            ConnectionOutcome::Rejected(error) => return Err(error),
            ConnectionOutcome::Ignored => {
                ignored_count = ignored_count.saturating_add(1);
                if ignored_count >= MAX_IGNORED_CONNECTIONS {
                    return Err(AuthError::OAuthCallbackInvalid(
                        "too many non-callback requests on loopback listener".to_owned(),
                    ));
                }
            }
        }
    }
}

async fn handle_loopback_connection(
    mut stream: TcpStream,
    expected_path: &str,
    expected_state: Option<&OAuthState>,
) -> ConnectionOutcome {
    let raw_request = match read_bounded_http_request(&mut stream).await {
        Ok(bytes) => bytes,
        Err(error) => {
            write_http_response(
                &mut stream,
                400,
                "Bad Request",
                "Invalid OAuth callback request.",
            )
            .await;
            return ConnectionOutcome::Rejected(error);
        }
    };

    let Ok(text) = std::str::from_utf8(&raw_request) else {
        write_http_response(
            &mut stream,
            400,
            "Bad Request",
            "Malformed non-UTF-8 OAuth callback request.",
        )
        .await;
        return ConnectionOutcome::Rejected(AuthError::OAuthCallbackInvalid(
            "loopback callback request was not valid UTF-8".to_owned(),
        ));
    };

    let Some(request_line) = text.lines().next() else {
        return ConnectionOutcome::Ignored;
    };
    let mut parts = request_line.split_whitespace();
    let Some(method) = parts.next() else {
        return ConnectionOutcome::Ignored;
    };
    let Some(target) = parts.next() else {
        return ConnectionOutcome::Ignored;
    };
    if !method.eq_ignore_ascii_case("GET") {
        write_http_response(
            &mut stream,
            405,
            "Method Not Allowed",
            "Only GET callbacks are supported.",
        )
        .await;
        return ConnectionOutcome::Ignored;
    }

    let synthetic_url = format!("http://127.0.0.1{target}");
    let Ok(parsed) = Url::parse(&synthetic_url) else {
        write_http_response(
            &mut stream,
            400,
            "Bad Request",
            "Malformed OAuth callback URL.",
        )
        .await;
        return ConnectionOutcome::Rejected(AuthError::OAuthCallbackInvalid(
            "malformed loopback callback request target".to_owned(),
        ));
    };

    if parsed.path() != expected_path {
        write_http_response(&mut stream, 404, "Not Found", "Not found.").await;
        return ConnectionOutcome::Ignored;
    }

    match extract_callback_from_url(&parsed, expected_state, false) {
        Ok(captured) => {
            write_http_response(
                &mut stream,
                200,
                "OK",
                "Authentication complete. You may close this window and return to OMS.",
            )
            .await;
            ConnectionOutcome::Captured(captured)
        }
        Err(error) => {
            let (status, reason, message) = match &error {
                AuthError::OAuthStateMismatch => (
                    400,
                    "Bad Request",
                    "Authentication rejected: OAuth state verification failed.",
                ),
                AuthError::OAuthProviderDenied { .. } => (
                    400,
                    "Bad Request",
                    "Authentication was denied by the OAuth provider.",
                ),
                _ => (400, "Bad Request", "Authentication callback was invalid."),
            };
            write_http_response(&mut stream, status, reason, message).await;
            ConnectionOutcome::Rejected(error)
        }
    }
}

fn extract_callback_from_url(
    url: &Url,
    expected_state: Option<&OAuthState>,
    via_manual_paste: bool,
) -> Result<CallbackAuthorizationCode, AuthError> {
    let mut code_param: Option<String> = None;
    let mut state_param: Option<String> = None;
    let mut error_param: Option<String> = None;
    let mut error_desc_param: Option<String> = None;

    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "code" if code_param.is_none() => code_param = Some(value.into_owned()),
            "state" if state_param.is_none() => state_param = Some(value.into_owned()),
            "error" if error_param.is_none() => error_param = Some(value.into_owned()),
            "error_description" if error_desc_param.is_none() => {
                error_desc_param = Some(value.into_owned());
            }
            _ => {}
        }
    }

    if let Some(expected) = expected_state {
        let received = state_param.as_deref().unwrap_or("");
        if !expected.matches(received) {
            return Err(AuthError::OAuthStateMismatch);
        }
    }

    if let Some(error) = error_param {
        return Err(AuthError::OAuthProviderDenied {
            error,
            description: error_desc_param,
        });
    }

    let Some(raw_code) = code_param else {
        return Err(AuthError::OAuthCallbackInvalid(
            "OAuth callback omitted the `code` query parameter".to_owned(),
        ));
    };

    let code = SecretString::new(raw_code).map_err(|_| {
        AuthError::OAuthCallbackInvalid("OAuth callback contained an empty `code`".to_owned())
    })?;

    Ok(CallbackAuthorizationCode {
        code,
        state: state_param,
        via_manual_paste,
    })
}

async fn read_bounded_http_request(stream: &mut TcpStream) -> Result<Vec<u8>, AuthError> {
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 1024];
    let read_result = tokio::time::timeout(CONNECTION_READ_TIMEOUT, async {
        loop {
            let bytes_read = stream
                .read(&mut chunk)
                .await
                .map_err(|source| AuthError::Io {
                    context: "read loopback OAuth callback request",
                    source,
                })?;
            if bytes_read == 0 {
                break;
            }
            if buffer.len().saturating_add(bytes_read) > MAX_CALLBACK_HTTP_BYTES {
                return Err(AuthError::OAuthCallbackInvalid(
                    "loopback callback request exceeded maximum byte limit".to_owned(),
                ));
            }
            if let Some(slice) = chunk.get(..bytes_read) {
                buffer.extend_from_slice(slice);
            }
            if buffer.windows(4).any(|win| win == b"\r\n\r\n")
                || buffer.windows(2).any(|win| win == b"\n\n")
            {
                break;
            }
        }
        Ok(buffer)
    })
    .await;

    match read_result {
        Ok(inner) => inner,
        Err(_) => Err(AuthError::OAuthCallbackInvalid(
            "loopback callback connection read timed out".to_owned(),
        )),
    }
}

async fn write_http_response(stream: &mut TcpStream, status: u16, reason: &str, body_text: &str) {
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>OMS Auth</title></head><body><p>{body_text}</p></body></html>"
    );
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{html}",
        html.len()
    );
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort browser feedback response before closing loopback socket"
    )]
    let _ = stream.write_all(response.as_bytes()).await;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort flush before closing loopback socket"
    )]
    let _ = stream.shutdown().await;
}

fn normalize_callback_path(raw: &str) -> Result<String, AuthError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
    {
        return Err(AuthError::InvalidIdentifier {
            field: "callback_path",
            reason: "must be a non-empty URL path without whitespace or control characters"
                .to_owned(),
        });
    }
    if trimmed.starts_with('/') {
        Ok(trimmed.to_owned())
    } else {
        Ok(format!("/{trimmed}"))
    }
}
