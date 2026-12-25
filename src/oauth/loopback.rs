//! `127.0.0.1` ephemeral loopback OAuth callback listener with strict constant-time `state`
//! verification, bounded HTTP parsing, timeout, and manual pasted URL/code fallback (`[P0-03]`).

use std::{
    fmt,
    future::Future,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    pin::Pin,
    task::Poll,
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};
use url::{Host, Url};
use zeroize::{Zeroize as _, ZeroizeOnDrop};

use crate::{
    error::AuthError,
    oauth::{pkce::OAuthState, sanitize_remote_text},
    secret::SecretString,
};

/// Default loopback callback timeout (5 minutes).
pub const DEFAULT_CALLBACK_TIMEOUT: Duration = Duration::from_secs(300);

/// Absolute upper bound on callback wait timeout (`CS-37`: 10 minutes).
pub const HARD_MAX_CALLBACK_TIMEOUT: Duration = Duration::from_secs(600);

/// Maximum incoming HTTP request bytes read from a single loopback callback connection (`CS-37`).
pub const MAX_CALLBACK_HTTP_BYTES: usize = 16 * 1024;

/// Per-connection read timeout when receiving the HTTP request head on loopback (`CS-37`).
const CONNECTION_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum number of non-callback probe connections (e.g. `/favicon.ico`, idle preconnects)
/// tolerated before failing (`CS-37`).
const MAX_IGNORED_CONNECTIONS: u32 = 32;

/// Maximum number of concurrent in-flight loopback connections handled simultaneously so idle
/// browser speculative preconnect sockets never head-of-line block the real OAuth redirect
/// (`CS-37`).
const MAX_CONCURRENT_CONNECTIONS: usize = 8;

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
        let local_port = self.port();
        let allow_bare = self.allow_bare_manual_code;
        let wait_future = accept_loop(
            &self.listener,
            &self.callback_path,
            local_port,
            expected_state,
            manual_paste_rx,
            allow_bare,
        );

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

enum ReadRequestError {
    Timeout,
    Oversized,
    Io,
}

async fn recv_manual_paste(
    manual_rx: &mut Option<oneshot::Receiver<String>>,
) -> Option<Result<String, oneshot::error::RecvError>> {
    match manual_rx {
        Some(receiver) => Some(receiver.await),
        None => std::future::pending().await,
    }
}

async fn poll_next_outcome(
    tasks: &mut Vec<Pin<Box<dyn Future<Output = ConnectionOutcome> + Send + '_>>>,
) -> ConnectionOutcome {
    std::future::poll_fn(|context| {
        let mut ready: Option<(usize, ConnectionOutcome)> = None;
        for (idx, fut) in tasks.iter_mut().enumerate() {
            if let Poll::Ready(outcome) = fut.as_mut().poll(context) {
                ready = Some((idx, outcome));
                break;
            }
        }
        if let Some((idx, outcome)) = ready {
            drop(tasks.swap_remove(idx));
            Poll::Ready(outcome)
        } else {
            Poll::Pending
        }
    })
    .await
}

async fn accept_loop(
    listener: &TcpListener,
    callback_path: &str,
    local_port: u16,
    expected_state: Option<&OAuthState>,
    mut manual_paste_rx: Option<oneshot::Receiver<String>>,
    allow_bare_manual_code: bool,
) -> Result<CallbackAuthorizationCode, AuthError> {
    let mut in_flight: Vec<Pin<Box<dyn Future<Output = ConnectionOutcome> + Send + '_>>> =
        Vec::new();
    let mut ignored_count: u32 = 0;

    loop {
        let can_accept = in_flight.len() < MAX_CONCURRENT_CONNECTIONS;
        let has_in_flight = !in_flight.is_empty();
        let has_manual = manual_paste_rx.is_some();

        tokio::select! {
            manual_res = recv_manual_paste(&mut manual_paste_rx), if has_manual => {
                match manual_res {
                    Some(Ok(raw_input)) => {
                        return parse_manual_callback_input(
                            &raw_input,
                            expected_state,
                            allow_bare_manual_code,
                        );
                    }
                    Some(Err(_)) | None => {
                        // Manual channel closed without input; continue waiting on loopback.
                        manual_paste_rx = None;
                    }
                }
            }
            outcome = poll_next_outcome(&mut in_flight), if has_in_flight => {
                match outcome {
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
            accept_res = listener.accept(), if can_accept => {
                let (stream, _peer) = accept_res.map_err(|source| AuthError::Io {
                    context: "accept loopback OAuth callback connection",
                    source,
                })?;
                in_flight.push(Box::pin(handle_loopback_connection(
                    stream,
                    callback_path,
                    local_port,
                    expected_state,
                    CONNECTION_READ_TIMEOUT,
                )));
            }
        }
    }
}

async fn handle_loopback_connection(
    mut stream: TcpStream,
    expected_path: &str,
    local_port: u16,
    expected_state: Option<&OAuthState>,
    read_timeout: Duration,
) -> ConnectionOutcome {
    let raw_request = match read_bounded_http_request(&mut stream, read_timeout).await {
        Ok(bytes) if bytes.is_empty() => return ConnectionOutcome::Ignored,
        Ok(bytes) => bytes,
        Err(ReadRequestError::Oversized) => {
            write_http_response(
                &mut stream,
                400,
                "Bad Request",
                "Invalid OAuth callback request.",
            )
            .await;
            return ConnectionOutcome::Ignored;
        }
        Err(ReadRequestError::Timeout | ReadRequestError::Io) => {
            // Browser speculative preconnects and stray local probes may sit idle or reset;
            // ignore them rather than aborting the active login flow (bounded by
            // MAX_IGNORED_CONNECTIONS).
            return ConnectionOutcome::Ignored;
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
        return ConnectionOutcome::Ignored;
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

    let Some(parsed) = parse_loopback_request_target(target, local_port) else {
        write_http_response(
            &mut stream,
            400,
            "Bad Request",
            "Malformed OAuth callback URL.",
        )
        .await;
        return ConnectionOutcome::Ignored;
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

/// Parse an HTTP/1.1 request target in either RFC 9112 §3.2.1 origin-form (`/callback?...`) or
/// RFC 9112 §3.2.2 absolute-form (`http://127.0.0.1:<port>/callback?...` /
/// `http://localhost:<port>/callback?...`), strictly verifying loopback host and local port.
fn parse_loopback_request_target(target: &str, local_port: u16) -> Option<Url> {
    if target.starts_with('/') {
        let synthetic = format!("http://127.0.0.1:{local_port}{target}");
        let parsed = Url::parse(&synthetic).ok()?;
        if parsed.host_str() == Some("127.0.0.1")
            && parsed.port_or_known_default() == Some(local_port)
        {
            return Some(parsed);
        }
        return None;
    }

    let is_http_absolute = target
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"));
    if !is_http_absolute {
        return None;
    }
    let parsed = Url::parse(target).ok()?;
    if parsed.scheme() != "http"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port_or_known_default() != Some(local_port)
    {
        return None;
    }
    let is_loopback_host = match parsed.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(addr)) => addr.is_loopback(),
        Some(Host::Ipv6(addr)) => addr.is_loopback(),
        None => false,
    };
    is_loopback_host.then_some(parsed)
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
            error: sanitize_remote_text(&error),
            description: error_desc_param.as_deref().map(sanitize_remote_text),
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

async fn read_bounded_http_request(
    stream: &mut TcpStream,
    read_timeout: Duration,
) -> Result<Vec<u8>, ReadRequestError> {
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 1024];
    let read_result = tokio::time::timeout(read_timeout, async {
        loop {
            let bytes_read = stream
                .read(&mut chunk)
                .await
                .map_err(|_| ReadRequestError::Io)?;
            if bytes_read == 0 {
                break;
            }
            if buffer.len().saturating_add(bytes_read) > MAX_CALLBACK_HTTP_BYTES {
                return Err(ReadRequestError::Oversized);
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
        Err(_) => Err(ReadRequestError::Timeout),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ignores_idle_socket_that_hits_connection_read_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = OAuthState::new("state-timeout-test").unwrap();

        let _idle_client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (server_stream, _) = listener.accept().await.unwrap();
        let outcome = handle_loopback_connection(
            server_stream,
            "/callback",
            port,
            Some(&state),
            Duration::from_millis(25),
        )
        .await;
        assert!(matches!(outcome, ConnectionOutcome::Ignored));
    }

    #[test]
    fn parses_origin_and_rfc9112_loopback_absolute_form_targets_strictly() {
        let parsed_origin =
            parse_loopback_request_target("/callback?code=abc&state=xyz", 41_234).unwrap();
        assert_eq!(parsed_origin.path(), "/callback");

        // Port 80 is normalized to `port() == None` by `url::Url`; both origin-form and
        // absolute-form (explicit `:80` and implicit default port) must succeed when listening on
        // port 80.
        let parsed_origin_80 =
            parse_loopback_request_target("/callback?code=abc&state=xyz", 80).unwrap();
        assert_eq!(parsed_origin_80.path(), "/callback");
        let parsed_abs_explicit_80 =
            parse_loopback_request_target("http://127.0.0.1:80/callback?code=abc&state=xyz", 80)
                .unwrap();
        assert_eq!(parsed_abs_explicit_80.path(), "/callback");
        let parsed_abs_default_80 =
            parse_loopback_request_target("http://127.0.0.1/callback?code=abc&state=xyz", 80)
                .unwrap();
        assert_eq!(parsed_abs_default_80.path(), "/callback");
        let parsed_localhost_default_80 =
            parse_loopback_request_target("http://localhost/callback?code=abc&state=xyz", 80)
                .unwrap();
        assert_eq!(parsed_localhost_default_80.path(), "/callback");

        let parsed_ip = parse_loopback_request_target(
            "http://127.0.0.1:41234/callback?code=abc&state=xyz",
            41_234,
        )
        .unwrap();
        assert_eq!(parsed_ip.path(), "/callback");

        let parsed_localhost = parse_loopback_request_target(
            "http://localhost:41234/callback?code=abc&state=xyz",
            41_234,
        )
        .unwrap();
        assert_eq!(parsed_localhost.path(), "/callback");

        assert!(
            parse_loopback_request_target("http://127.0.0.1:9999/callback?code=abc", 41_234)
                .is_none()
        );
        assert!(
            parse_loopback_request_target("http://evil.example:41234/callback?code=abc", 41_234)
                .is_none()
        );
        assert!(
            parse_loopback_request_target("https://127.0.0.1:41234/callback?code=abc", 41_234)
                .is_none()
        );
        assert!(
            parse_loopback_request_target("http://user@127.0.0.1:41234/callback?code=abc", 41_234)
                .is_none()
        );
    }
}
