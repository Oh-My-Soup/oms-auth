//! Integration tests for OAuth 2.0 Authorization Code + PKCE loopback callbacks, CSRF state
//! verification, manual pasted callback fallback, RFC 8628 device-code polling, and single-flight
//! refresh locking (`[P0-03]`).

use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_auth::{
    AuthError, BrokerRegistrationSpec, CredentialSecret, CredentialStore, DeviceCodeFlowOptions,
    LoopbackCallbackConfig, OAuthEngine, OAuthHttpRequest, OAuthHttpResponse, OAuthHttpTransport,
    OAuthSleeper, OAuthState, OAuthTokenSecret, PkceVerifier, ProviderId, SecretString,
    VaultKeyLocator, ZeroizingBytes, builtin_oauth_descriptor, builtin_oauth_descriptors,
    parse_manual_callback_input, start_device_authorization,
};
use oms_contracts::{HttpBrokerRequest, RedirectPolicy};
use oms_platform_user::vault::{MasterKeyBytes, MasterKeyStore, VaultError};
use oms_sdk::{FixedClock, HttpCredentialBroker as _};
use oms_security_runtime::{LiveEpochFence, ScopedHttpCredentialBroker};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};
use url::Url;

#[derive(Default)]
struct InMemoryMasterKeyStore {
    key: Mutex<Option<MasterKeyBytes>>,
}

impl MasterKeyStore for InMemoryMasterKeyStore {
    fn load_key(
        &self,
        _service: &str,
        _account: &str,
    ) -> Result<Option<MasterKeyBytes>, VaultError> {
        Ok(self.key.lock().unwrap().clone())
    }

    fn store_key(
        &self,
        _service: &str,
        _account: &str,
        key: &MasterKeyBytes,
    ) -> Result<(), VaultError> {
        *self.key.lock().unwrap() = Some(key.clone());
        Ok(())
    }

    fn delete_key(&self, _service: &str, _account: &str) -> Result<bool, VaultError> {
        Ok(self.key.lock().unwrap().take().is_some())
    }
}

struct TransportGate {
    entered_tx: oneshot::Sender<()>,
    release_rx: oneshot::Receiver<()>,
}

struct MockOAuthTransport {
    responses: Mutex<VecDeque<OAuthHttpResponse>>,
    captured: Mutex<Vec<OAuthHttpRequest>>,
    gate: Mutex<Option<TransportGate>>,
    calls: AtomicUsize,
}

impl MockOAuthTransport {
    fn new(responses: Vec<OAuthHttpResponse>) -> Self {
        Self {
            responses: Mutex::new(VecDeque::from(responses)),
            captured: Mutex::new(Vec::new()),
            gate: Mutex::new(None),
            calls: AtomicUsize::new(0),
        }
    }

    fn with_gate(
        mut self,
        entered_tx: oneshot::Sender<()>,
        release_rx: oneshot::Receiver<()>,
    ) -> Self {
        self.gate = Mutex::new(Some(TransportGate {
            entered_tx,
            release_rx,
        }));
        self
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn captured_requests(&self) -> Vec<OAuthHttpRequest> {
        self.captured.lock().unwrap().clone()
    }
}

#[async_trait]
impl OAuthHttpTransport for MockOAuthTransport {
    async fn send(&self, request: OAuthHttpRequest) -> Result<OAuthHttpResponse, AuthError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.captured.lock().unwrap().push(request);
        let gate = self.gate.lock().unwrap().take();
        if let Some(gate) = gate {
            gate.entered_tx.send(()).unwrap();
            gate.release_rx.await.unwrap();
        }
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| AuthError::OAuthHttp {
                status: Some(500),
                message: "mock transport queue exhausted".to_owned(),
            })
    }
}

struct RecordingClockSleeper {
    clock: Arc<FixedClock>,
    recorded_sleeps: Mutex<Vec<Duration>>,
}

impl RecordingClockSleeper {
    fn new(clock: Arc<FixedClock>) -> Self {
        Self {
            clock,
            recorded_sleeps: Mutex::new(Vec::new()),
        }
    }

    fn sleeps(&self) -> Vec<Duration> {
        self.recorded_sleeps.lock().unwrap().clone()
    }
}

#[async_trait]
impl OAuthSleeper for RecordingClockSleeper {
    async fn sleep(&self, duration: Duration) {
        self.recorded_sleeps.lock().unwrap().push(duration);
        let millis = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        self.clock.advance_ms(millis);
    }
}

fn json_response(status: u16, body: &str) -> OAuthHttpResponse {
    OAuthHttpResponse {
        status,
        headers: BTreeMap::from([("content-type".to_owned(), "application/json".to_owned())]),
        body: ZeroizingBytes::new(body.as_bytes().to_vec()),
    }
}

fn memory_store(clock: Arc<FixedClock>) -> Arc<CredentialStore> {
    let key_store = Arc::new(InMemoryMasterKeyStore::default());
    Arc::new(CredentialStore::open_in_memory(key_store, VaultKeyLocator::default(), clock).unwrap())
}

async fn send_raw_loopback_http(port: u16, request_path: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!(
        "GET {request_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

#[tokio::test]
async fn completes_pkce_loopback_login_ignoring_favicon_and_verifying_s256_challenge() {
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store = memory_store(Arc::clone(&clock));
    let transport = Arc::new(MockOAuthTransport::new(vec![json_response(
        200,
        r#"{
            "access_token": "ant-oat-fresh-access-001",
            "refresh_token": "ant-ort-fresh-refresh-001",
            "expires_in": 3600,
            "scope": "user:inference user:profile",
            "account": { "uuid": "acct-42", "email_address": "Dev@Example.com" },
            "organization": { "uuid": "org-77", "name": "Dev Workspace" }
        }"#,
    )]));
    let engine = OAuthEngine::new(
        Arc::clone(&store),
        Arc::clone(&transport) as Arc<dyn OAuthHttpTransport>,
    );

    let (auth_tx, auth_rx) = oneshot::channel::<(String, String)>();
    let anthropic = ProviderId::anthropic();
    let engine_ref = &engine;
    let login_future = engine_ref.login_with_pkce_loopback(
        &anthropic,
        LoopbackCallbackConfig {
            preferred_port: 0,
            timeout: Duration::from_secs(5),
            ..LoopbackCallbackConfig::default()
        },
        None,
        |authorize_url, redirect_uri| {
            auth_tx
                .send((authorize_url.to_owned(), redirect_uri.to_owned()))
                .unwrap();
        },
    );

    let driver_future = async move {
        let (authorize_url, redirect_uri) = auth_rx.await.unwrap();
        let parsed_auth = Url::parse(&authorize_url).unwrap();
        let auth_params: BTreeMap<String, String> = parsed_auth
            .query_pairs()
            .map(|(key, val)| (key.into_owned(), val.into_owned()))
            .collect();
        assert_eq!(
            auth_params.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        let state = auth_params.get("state").unwrap().clone();
        let challenge = auth_params.get("code_challenge").unwrap().clone();

        let parsed_redirect = Url::parse(&redirect_uri).unwrap();
        assert_eq!(parsed_redirect.host_str(), Some("127.0.0.1"));
        let port = parsed_redirect.port().unwrap();

        // Unrelated browser request (/favicon.ico) returns 404 without aborting login.
        let favicon_resp = send_raw_loopback_http(port, "/favicon.ico").await;
        assert!(favicon_resp.starts_with("HTTP/1.1 404"));

        // Valid OAuth callback with matching state succeeds.
        let callback_resp =
            send_raw_loopback_http(port, &format!("/callback?code=auth-code-999&state={state}"))
                .await;
        assert!(callback_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(callback_resp.contains("Cache-Control: no-store"));
        (challenge, redirect_uri)
    };

    let (login_res, (expected_challenge, expected_redirect_uri)) =
        tokio::join!(login_future, driver_future);
    let meta = login_res.unwrap();
    assert_eq!(meta.provider, ProviderId::anthropic());
    assert_eq!(
        meta.identity_key.as_str(),
        "email:dev@example.com|org:org-77"
    );
    assert_eq!(meta.expires_at_unix_ms, Some(1_700_003_600_000));

    // Verify token exchange carried the exact PKCE code_verifier matching S256 challenge.
    let captured = transport.captured_requests();
    assert_eq!(captured.len(), 1);
    let body_json: serde_json::Value = serde_json::from_slice(captured[0].body.as_slice()).unwrap();
    assert_eq!(body_json["code"], "auth-code-999");
    assert_eq!(body_json["redirect_uri"], expected_redirect_uri);
    let verifier = PkceVerifier::new(body_json["code_verifier"].as_str().unwrap()).unwrap();
    assert_eq!(verifier.s256_challenge(), expected_challenge);

    // Persisted credential unseals cleanly from CredentialStore.
    let (_, secret) = store.load_secret(meta.id).unwrap();
    match &secret {
        CredentialSecret::OAuth(oauth) => {
            assert_eq!(
                oauth.access_token.expose_secret(),
                "ant-oat-fresh-access-001"
            );
            assert_eq!(
                oauth.refresh_token.as_ref().unwrap().expose_secret(),
                "ant-ort-fresh-refresh-001"
            );
        }
        other => panic!("expected OAuth secret, got {other:?}"),
    }
}

#[tokio::test]
async fn rejects_loopback_callback_with_mismatched_csrf_state() {
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store = memory_store(Arc::clone(&clock));
    let transport = Arc::new(MockOAuthTransport::new(Vec::new()));
    let engine = OAuthEngine::new(
        Arc::clone(&store),
        Arc::clone(&transport) as Arc<dyn OAuthHttpTransport>,
    );

    let (port_tx, port_rx) = oneshot::channel::<u16>();
    let google = ProviderId::google();
    let login_future = engine.login_with_pkce_loopback(
        &google,
        LoopbackCallbackConfig {
            preferred_port: 0,
            timeout: Duration::from_secs(5),
            ..LoopbackCallbackConfig::default()
        },
        None,
        |_authorize_url, redirect_uri| {
            let port = Url::parse(redirect_uri).unwrap().port().unwrap();
            port_tx.send(port).unwrap();
        },
    );

    let attacker_future = async move {
        let port = port_rx.await.unwrap();
        send_raw_loopback_http(
            port,
            "/oauth2callback?code=stolen-code&state=attacker-forged-state",
        )
        .await
    };

    let (login_res, http_resp) = tokio::join!(login_future, attacker_future);
    assert!(matches!(login_res, Err(AuthError::OAuthStateMismatch)));
    assert!(http_resp.starts_with("HTTP/1.1 400 Bad Request"));
    assert_eq!(
        transport.call_count(),
        0,
        "token endpoint must never be called when CSRF state verification fails"
    );
}

#[tokio::test]
async fn accepts_manual_pasted_callback_url_and_validates_manual_paste_variants() {
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store = memory_store(Arc::clone(&clock));
    let transport = Arc::new(MockOAuthTransport::new(vec![json_response(
        200,
        r#"{"access_token":"google-access-manual","refresh_token":"google-refresh-manual","expires_in":1800,"email":"manual@example.com"}"#,
    )]));
    let engine = OAuthEngine::new(Arc::clone(&store), transport as Arc<dyn OAuthHttpTransport>);

    let (manual_tx, manual_rx) = oneshot::channel::<String>();
    let meta = engine
        .login_with_pkce_loopback(
            &ProviderId::google(),
            LoopbackCallbackConfig {
                preferred_port: 0,
                timeout: Duration::from_secs(5),
                ..LoopbackCallbackConfig::default()
            },
            Some(manual_rx),
            |authorize_url, redirect_uri| {
                let parsed = Url::parse(authorize_url).unwrap();
                let state = parsed
                    .query_pairs()
                    .find(|(key, _)| key == "state")
                    .map(|(_, val)| val.into_owned())
                    .unwrap();
                let pasted = format!("{redirect_uri}?code=manual-code-777&state={state}");
                manual_tx.send(pasted).unwrap();
            },
        )
        .await
        .unwrap();
    assert_eq!(meta.email.as_deref(), Some("manual@example.com"));

    // Unit-check manual parser variants: code#state, wrong state, bare code gating.
    let expected = OAuthState::new("expected-state-abc").unwrap();
    let from_fragment =
        parse_manual_callback_input("my-code-123#expected-state-abc", Some(&expected), false)
            .unwrap();
    assert_eq!(from_fragment.code.expose_secret(), "my-code-123");
    assert!(from_fragment.via_manual_paste);

    assert!(matches!(
        parse_manual_callback_input("my-code-123#wrong-state", Some(&expected), false),
        Err(AuthError::OAuthStateMismatch)
    ));
    assert!(matches!(
        parse_manual_callback_input("bare-code-only", Some(&expected), false),
        Err(AuthError::OAuthStateMismatch)
    ));
    let bare_ok = parse_manual_callback_input("bare-code-only", Some(&expected), true).unwrap();
    assert_eq!(bare_ok.code.expose_secret(), "bare-code-only");
}

#[tokio::test]
async fn times_out_loopback_listener_when_no_callback_arrives() {
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store = memory_store(Arc::clone(&clock));
    let transport = Arc::new(MockOAuthTransport::new(Vec::new()));
    let engine = OAuthEngine::new(store, transport as Arc<dyn OAuthHttpTransport>);

    let result = engine
        .login_with_pkce_loopback(
            &ProviderId::anthropic(),
            LoopbackCallbackConfig {
                preferred_port: 0,
                timeout: Duration::from_millis(40),
                ..LoopbackCallbackConfig::default()
            },
            None,
            |_url, _redirect| {},
        )
        .await;
    assert!(matches!(
        result,
        Err(AuthError::OAuthCallbackTimeout { .. })
    ));
}

#[tokio::test]
async fn completes_rfc8628_device_code_flow_handling_pending_and_slow_down() {
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store = memory_store(Arc::clone(&clock));
    let sleeper = Arc::new(RecordingClockSleeper::new(Arc::clone(&clock)));
    let transport = Arc::new(MockOAuthTransport::new(vec![
        // 1. Device authorization initiation response
        json_response(
            200,
            r#"{
                "device_code": "dev-secret-code-111",
                "user_code": "WXYZ-1234",
                "verification_uri": "https://github.com/login/device",
                "expires_in": 300,
                "interval": 5
            }"#,
        ),
        // 2. First poll -> authorization_pending
        json_response(200, r#"{"error": "authorization_pending"}"#),
        // 3. Second poll -> slow_down (+5s -> 10s interval)
        json_response(200, r#"{"error": "slow_down"}"#),
        // 4. Third poll -> access token issued
        json_response(
            200,
            r#"{
                "access_token": "gho_copilot_device_token_999",
                "token_type": "bearer",
                "scope": "read:user"
            }"#,
        ),
    ]));

    let engine = OAuthEngine::with_sleeper(
        Arc::clone(&store),
        Arc::clone(&transport) as Arc<dyn OAuthHttpTransport>,
        Arc::clone(&sleeper) as Arc<dyn OAuthSleeper>,
    );

    let mut shown_code = String::new();
    let meta = engine
        .login_with_device_code(
            &ProviderId::github_copilot(),
            DeviceCodeFlowOptions::default(),
            |prompt| {
                shown_code.clone_from(&prompt.user_code);
                assert_eq!(prompt.verification_uri, "https://github.com/login/device");
            },
        )
        .await
        .unwrap();

    assert_eq!(shown_code, "WXYZ-1234");
    assert_eq!(transport.call_count(), 4);
    assert_eq!(
        sleeper.sleeps(),
        vec![Duration::from_secs(5), Duration::from_secs(10)]
    );

    let (_, secret) = store.load_secret(meta.id).unwrap();
    match &secret {
        CredentialSecret::OAuth(oauth) => {
            assert_eq!(
                oauth.access_token.expose_secret(),
                "gho_copilot_device_token_999"
            );
        }
        other => panic!("expected OAuth secret, got {other:?}"),
    }
}

#[tokio::test]
async fn fails_closed_when_device_code_expires_or_hits_poll_limit_or_is_denied() {
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store = memory_store(Arc::clone(&clock));
    let sleeper = Arc::new(RecordingClockSleeper::new(Arc::clone(&clock)));

    // Denied by user.
    let denied_transport = Arc::new(MockOAuthTransport::new(vec![
        json_response(
            200,
            r#"{"device_code":"dc-1","user_code":"AAA-111","verification_uri":"https://auth.x.ai/device","expires_in":60,"interval":2}"#,
        ),
        json_response(
            400,
            r#"{"error":"access_denied","error_description":"user rejected"}"#,
        ),
    ]));
    let denied_engine = OAuthEngine::with_sleeper(
        Arc::clone(&store),
        denied_transport as Arc<dyn OAuthHttpTransport>,
        Arc::clone(&sleeper) as Arc<dyn OAuthSleeper>,
    );
    let denied_err = denied_engine
        .login_with_device_code(&ProviderId::xai(), DeviceCodeFlowOptions::default(), |_| {})
        .await;
    assert!(matches!(
        denied_err,
        Err(AuthError::OAuthProviderDenied { ref error, .. }) if error == "access_denied"
    ));

    // Poll limit exceeded.
    let capped_transport = Arc::new(MockOAuthTransport::new(vec![
        json_response(
            200,
            r#"{"device_code":"dc-2","user_code":"BBB-222","verification_uri":"https://auth.x.ai/device","expires_in":600,"interval":5}"#,
        ),
        json_response(400, r#"{"error":"authorization_pending"}"#),
        json_response(400, r#"{"error":"authorization_pending"}"#),
    ]));
    let capped_engine = OAuthEngine::with_sleeper(
        Arc::clone(&store),
        capped_transport as Arc<dyn OAuthHttpTransport>,
        Arc::clone(&sleeper) as Arc<dyn OAuthSleeper>,
    );
    let cap_err = capped_engine
        .login_with_device_code(
            &ProviderId::xai(),
            DeviceCodeFlowOptions {
                max_polls: 2,
                ..DeviceCodeFlowOptions::default()
            },
            |_| {},
        )
        .await;
    assert!(matches!(
        cap_err,
        Err(AuthError::DeviceCodePollLimitExceeded { max_polls: 2, .. })
    ));

    // Expired by clock advance across pending polls.
    let expiring_transport = Arc::new(MockOAuthTransport::new(vec![
        json_response(
            200,
            r#"{"device_code":"dc-3","user_code":"CCC-333","verification_uri":"https://auth.x.ai/device","expires_in":4,"interval":5}"#,
        ),
        json_response(400, r#"{"error":"authorization_pending"}"#),
    ]));
    let expiring_engine = OAuthEngine::with_sleeper(
        store,
        expiring_transport as Arc<dyn OAuthHttpTransport>,
        sleeper as Arc<dyn OAuthSleeper>,
    );
    let exp_err = expiring_engine
        .login_with_device_code(&ProviderId::xai(), DeviceCodeFlowOptions::default(), |_| {})
        .await;
    assert!(matches!(exp_err, Err(AuthError::DeviceCodeExpired { .. })));
}

#[tokio::test(flavor = "current_thread")]
async fn coalesces_concurrent_refresh_requests_through_single_flight_lock_and_persists_tokens() {
    const CONCURRENT_CALLERS: usize = 12;

    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store = memory_store(Arc::clone(&clock));

    // Seed an already-expired OAuth credential.
    let meta = store
        .upsert_credential(
            &ProviderId::openai_codex(),
            &CredentialSecret::oauth(
                OAuthTokenSecret::new(SecretString::new("expired-access-v1").unwrap())
                    .with_refresh_token(SecretString::new("refresh-v1").unwrap())
                    .with_expires_at_unix_ms(1_699_999_000_000)
                    .with_email("pool@example.com")
                    .with_org_id("org-codex-1"),
            ),
            true,
        )
        .unwrap();

    // Only ONE response queued in mock transport, gated on an explicit channel release so all
    // 12 concurrent callers deterministically reach the single-flight lock before the leader
    // completes and persists the refreshed token (CS-52).
    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let transport = Arc::new(
        MockOAuthTransport::new(vec![json_response(
            200,
            r#"{
                "access_token": "fresh-access-v2",
                "refresh_token": "rotated-refresh-v2",
                "expires_in": 3600
            }"#,
        )])
        .with_gate(entered_tx, release_rx),
    );
    let engine = Arc::new(OAuthEngine::new(
        Arc::clone(&store),
        Arc::clone(&transport) as Arc<dyn OAuthHttpTransport>,
    ));

    let entered_tasks = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::with_capacity(CONCURRENT_CALLERS);
    for _ in 0..CONCURRENT_CALLERS {
        let engine_clone = Arc::clone(&engine);
        let entered_clone = Arc::clone(&entered_tasks);
        let cred_id = meta.id;
        handles.push(tokio::spawn(async move {
            entered_clone.fetch_add(1, Ordering::SeqCst);
            engine_clone.ensure_fresh_token(cred_id).await
        }));
    }

    // On the `current_thread` runtime, each task executes synchronously from entry through
    // `store.load_secret()` and `in_flight.lock()` until its first `.await` (the gated transport
    // send for the leader, or `watch::Receiver::wait_for` for every coalesced follower). Waiting
    // for the leader to enter transport and for all 12 tasks to start guarantees all 11 followers
    // are subscribed to the single-flight slot before the HTTP response is released.
    tokio::time::timeout(Duration::from_secs(20), async {
        entered_rx.await.unwrap();
        while entered_tasks.load(Ordering::SeqCst) < CONCURRENT_CALLERS {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("all 12 refresh tasks should reach single-flight coalescing before deadline");

    release_tx.send(()).unwrap();

    let mut leader_count = 0_usize;
    let mut coalesced_count = 0_usize;
    for handle in handles {
        let outcome = handle.await.unwrap().unwrap();
        assert!(outcome.refreshed);
        assert_eq!(outcome.meta.expires_at_unix_ms, Some(1_700_003_600_000));
        if outcome.coalesced {
            coalesced_count += 1;
        } else {
            leader_count += 1;
        }
    }

    // Strictly ONE upstream refresh HTTP call fired across all 12 concurrent callers!
    assert_eq!(transport.call_count(), 1);
    assert_eq!(leader_count, 1);
    assert_eq!(coalesced_count, 11);

    // Updated access + rotated refresh tokens are persisted in CredentialStore, keeping org_id!
    let (updated_meta, updated_secret) = store.load_secret(meta.id).unwrap();
    assert_eq!(updated_meta.org_id.as_deref(), Some("org-codex-1"));
    match &updated_secret {
        CredentialSecret::OAuth(oauth) => {
            assert_eq!(oauth.access_token.expose_secret(), "fresh-access-v2");
            assert_eq!(
                oauth.refresh_token.as_ref().unwrap().expose_secret(),
                "rotated-refresh-v2"
            );
        }
        other => panic!("expected OAuth secret, got {other:?}"),
    }

    // A stale 401 force-refresh naming the OLD rejected token adopts the already-fresh stored
    // token without making another network call.
    let stale_rejected = SecretString::new("expired-access-v1").unwrap();
    let adopted = engine
        .force_refresh_token(meta.id, Some(&stale_rejected))
        .await
        .unwrap();
    assert!(!adopted.refreshed);
    assert_eq!(transport.call_count(), 1);
}

#[tokio::test]
async fn surfaces_revoked_grant_on_invalid_grant_refresh_and_exposes_all_builtin_descriptors() {
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store = memory_store(Arc::clone(&clock));
    let meta = store
        .upsert_credential(
            &ProviderId::anthropic(),
            &CredentialSecret::oauth(
                OAuthTokenSecret::new(SecretString::new("stale-token").unwrap())
                    .with_refresh_token(SecretString::new("revoked-refresh").unwrap())
                    .with_expires_at_unix_ms(1_699_000_000_000)
                    .with_email("revoked@example.com"),
            ),
            true,
        )
        .unwrap();

    let transport = Arc::new(MockOAuthTransport::new(vec![json_response(
        400,
        r#"{"error":"invalid_grant","error_description":"refresh token revoked"}"#,
    )]));
    let engine = OAuthEngine::new(store, transport as Arc<dyn OAuthHttpTransport>);

    let err = engine.ensure_fresh_token(meta.id).await;
    assert!(matches!(err, Err(AuthError::OAuthGrantRevoked { .. })));

    assert_eq!(builtin_oauth_descriptors().len(), 6);
    for slug in [
        "anthropic",
        "openai-codex",
        "github-copilot",
        "google",
        "openrouter",
        "xai",
    ] {
        assert!(builtin_oauth_descriptor(&ProviderId::new(slug).unwrap()).is_some());
    }
}

#[tokio::test]
async fn rejects_refresh_for_soft_disabled_oauth_credential_without_network_call() {
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store = memory_store(Arc::clone(&clock));
    let meta = store
        .upsert_credential(
            &ProviderId::anthropic(),
            &CredentialSecret::oauth(
                OAuthTokenSecret::new(SecretString::new("expired-disabled-token").unwrap())
                    .with_refresh_token(SecretString::new("disabled-refresh").unwrap())
                    .with_expires_at_unix_ms(1_699_000_000_000)
                    .with_email("disabled@example.com"),
            ),
            true,
        )
        .unwrap();
    assert!(
        store
            .disable_credential(meta.id, "operator_disabled")
            .unwrap()
    );

    let transport = Arc::new(MockOAuthTransport::new(vec![json_response(
        200,
        r#"{"access_token":"should-never-be-fetched","expires_in":3600}"#,
    )]));
    let engine = OAuthEngine::new(
        Arc::clone(&store),
        Arc::clone(&transport) as Arc<dyn OAuthHttpTransport>,
    );

    assert!(matches!(
        engine.ensure_fresh_token(meta.id).await,
        Err(AuthError::InvalidCredential(_))
    ));
    assert!(matches!(
        engine.force_refresh_token(meta.id, None).await,
        Err(AuthError::InvalidCredential(_))
    ));
    assert_eq!(transport.call_count(), 0);
    assert_eq!(
        store
            .get_metadata(meta.id)
            .unwrap()
            .unwrap()
            .disabled_reason
            .as_deref(),
        Some("operator_disabled")
    );
}

#[tokio::test]
async fn clears_stale_expiry_when_oauth_refresh_omits_expires_in_and_allows_broker_registration() {
    let clock = Arc::new(FixedClock::new(2_000));
    let store = memory_store(Arc::clone(&clock));

    // Seed an OAuth credential that expired at t = 1_000.
    let meta = store
        .upsert_credential(
            &ProviderId::openai_codex(),
            &CredentialSecret::oauth(
                OAuthTokenSecret::new(SecretString::new("expired-access-v1").unwrap())
                    .with_refresh_token(SecretString::new("refresh-v1").unwrap())
                    .with_expires_at_unix_ms(1_000)
                    .with_email("no-expiry@example.com"),
            ),
            false,
        )
        .unwrap();

    // RFC 6749 §5.1 refresh response omits optional `expires_in`.
    let transport = Arc::new(MockOAuthTransport::new(vec![json_response(
        200,
        r#"{"access_token":"fresh-no-expiry-v2","token_type":"Bearer"}"#,
    )]));
    let engine = OAuthEngine::new(
        Arc::clone(&store),
        Arc::clone(&transport) as Arc<dyn OAuthHttpTransport>,
    );

    let first = engine.ensure_fresh_token(meta.id).await.unwrap();
    assert!(first.refreshed);
    assert_eq!(first.meta.expires_at_unix_ms, None);

    // Subsequent ensure_fresh_token must NOT loop refreshing against the stale expiry.
    let second = engine.ensure_fresh_token(meta.id).await.unwrap();
    assert!(!second.refreshed);
    assert_eq!(second.meta.expires_at_unix_ms, None);
    assert_eq!(transport.call_count(), 1);

    // Registering in ScopedHttpCredentialBroker must NOT stamp the old expired timestamp.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0_u8; 1024];
        let _ = socket.read(&mut buf).await.unwrap();
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });

    let epochs = LiveEpochFence::default();
    let broker = ScopedHttpCredentialBroker::new(epochs.clone()).unwrap();
    let spec = BrokerRegistrationSpec::bearer("oms/provider-openai", vec![origin.clone()])
        .with_allowed_path_prefixes(vec!["/v1/responses".to_owned()]);
    let handle = store.register_in_broker(meta.id, &broker, &spec).unwrap();
    assert_eq!(handle.expires_at_unix_ms, None);

    let snapshot = epochs.current();
    let response = broker
        .execute_http(HttpBrokerRequest {
            method: "POST".to_owned(),
            url: format!("{origin}/v1/responses"),
            headers: BTreeMap::new(),
            body: b"{}".to_vec(),
            secret_handle: Some(handle.secret_handle.clone()),
            credential_header: Some(handle.credential_header.clone()),
            credential_prefix: handle.credential_prefix.clone(),
            credential_scope: Some(handle.credential_scope()),
            redirect_policy: RedirectPolicy::DenyAll,
            timeout_ms: 5_000,
            lease_epoch: snapshot.lease_epoch,
            policy_epoch: snapshot.policy_epoch,
            capability_epoch: snapshot.capability_epoch,
        })
        .await
        .unwrap();
    assert_eq!(response.status, 200);
    server.await.unwrap();
}

#[tokio::test]
async fn rejects_unsafe_device_code_verification_uris_and_accepts_loopback_http() {
    let clock = FixedClock::new(1_700_000_000_000);
    let descriptor = builtin_oauth_descriptor(&ProviderId::github_copilot()).unwrap();

    for bad_body in [
        r#"{"device_code":"d1","user_code":"ABCD-1234","verification_uri":"file:///etc/passwd"}"#,
        r#"{"device_code":"d2","user_code":"ABCD-1234","verification_uri":"javascript:alert(1)"}"#,
        r#"{"device_code":"d3","user_code":"ABCD-1234","verification_uri":"http://evil.example/device"}"#,
        r#"{"device_code":"d4","user_code":"ABCD-1234","verification_uri":"https://github.com:secret@evil.example/device"}"#,
        r#"{"device_code":"d5","user_code":"ABCD-1234","verification_uri":"https://github.com/login/device","verification_uri_complete":"javascript:alert(1)\u001b]52;c;abc"}"#,
        r#"{"device_code":"d6","user_code":"ABCD-1234","verification_uri":"https://github.com/login/device\r\nInjected"}"#,
        r#"{"device_code":"d7","user_code":"ABCD\u001b[31m1234","verification_uri":"https://github.com/login/device"}"#,
    ] {
        let transport = MockOAuthTransport::new(vec![json_response(200, bad_body)]);
        let err = start_device_authorization(
            &descriptor,
            &transport,
            &clock,
            DeviceCodeFlowOptions::default(),
        )
        .await;
        assert!(
            matches!(err, Err(AuthError::OAuthHttp { .. })),
            "expected unsafe device-code payload to fail closed: {bad_body}"
        );
    }

    // Loopback HTTP verification URIs remain allowed for local test harnesses.
    let loopback_transport = MockOAuthTransport::new(vec![json_response(
        200,
        r#"{
            "device_code": "d-ok",
            "user_code": "OKAY-9999",
            "verification_uri": "http://127.0.0.1:8080/device",
            "verification_uri_complete": "http://localhost:8080/device?user_code=OKAY-9999",
            "expires_in": 300,
            "interval": 5
        }"#,
    )]);
    let grant = start_device_authorization(
        &descriptor,
        &loopback_transport,
        &clock,
        DeviceCodeFlowOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        grant.prompt.verification_uri,
        "http://127.0.0.1:8080/device"
    );
    assert_eq!(
        grant.prompt.verification_uri_complete.as_deref(),
        Some("http://localhost:8080/device?user_code=OKAY-9999")
    );
}

#[tokio::test]
async fn ignores_idle_preconnect_and_non_utf8_probes_and_accepts_rfc9112_absolute_form_callback() {
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store = memory_store(Arc::clone(&clock));
    let transport = Arc::new(MockOAuthTransport::new(vec![json_response(
        200,
        r#"{
            "access_token": "ant-oat-absolute-form",
            "refresh_token": "ant-ort-absolute-form",
            "expires_in": 3600,
            "account": { "uuid": "acct-abs", "email_address": "abs@example.com" },
            "organization": { "uuid": "org-abs", "name": "Abs Org" }
        }"#,
    )]));
    let engine = OAuthEngine::new(
        Arc::clone(&store),
        Arc::clone(&transport) as Arc<dyn OAuthHttpTransport>,
    );

    let (auth_tx, auth_rx) = oneshot::channel::<(String, String)>();
    let anthropic = ProviderId::anthropic();
    let login_future = engine.login_with_pkce_loopback(
        &anthropic,
        LoopbackCallbackConfig {
            preferred_port: 0,
            timeout: Duration::from_secs(3),
            ..LoopbackCallbackConfig::default()
        },
        None,
        |authorize_url, redirect_uri| {
            auth_tx
                .send((authorize_url.to_owned(), redirect_uri.to_owned()))
                .unwrap();
        },
    );

    let driver_future = async move {
        let (authorize_url, redirect_uri) = auth_rx.await.unwrap();
        let parsed_auth = Url::parse(&authorize_url).unwrap();
        let state = parsed_auth
            .query_pairs()
            .find(|(key, _)| key == "state")
            .map(|(_, value)| value.into_owned())
            .unwrap();
        let port = Url::parse(&redirect_uri).unwrap().port().unwrap();

        // 1. Keep an idle speculative TCP preconnect open across the entire callback.
        let _idle_preconnect = TcpStream::connect(("127.0.0.1", port)).await.unwrap();

        // 2. Open and immediately close a 0-byte EOF probe.
        let eof_probe = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        drop(eof_probe);

        // 3. Send a malformed non-UTF-8 binary probe (e.g. accidental TLS ClientHello).
        let mut garbage_stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        garbage_stream.write_all(b"\xff\xfe\r\n\r\n").await.unwrap();
        let mut garbage_resp = Vec::new();
        garbage_stream.read_to_end(&mut garbage_resp).await.unwrap();
        assert!(String::from_utf8_lossy(&garbage_resp).starts_with("HTTP/1.1 400 Bad Request"));

        // 4. Send a valid RFC 9112 absolute-form GET callback.
        let mut abs_stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let abs_req = format!(
            "GET http://127.0.0.1:{port}/callback?code=abs-code-123&state={state} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        );
        abs_stream.write_all(abs_req.as_bytes()).await.unwrap();
        let mut abs_resp = Vec::new();
        abs_stream.read_to_end(&mut abs_resp).await.unwrap();
        assert!(String::from_utf8_lossy(&abs_resp).starts_with("HTTP/1.1 200 OK"));
    };

    let (login_res, ()) = tokio::join!(login_future, driver_future);
    let meta = login_res.unwrap();
    assert_eq!(meta.email.as_deref(), Some("abs@example.com"));
    assert_eq!(transport.call_count(), 1);
}
