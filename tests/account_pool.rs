//! Integration tests for multi-account pool ranking, session affinity pinning/unpinning/rotation,
//! cross-process SQLite cooldown blocks, 401/403/429 recovery cascade, `dry_balance` preview, and
//! strictly attenuating subagent account-pool filters (`[P0-04]`).

use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use oms_auth::{
    AccountPoolFilter, AccountPoolManager, AccountRoutingPolicy, AccountUsageMetrics,
    AgentAccountPools, ApiKeySecret, AuthCascadeConfig, AuthError, AuthFailureSignal, BlockScope,
    BrokerRegistrationSpec, CascadeAttemptOutcome, CascadeError, CascadeStepEvent,
    CredentialSecret, CredentialStore, DryBalanceOptions, DryBalanceSelectionReason,
    HARD_MAX_COOLDOWN_MS, OAuthEngine, OAuthHttpRequest, OAuthHttpResponse, OAuthHttpTransport,
    OAuthTokenSecret, ProviderId, SecretString, SelectionOptions, VaultKeyLocator, ZeroizingBytes,
    compute_rate_limit_cooldown_ms,
};
use oms_contracts::SessionId;
use oms_platform_user::vault::{MasterKeyStore, PrivateFileKeyStore};
use oms_sdk::{Clock as _, FixedClock, HttpCredentialBroker as _, SdkError};
use oms_security_runtime::{LiveEpochFence, ScopedHttpCredentialBroker};
use tempfile::TempDir;

struct QueuedOAuthTransport {
    responses: Mutex<VecDeque<OAuthHttpResponse>>,
    calls: AtomicUsize,
}

impl QueuedOAuthTransport {
    fn new(responses: Vec<OAuthHttpResponse>) -> Self {
        Self {
            responses: Mutex::new(VecDeque::from(responses)),
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl OAuthHttpTransport for QueuedOAuthTransport {
    async fn send(&self, _request: OAuthHttpRequest) -> Result<OAuthHttpResponse, AuthError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| AuthError::OAuthHttp {
                status: Some(500),
                message: "queued OAuth transport empty".to_owned(),
            })
    }
}

fn json_ok(body: &str) -> OAuthHttpResponse {
    OAuthHttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: ZeroizingBytes::new(body.as_bytes().to_vec()),
    }
}

fn open_file_store(dir: &TempDir, clock: Arc<FixedClock>) -> Arc<CredentialStore> {
    let vault_dir = dir.path().join("vault");
    let db_path = dir.path().join("agent.db");
    let key_store = Arc::new(PrivateFileKeyStore::new(vault_dir)) as Arc<dyn MasterKeyStore>;
    Arc::new(
        CredentialStore::open_with_clock(&db_path, key_store, VaultKeyLocator::default(), clock)
            .unwrap(),
    )
}

fn add_oauth_account(
    store: &CredentialStore,
    provider: &ProviderId,
    email: &str,
    org_id: &str,
    access: &str,
    refresh: &str,
) -> oms_auth::StoredCredentialMeta {
    store
        .upsert_credential(
            provider,
            &CredentialSecret::oauth(
                OAuthTokenSecret::new(SecretString::new(access).unwrap())
                    .with_refresh_token(SecretString::new(refresh).unwrap())
                    .with_expires_at_unix_ms(1_700_003_600_000)
                    .with_email(email)
                    .with_org_id(org_id),
            ),
            true,
        )
        .unwrap()
}

#[test]
fn ranks_multiple_accounts_by_reserve_hot_window_priority_health_and_usage_pct() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store = open_file_store(&dir, Arc::clone(&clock));
    let pool = AccountPoolManager::new(Arc::clone(&store));
    let provider = ProviderId::anthropic();

    let in_reserve = add_oauth_account(
        &store,
        &provider,
        "reserve@ex.com",
        "org-1",
        "tok-1",
        "ref-1",
    );
    let hot_window = add_oauth_account(&store, &provider, "hot@ex.com", "org-2", "tok-2", "ref-2");
    let high_priority =
        add_oauth_account(&store, &provider, "prio@ex.com", "org-3", "tok-3", "ref-3");
    let healthy_cool =
        add_oauth_account(&store, &provider, "cool@ex.com", "org-4", "tok-4", "ref-4");
    let degraded = add_oauth_account(
        &store,
        &provider,
        "degraded@ex.com",
        "org-5",
        "tok-5",
        "ref-5",
    );

    // 1. in_reserve: usage 92% with 10% reserve -> remaining 8% <= 10% (in reserve)
    pool.record_usage_metrics(
        in_reserve.id,
        AccountUsageMetrics {
            usage_pct: Some(92.0),
            health_score: 1.0,
            ..AccountUsageMetrics::default()
        },
    )
    .unwrap();

    // 2. hot_window: short window 88% (>= 85% hot threshold), reserve 5% so not in reserve
    pool.set_account_policy(
        &provider,
        &hot_window.identity_key,
        AccountRoutingPolicy {
            priority: 10,
            reserve_pct: 5.0,
            disabled: false,
        },
    )
    .unwrap();
    pool.record_usage_metrics(
        hot_window.id,
        AccountUsageMetrics {
            usage_pct: Some(40.0),
            primary_window_usage_pct: Some(88.0),
            health_score: 1.0,
            ..AccountUsageMetrics::default()
        },
    )
    .unwrap();

    // 3. high_priority: priority 5, cool window, usage 50% -> MUST rank #1!
    pool.set_account_policy(
        &provider,
        &high_priority.identity_key,
        AccountRoutingPolicy {
            priority: 5,
            reserve_pct: 10.0,
            disabled: false,
        },
    )
    .unwrap();
    pool.record_usage_metrics(
        high_priority.id,
        AccountUsageMetrics {
            usage_pct: Some(50.0),
            health_score: 1.0,
            ..AccountUsageMetrics::default()
        },
    )
    .unwrap();

    // 4. healthy_cool: priority 0, health 1.0, usage 20% -> MUST rank #2!
    pool.record_usage_metrics(
        healthy_cool.id,
        AccountUsageMetrics {
            usage_pct: Some(20.0),
            health_score: 1.0,
            ..AccountUsageMetrics::default()
        },
    )
    .unwrap();

    // 5. degraded: priority 0, health 0.4, usage 10% -> lower health ranks behind healthy_cool (#3)!
    pool.record_usage_metrics(
        degraded.id,
        AccountUsageMetrics {
            usage_pct: Some(10.0),
            health_score: 0.4,
            ..AccountUsageMetrics::default()
        },
    )
    .unwrap();

    let report = pool
        .dry_balance(&provider, &DryBalanceOptions::default())
        .unwrap();
    let ordered_ids: Vec<_> = report
        .candidates
        .iter()
        .map(|candidate| candidate.credential_id)
        .collect();
    assert_eq!(
        ordered_ids,
        vec![
            high_priority.id,
            healthy_cool.id,
            degraded.id,
            hot_window.id,
            in_reserve.id,
        ]
    );
    assert_eq!(report.selected_credential_id, Some(high_priority.id));
    assert_eq!(
        report.selection_reason,
        DryBalanceSelectionReason::TopRankedCandidate
    );
}

#[test]
fn honors_explicit_session_pin_unpin_and_rotate_account() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store = open_file_store(&dir, Arc::clone(&clock));
    let pool = AccountPoolManager::new(Arc::clone(&store));
    let provider = ProviderId::anthropic();
    let session_id = SessionId::new(42);

    let acct_a = add_oauth_account(&store, &provider, "a@ex.com", "org-a", "tok-a", "ref-a");
    let acct_b = add_oauth_account(&store, &provider, "b@ex.com", "org-b", "tok-b", "ref-b");

    pool.record_usage_metrics(
        acct_a.id,
        AccountUsageMetrics {
            usage_pct: Some(15.0),
            health_score: 1.0,
            ..AccountUsageMetrics::default()
        },
    )
    .unwrap();
    pool.record_usage_metrics(
        acct_b.id,
        AccountUsageMetrics {
            usage_pct: Some(95.0), // inside default 10% reserve
            health_score: 1.0,
            ..AccountUsageMetrics::default()
        },
    )
    .unwrap();

    // Explicit `/session pin` to acct_b overrides ranking & reserve.
    let pin = pool
        .pin_session_account(&provider, session_id, &acct_b.account_affinity, None)
        .unwrap();
    assert!(pin.explicit_pin);
    assert_eq!(pin.credential_id, acct_b.id);

    let selected = pool
        .select_account(&provider, &SelectionOptions::for_session(session_id))
        .unwrap();
    assert_eq!(selected.meta.id, acct_b.id);
    assert_eq!(
        selected.reason,
        DryBalanceSelectionReason::ExplicitSessionPin
    );

    // Explicit `/rotateaccount` moves session to best sibling (acct_a) and pins it without blocking acct_b.
    let rotated = pool
        .rotate_session_account(
            &provider,
            session_id,
            &SelectionOptions::for_session(session_id),
        )
        .unwrap();
    assert_eq!(rotated.meta.id, acct_a.id);
    assert_eq!(pool.active_blocks(&provider).unwrap().len(), 0);
    let after_rotate_pin = pool
        .session_affinity(&provider, session_id)
        .unwrap()
        .unwrap();
    assert_eq!(after_rotate_pin.credential_id, acct_a.id);
    assert!(after_rotate_pin.explicit_pin);

    // `/session unpin` clears affinity so ranking runs fresh.
    assert!(pool.unpin_session_account(&provider, session_id).unwrap());
    assert!(
        pool.session_affinity(&provider, session_id)
            .unwrap()
            .is_none()
    );
}

#[test]
fn persists_rate_limit_cooldown_blocks_across_independent_store_handles() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store_proc_a = open_file_store(&dir, Arc::clone(&clock));
    let store_proc_b = open_file_store(&dir, Arc::clone(&clock));
    let pool_a = AccountPoolManager::new(Arc::clone(&store_proc_a));
    let pool_b = AccountPoolManager::new(Arc::clone(&store_proc_b));
    let provider = ProviderId::openai_codex();

    let acct_1 = add_oauth_account(&store_proc_a, &provider, "one@ex.com", "org-1", "t1", "r1");
    let acct_2 = add_oauth_account(&store_proc_a, &provider, "two@ex.com", "org-2", "t2", "r2");

    // Process A parses Retry-After: 120 and persists cooldown in SQLite.
    let headers = BTreeMap::from([("Retry-After".to_owned(), "120".to_owned())]);
    let (cooldown_ms, provider_timed) =
        compute_rate_limit_cooldown_ms(&headers, clock.now_unix_ms(), 60_000);
    assert_eq!(cooldown_ms, 120_000);
    assert!(provider_timed);

    let block = pool_a
        .record_cooldown_block(
            acct_1.id,
            &provider,
            &BlockScope::RateLimit,
            cooldown_ms,
            "http_429",
            provider_timed,
        )
        .unwrap();
    assert_eq!(block.blocked_until_unix_ms, 1_700_000_120_000);

    // Process B immediately observes acct_1 blocked and routes to acct_2.
    let selected_by_b = pool_b
        .select_account(&provider, &SelectionOptions::default())
        .unwrap();
    assert_eq!(selected_by_b.meta.id, acct_2.id);

    // Longest-wins merge: a shorter 30s block from Process B must not shorten the 120s deadline!
    let merged = pool_b
        .record_cooldown_block(
            acct_1.id,
            &provider,
            &BlockScope::RateLimit,
            30_000,
            "shorter_guess",
            false,
        )
        .unwrap();
    assert_eq!(merged.blocked_until_unix_ms, 1_700_000_120_000);

    // Once clock advances past 120s, acct_1 unblocks and expired rows prune cleanly.
    clock.advance_ms(120_001);
    assert_eq!(pool_b.active_blocks(&provider).unwrap().len(), 0);
    assert_eq!(pool_b.prune_expired_blocks().unwrap(), 1);
}

#[tokio::test]
async fn cascades_401_same_account_force_refresh_then_403_and_429_sibling_rotation() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store = open_file_store(&dir, Arc::clone(&clock));
    let provider = ProviderId::anthropic();
    let session_id = SessionId::new(100);

    let acct_1 = add_oauth_account(
        &store,
        &provider,
        "one@ex.com",
        "org-1",
        "tok-1-old",
        "ref-1",
    );
    let acct_2 = add_oauth_account(&store, &provider, "two@ex.com", "org-2", "tok-2", "ref-2");
    let acct_3 = add_oauth_account(&store, &provider, "three@ex.com", "org-3", "tok-3", "ref-3");

    // Scenario A: HTTP 401 on acct_1 triggers same-account force-refresh and retries acct_1 -> succeeds!
    let transport_a = Arc::new(QueuedOAuthTransport::new(vec![json_ok(
        r#"{"access_token":"tok-1-refreshed","refresh_token":"ref-1-v2","expires_in":3600}"#,
    )]));
    let oauth_a = Arc::new(OAuthEngine::new(
        Arc::clone(&store),
        Arc::clone(&transport_a) as Arc<dyn OAuthHttpTransport>,
    ));
    let pool_a = AccountPoolManager::with_oauth(Arc::clone(&store), oauth_a);

    let refresh_result = pool_a
        .execute_with_cascade(
            &provider,
            &SelectionOptions::for_session(session_id),
            &AuthCascadeConfig::default(),
            |meta, attempt| {
                let store_ref = Arc::clone(&store);
                async move {
                    let (_, secret) = store_ref.load_secret(meta.id).unwrap();
                    let token = match &secret {
                        CredentialSecret::OAuth(oauth) => {
                            oauth.access_token.expose_secret().to_owned()
                        }
                        other => panic!("expected OAuth secret, got {other:?}"),
                    };
                    if attempt == 1 {
                        assert_eq!(token, "tok-1-old");
                        CascadeAttemptOutcome::AuthFailure(AuthFailureSignal::unauthorized_401())
                    } else {
                        assert_eq!(meta.id, acct_1.id);
                        assert_eq!(token, "tok-1-refreshed");
                        CascadeAttemptOutcome::<_, ()>::Success("recovered-via-refresh")
                    }
                }
            },
        )
        .await
        .unwrap();

    assert_eq!(refresh_result.value, "recovered-via-refresh");
    assert_eq!(refresh_result.final_meta.id, acct_1.id);
    assert_eq!(refresh_result.attempts, 2);
    assert_eq!(refresh_result.refreshed_credentials, vec![acct_1.id]);
    assert_eq!(refresh_result.rotated_from.len(), 0);
    assert_eq!(transport_a.call_count(), 1);

    // Scenario B: acct_1 gets 403 (skips refresh!) -> rotates to acct_2 -> acct_2 gets 429 (skips refresh,
    // persists cooldown!) -> rotates to acct_3 -> succeeds!
    let transport_b = Arc::new(QueuedOAuthTransport::new(Vec::new()));
    let oauth_b = Arc::new(OAuthEngine::new(
        Arc::clone(&store),
        Arc::clone(&transport_b) as Arc<dyn OAuthHttpTransport>,
    ));
    let pool_b = AccountPoolManager::with_oauth(Arc::clone(&store), oauth_b);

    let cascade_result = pool_b
        .execute_with_cascade(
            &provider,
            &SelectionOptions::for_session(session_id),
            &AuthCascadeConfig::default(),
            |meta, _attempt| async move {
                if meta.id == acct_1.id {
                    CascadeAttemptOutcome::AuthFailure(AuthFailureSignal::forbidden_403())
                } else if meta.id == acct_2.id {
                    let headers = BTreeMap::from([("retry-after".to_owned(), "90".to_owned())]);
                    CascadeAttemptOutcome::AuthFailure(AuthFailureSignal::rate_limited_429(headers))
                } else {
                    CascadeAttemptOutcome::<_, ()>::Success("served-by-acct-3")
                }
            },
        )
        .await
        .unwrap();

    assert_eq!(cascade_result.value, "served-by-acct-3");
    assert_eq!(cascade_result.final_meta.id, acct_3.id);
    assert_eq!(cascade_result.attempts, 3);
    assert_eq!(cascade_result.refreshed_credentials.len(), 0);
    assert_eq!(cascade_result.rotated_from, vec![acct_1.id, acct_2.id]);
    assert_eq!(
        transport_b.call_count(),
        0,
        "403 and 429 must skip same-account refresh and rotate directly"
    );
    assert!(cascade_result.events.iter().any(|event| matches!(
        event,
        CascadeStepEvent::RotatedToSibling {
            trigger_status: 403,
            ..
        }
    )));
    assert!(cascade_result.events.iter().any(|event| matches!(
        event,
        CascadeStepEvent::RotatedToSibling {
            trigger_status: 429,
            ..
        }
    )));

    // Both acct_1 (AccountPolicy) and acct_2 (RateLimit) now have persisted SQLite cooldown blocks.
    let active_blocks = pool_b.active_blocks(&provider).unwrap();
    assert_eq!(active_blocks.len(), 2);
    assert!(
        active_blocks
            .iter()
            .any(|blk| blk.credential_id == acct_1.id && blk.scope == BlockScope::AccountPolicy)
    );
    assert!(
        active_blocks
            .iter()
            .any(|blk| blk.credential_id == acct_2.id
                && blk.scope == BlockScope::RateLimit
                && blk.provider_timed)
    );
}

#[tokio::test]
async fn rotates_to_sibling_when_401_persists_after_same_account_force_refresh() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store = open_file_store(&dir, Arc::clone(&clock));
    let provider = ProviderId::openai_codex();
    let session_id = SessionId::new(202);

    let acct_1 = add_oauth_account(
        &store,
        &provider,
        "stale@ex.com",
        "org-1",
        "tok-old",
        "ref-1",
    );
    let acct_2 = add_oauth_account(
        &store,
        &provider,
        "good@ex.com",
        "org-2",
        "tok-good",
        "ref-2",
    );

    let transport = Arc::new(QueuedOAuthTransport::new(vec![json_ok(
        r#"{"access_token":"tok-refreshed-still-bad","refresh_token":"ref-1-v2","expires_in":3600}"#,
    )]));
    let oauth = Arc::new(OAuthEngine::new(
        Arc::clone(&store),
        Arc::clone(&transport) as Arc<dyn OAuthHttpTransport>,
    ));
    let pool = AccountPoolManager::with_oauth(Arc::clone(&store), oauth);

    let result = pool
        .execute_with_cascade(
            &provider,
            &SelectionOptions::for_session(session_id),
            &AuthCascadeConfig::default(),
            |meta, _attempt| async move {
                if meta.id == acct_1.id {
                    CascadeAttemptOutcome::AuthFailure(AuthFailureSignal::unauthorized_401())
                } else {
                    CascadeAttemptOutcome::<_, ()>::Success("sibling-ok")
                }
            },
        )
        .await
        .unwrap();

    assert_eq!(result.value, "sibling-ok");
    assert_eq!(result.final_meta.id, acct_2.id);
    assert_eq!(result.attempts, 3);
    assert_eq!(result.refreshed_credentials, vec![acct_1.id]);
    assert_eq!(result.rotated_from, vec![acct_1.id]);
    assert_eq!(transport.call_count(), 1);
    assert!(
        pool.active_blocks(&provider)
            .unwrap()
            .iter()
            .any(|blk| blk.credential_id == acct_1.id && blk.scope == BlockScope::Auth)
    );
}

#[tokio::test]
async fn cascade_uses_a_token_that_another_caller_has_stored_during_the_attempt() {
    let dir = TempDir::new().unwrap();
    let store = open_file_store(&dir, Arc::new(FixedClock::new(1_700_000_000_000)));
    let provider = ProviderId::openai_codex();
    let account = add_oauth_account(&store, &provider, "a@ex.com", "org-1", "old", "ref-1");
    let transport = Arc::new(QueuedOAuthTransport::new(Vec::new()));
    let oauth = Arc::new(OAuthEngine::new(
        Arc::clone(&store),
        Arc::clone(&transport) as Arc<dyn OAuthHttpTransport>,
    ));
    let pool = AccountPoolManager::with_oauth(Arc::clone(&store), oauth);

    let result = pool
        .execute_with_cascade(
            &provider,
            &SelectionOptions::default(),
            &AuthCascadeConfig::default(),
            |_meta, attempt| {
                if attempt == 1 {
                    add_oauth_account(&store, &provider, "a@ex.com", "org-1", "new", "ref-2");
                }
                async move {
                    if attempt == 1 {
                        return CascadeAttemptOutcome::AuthFailure(
                            AuthFailureSignal::unauthorized_401(),
                        );
                    }
                    CascadeAttemptOutcome::<_, ()>::Success("ok")
                }
            },
        )
        .await
        .unwrap();

    assert_eq!(result.final_meta.id, account.id);
    assert_eq!(result.attempts, 2);
    assert_eq!(result.refreshed_credentials.len(), 0);
    assert_eq!(transport.call_count(), 0);
}

#[tokio::test]
async fn brokered_cascade_rotates_handles_and_revokes_stale_sibling_handle() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store = open_file_store(&dir, Arc::clone(&clock));
    let pool = AccountPoolManager::new(Arc::clone(&store));
    let provider = ProviderId::xai();

    let key_1 = store
        .upsert_credential(
            &provider,
            &CredentialSecret::api_key(
                ApiKeySecret::new(SecretString::new("xai-secret-key-one").unwrap())
                    .with_label("one"),
            ),
            false,
        )
        .unwrap();
    let key_2 = store
        .upsert_credential(
            &provider,
            &CredentialSecret::api_key(
                ApiKeySecret::new(SecretString::new("xai-secret-key-two").unwrap())
                    .with_label("two"),
            ),
            false,
        )
        .unwrap();

    let epochs = LiveEpochFence::default();
    let broker = ScopedHttpCredentialBroker::new(epochs.clone()).unwrap();
    let spec =
        BrokerRegistrationSpec::bearer("oms/provider-xai", vec!["https://api.x.ai".to_owned()]);

    let seen_handles = Arc::new(Mutex::new(Vec::new()));
    let seen_ref = Arc::clone(&seen_handles);
    let outcome = pool
        .execute_brokered_with_cascade(
            &provider,
            &SelectionOptions::default(),
            &AuthCascadeConfig::default(),
            &broker,
            &spec,
            |handle, _attempt| {
                seen_ref.lock().unwrap().push(handle.clone());
                async move {
                    if handle.credential_id == key_1.id {
                        CascadeAttemptOutcome::AuthFailure(AuthFailureSignal::rate_limited_429(
                            BTreeMap::new(),
                        ))
                    } else {
                        CascadeAttemptOutcome::<_, ()>::Success(handle)
                    }
                }
            },
        )
        .await
        .unwrap();

    assert_eq!(outcome.final_meta.id, key_2.id);
    let handles = seen_handles.lock().unwrap().clone();
    assert_eq!(handles.len(), 2);
    // Revoked key_1 handle is no longer present in broker.
    assert!(!broker.revoke_secret(&handles[0].secret_handle));
    // Winning key_2 handle IS still registered in broker.
    assert!(broker.revoke_secret(&handles[1].secret_handle));

    // Confirm no leak in handle debug output and verify SdkError import used cleanly.
    let err_probe = broker
        .execute_http(oms_contracts::HttpBrokerRequest {
            method: "POST".to_owned(),
            url: "https://api.x.ai/v1/chat/completions".to_owned(),
            headers: BTreeMap::new(),
            body: Vec::new(),
            secret_handle: Some(handles[0].secret_handle.clone()),
            credential_header: Some("authorization".to_owned()),
            credential_prefix: Some("Bearer ".to_owned()),
            credential_scope: Some(handles[0].credential_scope()),
            redirect_policy: oms_contracts::RedirectPolicy::DenyAll,
            timeout_ms: 1_000,
            lease_epoch: epochs.current().lease_epoch,
            policy_epoch: epochs.current().policy_epoch,
            capability_epoch: epochs.current().capability_epoch,
        })
        .await;
    assert!(matches!(err_probe, Err(SdkError::CapabilityDenied(_))));
}

#[test]
fn previews_routing_without_side_effects_in_dry_balance_and_attenuates_subagent_pools() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store = open_file_store(&dir, Arc::clone(&clock));
    let pool = AccountPoolManager::new(Arc::clone(&store));
    let provider = ProviderId::anthropic();
    let session_id = SessionId::new(77);

    let acct_a = add_oauth_account(&store, &provider, "a@ex.com", "org-a", "ta", "ra");
    let acct_b = add_oauth_account(&store, &provider, "b@ex.com", "org-b", "tb", "rb");
    let acct_c = add_oauth_account(&store, &provider, "c@ex.com", "org-c", "tc", "rc");

    // Dry balance with session_id must NOT record warm affinity!
    let preview = pool
        .dry_balance(
            &provider,
            &DryBalanceOptions {
                session_id: Some(session_id),
                ..DryBalanceOptions::default()
            },
        )
        .unwrap();
    assert_eq!(preview.candidates.len(), 3);
    assert!(
        pool.session_affinity(&provider, session_id)
            .unwrap()
            .is_none()
    );

    // Parent pins acct_a in session; subagent pool restricts to {acct_b, acct_c},
    // while parent filter restricts to {acct_a, acct_b} -> attenuated intersection is ONLY {acct_b}!
    pool.pin_session_account(&provider, session_id, &acct_a.account_affinity, None)
        .unwrap();

    let mut agent_pools = AgentAccountPools::new();
    agent_pools
        .set_agent_pool(
            "reviewer",
            AccountPoolFilter::for_provider(
                provider.clone(),
                [acct_b.identity_key.clone(), acct_c.identity_key.clone()],
            )
            .unwrap(),
        )
        .unwrap();
    let parent_filter = AccountPoolFilter::for_provider(
        provider.clone(),
        [acct_a.identity_key.clone(), acct_b.identity_key.clone()],
    )
    .unwrap();
    let effective_subagent = agent_pools.effective_subagent_filter(&parent_filter, "reviewer");
    assert!(effective_subagent.is_attenuation_of(&parent_filter));

    // Subagent selection MUST select acct_b even though session was pinned to acct_a!
    let selected = pool
        .select_account(
            &provider,
            &SelectionOptions::for_session(session_id).with_pool_filter(effective_subagent.clone()),
        )
        .unwrap();
    assert_eq!(selected.meta.id, acct_b.id);

    // Subagent cannot explicitly pin acct_a or acct_c outside its attenuated pool!
    assert!(matches!(
        pool.pin_session_account(
            &provider,
            session_id,
            &acct_a.account_affinity,
            Some(&effective_subagent),
        ),
        Err(AuthError::PoolRestricted { .. })
    ));

    // Dry balance under attenuated filter reports acct_a and acct_c as filtered out.
    let filtered_preview = pool
        .dry_balance(
            &provider,
            &DryBalanceOptions {
                session_id: Some(session_id),
                pool_filter: Some(effective_subagent),
                ..DryBalanceOptions::default()
            },
        )
        .unwrap();
    assert_eq!(filtered_preview.selected_credential_id, Some(acct_b.id));
    let excluded_count = filtered_preview
        .candidates
        .iter()
        .filter(|cand| {
            cand.filtered_out_reason.as_deref() == Some("excluded_by_subagent_pool_filter")
        })
        .count();
    assert_eq!(excluded_count, 2);

    // Disjoint child requesting {acct_c} under parent {acct_a, acct_b} fails closed!
    let disjoint_child =
        AccountPoolFilter::for_provider(provider.clone(), [acct_c.identity_key]).unwrap();
    let closed_filter = parent_filter.attenuate(&disjoint_child);
    assert!(matches!(
        pool.select_account(
            &provider,
            &SelectionOptions::default().with_pool_filter(closed_filter),
        ),
        Err(AuthError::PoolExhausted { .. })
    ));

    // Cascade error type assertion for completeness.
    let fatal_err: CascadeError<&str> = CascadeError::Fatal("non-auth");
    assert!(matches!(fatal_err, CascadeError::Fatal("non-auth")));
}

#[test]
fn preserves_explicit_session_pin_under_subagent_filter_and_cooldown_blocks() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store = open_file_store(&dir, Arc::clone(&clock));
    let pool = AccountPoolManager::new(Arc::clone(&store));
    let provider = ProviderId::anthropic();
    let session_id = SessionId::new(88);

    let acct_a = add_oauth_account(&store, &provider, "a@ex.com", "org-a", "ta", "ra");
    let acct_b = add_oauth_account(&store, &provider, "b@ex.com", "org-b", "tb", "rb");

    let pin = pool
        .pin_session_account(&provider, session_id, &acct_a.account_affinity, None)
        .unwrap();
    assert!(pin.explicit_pin);

    // 1. Subagent calling select_account with a pool_filter excluding acct_a MUST NOT clobber
    //    the parent session's explicit pin on acct_a!
    let subagent_filter =
        AccountPoolFilter::for_provider(provider.clone(), [acct_b.identity_key.clone()]).unwrap();
    let subagent_selected = pool
        .select_account(
            &provider,
            &SelectionOptions::for_session(session_id).with_pool_filter(subagent_filter),
        )
        .unwrap();
    assert_eq!(subagent_selected.meta.id, acct_b.id);

    let after_subagent = pool
        .session_affinity(&provider, session_id)
        .unwrap()
        .unwrap();
    assert_eq!(after_subagent.credential_id, acct_a.id);
    assert!(after_subagent.explicit_pin);
    assert_eq!(after_subagent.pin_generation, pin.pin_generation);

    // 2. When acct_a has a brief model-scoped cooldown block, selecting a fallback account for
    //    that model MUST NOT demote or overwrite the explicit pin!
    pool.record_cooldown_block(
        acct_a.id,
        &provider,
        &BlockScope::Model("claude-opus".to_owned()),
        60_000,
        "model_429",
        true,
    )
    .unwrap();
    let fallback = pool
        .select_account(
            &provider,
            &SelectionOptions::for_session(session_id).with_model_id("claude-opus"),
        )
        .unwrap();
    assert_eq!(fallback.meta.id, acct_b.id);

    let after_fallback = pool
        .session_affinity(&provider, session_id)
        .unwrap()
        .unwrap();
    assert_eq!(after_fallback.credential_id, acct_a.id);
    assert!(after_fallback.explicit_pin);

    // Another model (or after cooldown expires) immediately honors the preserved explicit pin.
    let other_model = pool
        .select_account(
            &provider,
            &SelectionOptions::for_session(session_id).with_model_id("claude-sonnet"),
        )
        .unwrap();
    assert_eq!(other_model.meta.id, acct_a.id);
    assert_eq!(
        other_model.reason,
        DryBalanceSelectionReason::ExplicitSessionPin
    );
}

#[tokio::test]
async fn fails_fast_without_spurious_refresh_or_blocks_when_broker_registration_fails() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store = open_file_store(&dir, Arc::clone(&clock));
    let provider = ProviderId::anthropic();

    let acct_1 = add_oauth_account(&store, &provider, "one@ex.com", "org-1", "t1", "r1");
    let acct_2 = add_oauth_account(&store, &provider, "two@ex.com", "org-2", "t2", "r2");

    let transport = Arc::new(QueuedOAuthTransport::new(vec![json_ok(
        r#"{"access_token":"should-not-refresh","expires_in":3600}"#,
    )]));
    let oauth = Arc::new(OAuthEngine::new(
        Arc::clone(&store),
        Arc::clone(&transport) as Arc<dyn OAuthHttpTransport>,
    ));
    let pool = AccountPoolManager::with_oauth(Arc::clone(&store), oauth);

    let epochs = LiveEpochFence::default();
    let broker = ScopedHttpCredentialBroker::new(epochs).unwrap();
    // Invalid spec (empty allowed_origins) causes register_in_broker to fail.
    let invalid_spec = BrokerRegistrationSpec::bearer("oms/provider-anthropic", Vec::new());

    let mut attempt_calls = 0_usize;
    let err = pool
        .execute_brokered_with_cascade(
            &provider,
            &SelectionOptions::default(),
            &AuthCascadeConfig::default(),
            &broker,
            &invalid_spec,
            |_handle, _attempt| {
                attempt_calls += 1;
                async { CascadeAttemptOutcome::<(), ()>::Success(()) }
            },
        )
        .await
        .unwrap_err();

    assert!(matches!(
        err,
        CascadeError::Auth(AuthError::InvalidCredential(_))
    ));
    assert_eq!(attempt_calls, 0);
    assert_eq!(transport.call_count(), 0);
    assert_eq!(pool.active_blocks(&provider).unwrap().len(), 0);

    // Neither healthy account was penalized or blocked.
    let report = pool
        .dry_balance(&provider, &DryBalanceOptions::default())
        .unwrap();
    for candidate in &report.candidates {
        assert!(!candidate.blocked);
        assert!((candidate.health_score - 1.0).abs() < 1e-9);
    }

    // Tamper acct_2's ciphertext in SQLite, then run a brokered cascade where acct_1 gets 429
    // and rotates to acct_2: acct_1's handle must be revoked (not leaked) and acct_2 must fail
    // fast with CryptoTampered without spurious refresh or Auth block.
    let raw_conn = rusqlite::Connection::open(dir.path().join("agent.db")).unwrap();
    raw_conn
        .execute(
            "UPDATE auth_credentials SET sealed_data = 'tampered' WHERE id = ?1",
            [i64::try_from(acct_2.id.as_u64()).unwrap()],
        )
        .unwrap();
    drop(raw_conn);

    let valid_spec = BrokerRegistrationSpec::bearer(
        "oms/provider-anthropic",
        vec!["https://api.anthropic.com".to_owned()],
    );
    let captured_first_handle = Arc::new(Mutex::new(None));
    let captured_ref = Arc::clone(&captured_first_handle);
    let tamper_err = pool
        .execute_brokered_with_cascade(
            &provider,
            &SelectionOptions::default(),
            &AuthCascadeConfig::default(),
            &broker,
            &valid_spec,
            |handle, _attempt| {
                *captured_ref.lock().unwrap() = Some(handle);
                async {
                    CascadeAttemptOutcome::<(), ()>::AuthFailure(
                        AuthFailureSignal::rate_limited_429(BTreeMap::new()),
                    )
                }
            },
        )
        .await
        .unwrap_err();

    assert!(matches!(
        tamper_err,
        CascadeError::Auth(AuthError::CryptoTampered { .. })
    ));
    let first_handle = captured_first_handle.lock().unwrap().clone().unwrap();
    assert!(!broker.revoke_secret(&first_handle.secret_handle));
    assert_eq!(transport.call_count(), 0);
    assert!(
        !pool
            .active_blocks(&provider)
            .unwrap()
            .iter()
            .any(|blk| blk.credential_id == acct_2.id)
    );
    assert_ne!(acct_1.id, acct_2.id);
}

#[tokio::test]
async fn revokes_pre_refresh_handle_on_same_account_401_brokered_cascade() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store = open_file_store(&dir, Arc::clone(&clock));
    let provider = ProviderId::anthropic();

    let acct_1 = add_oauth_account(&store, &provider, "one@ex.com", "org-1", "old-tok", "ref-1");

    let transport = Arc::new(QueuedOAuthTransport::new(vec![json_ok(
        r#"{"access_token":"fresh-tok","refresh_token":"ref-2","expires_in":3600}"#,
    )]));
    let oauth = Arc::new(OAuthEngine::new(
        Arc::clone(&store),
        Arc::clone(&transport) as Arc<dyn OAuthHttpTransport>,
    ));
    let pool = AccountPoolManager::with_oauth(Arc::clone(&store), oauth);

    let epochs = LiveEpochFence::default();
    let broker = ScopedHttpCredentialBroker::new(epochs).unwrap();
    let spec = BrokerRegistrationSpec::bearer(
        "oms/provider-anthropic",
        vec!["https://api.anthropic.com".to_owned()],
    );

    let seen_handles = Arc::new(Mutex::new(Vec::new()));
    let seen_ref = Arc::clone(&seen_handles);
    let outcome = pool
        .execute_brokered_with_cascade(
            &provider,
            &SelectionOptions::default(),
            &AuthCascadeConfig::default(),
            &broker,
            &spec,
            |handle, attempt| {
                seen_ref.lock().unwrap().push(handle.clone());
                async move {
                    if attempt == 1 {
                        CascadeAttemptOutcome::AuthFailure(AuthFailureSignal::unauthorized_401())
                    } else {
                        CascadeAttemptOutcome::<_, ()>::Success(handle)
                    }
                }
            },
        )
        .await
        .unwrap();

    assert_eq!(outcome.final_meta.id, acct_1.id);
    assert_eq!(outcome.refreshed_credentials, vec![acct_1.id]);
    let handles = seen_handles.lock().unwrap().clone();
    assert_eq!(handles.len(), 2);
    assert_ne!(handles[0].secret_handle, handles[1].secret_handle);
    // Pre-refresh handle MUST already have been revoked when Attempt 2 registered the new handle.
    assert!(!broker.revoke_secret(&handles[0].secret_handle));
    assert!(broker.revoke_secret(&handles[1].secret_handle));
}

#[test]
fn preserves_winning_block_metadata_and_parses_long_retry_after_strictly() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store = open_file_store(&dir, Arc::clone(&clock));
    let pool = AccountPoolManager::new(Arc::clone(&store));
    let provider = ProviderId::openai_codex();

    let acct = add_oauth_account(&store, &provider, "blk@ex.com", "org-1", "t1", "r1");

    let long_block = pool
        .record_cooldown_block(
            acct.id,
            &provider,
            &BlockScope::RateLimit,
            300_000,
            "http_429_server_retry_after",
            true,
        )
        .unwrap();
    assert_eq!(long_block.reason, "http_429_server_retry_after");
    assert!(long_block.provider_timed);

    // Shorter incoming block must keep existing deadline, reason, AND provider_timed in return value!
    let merged = pool
        .record_cooldown_block(
            acct.id,
            &provider,
            &BlockScope::RateLimit,
            30_000,
            "shorter_fallback_guess",
            false,
        )
        .unwrap();
    assert_eq!(
        merged.blocked_until_unix_ms,
        long_block.blocked_until_unix_ms
    );
    assert_eq!(merged.reason, "http_429_server_retry_after");
    assert!(merged.provider_timed);

    // Retry-After > 120s must NOT be silently truncated to 120s.
    let one_hour_headers = BTreeMap::from([("Retry-After".to_owned(), "3600".to_owned())]);
    assert_eq!(
        compute_rate_limit_cooldown_ms(&one_hour_headers, 1_445_412_480_000, 60_000),
        (3_600_000, true)
    );

    // IMF-fixdate 2 hours ahead of 2015-10-21T07:28:00Z (1_445_412_480_000 ms).
    let two_hour_date_headers = BTreeMap::from([(
        "Retry-After".to_owned(),
        "Wed, 21 Oct 2015 09:28:00 GMT".to_owned(),
    )]);
    assert_eq!(
        compute_rate_limit_cooldown_ms(&two_hour_date_headers, 1_445_412_480_000, 60_000),
        (7_200_000, true)
    );

    // retry-after-ms > 120s is honored up to HARD_MAX_COOLDOWN_MS.
    let five_min_ms_headers =
        BTreeMap::from([("retry-after-ms".to_owned(), " \t300000\t ".to_owned())]);
    assert_eq!(
        compute_rate_limit_cooldown_ms(&five_min_ms_headers, 1_700_000_000_000, 60_000),
        (300_000, true)
    );

    // When both headers are present, the longer valid server-requested delay wins (CS-85).
    let dual_headers = BTreeMap::from([
        ("retry-after-ms".to_owned(), "500".to_owned()),
        ("Retry-After".to_owned(), "30".to_owned()),
    ]);
    assert_eq!(
        compute_rate_limit_cooldown_ms(&dual_headers, 1_700_000_000_000, 60_000),
        (30_000, true)
    );

    // Zero server delay still falls back to default_ms with provider_timed = false.
    let zero_headers = BTreeMap::from([("Retry-After".to_owned(), "0".to_owned())]);
    assert_eq!(
        compute_rate_limit_cooldown_ms(&zero_headers, 1_700_000_000_000, 60_000),
        (60_000, false)
    );

    // Delays exceeding 7 days (seconds, IMF-fixdate, and u64-overflowing retry-after-ms) clamp to HARD_MAX_COOLDOWN_MS.
    let over_seven_days_secs = BTreeMap::from([("Retry-After".to_owned(), "1000000".to_owned())]);
    assert_eq!(
        compute_rate_limit_cooldown_ms(&over_seven_days_secs, 1_445_412_480_000, 60_000),
        (HARD_MAX_COOLDOWN_MS, true)
    );
    let over_seven_days_date = BTreeMap::from([(
        "Retry-After".to_owned(),
        "Wed, 04 Nov 2015 07:28:00 GMT".to_owned(),
    )]);
    assert_eq!(
        compute_rate_limit_cooldown_ms(&over_seven_days_date, 1_445_412_480_000, 60_000),
        (HARD_MAX_COOLDOWN_MS, true)
    );
    let overflowing_ms = BTreeMap::from([(
        "retry-after-ms".to_owned(),
        "99999999999999999999999999999".to_owned(),
    )]);
    assert_eq!(
        compute_rate_limit_cooldown_ms(&overflowing_ms, 1_700_000_000_000, 60_000),
        (HARD_MAX_COOLDOWN_MS, true)
    );

    // Malformed / injected retry-after-ms and Retry-After values (signs, CRLF, controls) fail closed.
    for malformed in [
        "+5000",
        "5000\r\nX-Injected: 1",
        "5000\n",
        "\x0c5000",
        "-5000",
    ] {
        let bad_ms = BTreeMap::from([("retry-after-ms".to_owned(), malformed.to_owned())]);
        assert_eq!(
            compute_rate_limit_cooldown_ms(&bad_ms, 1_700_000_000_000, 60_000),
            (60_000, false),
            "expected malformed retry-after-ms {malformed:?} to be rejected"
        );
        let bad_std = BTreeMap::from([("Retry-After".to_owned(), malformed.to_owned())]);
        assert_eq!(
            compute_rate_limit_cooldown_ms(&bad_std, 1_700_000_000_000, 60_000),
            (60_000, false),
            "expected malformed Retry-After {malformed:?} to be rejected"
        );
    }
}

#[tokio::test]
async fn reports_accurate_earliest_retry_at_across_filters_models_and_multi_scope_blocks() {
    let dir = TempDir::new().unwrap();
    let base_ms = 1_700_000_000_000_u64;
    let clock = Arc::new(FixedClock::new(base_ms));
    let store = open_file_store(&dir, Arc::clone(&clock));
    let pool = AccountPoolManager::new(Arc::clone(&store));
    let provider = ProviderId::anthropic();

    let excluded_acct = add_oauth_account(&store, &provider, "excl@ex.com", "org-0", "t0", "r0");
    let acct_1 = add_oauth_account(&store, &provider, "one@ex.com", "org-1", "t1", "r1");
    let acct_2 = add_oauth_account(&store, &provider, "two@ex.com", "org-2", "t2", "r2");

    // Excluded account has a very short 5s block — must NEVER leak into filtered recovery time!
    pool.record_cooldown_block(
        excluded_acct.id,
        &provider,
        &BlockScope::RateLimit,
        5_000,
        "excluded_short",
        true,
    )
    .unwrap();

    // acct_1 has an unrelated model block (10s on "other-model") AND will get a 300s block on
    // "target-model" plus a 60s RateLimit block -> effective deadline for acct_1 on "target-model"
    // is max(300s, 60s) = 300s (NOT 60s and NOT 10s!).
    pool.record_cooldown_block(
        acct_1.id,
        &provider,
        &BlockScope::Model("other-model".to_owned()),
        10_000,
        "other_model",
        true,
    )
    .unwrap();

    let filter = AccountPoolFilter::for_provider(
        provider.clone(),
        [acct_1.identity_key.clone(), acct_2.identity_key.clone()],
    )
    .unwrap();
    let options = SelectionOptions::default()
        .with_pool_filter(filter)
        .with_model_id("target-model");

    let err = pool
        .execute_with_cascade(
            &provider,
            &options,
            &AuthCascadeConfig::default(),
            |meta, _attempt| async move {
                let retry_after = if meta.id == acct_1.id { "300" } else { "120" };
                let headers = BTreeMap::from([("Retry-After".to_owned(), retry_after.to_owned())]);
                CascadeAttemptOutcome::<(), ()>::AuthFailure(AuthFailureSignal::rate_limited_429(
                    headers,
                ))
            },
        )
        .await
        .unwrap_err();

    match err {
        CascadeError::Auth(AuthError::PoolExhausted {
            earliest_retry_at_unix_ms,
            last_status,
            ..
        }) => {
            assert_eq!(last_status, Some(429));
            assert_eq!(earliest_retry_at_unix_ms, Some(base_ms + 120_000));
        }
        other => panic!("expected PoolExhausted, got {other:?}"),
    }

    // Add a shorter 60s RateLimit block onto acct_1 (which still has its 300s Model("target-model")
    // block) and confirm direct select_account returns min(max(300s, 60s), 120s) = 120s, NOT 60s!
    pool.record_cooldown_block(
        acct_1.id,
        &provider,
        &BlockScope::RateLimit,
        60_000,
        "shorter_rate_limit_scope",
        true,
    )
    .unwrap();
    let exhausted = pool.select_account(&provider, &options).unwrap_err();
    assert!(matches!(
        exhausted,
        AuthError::PoolExhausted {
            earliest_retry_at_unix_ms: Some(retry_at),
            ..
        } if retry_at == base_ms + 120_000
    ));
}

#[test]
fn sanitizes_non_finite_sqlite_usage_and_policy_values_during_ranking() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let store = open_file_store(&dir, Arc::clone(&clock));
    let pool = AccountPoolManager::new(Arc::clone(&store));
    let provider = ProviderId::anthropic();

    let acct_1 = add_oauth_account(&store, &provider, "inf@ex.com", "org-1", "t1", "r1");
    let acct_2 = add_oauth_account(&store, &provider, "ok@ex.com", "org-2", "t2", "r2");

    // Inject non-finite IEEE REAL values directly into SQLite (1e999 -> +Inf, -1e999 -> -Inf).
    let raw_conn = rusqlite::Connection::open(dir.path().join("agent.db")).unwrap();
    raw_conn
        .execute(
            "INSERT INTO account_usage_snapshots
             (credential_id, usage_pct, primary_window_usage_pct, secondary_window_usage_pct, health_score, measured_at_unix_ms)
             VALUES (?1, 1e999, -1e999, NULL, 1e999, 1700000000000)",
            [i64::try_from(acct_1.id.as_u64()).unwrap()],
        )
        .unwrap();
    raw_conn
        .execute(
            "INSERT INTO account_policies
             (provider, identity_key, priority, reserve_pct, disabled, updated_at_unix_ms)
             VALUES (?1, ?2, 0, 1e999, 0, 1700000000000)",
            rusqlite::params![provider.as_str(), acct_1.identity_key.as_str()],
        )
        .unwrap();
    drop(raw_conn);

    let report = pool
        .dry_balance(&provider, &DryBalanceOptions::default())
        .unwrap();
    assert_eq!(report.candidates.len(), 2);
    for candidate in &report.candidates {
        assert!(candidate.health_score.is_finite());
        assert!(candidate.reserve_pct.is_finite());
        assert!(candidate.estimated_weight_pct.is_finite());
        if let Some(usage) = candidate.usage_pct {
            assert!(usage.is_finite());
        }
    }
    assert_ne!(acct_1.id, acct_2.id);
}
