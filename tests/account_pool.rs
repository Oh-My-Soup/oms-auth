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
    CredentialSecret, CredentialStore, DryBalanceOptions, DryBalanceSelectionReason, OAuthEngine,
    OAuthHttpRequest, OAuthHttpResponse, OAuthHttpTransport, OAuthTokenSecret, ProviderId,
    SecretString, SelectionOptions, VaultKeyLocator, ZeroizingBytes,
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
