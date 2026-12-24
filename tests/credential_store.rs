//! Integration tests for encrypted SQLite credential storage (`agent.db`), AES-256-GCM +
//! HKDF-SHA256 tamper rejection, master-key rotation, encrypted bundle export/import,
//! `ScopedHttpCredentialBroker` opaque handle registration, and secret `Debug` redaction (`[P0-02]`).

use std::{collections::BTreeMap, sync::Arc};

use oms_auth::{
    ApiKeySecret, AuthError, BUNDLE_FORMAT_VERSION, BrokerRegistrationSpec,
    CallbackAuthorizationCode, CredentialCipher, CredentialSecret, CredentialStore,
    CustomHeadersSecret, DeviceCodeGrant, DeviceCodePrompt, EncryptedCredentialBundle, ImportMode,
    MAX_BUNDLE_PLAINTEXT_BYTES, OAuthHttpRequest, OAuthHttpResponse, OAuthState, OAuthTokenSecret,
    PkcePair, ProviderId, SecretString, VaultKeyLocator, ZeroizingBytes, revoke_brokered_handle,
};
use oms_contracts::{HttpBrokerRequest, RedirectPolicy};
use oms_platform_user::vault::{MasterKeyBytes, MasterKeyStore, PrivateFileKeyStore};
use oms_sdk::{Clock as _, FixedClock, HttpCredentialBroker as _, SdkError};
use oms_security_runtime::{LiveEpochFence, ScopedHttpCredentialBroker};
use rusqlite::Connection;
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
};

fn open_test_store(
    dir: &TempDir,
    clock: Arc<FixedClock>,
) -> (
    CredentialStore,
    Arc<PrivateFileKeyStore>,
    std::path::PathBuf,
) {
    let vault_dir = dir.path().join("vault");
    let db_path = dir.path().join("agent.db");
    let key_store = Arc::new(PrivateFileKeyStore::new(vault_dir));
    let store = CredentialStore::open_with_clock(
        &db_path,
        Arc::clone(&key_store) as Arc<dyn MasterKeyStore>,
        VaultKeyLocator::default(),
        clock,
    )
    .unwrap();
    (store, key_store, db_path)
}

#[test]
fn stores_and_reopens_api_key_oauth_and_custom_headers_encrypted_at_rest() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let (store, key_store, db_path) = open_test_store(&dir, Arc::clone(&clock));

    let raw_api_key = "sk-live-secret-api-key-987654321";
    let raw_api_header = "tenant-secret-header-value-1111";
    let raw_access = "oat-live-access-token-abcdef123456";
    let raw_refresh = "ort-live-refresh-token-zyxwvu654321";
    let raw_gateway_hdr = "gw-secret-token-44445555";

    let api_secret = CredentialSecret::api_key(
        ApiKeySecret::new(SecretString::new(raw_api_key).unwrap())
            .with_label("prod-key")
            .with_base_url("https://api.openai.com/v1")
            .with_custom_header("X-Tenant-Auth", SecretString::new(raw_api_header).unwrap())
            .unwrap(),
    );
    let api_meta = store
        .upsert_credential(&ProviderId::openai_codex(), &api_secret, false)
        .unwrap();

    let oauth_secret = CredentialSecret::oauth(
        OAuthTokenSecret::new(SecretString::new(raw_access).unwrap())
            .with_refresh_token(SecretString::new(raw_refresh).unwrap())
            .with_expires_at_unix_ms(1_700_003_600_000)
            .with_scopes(vec!["user:inference".to_owned(), "user:profile".to_owned()])
            .with_account_id("acct-uuid-001")
            .with_email("Alice@Example.com")
            .with_label("work-max")
            .with_org_id("org-99")
            .with_org_name("Acme Corp"),
    );
    let oauth_meta = store
        .upsert_credential(&ProviderId::anthropic(), &oauth_secret, true)
        .unwrap();

    let custom_secret = CredentialSecret::custom_headers(
        CustomHeadersSecret::new(BTreeMap::from([(
            "X-Enterprise-Gateway".to_owned(),
            SecretString::new(raw_gateway_hdr).unwrap(),
        )]))
        .unwrap()
        .with_label("corp-gateway"),
    );
    let custom_meta = store
        .upsert_credential(
            &ProviderId::new("custom-gw").unwrap(),
            &custom_secret,
            false,
        )
        .unwrap();

    // Inspect raw SQLite columns and file bytes directly to confirm zero plaintext leakage on disk.
    let raw_conn = Connection::open(&db_path).unwrap();
    let mut stmt = raw_conn
        .prepare("SELECT sealed_data, salt, identity_key FROM auth_credentials")
        .unwrap();
    let rows: Vec<(String, String, String)> = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(rows.len(), 3);
    for (sealed, salt, identity) in &rows {
        assert_ne!(sealed, "");
        assert_ne!(salt, "");
        for forbidden in [
            raw_api_key,
            raw_api_header,
            raw_access,
            raw_refresh,
            raw_gateway_hdr,
        ] {
            assert!(!sealed.contains(forbidden));
            assert!(!identity.contains(forbidden));
        }
    }
    drop(stmt);
    drop(raw_conn);

    let db_bytes = std::fs::read(&db_path).unwrap();
    for forbidden in [
        raw_api_key,
        raw_api_header,
        raw_access,
        raw_refresh,
        raw_gateway_hdr,
    ] {
        assert!(
            !db_bytes
                .windows(forbidden.len())
                .any(|window| window == forbidden.as_bytes()),
            "raw secret bytes must never appear in agent.db"
        );
    }

    drop(store);

    // Reopen store from disk with the same PrivateFileKeyStore and verify exact decryption.
    let reopened = CredentialStore::open_with_clock(
        &db_path,
        key_store as Arc<dyn MasterKeyStore>,
        VaultKeyLocator::default(),
        clock,
    )
    .unwrap();

    let (reloaded_api_meta, reloaded_api_secret) = reopened.load_secret(api_meta.id).unwrap();
    assert_eq!(reloaded_api_meta.label.as_deref(), Some("prod-key"));
    assert_eq!(reloaded_api_secret, api_secret);

    let (reloaded_oauth_meta, reloaded_oauth_secret) = reopened.load_secret(oauth_meta.id).unwrap();
    assert_eq!(
        reloaded_oauth_meta.identity_key.as_str(),
        "email:alice@example.com|org:org-99"
    );
    assert_eq!(reloaded_oauth_meta.org_name.as_deref(), Some("Acme Corp"));
    assert_eq!(reloaded_oauth_secret, oauth_secret);

    let (reloaded_custom_meta, reloaded_custom_secret) =
        reopened.load_secret(custom_meta.id).unwrap();
    assert_eq!(
        reloaded_custom_meta.custom_header_names,
        vec!["x-enterprise-gateway".to_owned()]
    );
    assert_eq!(reloaded_custom_secret, custom_secret);
}

#[test]
fn rejects_tampered_ciphertext_salt_wrong_key_and_cross_row_transplantation() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let (store, _key_store, db_path) = open_test_store(&dir, Arc::clone(&clock));

    let first_meta = store
        .upsert_credential(
            &ProviderId::anthropic(),
            &CredentialSecret::api_key(
                ApiKeySecret::new(SecretString::new("sk-first-secret-key").unwrap())
                    .with_label("first"),
            ),
            false,
        )
        .unwrap();
    let second_meta = store
        .upsert_credential(
            &ProviderId::openai_codex(),
            &CredentialSecret::api_key(
                ApiKeySecret::new(SecretString::new("sk-second-secret-key").unwrap())
                    .with_label("second"),
            ),
            false,
        )
        .unwrap();

    // Opening the DB with a different master key must fail closed on unseal.
    let wrong_vault = Arc::new(PrivateFileKeyStore::new(dir.path().join("other-vault")));
    let wrong_store = CredentialStore::open_with_clock(
        &db_path,
        wrong_vault as Arc<dyn MasterKeyStore>,
        VaultKeyLocator::default(),
        Arc::clone(&clock) as Arc<dyn oms_sdk::Clock>,
    )
    .unwrap();
    assert!(matches!(
        wrong_store.load_secret(first_meta.id),
        Err(AuthError::CryptoTampered { .. })
    ));

    // Cross-row ciphertext transplantation (copying row 1's sealed_data + salt into row 2)
    // MUST fail closed because row_uuid and provider are bound in AEAD AAD!
    let raw_conn = Connection::open(&db_path).unwrap();
    let (row1_ct, row1_salt): (String, String) = raw_conn
        .query_row(
            "SELECT sealed_data, salt FROM auth_credentials WHERE id = ?1",
            [i64::try_from(first_meta.id.as_u64()).unwrap()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    raw_conn
        .execute(
            "UPDATE auth_credentials SET sealed_data = ?1, salt = ?2 WHERE id = ?3",
            rusqlite::params![
                &row1_ct,
                &row1_salt,
                i64::try_from(second_meta.id.as_u64()).unwrap()
            ],
        )
        .unwrap();
    assert!(matches!(
        store.load_secret(second_meta.id),
        Err(AuthError::CryptoTampered { .. })
    ));

    // Bit-flip tampering on row 1's ciphertext must fail closed.
    let mut corrupted = row1_ct.into_bytes();
    corrupted[4] = if corrupted[4] == b'A' { b'B' } else { b'A' };
    let corrupted_b64 = String::from_utf8(corrupted).unwrap();
    raw_conn
        .execute(
            "UPDATE auth_credentials SET sealed_data = ?1 WHERE id = ?2",
            rusqlite::params![
                &corrupted_b64,
                i64::try_from(first_meta.id.as_u64()).unwrap()
            ],
        )
        .unwrap();
    assert!(matches!(
        store.load_secret(first_meta.id),
        Err(AuthError::CryptoTampered { .. })
    ));
}

#[test]
fn rotates_master_key_atomically_resealing_every_row_with_fresh_salts() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let (store, key_store, db_path) = open_test_store(&dir, Arc::clone(&clock));

    let secret_one = CredentialSecret::api_key(
        ApiKeySecret::new(SecretString::new("sk-rotate-one").unwrap()).with_label("one"),
    );
    let secret_two = CredentialSecret::oauth(
        OAuthTokenSecret::new(SecretString::new("access-rotate-two").unwrap())
            .with_refresh_token(SecretString::new("refresh-rotate-two").unwrap())
            .with_email("bob@example.com"),
    );
    let meta_one = store
        .upsert_credential(&ProviderId::anthropic(), &secret_one, false)
        .unwrap();
    let meta_two = store
        .upsert_credential(&ProviderId::google(), &secret_two, false)
        .unwrap();

    let old_key = key_store
        .load_key(
            oms_auth::DEFAULT_VAULT_SERVICE,
            oms_auth::DEFAULT_VAULT_ACCOUNT,
        )
        .unwrap()
        .unwrap();

    let raw_conn = Connection::open(&db_path).unwrap();
    let before: Vec<(i64, String, String)> = raw_conn
        .prepare("SELECT id, salt, sealed_data FROM auth_credentials ORDER BY id ASC")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();

    clock.advance_ms(5_000);
    let report = store.rotate_master_key().unwrap();
    assert_eq!(report.resealed_rows, 2);
    assert_eq!(report.key_generation, 2);
    assert_ne!(report.previous_key_fingerprint, report.new_key_fingerprint);
    assert_eq!(
        store.active_key_fingerprint().unwrap(),
        report.new_key_fingerprint
    );

    let after: Vec<(i64, String, String)> = raw_conn
        .prepare("SELECT id, salt, sealed_data FROM auth_credentials ORDER BY id ASC")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();

    for (old_row, new_row) in before.iter().zip(after.iter()) {
        assert_eq!(old_row.0, new_row.0);
        assert_ne!(
            old_row.1, new_row.1,
            "rotation must mint fresh per-row salts"
        );
        assert_ne!(
            old_row.2, new_row.2,
            "rotation must produce new ciphertexts"
        );
    }

    // The vault now stores the rotated key, distinct from the old key.
    let rotated_key = key_store
        .load_key(
            oms_auth::DEFAULT_VAULT_SERVICE,
            oms_auth::DEFAULT_VAULT_ACCOUNT,
        )
        .unwrap()
        .unwrap();
    assert_ne!(rotated_key, old_key);

    // Reopening against the rotated vault reads every row back verbatim.
    let reopened = CredentialStore::open_with_clock(
        &db_path,
        key_store as Arc<dyn MasterKeyStore>,
        VaultKeyLocator::default(),
        clock,
    )
    .unwrap();
    assert_eq!(reopened.load_secret(meta_one.id).unwrap().1, secret_one);
    assert_eq!(reopened.load_secret(meta_two.id).unwrap().1, secret_two);
}

#[test]
fn leaves_vault_key_unchanged_when_rotation_detects_tampered_row() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let (store, key_store, db_path) = open_test_store(&dir, Arc::clone(&clock));

    let good_meta = store
        .upsert_credential(
            &ProviderId::anthropic(),
            &CredentialSecret::api_key(
                ApiKeySecret::new(SecretString::new("sk-good-row").unwrap()).with_label("good"),
            ),
            false,
        )
        .unwrap();
    let bad_meta = store
        .upsert_credential(
            &ProviderId::google(),
            &CredentialSecret::api_key(
                ApiKeySecret::new(SecretString::new("sk-bad-row").unwrap()).with_label("bad"),
            ),
            false,
        )
        .unwrap();

    let key_before = key_store
        .load_key(
            oms_auth::DEFAULT_VAULT_SERVICE,
            oms_auth::DEFAULT_VAULT_ACCOUNT,
        )
        .unwrap()
        .unwrap();

    let raw_conn = Connection::open(&db_path).unwrap();
    raw_conn
        .execute(
            "UPDATE auth_credentials SET sealed_data = 'not-valid-ciphertext' WHERE id = ?1",
            [i64::try_from(bad_meta.id.as_u64()).unwrap()],
        )
        .unwrap();

    assert!(matches!(
        store.rotate_master_key(),
        Err(AuthError::CryptoTampered { .. })
    ));

    let key_after = key_store
        .load_key(
            oms_auth::DEFAULT_VAULT_SERVICE,
            oms_auth::DEFAULT_VAULT_ACCOUNT,
        )
        .unwrap()
        .unwrap();
    assert_eq!(key_before, key_after);
    // Uncorrupted row remains readable under the untouched master key.
    assert!(store.load_secret(good_meta.id).is_ok());
}

#[test]
fn exports_and_imports_encrypted_bundle_with_merge_replace_and_tamper_rejection() {
    let dir_src = TempDir::new().unwrap();
    let dir_dst = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let (src_store, _, _) = open_test_store(&dir_src, Arc::clone(&clock));
    let (dst_store, _, _) = open_test_store(&dir_dst, Arc::clone(&clock));

    let secret_a = CredentialSecret::api_key(
        ApiKeySecret::new(SecretString::new("sk-export-secret-alpha").unwrap()).with_label("alpha"),
    );
    let secret_b = CredentialSecret::oauth(
        OAuthTokenSecret::new(SecretString::new("oauth-export-secret-beta").unwrap())
            .with_refresh_token(SecretString::new("refresh-export-secret-beta").unwrap())
            .with_email("beta@example.com")
            .with_org_id("org-beta"),
    );
    src_store
        .upsert_credential(&ProviderId::anthropic(), &secret_a, false)
        .unwrap();
    src_store
        .upsert_credential(&ProviderId::anthropic(), &secret_b, true)
        .unwrap();

    let bundle_key = MasterKeyBytes::generate().unwrap();
    let wrong_key = MasterKeyBytes::generate().unwrap();
    let bundle = src_store.export_bundle(&bundle_key).unwrap();
    assert_eq!(bundle.credential_count, 2);

    // Serialized bundle JSON must never leak plaintext secrets.
    let bundle_json = serde_json::to_string(&bundle).unwrap();
    assert!(!bundle_json.contains("sk-export-secret-alpha"));
    assert!(!bundle_json.contains("oauth-export-secret-beta"));
    assert!(!bundle_json.contains("refresh-export-secret-beta"));

    // Wrong bundle key must fail closed.
    assert!(matches!(
        dst_store.import_bundle(&bundle, &wrong_key, ImportMode::Merge),
        Err(AuthError::CryptoTampered { .. })
    ));

    // Tampered header metadata (bound into AEAD AAD) must fail closed.
    let mut tampered_bundle = bundle.clone();
    tampered_bundle.exported_at_unix_ms = tampered_bundle.exported_at_unix_ms.saturating_add(1);
    assert!(matches!(
        dst_store.import_bundle(&tampered_bundle, &bundle_key, ImportMode::Merge),
        Err(AuthError::CryptoTampered { .. })
    ));

    // Pre-populate destination with an unrelated credential, then merge-import.
    let existing_meta = dst_store
        .upsert_credential(
            &ProviderId::xai(),
            &CredentialSecret::api_key(
                ApiKeySecret::new(SecretString::new("sk-existing-xai").unwrap())
                    .with_label("existing"),
            ),
            false,
        )
        .unwrap();

    let merge_report = dst_store
        .import_bundle(&bundle, &bundle_key, ImportMode::Merge)
        .unwrap();
    assert_eq!(merge_report.total_in_bundle, 2);
    assert_eq!(merge_report.inserted, 2);
    assert_eq!(merge_report.updated, 0);
    assert_eq!(merge_report.removed, 0);
    assert_eq!(dst_store.list_metadata(None).unwrap().len(), 3);
    assert!(dst_store.get_metadata(existing_meta.id).unwrap().is_some());

    // Re-importing in Merge mode updates in place without duplicating rows.
    let remerge_report = dst_store
        .import_bundle(&bundle, &bundle_key, ImportMode::Merge)
        .unwrap();
    assert_eq!(remerge_report.inserted, 0);
    assert_eq!(remerge_report.updated, 2);

    // Importing with ReplaceAll replaces the existing xAI row atomically.
    let replace_report = dst_store
        .import_bundle(&bundle, &bundle_key, ImportMode::ReplaceAll)
        .unwrap();
    assert_eq!(replace_report.removed, 3);
    assert_eq!(replace_report.inserted, 2);
    assert_eq!(dst_store.list_metadata(None).unwrap().len(), 2);
}

#[tokio::test]
async fn registers_credentials_directly_in_http_broker_returning_only_opaque_handles() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let (store, _, _) = open_test_store(&dir, Arc::clone(&clock));

    let raw_token = "sk-broker-only-secret-token-xyz987";
    let raw_custom_hdr = "org-secret-header-abc123";
    let meta = store
        .upsert_credential(
            &ProviderId::anthropic(),
            &CredentialSecret::api_key(
                ApiKeySecret::new(SecretString::new(raw_token).unwrap())
                    .with_label("brokered")
                    .with_custom_header("X-Org-Key", SecretString::new(raw_custom_hdr).unwrap())
                    .unwrap(),
            ),
            false,
        )
        .unwrap();

    // Start local 127.0.0.1 HTTP echo server to verify transport-boundary credential injection.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 4096];
        let read_len = socket.read(&mut buf).await.unwrap();
        let request_text = String::from_utf8_lossy(&buf[..read_len]).into_owned();
        let response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        socket.write_all(response.as_bytes()).await.unwrap();
        request_text
    });

    let origin = format!("http://127.0.0.1:{}", server_addr.port());
    let epochs = LiveEpochFence::default();
    let broker = ScopedHttpCredentialBroker::new(epochs.clone()).unwrap();
    let spec = BrokerRegistrationSpec::bearer("oms/provider-anthropic", vec![origin.clone()])
        .with_allowed_path_prefixes(vec!["/v1/messages".to_owned()]);

    let handle = store.register_in_broker(meta.id, &broker, &spec).unwrap();

    // Opaque handle Debug and JSON MUST NEVER contain raw secrets!
    let handle_debug = format!("{handle:?}");
    let handle_json = serde_json::to_string(&handle).unwrap();
    assert!(!handle_debug.contains(raw_token));
    assert!(!handle_debug.contains(raw_custom_hdr));
    assert!(!handle_json.contains(raw_token));
    assert!(!handle_json.contains(raw_custom_hdr));
    assert!(handle.custom_header_handles.contains_key("x-org-key"));

    // Authorized request using ONLY the opaque SecretHandleId succeeds and injects the bearer.
    let snapshot = epochs.current();
    let response = broker
        .execute_http(HttpBrokerRequest {
            method: "POST".to_owned(),
            url: format!("{origin}/v1/messages"),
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

    let captured_http = server_task.await.unwrap();
    assert!(captured_http.to_ascii_lowercase().contains(&format!(
        "authorization: bearer {}",
        raw_token.to_ascii_lowercase()
    )));

    // Unauthorized origin is rejected fail-closed before any network I/O.
    let denied = broker
        .execute_http(HttpBrokerRequest {
            method: "POST".to_owned(),
            url: "https://evil.example/v1/messages".to_owned(),
            headers: BTreeMap::new(),
            body: Vec::new(),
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
        .await;
    assert!(matches!(denied, Err(SdkError::CapabilityDenied(_))));

    // Revoking the brokered handle revokes primary + custom header handles and bumps capability_epoch.
    let epoch_before = epochs.current().capability_epoch;
    let revoked = revoke_brokered_handle(&broker, &handle);
    assert_eq!(revoked, 2);
    assert!(epochs.current().capability_epoch > epoch_before);
}

#[test]
fn redacts_every_secret_struct_in_debug_formatting() {
    let raw_secret = "super-sensitive-secret-value-do-not-print";
    let secret_str = SecretString::new(raw_secret).unwrap();
    let zero_bytes = ZeroizingBytes::new(raw_secret.as_bytes().to_vec());
    let api_key = ApiKeySecret::new(secret_str.clone());
    let oauth = OAuthTokenSecret::new(secret_str.clone()).with_refresh_token(secret_str.clone());
    let custom = CustomHeadersSecret::new(BTreeMap::from([(
        "X-Api-Secret".to_owned(),
        secret_str.clone(),
    )]))
    .unwrap();
    let cred = CredentialSecret::oauth(oauth.clone());
    let cipher = CredentialCipher::new(MasterKeyBytes::generate().unwrap());
    let pkce = PkcePair::generate().unwrap();
    let state = OAuthState::new(raw_secret).unwrap();
    let callback = CallbackAuthorizationCode {
        code: secret_str.clone(),
        state: Some(raw_secret.to_owned()),
        via_manual_paste: false,
    };
    let device = DeviceCodeGrant {
        device_code: secret_str.clone(),
        prompt: DeviceCodePrompt {
            verification_uri: "https://example.com/device".to_owned(),
            verification_uri_complete: None,
            user_code: "ABCD-1234".to_owned(),
            expires_in_secs: 600,
            interval_secs: 5,
        },
        expires_at_unix_ms: 999_999,
    };
    let req = OAuthHttpRequest {
        method: "POST".to_owned(),
        url: "https://auth.example.com/token".to_owned(),
        headers: BTreeMap::from([("authorization".to_owned(), format!("Bearer {raw_secret}"))]),
        body: ZeroizingBytes::new(format!("refresh_token={raw_secret}").into_bytes()),
    };
    let resp = OAuthHttpResponse {
        status: 200,
        headers: BTreeMap::from([("set-cookie".to_owned(), raw_secret.to_owned())]),
        body: ZeroizingBytes::new(format!(r#"{{"access_token":"{raw_secret}"}}"#).into_bytes()),
    };

    for exact_redacted in [
        format!("{secret_str:?}"),
        format!("{zero_bytes:?}"),
        format!("{api_key:?}"),
        format!("{oauth:?}"),
        format!("{custom:?}"),
        format!("{cred:?}"),
        format!("{cipher:?}"),
        format!("{pkce:?}"),
        format!("{:?}", pkce.verifier()),
        format!("{state:?}"),
        format!("{callback:?}"),
        format!("{device:?}"),
    ] {
        assert_eq!(exact_redacted, "<redacted>");
    }

    for structured in [format!("{req:?}"), format!("{resp:?}")] {
        assert!(!structured.contains(raw_secret));
        assert!(structured.contains("<redacted>"));
    }
    let now_clock = Arc::new(FixedClock::new(1_000));
    assert_eq!(now_clock.now_unix_ms(), 1_000);
}

#[test]
fn rotates_master_key_concurrently_with_readers_and_writers_without_corruption() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let (store, key_store, db_path) = open_test_store(&dir, Arc::clone(&clock));
    let store = Arc::new(store);

    let initial = store
        .upsert_credential(
            &ProviderId::anthropic(),
            &CredentialSecret::api_key(
                ApiKeySecret::new(SecretString::new("sk-initial-concurrent").unwrap())
                    .with_label("shared"),
            ),
            false,
        )
        .unwrap();

    let done = Arc::new(AtomicBool::new(false));
    let mut workers = Vec::new();

    // Concurrent writer performing upsert + update_credential_secret + load_secret.
    for worker_idx in 0..3_usize {
        let store_ref = Arc::clone(&store);
        let done_ref = Arc::clone(&done);
        let shared_id = initial.id;
        workers.push(std::thread::spawn(move || {
            let mut iteration: u64 = 0;
            while !done_ref.load(Ordering::Relaxed) {
                iteration = iteration.saturating_add(1);
                let label = format!("worker-{worker_idx}");
                let secret = CredentialSecret::api_key(
                    ApiKeySecret::new(
                        SecretString::new(format!("sk-w{worker_idx}-iter-{iteration}")).unwrap(),
                    )
                    .with_label(label),
                );
                let meta = store_ref
                    .upsert_credential(&ProviderId::openai_codex(), &secret, false)
                    .unwrap();
                let _ = store_ref.load_secret(meta.id).unwrap();
                let updated = CredentialSecret::api_key(
                    ApiKeySecret::new(
                        SecretString::new(format!("sk-shared-u{worker_idx}-{iteration}")).unwrap(),
                    )
                    .with_label("shared"),
                );
                let _ = store_ref
                    .update_credential_secret(shared_id, &updated)
                    .unwrap();
                let _ = store_ref.load_secret(shared_id).unwrap();
            }
        }));
    }

    // Repeatedly rotate master key on main thread while workers hammer the store.
    for _ in 0..12 {
        let report = store.rotate_master_key().unwrap();
        assert!(report.resealed_rows >= 1);
    }
    done.store(true, Ordering::Relaxed);
    for worker in workers {
        worker.join().unwrap();
    }

    // Every single row must decrypt cleanly both on live store and after reopening from disk.
    let all_rows = store.list_all_metadata(None).unwrap();
    assert_ne!(all_rows.len(), 0);
    for meta in &all_rows {
        store.load_secret(meta.id).unwrap();
    }
    drop(store);

    let reopened = CredentialStore::open_with_clock(
        &db_path,
        key_store as Arc<dyn MasterKeyStore>,
        VaultKeyLocator::default(),
        clock,
    )
    .unwrap();
    for meta in &all_rows {
        reopened.load_secret(meta.id).unwrap();
    }
}

#[test]
fn rejects_oversized_hostile_bundle_fields_fail_closed() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let (store, _, _) = open_test_store(&dir, clock);
    let bundle_key = MasterKeyBytes::generate().unwrap();

    let oversized_salt_bundle = EncryptedCredentialBundle {
        version: BUNDLE_FORMAT_VERSION,
        exported_at_unix_ms: 1_700_000_000_000,
        credential_count: 1,
        salt_b64: "A".repeat(128),
        ciphertext_b64: "A".repeat(32),
    };
    assert!(matches!(
        store.import_bundle(&oversized_salt_bundle, &bundle_key, ImportMode::Merge),
        Err(AuthError::CryptoTampered { .. })
    ));

    let oversized_ct_len = ((MAX_BUNDLE_PLAINTEXT_BYTES + 16).div_ceil(3) * 4) + 16;
    let oversized_ct_bundle = EncryptedCredentialBundle {
        version: BUNDLE_FORMAT_VERSION,
        exported_at_unix_ms: 1_700_000_000_000,
        credential_count: 1,
        salt_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
        ciphertext_b64: "A".repeat(oversized_ct_len),
    };
    assert!(matches!(
        store.import_bundle(&oversized_ct_bundle, &bundle_key, ImportMode::Merge),
        Err(AuthError::CryptoTampered { .. })
    ));
}

#[test]
fn retries_wal_mode_switch_under_exclusive_lock_and_concurrent_opens() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("contended.db");
    let vault_dir = dir.path().join("vault");
    let key_store = Arc::new(PrivateFileKeyStore::new(vault_dir)) as Arc<dyn MasterKeyStore>;

    // Create a rollback-journal database and hold an EXCLUSIVE transaction while opening
    // `CredentialStore` on another thread, forcing `PRAGMA journal_mode = WAL` to retry.
    let blocker = Connection::open(&db_path).unwrap();
    blocker
        .execute_batch("CREATE TABLE seed (id INTEGER PRIMARY KEY); BEGIN EXCLUSIVE;")
        .unwrap();

    let open_path = db_path.clone();
    let open_ks = Arc::clone(&key_store);
    let opener = std::thread::spawn(move || {
        CredentialStore::open_with_clock(
            &open_path,
            open_ks,
            VaultKeyLocator::default(),
            Arc::new(FixedClock::new(1_700_000_000_000)),
        )
    });

    std::thread::sleep(std::time::Duration::from_millis(40));
    blocker.execute_batch("COMMIT;").unwrap();
    drop(blocker);

    let store = opener.join().unwrap().unwrap();
    let meta = store
        .upsert_credential(
            &ProviderId::anthropic(),
            &CredentialSecret::api_key(ApiKeySecret::new(
                SecretString::new("sk-wal-retry-ok").unwrap(),
            )),
            false,
        )
        .unwrap();
    assert!(store.load_secret(meta.id).is_ok());

    // Concurrent opens on a fresh database path must all succeed cleanly under CREATE_LOCK.
    let fresh_path = dir.path().join("concurrent-create.db");
    let mut handles = Vec::new();
    for _ in 0..6 {
        let path_ref = fresh_path.clone();
        let ks_ref = Arc::clone(&key_store);
        handles.push(std::thread::spawn(move || {
            CredentialStore::open_with_clock(
                &path_ref,
                ks_ref,
                VaultKeyLocator::default(),
                Arc::new(FixedClock::new(1_700_000_000_000)),
            )
            .unwrap()
        }));
    }
    for handle in handles {
        let concurrent_store = handle.join().unwrap();
        assert!(concurrent_store.list_metadata(None).is_ok());
    }
}

#[cfg(unix)]
#[test]
fn restricts_sqlite_sidecar_permissions_and_refuses_symlinks() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let (store, key_store, db_path) = open_test_store(&dir, Arc::clone(&clock));

    store
        .upsert_credential(
            &ProviderId::anthropic(),
            &CredentialSecret::api_key(ApiKeySecret::new(
                SecretString::new("sk-sidecar-perms").unwrap(),
            )),
            false,
        )
        .unwrap();

    let wal_path = dir.path().join("agent.db-wal");
    let shm_path = dir.path().join("agent.db-shm");
    assert!(wal_path.is_file());
    assert!(shm_path.is_file());

    // Loosen permissions on DB + sidecars, then open a second handle and confirm 0o600 is restored.
    for path in [&db_path, &wal_path, &shm_path] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let _second = CredentialStore::open_with_clock(
        &db_path,
        Arc::clone(&key_store) as Arc<dyn MasterKeyStore>,
        VaultKeyLocator::default(),
        Arc::clone(&clock) as Arc<dyn oms_sdk::Clock>,
    )
    .unwrap();
    for path in [&db_path, &wal_path, &shm_path] {
        let mode = std::fs::symlink_metadata(path).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected 0o600 on {}", path.display());
    }

    // Symlinked DB path and symlinked sidecar path must both be refused fail-closed.
    let target = dir.path().join("victim.txt");
    std::fs::write(&target, b"untouched").unwrap();
    let link_db = dir.path().join("linked.db");
    symlink(&target, &link_db).unwrap();
    assert!(matches!(
        CredentialStore::open_with_clock(
            &link_db,
            Arc::clone(&key_store) as Arc<dyn MasterKeyStore>,
            VaultKeyLocator::default(),
            Arc::clone(&clock) as Arc<dyn oms_sdk::Clock>,
        ),
        Err(AuthError::Database { .. })
    ));

    let sidecar_db = dir.path().join("sidecar-victim.db");
    let sidecar_wal_link = dir.path().join("sidecar-victim.db-wal");
    symlink(&target, &sidecar_wal_link).unwrap();
    assert!(matches!(
        CredentialStore::open_with_clock(
            &sidecar_db,
            key_store as Arc<dyn MasterKeyStore>,
            VaultKeyLocator::default(),
            clock,
        ),
        Err(AuthError::Database { .. })
    ));
    assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
}

#[test]
fn registers_distinct_broker_handles_for_same_credential_across_provider_instances() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let (store, _, _) = open_test_store(&dir, clock);

    let meta = store
        .upsert_credential(
            &ProviderId::anthropic(),
            &CredentialSecret::api_key(ApiKeySecret::new(
                SecretString::new("sk-shared-between-instances").unwrap(),
            )),
            false,
        )
        .unwrap();

    let epochs = LiveEpochFence::default();
    let broker = ScopedHttpCredentialBroker::new(epochs).unwrap();
    let spec_primary = BrokerRegistrationSpec::bearer(
        "oms/provider-anthropic-primary",
        vec!["https://api.anthropic.com".to_owned()],
    );
    let spec_secondary = BrokerRegistrationSpec::bearer(
        "oms/provider-anthropic-secondary",
        vec!["https://api.anthropic.com".to_owned()],
    );

    let handle_primary = store
        .register_in_broker(meta.id, &broker, &spec_primary)
        .unwrap();
    let handle_secondary = store
        .register_in_broker(meta.id, &broker, &spec_secondary)
        .unwrap();

    assert_ne!(handle_primary.secret_handle, handle_secondary.secret_handle);
    // Revoking primary handle must NOT revoke secondary handle.
    assert_eq!(revoke_brokered_handle(&broker, &handle_primary), 1);
    assert_eq!(revoke_brokered_handle(&broker, &handle_secondary), 1);
}

#[test]
fn preserves_disabled_reason_when_updating_credential_secret() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let (store, _, _) = open_test_store(&dir, clock);

    let meta = store
        .upsert_credential(
            &ProviderId::anthropic(),
            &CredentialSecret::api_key(ApiKeySecret::new(SecretString::new("sk-v1").unwrap())),
            false,
        )
        .unwrap();
    assert!(store.disable_credential(meta.id, "admin_revoked").unwrap());

    let updated = store
        .update_credential_secret(
            meta.id,
            &CredentialSecret::api_key(ApiKeySecret::new(SecretString::new("sk-v2").unwrap())),
        )
        .unwrap();
    assert_eq!(updated.disabled_reason.as_deref(), Some("admin_revoked"));
    assert_eq!(store.list_metadata(None).unwrap().len(), 0);
}
