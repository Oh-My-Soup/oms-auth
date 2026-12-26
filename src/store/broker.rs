//! Direct registration of unsealed credentials into [`ScopedHttpCredentialBroker`] returning ONLY
//! opaque [`SecretHandleId`]s (`R19`, `CS-54`, `CS-56`).

use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicU64, Ordering},
};

use oms_contracts::{CredentialScope, SecretHandleId};
use oms_security_runtime::{BrokerSecretEntry, ScopedHttpCredentialBroker};
use sha2::{Digest as _, Sha256};

use crate::{
    error::AuthError,
    secret::{CredentialSecret, SecretString, validate_header_name},
    types::{BrokerRegistrationSpec, BrokeredCredentialHandle, StoredCredentialMeta},
};

/// Monotonic registration generation ensuring distinct broker registrations of the same
/// credential (across `provider_instance` values, specs, or token refreshes) never collide on an
/// identical [`SecretHandleId`].
static BROKER_HANDLE_GENERATION: AtomicU64 = AtomicU64::new(1);

/// Register `secret` directly into `broker` with strict origin, path, method, redirect, scope, and
/// expiry bounds, returning ONLY opaque [`SecretHandleId`]s in [`BrokeredCredentialHandle`].
pub(super) fn register_credential_secret_in_broker(
    meta: &StoredCredentialMeta,
    secret: &CredentialSecret,
    broker: &ScopedHttpCredentialBroker,
    spec: &BrokerRegistrationSpec,
) -> Result<BrokeredCredentialHandle, AuthError> {
    if spec.allowed_origins.is_empty() {
        return Err(AuthError::InvalidCredential(
            "broker registration requires at least one allowed origin".to_owned(),
        ));
    }
    if spec.provider_instance.trim().is_empty() {
        return Err(AuthError::InvalidCredential(
            "broker registration requires a non-empty provider_instance".to_owned(),
        ));
    }

    let namespace =
        sanitize_handle_segment(spec.handle_namespace.as_deref().unwrap_or("oms-auth"), 32);
    let provider_seg = sanitize_handle_segment(meta.provider.as_str(), 32);
    let instance_seg = sanitize_handle_segment(&spec.provider_instance, 48);
    let uuid_prefix: String = meta.row_uuid.chars().take(12).collect();
    let generation = BROKER_HANDLE_GENERATION.fetch_add(1, Ordering::Relaxed);
    let scope = CredentialScope {
        provider_instance: spec.provider_instance.clone(),
        account: meta.account_affinity.clone(),
    };

    let (primary_header, primary_prefix, primary_value, extra_headers): (
        String,
        Option<String>,
        &SecretString,
        Vec<(&String, &SecretString)>,
    ) = match secret {
        CredentialSecret::ApiKey(api_key) => (
            validate_header_name(&spec.credential_header)?,
            spec.credential_prefix.clone(),
            &api_key.api_key,
            api_key.custom_headers.iter().collect(),
        ),
        CredentialSecret::OAuth(oauth) => {
            let (oauth_header, oauth_prefix) = spec.effective_oauth_header();
            (
                validate_header_name(oauth_header)?,
                oauth_prefix.map(str::to_owned),
                &oauth.access_token,
                oauth.custom_headers.iter().collect(),
            )
        }
        CredentialSecret::CustomHeaders(custom) => {
            let mut iter = custom.headers.iter();
            let Some((first_name, first_val)) = iter.next() else {
                return Err(AuthError::InvalidCredential(
                    "custom headers credential has no headers to register".to_owned(),
                ));
            };
            (
                validate_header_name(first_name)?,
                None,
                first_val,
                iter.collect(),
            )
        }
    };

    let handle_base = format!(
        "{namespace}:{provider_seg}:{instance_seg}:{}:{uuid_prefix}:g{generation}",
        meta.id.as_u64()
    );
    let primary_handle = SecretHandleId::new(handle_base.clone())?;

    let scoped_entry = |handle: &SecretHandleId, value: &SecretString| {
        let entry = BrokerSecretEntry::new(
            handle.clone(),
            value.expose_secret(),
            spec.allowed_origins.clone(),
            spec.allowed_path_prefixes.clone(),
        )?
        .with_credential_scope(scope.clone())
        .with_allowed_methods(spec.allowed_methods.clone())
        .with_max_redirect_policy(spec.max_redirect_policy.clone());

        Ok::<_, AuthError>(match meta.expires_at_unix_ms {
            Some(expires_at) => entry.with_expires_at_unix_ms(expires_at),
            None => entry,
        })
    };

    // Every entry is built before the first one is registered, so that an invalid header cannot
    // leave a live secret behind.
    let mut entries = vec![scoped_entry(&primary_handle, primary_value)?];
    let mut custom_header_handles = BTreeMap::new();
    for (index, (header_name, header_secret)) in extra_headers.into_iter().enumerate() {
        let normalized_name = validate_header_name(header_name)?;
        if custom_header_handles.contains_key(&normalized_name) {
            return Err(AuthError::InvalidCredential(format!(
                "duplicate custom header `{normalized_name}` cannot be registered twice"
            )));
        }
        let header_seg = sanitize_handle_segment(&normalized_name, 32);
        let header_digest = header_name_digest_hex(&normalized_name);
        // The name is cut to 32 bytes, so the index and digest keep long names apart.
        let extra_handle = SecretHandleId::new(format!(
            "{handle_base}:hdr:{index}:{header_seg}:{header_digest}"
        ))?;

        entries.push(scoped_entry(&extra_handle, header_secret)?);
        custom_header_handles.insert(normalized_name, extra_handle);
    }
    register_all(broker, entries)?;

    Ok(BrokeredCredentialHandle {
        secret_handle: primary_handle,
        credential_id: meta.id,
        provider: meta.provider.clone(),
        account_affinity: meta.account_affinity.clone(),
        identity_key: meta.identity_key.clone(),
        provider_instance: spec.provider_instance.clone(),
        credential_header: primary_header,
        credential_prefix: primary_prefix,
        custom_header_handles,
        expires_at_unix_ms: meta.expires_at_unix_ms,
    })
}

/// Register all `entries`, or none of them when one is refused.
fn register_all(
    broker: &ScopedHttpCredentialBroker,
    entries: Vec<BrokerSecretEntry>,
) -> Result<(), AuthError> {
    let mut registered = Vec::with_capacity(entries.len());
    for entry in entries {
        let handle = entry.handle.clone();
        if let Err(error) = broker.register_secret(entry) {
            for live_handle in &registered {
                broker.revoke_secret(live_handle);
            }
            return Err(AuthError::from(error));
        }
        registered.push(handle);
    }
    Ok(())
}

/// Revoke every [`SecretHandleId`] associated with `handle` from `broker`.
///
/// Returns the number of handles that were active and revoked.
pub fn revoke_brokered_handle(
    broker: &ScopedHttpCredentialBroker,
    handle: &BrokeredCredentialHandle,
) -> usize {
    let mut revoked = 0_usize;
    for secret_handle in handle.all_secret_handles() {
        if broker.revoke_secret(secret_handle) {
            revoked = revoked.saturating_add(1);
        }
    }
    revoked
}

fn nibble_to_hex(nibble: u8) -> char {
    match nibble & 0x0f {
        0 => '0',
        1 => '1',
        2 => '2',
        3 => '3',
        4 => '4',
        5 => '5',
        6 => '6',
        7 => '7',
        8 => '8',
        9 => '9',
        10 => 'a',
        11 => 'b',
        12 => 'c',
        13 => 'd',
        14 => 'e',
        _ => 'f',
    }
}

fn header_name_digest_hex(normalized_name: &str) -> String {
    let digest = Sha256::digest(normalized_name.as_bytes());
    let mut hex = String::with_capacity(16);
    for byte in digest.iter().take(8) {
        hex.push(nibble_to_hex(byte >> 4));
        hex.push(nibble_to_hex(*byte));
    }
    hex
}

fn sanitize_handle_segment(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    for ch in raw.chars() {
        if out.len() >= max_len {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    if out.is_empty() {
        "default".to_owned()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use oms_contracts::{HttpBrokerRequest, RedirectPolicy};
    use oms_sdk::HttpCredentialBroker as _;
    use oms_security_runtime::{LiveEpochFence, ScopedHttpCredentialBroker};
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpListener,
    };

    use super::*;
    use crate::{
        secret::{ApiKeySecret, CustomHeadersSecret, OAuthTokenSecret},
        types::{AccountIdentityKey, CredentialId, ProviderId, derive_account_identity_key},
    };

    fn test_meta(id: u64, provider: ProviderId, secret: &CredentialSecret) -> StoredCredentialMeta {
        let identity_key: AccountIdentityKey = derive_account_identity_key(false, secret).unwrap();
        let account_affinity = identity_key.to_affinity().unwrap();
        StoredCredentialMeta {
            id: CredentialId::new(id).unwrap(),
            row_uuid: format!("00000000-0000-0000-0000-{id:012}"),
            provider,
            kind: secret.kind(),
            identity_key,
            account_affinity,
            account_id: None,
            email: None,
            label: None,
            org_id: None,
            org_name: None,
            scopes: Vec::new(),
            expires_at_unix_ms: secret.expires_at_unix_ms(),
            custom_header_names: secret.custom_header_names(),
            disabled_reason: None,
            created_at_unix_ms: 1_700_000_000_000,
            updated_at_unix_ms: 1_700_000_000_000,
        }
    }

    async fn spawn_echo_server(
        expected_requests: usize,
    ) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let origin = format!("http://127.0.0.1:{}", server_addr.port());
        let task = tokio::spawn(async move {
            let mut captured = Vec::with_capacity(expected_requests);
            for _ in 0..expected_requests {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request_bytes = Vec::new();
                let mut chunk = [0_u8; 1024];
                while !request_bytes.windows(4).any(|window| window == b"\r\n\r\n")
                    && request_bytes.len() < 8192
                {
                    let bytes_read = socket.read(&mut chunk).await.unwrap();
                    if bytes_read == 0 {
                        break;
                    }
                    request_bytes.extend_from_slice(&chunk[..bytes_read]);
                }
                captured.push(String::from_utf8_lossy(&request_bytes).into_owned());
                let response =
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                socket.write_all(response.as_bytes()).await.unwrap();
            }
            captured
        });
        (origin, task)
    }

    #[tokio::test]
    async fn anthropic_spec_selects_x_api_key_for_api_key_and_bearer_for_oauth() {
        let (origin, server_task) = spawn_echo_server(2).await;
        let epochs = LiveEpochFence::default();
        let broker = ScopedHttpCredentialBroker::new(epochs.clone()).unwrap();

        let spec = BrokerRegistrationSpec::bearer("oms/provider-anthropic", vec![origin.clone()])
            .with_allowed_path_prefixes(vec!["/v1/messages".to_owned()])
            .with_credential_header("x-api-key", None)
            .with_oauth_header("authorization", Some("Bearer "));

        let raw_api_key = "sk-ant-api03-secret-key-value";
        let api_key_secret =
            CredentialSecret::api_key(ApiKeySecret::new(SecretString::new(raw_api_key).unwrap()));
        let api_key_meta = test_meta(1, ProviderId::anthropic(), &api_key_secret);

        let raw_oauth_token = "sk-ant-oat01-secret-oauth-token";
        let oauth_secret = CredentialSecret::oauth(
            OAuthTokenSecret::new(SecretString::new(raw_oauth_token).unwrap())
                .with_email("alice@example.com"),
        );
        let oauth_meta = test_meta(2, ProviderId::anthropic(), &oauth_secret);

        let api_key_handle =
            register_credential_secret_in_broker(&api_key_meta, &api_key_secret, &broker, &spec)
                .unwrap();
        let oauth_handle =
            register_credential_secret_in_broker(&oauth_meta, &oauth_secret, &broker, &spec)
                .unwrap();

        assert_eq!(api_key_handle.credential_header, "x-api-key");
        assert_eq!(api_key_handle.credential_prefix, None);
        assert_eq!(oauth_handle.credential_header, "authorization");
        assert_eq!(oauth_handle.credential_prefix.as_deref(), Some("Bearer "));
        assert!(!format!("{api_key_handle:?}").contains(raw_api_key));
        assert!(!format!("{oauth_handle:?}").contains(raw_oauth_token));

        let snapshot = epochs.current();
        for handle in [&api_key_handle, &oauth_handle] {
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
        }

        let captured = server_task.await.unwrap();
        let api_request = captured[0].to_ascii_lowercase();
        let oauth_request = captured[1].to_ascii_lowercase();

        assert!(api_request.contains(&format!("x-api-key: {raw_api_key}")));
        assert!(!api_request.contains("authorization:"));

        assert!(oauth_request.contains(&format!("authorization: bearer {raw_oauth_token}")));
        assert!(!oauth_request.contains("x-api-key:"));
    }

    #[test]
    fn oauth_falls_back_to_default_credential_header_and_prefix_when_unset() {
        let epochs = LiveEpochFence::default();
        let broker = ScopedHttpCredentialBroker::new(epochs).unwrap();

        let oauth_secret = CredentialSecret::oauth(OAuthTokenSecret::new(
            SecretString::new("oauth-access-token").unwrap(),
        ));
        let oauth_meta = test_meta(10, ProviderId::openai_codex(), &oauth_secret);

        let bearer_spec = BrokerRegistrationSpec::bearer(
            "oms/provider-openai",
            vec!["https://api.openai.com".to_owned()],
        );
        let bearer_handle =
            register_credential_secret_in_broker(&oauth_meta, &oauth_secret, &broker, &bearer_spec)
                .unwrap();
        assert_eq!(bearer_handle.credential_header, "authorization");
        assert_eq!(bearer_handle.credential_prefix.as_deref(), Some("Bearer "));

        let custom_default_spec = BrokerRegistrationSpec::bearer(
            "oms/provider-custom",
            vec!["https://api.example.com".to_owned()],
        )
        .with_credential_header("X-Custom-Auth", Some("Token ".to_owned()));
        let fallback_handle = register_credential_secret_in_broker(
            &oauth_meta,
            &oauth_secret,
            &broker,
            &custom_default_spec,
        )
        .unwrap();
        assert_eq!(fallback_handle.credential_header, "x-custom-auth");
        assert_eq!(fallback_handle.credential_prefix.as_deref(), Some("Token "));
    }

    #[test]
    fn oauth_override_supports_prefixless_header_prefix_only_override_and_rejects_forbidden_header()
    {
        let epochs = LiveEpochFence::default();
        let broker = ScopedHttpCredentialBroker::new(epochs).unwrap();
        let origin = "https://api.example.com".to_owned();

        let api_key_secret = CredentialSecret::api_key(ApiKeySecret::new(
            SecretString::new("sk-example-key").unwrap(),
        ));
        let api_key_meta = test_meta(20, ProviderId::anthropic(), &api_key_secret);

        let oauth_secret = CredentialSecret::oauth(OAuthTokenSecret::new(
            SecretString::new("oauth-example-token").unwrap(),
        ));
        let oauth_meta = test_meta(21, ProviderId::anthropic(), &oauth_secret);

        // Explicit `None` OAuth prefix overrides the default `"Bearer "` prefix.
        let prefixless_oauth_spec =
            BrokerRegistrationSpec::bearer("oms/provider-custom", vec![origin.clone()])
                .with_oauth_header("X-OAuth-Token", None::<&str>);
        let api_handle = register_credential_secret_in_broker(
            &api_key_meta,
            &api_key_secret,
            &broker,
            &prefixless_oauth_spec,
        )
        .unwrap();
        let oauth_handle = register_credential_secret_in_broker(
            &oauth_meta,
            &oauth_secret,
            &broker,
            &prefixless_oauth_spec,
        )
        .unwrap();
        assert_eq!(api_handle.credential_header, "authorization");
        assert_eq!(api_handle.credential_prefix.as_deref(), Some("Bearer "));
        assert_eq!(oauth_handle.credential_header, "x-oauth-token");
        assert_eq!(oauth_handle.credential_prefix, None);

        // Prefix-only override falls back to `credential_header`.
        let mut prefix_only_spec =
            BrokerRegistrationSpec::bearer("oms/provider-custom", vec![origin.clone()])
                .with_credential_header("authorization", Some("ApiKey ".to_owned()));
        prefix_only_spec.oauth_credential_prefix = Some("Bearer ".to_owned());
        let prefix_only_handle = register_credential_secret_in_broker(
            &oauth_meta,
            &oauth_secret,
            &broker,
            &prefix_only_spec,
        )
        .unwrap();
        assert_eq!(prefix_only_handle.credential_header, "authorization");
        assert_eq!(
            prefix_only_handle.credential_prefix.as_deref(),
            Some("Bearer ")
        );

        // Forbidden OAuth header name fails closed.
        let forbidden_spec =
            BrokerRegistrationSpec::bearer("oms/provider-custom", vec![origin.clone()])
                .with_oauth_header("Host", Some("Bearer "));
        assert!(matches!(
            register_credential_secret_in_broker(
                &oauth_meta,
                &oauth_secret,
                &broker,
                &forbidden_spec,
            ),
            Err(AuthError::InvalidCredential(_))
        ));

        // CustomHeaders credentials continue using their own header map regardless of OAuth spec.
        let custom_secret = CredentialSecret::custom_headers(
            CustomHeadersSecret::new(BTreeMap::from([(
                "X-Gateway-Key".to_owned(),
                SecretString::new("gw-secret").unwrap(),
            )]))
            .unwrap(),
        );
        let custom_meta = test_meta(22, ProviderId::anthropic(), &custom_secret);
        let custom_handle = register_credential_secret_in_broker(
            &custom_meta,
            &custom_secret,
            &broker,
            &prefixless_oauth_spec,
        )
        .unwrap();
        assert_eq!(custom_handle.credential_header, "x-gateway-key");
        assert_eq!(custom_handle.credential_prefix, None);
    }

    #[tokio::test]
    async fn registers_distinct_broker_handles_for_long_custom_headers_sharing_48_byte_prefix() {
        let (origin, server_task) = spawn_echo_server(2).await;
        let epochs = LiveEpochFence::default();
        let broker = ScopedHttpCredentialBroker::new(epochs.clone()).unwrap();

        let header_a = "x-custom-org-authentication-header-prefix-000001-a";
        let header_b = "x-custom-org-authentication-header-prefix-000001-b";
        assert_eq!(header_a.get(..48), header_b.get(..48));

        let api_secret = CredentialSecret::api_key(
            ApiKeySecret::new(SecretString::new("sk-primary-key").unwrap())
                .with_custom_header(header_a, SecretString::new("sec-a").unwrap())
                .unwrap()
                .with_custom_header(header_b, SecretString::new("sec-b").unwrap())
                .unwrap(),
        );
        let meta = test_meta(30, ProviderId::anthropic(), &api_secret);

        let spec = BrokerRegistrationSpec::bearer(
            "oms/provider-custom-gateway-with-very-long-instance-name",
            vec![origin.clone()],
        )
        .with_handle_namespace("namespace-with-maximum-length-32")
        .with_allowed_path_prefixes(vec!["/v1/messages".to_owned()]);

        let handle = register_credential_secret_in_broker(&meta, &api_secret, &broker, &spec)
            .expect("long headers sharing 48-byte prefix must register without collision");
        let handle_a = handle.custom_header_handles.get(header_a).unwrap().clone();
        let handle_b = handle.custom_header_handles.get(header_b).unwrap().clone();
        assert_ne!(handle_a, handle_b);

        let snapshot = epochs.current();
        for (hdr_name, hdr_handle) in [(header_a, &handle_a), (header_b, &handle_b)] {
            let response = broker
                .execute_http(HttpBrokerRequest {
                    method: "POST".to_owned(),
                    url: format!("{origin}/v1/messages"),
                    headers: BTreeMap::new(),
                    body: b"{}".to_vec(),
                    secret_handle: Some(hdr_handle.clone()),
                    credential_header: Some(hdr_name.to_owned()),
                    credential_prefix: None,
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
        }

        let captured = server_task.await.unwrap();
        let req_a = captured[0].to_ascii_lowercase();
        let req_b = captured[1].to_ascii_lowercase();
        assert!(req_a.contains(&format!("{header_a}: sec-a")));
        assert!(!req_a.contains("sec-b"));
        assert!(req_b.contains(&format!("{header_b}: sec-b")));
        assert!(!req_b.contains("sec-a"));

        assert_eq!(revoke_brokered_handle(&broker, &handle), 3);
    }

    #[test]
    fn long_header_names_with_the_same_start_get_their_own_handles() {
        let broker = ScopedHttpCredentialBroker::new(LiveEpochFence::default()).unwrap();
        let spec = BrokerRegistrationSpec::bearer(
            "oms/provider-custom",
            vec!["https://api.example.com".to_owned()],
        );
        let shared_start = "x-".to_owned() + &"a".repeat(60);
        let first_name = format!("{shared_start}-first");
        let second_name = format!("{shared_start}-second");
        let secret = CredentialSecret::api_key(
            ApiKeySecret::new(SecretString::new("sk-example-key").unwrap())
                .with_custom_header(&first_name, SecretString::new("first-secret").unwrap())
                .unwrap()
                .with_custom_header(&second_name, SecretString::new("second-secret").unwrap())
                .unwrap(),
        );
        let meta = test_meta(30, ProviderId::anthropic(), &secret);

        let handle = register_credential_secret_in_broker(&meta, &secret, &broker, &spec).unwrap();

        assert_ne!(
            handle.custom_header_handles[&first_name],
            handle.custom_header_handles[&second_name]
        );
        // The API key and both headers are live, so no secret has replaced another one.
        assert_eq!(revoke_brokered_handle(&broker, &handle), 3);
    }
}
