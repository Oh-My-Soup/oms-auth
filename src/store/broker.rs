//! Direct registration of unsealed credentials into [`ScopedHttpCredentialBroker`] returning ONLY
//! opaque [`SecretHandleId`]s (`R19`, `CS-54`, `CS-56`).

use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicU64, Ordering},
};

use oms_contracts::{CredentialScope, SecretHandleId};
use oms_security_runtime::{BrokerSecretEntry, ScopedHttpCredentialBroker};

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
pub(crate) fn register_credential_secret_in_broker(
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
        CredentialSecret::OAuth(oauth) => (
            validate_header_name(&spec.credential_header)?,
            spec.credential_prefix.clone(),
            &oauth.access_token,
            oauth.custom_headers.iter().collect(),
        ),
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

    let mut primary_entry = BrokerSecretEntry::new(
        primary_handle.clone(),
        primary_value.expose_secret(),
        spec.allowed_origins.clone(),
        spec.allowed_path_prefixes.clone(),
    )?
    .with_credential_scope(scope.clone())
    .with_allowed_methods(spec.allowed_methods.clone())
    .with_max_redirect_policy(spec.max_redirect_policy.clone());

    if let Some(expires_at) = meta.expires_at_unix_ms {
        primary_entry = primary_entry.with_expires_at_unix_ms(expires_at);
    }

    broker.register_secret(primary_entry)?;

    let mut custom_header_handles = BTreeMap::new();
    let mut registered_extras = Vec::new();
    for (header_name, header_secret) in extra_headers {
        let normalized_name = validate_header_name(header_name)?;
        let header_seg = sanitize_handle_segment(&normalized_name, 48);
        let extra_handle = SecretHandleId::new(format!("{handle_base}:hdr:{header_seg}"))?;

        let mut extra_entry = BrokerSecretEntry::new(
            extra_handle.clone(),
            header_secret.expose_secret(),
            spec.allowed_origins.clone(),
            spec.allowed_path_prefixes.clone(),
        )?
        .with_credential_scope(scope.clone())
        .with_allowed_methods(spec.allowed_methods.clone())
        .with_max_redirect_policy(spec.max_redirect_policy.clone());

        if let Some(expires_at) = meta.expires_at_unix_ms {
            extra_entry = extra_entry.with_expires_at_unix_ms(expires_at);
        }

        if let Err(error) = broker.register_secret(extra_entry) {
            // Roll back already-registered handles on partial failure (fail-closed).
            broker.revoke_secret(&primary_handle);
            for handle in &registered_extras {
                broker.revoke_secret(handle);
            }
            return Err(AuthError::from(error));
        }

        registered_extras.push(extra_handle.clone());
        custom_header_handles.insert(normalized_name, extra_handle);
    }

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
