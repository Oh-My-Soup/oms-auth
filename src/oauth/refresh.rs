//! Automatic OAuth refresh-token exchange with per-account single-flight lock (`[P0-03]`).
//!
//! Concurrent callers requesting a token refresh for the same [`CredentialId`] coalesce behind a
//! single in-flight HTTP refresh exchange. The leader persists the refreshed access and rotated
//! refresh token into [`CredentialStore`] before notifying waiting followers, preventing
//! thundering-herd refresh storms and single-use refresh-token revocation races.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex, PoisonError, RwLock},
    time::Duration,
};

use serde_json::Value;
use tokio::sync::watch;

use crate::{
    error::AuthError,
    oauth::{
        OAuthHttpTransport,
        descriptors::{DEFAULT_REFRESH_WINDOW_MS, OAuthProviderDescriptor},
        device_code::build_post_request,
        parse_token_response_body, sanitize_remote_text,
    },
    secret::{CredentialSecret, OAuthTokenSecret, SecretString},
    store::CredentialStore,
    types::{CredentialId, ProviderId, StoredCredentialMeta},
};

/// Longest time one refresh request may take, whatever the transport does (`CS-37`). It is well
/// above the timeout of the default transport, because giving up may lose a rotated token.
const MAX_REFRESH_REQUEST_TIME: Duration = Duration::from_secs(120);

/// Result of a token freshness check or refresh exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshOutcome {
    /// Updated (or unchanged) non-secret credential metadata.
    pub meta: StoredCredentialMeta,
    /// `true` if an upstream refresh HTTP exchange was performed (either as leader or coalesced
    /// follower); `false` if the stored token was already fresh.
    pub refreshed: bool,
    /// `true` if this caller coalesced onto another task's in-flight single-flight refresh.
    pub coalesced: bool,
}

#[derive(Clone)]
enum FlightResult {
    Success(Box<StoredCredentialMeta>),
    GrantRevoked {
        provider: ProviderId,
        reason: String,
    },
    RefreshUnavailable {
        provider: ProviderId,
        reason: String,
    },
    InvalidCredential(String),
    HttpFailure {
        status: Option<u16>,
        message: String,
    },
    Other(String),
}

impl FlightResult {
    fn into_error(self) -> Result<StoredCredentialMeta, AuthError> {
        match self {
            Self::Success(meta) => Ok(*meta),
            Self::GrantRevoked { provider, reason } => {
                Err(AuthError::OAuthGrantRevoked { provider, reason })
            }
            Self::RefreshUnavailable { provider, reason } => {
                Err(AuthError::OAuthRefreshUnavailable { provider, reason })
            }
            Self::InvalidCredential(reason) => Err(AuthError::InvalidCredential(reason)),
            Self::HttpFailure { status, message } => Err(AuthError::OAuthHttp { status, message }),
            Self::Other(message) => Err(AuthError::OAuthHttp {
                status: None,
                message,
            }),
        }
    }

    fn from_error(error: &AuthError) -> Self {
        match error {
            AuthError::OAuthGrantRevoked { provider, reason } => Self::GrantRevoked {
                provider: provider.clone(),
                reason: reason.clone(),
            },
            AuthError::OAuthRefreshUnavailable { provider, reason } => Self::RefreshUnavailable {
                provider: provider.clone(),
                reason: reason.clone(),
            },
            AuthError::InvalidCredential(reason) => Self::InvalidCredential(reason.clone()),
            AuthError::OAuthHttp { status, message } => Self::HttpFailure {
                status: *status,
                message: message.clone(),
            },
            other => Self::Other(other.to_string()),
        }
    }
}

struct InFlightSlot {
    sender: watch::Sender<Option<FlightResult>>,
}

struct FlightCleanupGuard {
    slots: Arc<Mutex<HashMap<CredentialId, Arc<InFlightSlot>>>>,
    credential_id: CredentialId,
    slot: Arc<InFlightSlot>,
    published: bool,
}

impl FlightCleanupGuard {
    fn publish(mut self, result: FlightResult) {
        self.published = true;
        {
            let mut guard = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
            if guard
                .get(&self.credential_id)
                .is_some_and(|existing| Arc::ptr_eq(existing, &self.slot))
            {
                guard.remove(&self.credential_id);
            }
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "no active followers listening when send returns Err"
        )]
        let _ = self.slot.sender.send(Some(result));
    }
}

impl Drop for FlightCleanupGuard {
    fn drop(&mut self) {
        if !self.published {
            let mut guard = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
            if guard
                .get(&self.credential_id)
                .is_some_and(|existing| Arc::ptr_eq(existing, &self.slot))
            {
                guard.remove(&self.credential_id);
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cancellation notification to followers"
            )]
            let _ = self.slot.sender.send(Some(FlightResult::Other(
                "in-flight OAuth refresh was cancelled".to_owned(),
            )));
        }
    }
}

/// Per-account single-flight OAuth refresh coordinator backed by [`CredentialStore`].
pub struct OAuthRefreshCoordinator {
    store: Arc<CredentialStore>,
    transport: Arc<dyn OAuthHttpTransport>,
    descriptors: Arc<RwLock<BTreeMap<ProviderId, OAuthProviderDescriptor>>>,
    in_flight: Arc<Mutex<HashMap<CredentialId, Arc<InFlightSlot>>>>,
}

impl OAuthRefreshCoordinator {
    /// Construct a new single-flight refresh coordinator sharing `store`, `transport`, and
    /// `descriptors`.
    pub fn new(
        store: Arc<CredentialStore>,
        transport: Arc<dyn OAuthHttpTransport>,
        descriptors: Arc<RwLock<BTreeMap<ProviderId, OAuthProviderDescriptor>>>,
    ) -> Self {
        Self {
            store,
            transport,
            descriptors,
            in_flight: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Ensure the OAuth token for `credential_id` is fresh (not expired and outside its proactive
    /// refresh skew window). Concurrent callers coalesce on a single per-account refresh exchange.
    pub async fn ensure_fresh_token(
        &self,
        credential_id: CredentialId,
    ) -> Result<RefreshOutcome, AuthError> {
        self.refresh_inner(credential_id, false, None).await
    }

    /// Force-refresh `credential_id` (for example during HTTP 401 recovery).
    ///
    /// If `rejected_access_token` is supplied and the persisted row ALREADY holds a different,
    /// non-expiring access token (rotated by a concurrent sibling or process), adopts the newer
    /// stored token without burning an unnecessary refresh request.
    pub async fn force_refresh_token(
        &self,
        credential_id: CredentialId,
        rejected_access_token: Option<&SecretString>,
    ) -> Result<RefreshOutcome, AuthError> {
        self.refresh_inner(credential_id, true, rejected_access_token)
            .await
    }

    async fn refresh_inner(
        &self,
        credential_id: CredentialId,
        force_refresh: bool,
        rejected_access_token: Option<&SecretString>,
    ) -> Result<RefreshOutcome, AuthError> {
        loop {
            let outcome = self
                .try_refresh(credential_id, force_refresh, rejected_access_token)
                .await?;
            if let Some(outcome) = outcome {
                return Ok(outcome);
            }
        }
    }

    /// Refresh once, or join a refresh that is already running. `None` means that the joined one
    /// has kept the token that this caller wants to replace, so the caller has to try again.
    async fn try_refresh(
        &self,
        credential_id: CredentialId,
        force_refresh: bool,
        rejected_access_token: Option<&SecretString>,
    ) -> Result<Option<RefreshOutcome>, AuthError> {
        let (initial_meta, initial_secret) = self.store.load_secret(credential_id)?;
        if let Some(reason) = &initial_meta.disabled_reason {
            return Err(AuthError::InvalidCredential(format!(
                "credential {credential_id} is disabled ({reason}) and cannot be refreshed"
            )));
        }
        let CredentialSecret::OAuth(ref initial_oauth) = initial_secret else {
            return Ok(Some(RefreshOutcome {
                meta: initial_meta,
                refreshed: false,
                coalesced: false,
            }));
        };

        let descriptor = self.descriptor_for(&initial_meta.provider)?;
        let skew_ms = descriptor.refresh_window_ms;
        let now_ms = self.store.clock().now_unix_ms();

        // A forced refresh that names no token replaces the one that is stored now.
        let unwanted = force_refresh
            .then(|| rejected_access_token.unwrap_or(&initial_oauth.access_token))
            .cloned();
        let is_rejected = force_refresh
            && rejected_access_token.is_none_or(|token| initial_oauth.access_token == *token);
        if !is_rejected && !initial_oauth.needs_refresh(now_ms, skew_ms) {
            return Ok(Some(RefreshOutcome {
                meta: initial_meta,
                refreshed: false,
                coalesced: false,
            }));
        }

        // Single-flight coordination per CredentialId.
        let leader_or_follower = {
            let mut map = self
                .in_flight
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(existing) = map.get(&credential_id) {
                Err(existing.sender.subscribe())
            } else {
                let (sender, _receiver) = watch::channel(None);
                let slot = Arc::new(InFlightSlot { sender });
                map.insert(credential_id, Arc::clone(&slot));
                Ok(slot)
            }
        };

        match leader_or_follower {
            Err(mut receiver) => {
                let outcome = receiver
                    .wait_for(Option::is_some)
                    .await
                    .map_err(|_| AuthError::OAuthHttp {
                        status: None,
                        message: "single-flight refresh leader dropped before publishing result"
                            .to_owned(),
                    })?
                    .clone();
                let meta = match outcome {
                    Some(flight) => flight.into_error()?,
                    None => {
                        return Err(AuthError::OAuthHttp {
                            status: None,
                            message: "single-flight refresh completed without outcome".to_owned(),
                        });
                    }
                };
                if self.still_stores(credential_id, unwanted.as_ref())? {
                    return Ok(None);
                }
                Ok(Some(RefreshOutcome {
                    meta,
                    refreshed: true,
                    coalesced: true,
                }))
            }
            Ok(slot) => {
                let guard = FlightCleanupGuard {
                    slots: Arc::clone(&self.in_flight),
                    credential_id,
                    slot,
                    published: false,
                };
                let store = Arc::clone(&self.store);
                let transport = Arc::clone(&self.transport);
                // The server may rotate the refresh token as soon as it gets the request. In a task
                // of its own, the exchange still stores the new token when this caller is cancelled.
                // `MAX_REFRESH_REQUEST_TIME` bounds how long the task can live.
                let exchange = tokio::spawn(async move {
                    let result = Self::execute_refresh_exchange(
                        &store,
                        transport.as_ref(),
                        credential_id,
                        &descriptor,
                        unwanted.as_ref(),
                    )
                    .await;
                    guard.publish(match &result {
                        Ok(meta) => FlightResult::Success(Box::new(meta.clone())),
                        Err(error) => FlightResult::from_error(error),
                    });
                    result
                });
                let meta = exchange.await.map_err(|_| AuthError::OAuthHttp {
                    status: None,
                    message: "OAuth refresh task stopped before it had a result".to_owned(),
                })??;
                Ok(Some(RefreshOutcome {
                    meta,
                    refreshed: true,
                    coalesced: false,
                }))
            }
        }
    }

    /// Whether the store still holds the access token that the caller wants to replace.
    fn still_stores(
        &self,
        credential_id: CredentialId,
        unwanted: Option<&SecretString>,
    ) -> Result<bool, AuthError> {
        let Some(unwanted) = unwanted else {
            return Ok(false);
        };

        let (_, secret) = self.store.load_secret(credential_id)?;
        Ok(matches!(&secret, CredentialSecret::OAuth(oauth) if oauth.access_token == *unwanted))
    }

    async fn execute_refresh_exchange(
        store: &CredentialStore,
        transport: &dyn OAuthHttpTransport,
        credential_id: CredentialId,
        descriptor: &OAuthProviderDescriptor,
        unwanted: Option<&SecretString>,
    ) -> Result<StoredCredentialMeta, AuthError> {
        let (meta, secret) = store.load_secret(credential_id)?;
        if let Some(reason) = &meta.disabled_reason {
            return Err(AuthError::InvalidCredential(format!(
                "credential {credential_id} is disabled ({reason}) and cannot be refreshed"
            )));
        }
        let CredentialSecret::OAuth(ref current) = secret else {
            return Ok(meta);
        };

        let now_ms = store.clock().now_unix_ms();
        let skew_ms = if descriptor.refresh_window_ms > 0 {
            descriptor.refresh_window_ms
        } else {
            DEFAULT_REFRESH_WINDOW_MS
        };
        // Another caller may have stored a new token since this one looked. Refreshing again would
        // use up its refresh token for nothing.
        let is_unwanted = unwanted.is_some_and(|token| current.access_token == *token);
        if !is_unwanted && !current.needs_refresh(now_ms, skew_ms) {
            return Ok(meta);
        }

        let Some(refresh_token) = &current.refresh_token else {
            return Err(AuthError::OAuthRefreshUnavailable {
                provider: descriptor.provider.clone(),
                reason: "stored OAuth credential has no refresh token".to_owned(),
            });
        };

        let mut fields = vec![
            ("grant_type".to_owned(), "refresh_token".to_owned()),
            ("client_id".to_owned(), descriptor.client_id.clone()),
            (
                "refresh_token".to_owned(),
                refresh_token.expose_secret().to_owned(),
            ),
        ];
        if !current.scopes.is_empty() {
            fields.push(("scope".to_owned(), current.scopes.join(" ")));
        }

        let request = build_post_request(
            descriptor.effective_refresh_url(),
            descriptor.token_encoding,
            &fields,
        )?;
        let response = tokio::time::timeout(MAX_REFRESH_REQUEST_TIME, transport.send(request))
            .await
            .map_err(|_| AuthError::OAuthHttp {
                status: None,
                message: format!(
                    "OAuth token refresh timed out for `{}`",
                    descriptor.provider
                ),
            })??;
        let parsed_body: Value =
            serde_json::from_slice(response.body.as_slice()).unwrap_or(Value::Null);

        if !(200..=299).contains(&response.status) {
            let error_code = parsed_body
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("");
            let error_desc = parsed_body
                .get("error_description")
                .and_then(Value::as_str)
                .unwrap_or("");
            if matches!(
                error_code,
                "invalid_grant" | "invalid_client" | "unauthorized_client"
            ) {
                let reason = if error_desc.is_empty() {
                    error_code.to_owned()
                } else {
                    format!("{error_code}: {}", sanitize_remote_text(error_desc))
                };
                return Err(AuthError::OAuthGrantRevoked {
                    provider: descriptor.provider.clone(),
                    reason,
                });
            }
            return Err(AuthError::OAuthHttp {
                status: Some(response.status),
                message: format!(
                    "OAuth token refresh failed for `{}`{}",
                    descriptor.provider,
                    if error_code.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", sanitize_remote_text(error_code))
                    }
                ),
            });
        }

        let refreshed = parse_token_response_body(
            &descriptor.provider,
            &current.scopes,
            response.body.as_slice(),
            store.clock().now_unix_ms(),
        )?;

        store.store_refreshed_oauth(credential_id, current, |latest| {
            merge_refreshed_oauth(latest, &refreshed)
        })
    }

    fn descriptor_for(&self, provider: &ProviderId) -> Result<OAuthProviderDescriptor, AuthError> {
        let guard = self
            .descriptors
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .get(provider)
            .cloned()
            .ok_or_else(|| AuthError::OAuthDescriptorNotFound {
                provider: provider.clone(),
            })
    }
}

/// Merge newly refreshed token material with preserved stored account/org identity and custom
/// headers, retaining the existing refresh token when the server omits a rotated one (RFC 6749 §6)
/// and clearing any stale expiry when the refresh response omits optional `expires_in`
/// (RFC 6749 §5.1).
fn merge_refreshed_oauth(
    existing: &OAuthTokenSecret,
    refreshed: &OAuthTokenSecret,
) -> OAuthTokenSecret {
    OAuthTokenSecret {
        access_token: refreshed.access_token.clone(),
        refresh_token: refreshed
            .refresh_token
            .clone()
            .or_else(|| existing.refresh_token.clone()),
        // The stored expiry belongs to the old access token. Without `expires_in` the new expiry is
        // unknown, and the old one would mark the new token as expired.
        expires_at_unix_ms: refreshed.expires_at_unix_ms,
        scopes: if refreshed.scopes.is_empty() {
            existing.scopes.clone()
        } else {
            refreshed.scopes.clone()
        },
        account_id: refreshed
            .account_id
            .clone()
            .or_else(|| existing.account_id.clone()),
        email: refreshed.email.clone().or_else(|| existing.email.clone()),
        label: refreshed.label.clone().or_else(|| existing.label.clone()),
        // Preserve organization binding captured at login to prevent silent identity re-keying.
        org_id: existing.org_id.clone().or_else(|| refreshed.org_id.clone()),
        org_name: existing
            .org_name
            .clone()
            .or_else(|| refreshed.org_name.clone()),
        project_id: refreshed
            .project_id
            .clone()
            .or_else(|| existing.project_id.clone()),
        enterprise_url: refreshed
            .enterprise_url
            .clone()
            .or_else(|| existing.enterprise_url.clone()),
        api_endpoint: refreshed
            .api_endpoint
            .clone()
            .or_else(|| existing.api_endpoint.clone()),
        custom_headers: existing.custom_headers.clone(),
    }
}
