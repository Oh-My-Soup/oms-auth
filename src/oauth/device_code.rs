//! RFC 8628 OAuth 2.0 Device Authorization Grant flow (`[P0-03]`).
//!
//! Enforces strict compile-time bounds on poll interval, `slow_down` backoff, device expiry, and
//! maximum poll attempts (`CS-37`), with injectable [`OAuthSleeper`] and [`oms_sdk::Clock`] for
//! instantaneous deterministic tests.

use std::{collections::BTreeMap, fmt, sync::Arc, time::Duration};

use async_trait::async_trait;
use oms_sdk::Clock;
use serde_json::Value;
use url::{Host, Url};
use zeroize::{Zeroize as _, ZeroizeOnDrop};

use crate::{
    error::AuthError,
    oauth::{
        OAuthHttpRequest, OAuthHttpTransport,
        descriptors::{OAuthProviderDescriptor, TokenRequestEncoding},
        parse_token_response_body, sanitize_remote_text,
    },
    secret::{OAuthTokenSecret, SecretString, ZeroizingBytes},
};

/// Default RFC 8628 §3.2 polling interval (5 seconds).
pub const DEFAULT_DEVICE_POLL_INTERVAL_SECS: u64 = 5;

/// Default RFC 8628 §3.5 `slow_down` increment (5 seconds).
pub const SLOW_DOWN_INCREMENT_SECS: u64 = 5;

/// Absolute upper bound on a single device poll wait interval (`CS-37`: 60 seconds).
pub const HARD_MAX_POLL_INTERVAL_SECS: u64 = 60;

/// Absolute upper bound on total device-code expiry horizon (`CS-37`: 30 minutes).
pub const HARD_MAX_DEVICE_EXPIRES_SECS: u64 = 1_800;

/// Absolute upper bound on total device-code poll iterations (`CS-37`).
pub const HARD_MAX_DEVICE_POLLS: u32 = 180;

/// Maximum UTF-8 byte length accepted for RFC 8628 `verification_uri` /
/// `verification_uri_complete` values (`CS-37`).
const MAX_VERIFICATION_URI_BYTES: usize = 2_048;

/// Maximum UTF-8 byte length accepted for RFC 8628 `user_code` values (`CS-37`).
const MAX_USER_CODE_BYTES: usize = 128;

/// Injectable async sleep abstraction allowing deterministic offline device-code tests.
#[async_trait]
pub trait OAuthSleeper: Send + Sync {
    /// Suspend for `duration`.
    async fn sleep(&self, duration: Duration);
}

/// Real Tokio timer sleeper.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioSleeper;

#[async_trait]
impl OAuthSleeper for TokioSleeper {
    async fn sleep(&self, duration: Duration) {
        tokio::time::sleep(duration).await;
    }
}

/// Non-secret verification details presented to the user during an RFC 8628 device login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCodePrompt {
    /// Verification URL the user opens in a browser.
    pub verification_uri: String,
    /// Optional direct URL with `user_code` pre-populated.
    pub verification_uri_complete: Option<String>,
    /// Short user code to enter at `verification_uri`.
    pub user_code: String,
    /// Bounded lifetime of the device authorization request in seconds.
    pub expires_in_secs: u64,
    /// Initial polling cadence in seconds.
    pub interval_secs: u64,
}

/// Secret device authorization grant returned by the device authorization endpoint.
///
/// Redacts completely to `"<redacted>"` in [`fmt::Debug`] and zeroizes `device_code` on [`Drop`].
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceCodeGrant {
    /// Secret device verification code sent to the token endpoint during polling.
    pub device_code: SecretString,
    /// Public verification prompt to show the user.
    pub prompt: DeviceCodePrompt,
    /// Absolute deadline in Unix epoch milliseconds computed from `expires_in_secs`.
    pub expires_at_unix_ms: u64,
}

impl fmt::Debug for DeviceCodeGrant {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl Drop for DeviceCodeGrant {
    fn drop(&mut self) {
        self.device_code.zeroize();
    }
}

impl ZeroizeOnDrop for DeviceCodeGrant {}

/// Bounded options controlling RFC 8628 device-code polling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceCodeFlowOptions {
    /// Maximum polling attempts before failing closed (clamped to `1..=HARD_MAX_DEVICE_POLLS`).
    pub max_polls: u32,
    /// Minimum polling floor (default `1s`; may be lowered to `Duration::ZERO` in tests).
    pub min_poll_interval: Duration,
    /// Maximum polling interval ceiling (clamped to [`HARD_MAX_POLL_INTERVAL_SECS`]).
    pub max_poll_interval: Duration,
    /// Maximum expiry duration ceiling (clamped to [`HARD_MAX_DEVICE_EXPIRES_SECS`]).
    pub max_expires: Duration,
}

impl Default for DeviceCodeFlowOptions {
    fn default() -> Self {
        Self {
            max_polls: HARD_MAX_DEVICE_POLLS,
            min_poll_interval: Duration::from_secs(1),
            max_poll_interval: Duration::from_secs(HARD_MAX_POLL_INTERVAL_SECS),
            max_expires: Duration::from_secs(HARD_MAX_DEVICE_EXPIRES_SECS),
        }
    }
}

impl DeviceCodeFlowOptions {
    #[must_use]
    const fn clamped_max_polls(self) -> u32 {
        if self.max_polls == 0 {
            1
        } else if self.max_polls > HARD_MAX_DEVICE_POLLS {
            HARD_MAX_DEVICE_POLLS
        } else {
            self.max_polls
        }
    }

    #[must_use]
    fn clamped_max_interval(self) -> Duration {
        self.max_poll_interval
            .min(Duration::from_secs(HARD_MAX_POLL_INTERVAL_SECS))
    }

    #[must_use]
    fn clamped_max_expires_secs(self) -> u64 {
        self.max_expires
            .as_secs()
            .clamp(1, HARD_MAX_DEVICE_EXPIRES_SECS)
    }
}

/// Request a new RFC 8628 device code from `descriptor.device_authorization_url`.
pub async fn start_device_authorization(
    descriptor: &OAuthProviderDescriptor,
    transport: &dyn OAuthHttpTransport,
    clock: &dyn Clock,
    options: DeviceCodeFlowOptions,
) -> Result<DeviceCodeGrant, AuthError> {
    let Some(device_url) = descriptor.device_authorization_url.as_deref() else {
        return Err(AuthError::OAuthHttp {
            status: None,
            message: format!(
                "provider `{}` does not configure a device_authorization_url",
                descriptor.provider
            ),
        });
    };

    let scope_value = descriptor.scopes.join(" ");
    let mut fields = vec![("client_id".to_owned(), descriptor.client_id.clone())];
    if !scope_value.is_empty() {
        fields.push(("scope".to_owned(), scope_value));
    }

    let request = build_post_request(device_url, descriptor.token_encoding, &fields)?;
    let response = transport.send(request).await?;
    if !(200..=299).contains(&response.status) {
        return Err(AuthError::OAuthHttp {
            status: Some(response.status),
            message: format!(
                "device authorization request failed for `{}`",
                descriptor.provider
            ),
        });
    }

    let payload: Value =
        serde_json::from_slice(response.body.as_slice()).map_err(|_| AuthError::OAuthHttp {
            status: Some(response.status),
            message: "device authorization endpoint returned malformed JSON".to_owned(),
        })?;

    let device_code_raw =
        non_empty_str(&payload, "device_code").ok_or_else(|| AuthError::OAuthHttp {
            status: Some(response.status),
            message: "device authorization response missing `device_code`".to_owned(),
        })?;
    let user_code_raw = payload
        .get("user_code")
        .and_then(Value::as_str)
        .ok_or_else(|| AuthError::OAuthHttp {
            status: Some(response.status),
            message: "device authorization response missing `user_code`".to_owned(),
        })?;
    let user_code = validate_user_code(user_code_raw, response.status)?;
    let verification_uri_raw = payload
        .get("verification_uri")
        .and_then(Value::as_str)
        .or_else(|| payload.get("verification_url").and_then(Value::as_str))
        .ok_or_else(|| AuthError::OAuthHttp {
            status: Some(response.status),
            message: "device authorization response missing `verification_uri`".to_owned(),
        })?;
    let verification_uri =
        validate_verification_uri(verification_uri_raw, "verification_uri", response.status)?;
    let verification_uri_complete = match payload.get("verification_uri_complete") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => {
            if raw.chars().any(char::is_control) {
                return Err(AuthError::OAuthHttp {
                    status: Some(response.status),
                    message: "device authorization `verification_uri_complete` must not contain control characters"
                        .to_owned(),
                });
            }
            if raw.trim().is_empty() {
                None
            } else {
                Some(validate_verification_uri(
                    raw,
                    "verification_uri_complete",
                    response.status,
                )?)
            }
        }
        Some(_) => {
            return Err(AuthError::OAuthHttp {
                status: Some(response.status),
                message: "device authorization `verification_uri_complete` must be a string"
                    .to_owned(),
            });
        }
    };

    let raw_expires = payload
        .get("expires_in")
        .and_then(Value::as_u64)
        .unwrap_or(600);
    let expires_in_secs = raw_expires.min(options.clamped_max_expires_secs()).max(1);

    let raw_interval = payload
        .get("interval")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_DEVICE_POLL_INTERVAL_SECS);
    let max_interval_secs = options.clamped_max_interval().as_secs().max(1);
    let interval_secs = raw_interval.clamp(1, max_interval_secs);

    let now_ms = clock.now_unix_ms();
    let expires_at_unix_ms = now_ms.saturating_add(expires_in_secs.saturating_mul(1_000));
    let device_code = SecretString::new(device_code_raw)?;

    Ok(DeviceCodeGrant {
        device_code,
        prompt: DeviceCodePrompt {
            verification_uri,
            verification_uri_complete,
            user_code,
            expires_in_secs,
            interval_secs,
        },
        expires_at_unix_ms,
    })
}

/// Poll the provider token endpoint per RFC 8628 §3.5 until tokens are issued, denied, expired, or
/// the bounded poll limit is reached.
pub async fn poll_device_token(
    descriptor: &OAuthProviderDescriptor,
    grant: &DeviceCodeGrant,
    transport: &dyn OAuthHttpTransport,
    clock: &Arc<dyn Clock>,
    sleeper: &dyn OAuthSleeper,
    options: DeviceCodeFlowOptions,
) -> Result<OAuthTokenSecret, AuthError> {
    let max_polls = options.clamped_max_polls();
    let max_interval = options.clamped_max_interval();
    let min_interval = options.min_poll_interval.min(max_interval);
    let mut poll_interval =
        Duration::from_secs(grant.prompt.interval_secs).clamp(min_interval, max_interval);

    let mut poll_count: u32 = 0;
    loop {
        let now_ms = clock.now_unix_ms();
        if now_ms >= grant.expires_at_unix_ms {
            return Err(AuthError::DeviceCodeExpired {
                provider: descriptor.provider.clone(),
            });
        }
        if poll_count >= max_polls {
            return Err(AuthError::DeviceCodePollLimitExceeded {
                provider: descriptor.provider.clone(),
                max_polls,
            });
        }
        poll_count = poll_count.saturating_add(1);

        let fields = vec![
            (
                "grant_type".to_owned(),
                "urn:ietf:params:oauth:grant-type:device_code".to_owned(),
            ),
            ("client_id".to_owned(), descriptor.client_id.clone()),
            (
                "device_code".to_owned(),
                grant.device_code.expose_secret().to_owned(),
            ),
        ];
        let request =
            build_post_request(&descriptor.token_url, descriptor.token_encoding, &fields)?;
        let response = transport.send(request).await?;

        let parsed: Value = serde_json::from_slice(response.body.as_slice()).unwrap_or(Value::Null);
        let error_code = parsed.get("error").and_then(Value::as_str);

        if (200..=299).contains(&response.status) && error_code.is_none() {
            return parse_token_response_body(
                &descriptor.provider,
                &descriptor.scopes,
                response.body.as_slice(),
                clock.now_unix_ms(),
            );
        }

        match error_code {
            Some("authorization_pending") => {}
            Some("slow_down") => {
                let server_interval = parsed.get("interval").and_then(Value::as_u64);
                let next_interval = match server_interval {
                    Some(secs) if secs > 0 => Duration::from_secs(secs),
                    _ => {
                        poll_interval.saturating_add(Duration::from_secs(SLOW_DOWN_INCREMENT_SECS))
                    }
                };
                poll_interval = next_interval.clamp(min_interval, max_interval);
            }
            Some("expired_token") => {
                return Err(AuthError::DeviceCodeExpired {
                    provider: descriptor.provider.clone(),
                });
            }
            Some("access_denied") => {
                let description = parsed
                    .get("error_description")
                    .and_then(Value::as_str)
                    .map(sanitize_remote_text);
                return Err(AuthError::OAuthProviderDenied {
                    error: "access_denied".to_owned(),
                    description,
                });
            }
            Some(other) => {
                let description = parsed
                    .get("error_description")
                    .and_then(Value::as_str)
                    .map(sanitize_remote_text);
                return Err(AuthError::OAuthProviderDenied {
                    error: sanitize_remote_text(other),
                    description,
                });
            }
            None => {
                return Err(AuthError::OAuthHttp {
                    status: Some(response.status),
                    message: format!(
                        "device token poll failed unexpectedly for `{}`",
                        descriptor.provider
                    ),
                });
            }
        }

        let after_poll_ms = clock.now_unix_ms();
        let remaining_ms = grant.expires_at_unix_ms.saturating_sub(after_poll_ms);
        if remaining_ms == 0 {
            return Err(AuthError::DeviceCodeExpired {
                provider: descriptor.provider.clone(),
            });
        }
        let wait_duration = poll_interval.min(Duration::from_millis(remaining_ms));
        sleeper.sleep(wait_duration).await;
    }
}

pub(super) fn build_post_request(
    url: &str,
    encoding: TokenRequestEncoding,
    fields: &[(String, String)],
) -> Result<OAuthHttpRequest, AuthError> {
    let mut headers = BTreeMap::from([("accept".to_owned(), "application/json".to_owned())]);
    let body = match encoding {
        TokenRequestEncoding::FormUrlEncoded => {
            headers.insert(
                "content-type".to_owned(),
                "application/x-www-form-urlencoded".to_owned(),
            );
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            for (key, value) in fields {
                serializer.append_pair(key, value);
            }
            ZeroizingBytes::new(serializer.finish().into_bytes())
        }
        TokenRequestEncoding::Json => {
            headers.insert("content-type".to_owned(), "application/json".to_owned());
            let map: serde_json::Map<String, Value> = fields
                .iter()
                .map(|(key, value)| (key.clone(), Value::String(value.clone())))
                .collect();
            let encoded =
                serde_json::to_vec(&Value::Object(map)).map_err(|error| AuthError::OAuthHttp {
                    status: None,
                    message: format!("failed to encode JSON OAuth request body: {error}"),
                })?;
            ZeroizingBytes::new(encoded)
        }
    };
    Ok(OAuthHttpRequest {
        method: "POST".to_owned(),
        url: url.to_owned(),
        headers,
        body,
    })
}

fn validate_user_code(raw: &str, status: u16) -> Result<String, AuthError> {
    if raw.chars().any(char::is_control) {
        return Err(AuthError::OAuthHttp {
            status: Some(status),
            message: "device authorization `user_code` must not contain control characters"
                .to_owned(),
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_USER_CODE_BYTES {
        return Err(AuthError::OAuthHttp {
            status: Some(status),
            message: format!(
                "device authorization `user_code` must be 1..={MAX_USER_CODE_BYTES} bytes"
            ),
        });
    }
    Ok(trimmed.to_owned())
}

fn validate_verification_uri(raw: &str, field: &str, status: u16) -> Result<String, AuthError> {
    if raw.chars().any(char::is_control) {
        return Err(AuthError::OAuthHttp {
            status: Some(status),
            message: format!(
                "device authorization `{field}` must not contain control or terminal escape characters"
            ),
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_VERIFICATION_URI_BYTES {
        return Err(AuthError::OAuthHttp {
            status: Some(status),
            message: format!(
                "device authorization `{field}` must be 1..={MAX_VERIFICATION_URI_BYTES} bytes"
            ),
        });
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(AuthError::OAuthHttp {
            status: Some(status),
            message: format!("device authorization `{field}` must not contain whitespace"),
        });
    }
    let parsed = Url::parse(trimmed).map_err(|_| AuthError::OAuthHttp {
        status: Some(status),
        message: format!("device authorization `{field}` is not a valid URL"),
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AuthError::OAuthHttp {
            status: Some(status),
            message: format!("device authorization `{field}` must not contain embedded userinfo"),
        });
    }
    let is_loopback_host = match parsed.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(addr)) => addr.is_loopback(),
        Some(Host::Ipv6(addr)) => addr.is_loopback(),
        None => false,
    };
    let scheme_allowed = match parsed.scheme() {
        "https" => parsed.host().is_some(),
        "http" => is_loopback_host,
        _ => false,
    };
    if !scheme_allowed || parsed.cannot_be_a_base() {
        return Err(AuthError::OAuthHttp {
            status: Some(status),
            message: format!(
                "device authorization `{field}` must use https:// (or loopback http://)"
            ),
        });
    }
    Ok(trimmed.to_owned())
}

fn non_empty_str(value: &Value, field: &str) -> Option<String> {
    value
        .get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}
