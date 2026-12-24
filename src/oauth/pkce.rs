//! PKCE (`RFC 7636` `S256`) and CSRF `state` cryptographic primitives (`[P0-03]`).
//!
//! Both [`PkceVerifier`] and [`PkcePair`] redact to `"<redacted>"` in [`fmt::Debug`] and zeroize
//! their verifier bytes on [`Drop`].

use std::fmt;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{crypto::fill_random_nonzero, error::AuthError};

/// Raw entropy length for generated PKCE verifiers (64 bytes -> 86 base64url chars, within RFC
/// 7636's `43..=128` requirement).
const PKCE_VERIFIER_ENTROPY_BYTES: usize = 64;

/// Minimum PKCE verifier length permitted by RFC 7636 §4.1.
pub const MIN_PKCE_VERIFIER_LEN: usize = 43;

/// Maximum PKCE verifier length permitted by RFC 7636 §4.1.
pub const MAX_PKCE_VERIFIER_LEN: usize = 128;

/// Raw entropy length for generated CSRF `state` tokens (24 bytes -> 32 base64url chars).
const OAUTH_STATE_ENTROPY_BYTES: usize = 24;

/// Secret PKCE `code_verifier` (`RFC 7636`).
///
/// Redacts to `"<redacted>"` in [`fmt::Debug`] and zeroizes its contents on [`Drop`].
#[derive(Clone)]
pub struct PkceVerifier {
    value: String,
}

impl PkceVerifier {
    /// Validate an existing PKCE verifier string against RFC 7636 §4.1 length and character rules.
    pub fn new(raw: impl Into<String>) -> Result<Self, AuthError> {
        let mut value = raw.into();
        let valid_len = (MIN_PKCE_VERIFIER_LEN..=MAX_PKCE_VERIFIER_LEN).contains(&value.len());
        let valid_chars = value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'));
        if !valid_len || !valid_chars {
            value.zeroize();
            return Err(AuthError::InvalidCredential(format!(
                "PKCE verifier must be {MIN_PKCE_VERIFIER_LEN}..={MAX_PKCE_VERIFIER_LEN} unreserved URI characters"
            )));
        }
        Ok(Self { value })
    }

    /// Generate a fresh high-entropy PKCE verifier using the OS CSPRNG.
    pub fn generate() -> Result<Self, AuthError> {
        let mut entropy = [0_u8; PKCE_VERIFIER_ENTROPY_BYTES];
        fill_random_nonzero(&mut entropy)?;
        let encoded = URL_SAFE_NO_PAD.encode(entropy);
        entropy.zeroize();
        Ok(Self { value: encoded })
    }

    /// Explicitly expose the secret verifier string for token exchange.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.value
    }

    /// Derive the RFC 7636 `S256` code challenge (`BASE64URL-ENCODE(SHA256(ASCII(verifier)))`).
    #[must_use]
    pub fn s256_challenge(&self) -> String {
        let digest = Sha256::digest(self.value.as_bytes());
        URL_SAFE_NO_PAD.encode(digest)
    }
}

impl fmt::Debug for PkceVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl PartialEq for PkceVerifier {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.value.as_bytes().ct_eq(other.value.as_bytes()))
    }
}

impl Eq for PkceVerifier {}

impl Zeroize for PkceVerifier {
    fn zeroize(&mut self) {
        self.value.zeroize();
    }
}

impl Drop for PkceVerifier {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PkceVerifier {}

/// Paired PKCE `S256` verifier (secret) and challenge (sent in the authorization URL).
///
/// Redacts completely to `"<redacted>"` in [`fmt::Debug`] so the verifier cannot leak.
#[derive(Clone, PartialEq, Eq)]
pub struct PkcePair {
    verifier: PkceVerifier,
    challenge: String,
}

impl PkcePair {
    /// RFC 7636 code challenge method constant (`"S256"`).
    pub const METHOD: &'static str = "S256";

    /// Generate a fresh [`PkcePair`] using OS cryptographic entropy.
    pub fn generate() -> Result<Self, AuthError> {
        let verifier = PkceVerifier::generate()?;
        Ok(Self::from_verifier(verifier))
    }

    /// Build a [`PkcePair`] deterministically from a validated [`PkceVerifier`].
    #[must_use]
    pub fn from_verifier(verifier: PkceVerifier) -> Self {
        let challenge = verifier.s256_challenge();
        Self {
            verifier,
            challenge,
        }
    }

    /// Borrow the secret [`PkceVerifier`].
    #[must_use]
    pub const fn verifier(&self) -> &PkceVerifier {
        &self.verifier
    }

    /// Borrow the `S256` challenge string sent to the authorization endpoint.
    #[must_use]
    pub fn challenge(&self) -> &str {
        &self.challenge
    }

    /// Return the PKCE method string (`"S256"`).
    #[must_use]
    pub const fn method(&self) -> &'static str {
        Self::METHOD
    }
}

impl fmt::Debug for PkcePair {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl Zeroize for PkcePair {
    fn zeroize(&mut self) {
        self.verifier.zeroize();
        self.challenge.zeroize();
    }
}

impl Drop for PkcePair {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PkcePair {}

/// High-entropy CSRF `state` nonce with constant-time callback verification.
#[derive(Clone)]
pub struct OAuthState {
    value: String,
}

impl OAuthState {
    /// Generate a fresh 192-bit base64url CSRF state token using the OS CSPRNG.
    pub fn generate() -> Result<Self, AuthError> {
        let mut entropy = [0_u8; OAUTH_STATE_ENTROPY_BYTES];
        fill_random_nonzero(&mut entropy)?;
        let encoded = URL_SAFE_NO_PAD.encode(entropy);
        entropy.zeroize();
        Ok(Self { value: encoded })
    }

    /// Wrap an explicit state string (e.g. for deterministic tests).
    pub fn new(raw: impl Into<String>) -> Result<Self, AuthError> {
        let value = raw.into();
        if value.is_empty()
            || value.len() > 256
            || value
                .bytes()
                .any(|byte| byte == 0 || byte.is_ascii_control())
        {
            return Err(AuthError::InvalidIdentifier {
                field: "oauth_state",
                reason: "must be 1..=256 non-control bytes".to_owned(),
            });
        }
        Ok(Self { value })
    }

    /// Borrow the state string for constructing the authorization URL.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.value
    }

    /// Verify a callback `state` value in constant time (`subtle::ConstantTimeEq`).
    #[must_use]
    pub fn matches(&self, received: &str) -> bool {
        bool::from(self.value.as_bytes().ct_eq(received.as_bytes()))
    }
}

impl fmt::Debug for OAuthState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl Zeroize for OAuthState {
    fn zeroize(&mut self) {
        self.value.zeroize();
    }
}

impl Drop for OAuthState {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for OAuthState {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_matches_rfc7636_appendix_b_vector_and_redacts_debug() {
        // RFC 7636 Appendix B official test vector.
        let verifier = PkceVerifier::new("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk").unwrap();
        let pair = PkcePair::from_verifier(verifier);
        assert_eq!(pair.method(), "S256");
        assert_eq!(
            pair.challenge(),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert_eq!(format!("{pair:?}"), "<redacted>");
        assert_eq!(format!("{:?}", pair.verifier()), "<redacted>");
    }

    #[test]
    fn oauth_state_verifies_in_constant_time_and_redacts_debug() {
        let state = OAuthState::generate().unwrap();
        assert_eq!(format!("{state:?}"), "<redacted>");
        assert!(state.matches(state.as_str()));
        assert!(!state.matches("wrong-state"));
        assert!(!state.matches(""));
    }
}
