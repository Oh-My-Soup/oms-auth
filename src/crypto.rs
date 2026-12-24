//! Pure-Rust AES-256-GCM + HKDF-SHA256 per-row and bundle authenticated encryption (`[P0-02]`).
//!
//! Every sealed row or export bundle uses:
//! - A fresh 256-bit cryptographic random salt generated via [`getrandom::fill`].
//! - HKDF-SHA256 (`RFC 5869`) keyed by the 256-bit [`MasterKeyBytes`] and per-row salt with
//!   domain-separated `info` labels to derive a unique 256-bit AES key and 96-bit GCM nonce.
//! - AES-256-GCM authenticated encryption binding associated data (`AAD`) so ciphertext cannot be
//!   transplanted across rows, providers, credential kinds, or bundle headers.
//! - Immediate zeroization of derived key/nonce material and decrypted plaintext buffers.

use std::fmt;

use aes_gcm::{
    Aes256Gcm, KeyInit as _, Nonce,
    aead::{Aead as _, Payload},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use hkdf::Hkdf;
use oms_platform_user::vault::MasterKeyBytes;
use sha2::Sha256;
use zeroize::Zeroize as _;

use crate::{error::AuthError, secret::ZeroizingBytes};

/// Per-row and per-bundle random salt byte length (256 bits).
pub const SALT_LEN: usize = 32;

/// AES-256 key length in bytes.
const AES_KEY_LEN: usize = 32;

/// AES-GCM standard 96-bit nonce length in bytes.
const GCM_NONCE_LEN: usize = 12;

/// AES-GCM authentication tag length in bytes.
const GCM_TAG_LEN: usize = 16;

/// Combined HKDF output keying material length (`32 + 12 = 44` bytes).
const OKM_LEN: usize = AES_KEY_LEN + GCM_NONCE_LEN;

/// Maximum plaintext size permitted for a single credential row (`256 KiB`, `CS-37`).
pub const MAX_ROW_PLAINTEXT_BYTES: usize = 256 * 1024;

/// Maximum plaintext size permitted for an encrypted export bundle (`8 MiB`, `CS-37`).
pub const MAX_BUNDLE_PLAINTEXT_BYTES: usize = 8 * 1024 * 1024;

/// HKDF domain-separation label for per-row credential sealing.
const ROW_HKDF_INFO: &[u8] = b"oms-auth:row-seal:v1";

/// HKDF domain-separation label for encrypted export/import bundles.
const BUNDLE_HKDF_INFO: &[u8] = b"oms-auth:bundle-seal:v1";

/// HKDF domain-separation label for non-reversible master key fingerprinting.
const KEY_FINGERPRINT_INFO: &[u8] = b"oms-auth:key-fingerprint:v1";

/// Sealed AEAD payload paired with its per-row base64 salt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedPayload {
    /// Base64-encoded 32-byte random salt.
    pub salt_b64: String,
    /// Base64-encoded AES-256-GCM ciphertext plus 16-byte authentication tag.
    pub ciphertext_b64: String,
}

/// Pure-Rust AES-256-GCM + HKDF-SHA256 cipher bound to a single 256-bit [`MasterKeyBytes`].
///
/// Redacts completely to `"<redacted>"` in [`fmt::Debug`] and zeroizes its key material on drop.
#[derive(Clone)]
pub struct CredentialCipher {
    master_key: MasterKeyBytes,
}

impl CredentialCipher {
    /// Construct a new [`CredentialCipher`] backed by `master_key`.
    #[must_use]
    pub const fn new(master_key: MasterKeyBytes) -> Self {
        Self { master_key }
    }

    /// Borrow the underlying [`MasterKeyBytes`] (for controlled vault rollback on failed rekey).
    #[must_use]
    pub(crate) const fn master_key(&self) -> &MasterKeyBytes {
        &self.master_key
    }

    /// Compute a non-reversible 16-character lowercase hex fingerprint of the master key using
    /// HKDF-SHA256. Safe to persist in metadata tables for key-rotation diagnostics.
    pub fn key_fingerprint(&self) -> Result<String, AuthError> {
        let hkdf = Hkdf::<Sha256>::new(None, self.master_key.as_bytes());
        let mut digest = [0_u8; 8];
        hkdf.expand(KEY_FINGERPRINT_INFO, &mut digest)
            .map_err(|_| AuthError::Crypto("HKDF expand failed for key fingerprint".to_owned()))?;
        let mut hex = String::with_capacity(16);
        for byte in digest {
            use std::fmt::Write as _;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "writing formatted hex bytes into a String is infallible"
            )]
            let _ = write!(&mut hex, "{byte:02x}");
        }
        digest.zeroize();
        Ok(hex)
    }

    /// Seal a credential row plaintext with a fresh random salt and associated data `aad`.
    pub fn seal_row(&self, plaintext: &[u8], aad: &[u8]) -> Result<SealedPayload, AuthError> {
        if plaintext.len() > MAX_ROW_PLAINTEXT_BYTES {
            return Err(AuthError::Crypto(format!(
                "credential row plaintext exceeds max {MAX_ROW_PLAINTEXT_BYTES} bytes"
            )));
        }
        self.seal_with_info(plaintext, aad, ROW_HKDF_INFO)
    }

    /// Unseal a credential row payload and verify its authentication tag against `aad`.
    pub fn unseal_row(
        &self,
        sealed: &SealedPayload,
        aad: &[u8],
    ) -> Result<ZeroizingBytes, AuthError> {
        self.unseal_with_info(
            &sealed.salt_b64,
            &sealed.ciphertext_b64,
            aad,
            ROW_HKDF_INFO,
            MAX_ROW_PLAINTEXT_BYTES,
            "credential row",
        )
    }

    /// Seal an export bundle plaintext under a fresh random salt and domain-separated HKDF info.
    pub fn seal_bundle(&self, plaintext: &[u8], aad: &[u8]) -> Result<SealedPayload, AuthError> {
        if plaintext.len() > MAX_BUNDLE_PLAINTEXT_BYTES {
            return Err(AuthError::InvalidBundle(format!(
                "export bundle plaintext exceeds max {MAX_BUNDLE_PLAINTEXT_BYTES} bytes"
            )));
        }
        self.seal_with_info(plaintext, aad, BUNDLE_HKDF_INFO)
    }

    /// Unseal an export bundle payload and verify its authentication tag against `aad`.
    pub fn unseal_bundle(
        &self,
        sealed: &SealedPayload,
        aad: &[u8],
    ) -> Result<ZeroizingBytes, AuthError> {
        self.unseal_bundle_parts(&sealed.salt_b64, &sealed.ciphertext_b64, aad)
    }

    /// Unseal an export bundle from borrowed base64 fields without cloning untrusted buffers
    /// before checking encoded byte-length bounds (`CS-37`).
    pub(crate) fn unseal_bundle_parts(
        &self,
        salt_b64: &str,
        ciphertext_b64: &str,
        aad: &[u8],
    ) -> Result<ZeroizingBytes, AuthError> {
        self.unseal_with_info(
            salt_b64,
            ciphertext_b64,
            aad,
            BUNDLE_HKDF_INFO,
            MAX_BUNDLE_PLAINTEXT_BYTES,
            "credential bundle",
        )
    }

    fn seal_with_info(
        &self,
        plaintext: &[u8],
        aad: &[u8],
        hkdf_info: &[u8],
    ) -> Result<SealedPayload, AuthError> {
        let mut salt = [0_u8; SALT_LEN];
        fill_random_nonzero(&mut salt)?;

        let mut okm = derive_key_and_nonce(&self.master_key, &salt, hkdf_info)?;
        let result = (|| {
            let (key_bytes, nonce_bytes) = okm
                .split_at_checked(AES_KEY_LEN)
                .ok_or_else(|| AuthError::Crypto("derived OKM split failed".to_owned()))?;
            let cipher = Aes256Gcm::new_from_slice(key_bytes)
                .map_err(|_| AuthError::Crypto("invalid AES-256-GCM key length".to_owned()))?;
            let nonce = Nonce::from_slice(nonce_bytes);
            let ciphertext = cipher
                .encrypt(
                    nonce,
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|_| AuthError::Crypto("AES-256-GCM encryption failed".to_owned()))?;
            Ok(SealedPayload {
                salt_b64: BASE64_STANDARD.encode(salt),
                ciphertext_b64: BASE64_STANDARD.encode(ciphertext),
            })
        })();
        okm.zeroize();
        salt.zeroize();
        result
    }

    fn unseal_with_info(
        &self,
        salt_b64: &str,
        ciphertext_b64: &str,
        aad: &[u8],
        hkdf_info: &[u8],
        max_plaintext_bytes: usize,
        context: &'static str,
    ) -> Result<ZeroizingBytes, AuthError> {
        // CS-37: enforce exact/bounded base64 byte-length limits BEFORE allocating decode buffers.
        let expected_salt_b64_len = base64_encoded_len(SALT_LEN);
        if salt_b64.len() != expected_salt_b64_len {
            return Err(AuthError::CryptoTampered { context });
        }

        let max_ciphertext_bytes = max_plaintext_bytes.saturating_add(GCM_TAG_LEN);
        let min_ciphertext_b64_len = base64_encoded_len(GCM_TAG_LEN);
        let max_ciphertext_b64_len = base64_encoded_len(max_ciphertext_bytes);
        if ciphertext_b64.len() < min_ciphertext_b64_len
            || ciphertext_b64.len() > max_ciphertext_b64_len
        {
            return Err(AuthError::CryptoTampered { context });
        }

        let mut salt = [0_u8; SALT_LEN];
        let decoded_salt_len = BASE64_STANDARD
            .decode_slice(salt_b64, &mut salt)
            .map_err(|_| {
                salt.zeroize();
                AuthError::CryptoTampered { context }
            })?;
        if decoded_salt_len != SALT_LEN {
            salt.zeroize();
            return Err(AuthError::CryptoTampered { context });
        }

        let ciphertext = BASE64_STANDARD.decode(ciphertext_b64).map_err(|_| {
            salt.zeroize();
            AuthError::CryptoTampered { context }
        })?;
        if ciphertext.len() < GCM_TAG_LEN || ciphertext.len() > max_ciphertext_bytes {
            salt.zeroize();
            return Err(AuthError::CryptoTampered { context });
        }

        let mut okm = derive_key_and_nonce(&self.master_key, &salt, hkdf_info)?;
        salt.zeroize();

        let decrypted = (|| {
            let (key_bytes, nonce_bytes) = okm
                .split_at_checked(AES_KEY_LEN)
                .ok_or_else(|| AuthError::Crypto("derived OKM split failed".to_owned()))?;
            let cipher = Aes256Gcm::new_from_slice(key_bytes)
                .map_err(|_| AuthError::Crypto("invalid AES-256-GCM key length".to_owned()))?;
            let nonce = Nonce::from_slice(nonce_bytes);
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &ciphertext,
                        aad,
                    },
                )
                .map(ZeroizingBytes::new)
                .map_err(|_| AuthError::CryptoTampered { context })
        })();
        okm.zeroize();
        decrypted
    }
}

impl fmt::Debug for CredentialCipher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

/// Build the canonical AEAD associated data binding a sealed row to its table, immutable UUID,
/// provider, and credential kind.
#[must_use]
pub(crate) fn row_aad(row_uuid: &str, provider: &str, kind: &str) -> Vec<u8> {
    let capacity = 24_usize
        .saturating_add(row_uuid.len())
        .saturating_add(provider.len())
        .saturating_add(kind.len());
    let mut aad = Vec::with_capacity(capacity);
    aad.extend_from_slice(b"oms-auth:row:v1\0");
    aad.extend_from_slice(row_uuid.as_bytes());
    aad.push(0);
    aad.extend_from_slice(provider.as_bytes());
    aad.push(0);
    aad.extend_from_slice(kind.as_bytes());
    aad
}

/// Build the canonical AEAD associated data binding an export bundle to its version, export
/// timestamp, and credential count.
#[must_use]
pub(crate) fn bundle_aad(
    version: u32,
    exported_at_unix_ms: u64,
    credential_count: usize,
) -> Vec<u8> {
    format!("oms-auth:bundle:v{version}:{exported_at_unix_ms}:{credential_count}").into_bytes()
}

/// Generate a random 128-bit lowercase hex UUID-like row identifier via OS CSPRNG.
pub(crate) fn generate_row_uuid() -> Result<String, AuthError> {
    let mut bytes = [0_u8; 16];
    fill_random_nonzero(&mut bytes)?;
    let mut out = String::with_capacity(32);
    for byte in bytes {
        use std::fmt::Write as _;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "writing formatted hex bytes into a String is infallible"
        )]
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

/// Fill `dest` from the OS cryptographic RNG, failing closed if the RNG fails or yields all zeros.
pub(crate) fn fill_random_nonzero(dest: &mut [u8]) -> Result<(), AuthError> {
    if dest.is_empty() {
        return Ok(());
    }
    getrandom::fill(dest).map_err(|error| AuthError::Crypto(format!("OS RNG failed: {error}")))?;
    if dest.iter().all(|byte| *byte == 0) {
        return Err(AuthError::Crypto(
            "OS RNG produced an all-zero buffer".to_owned(),
        ));
    }
    Ok(())
}

/// Compute the canonical standard-padded base64 encoded byte length for `raw_bytes`.
const fn base64_encoded_len(raw_bytes: usize) -> usize {
    raw_bytes.div_ceil(3).saturating_mul(4)
}

fn derive_key_and_nonce(
    master_key: &MasterKeyBytes,
    salt: &[u8; SALT_LEN],
    info: &[u8],
) -> Result<[u8; OKM_LEN], AuthError> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), master_key.as_bytes());
    let mut okm = [0_u8; OKM_LEN];
    hkdf.expand(info, &mut okm)
        .map_err(|_| AuthError::Crypto("HKDF-SHA256 key derivation failed".to_owned()))?;
    Ok(okm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_unseal_round_trip_with_unique_salts_and_tamper_rejection() {
        let key = MasterKeyBytes::generate().unwrap();
        let other_key = MasterKeyBytes::generate().unwrap();
        let cipher = CredentialCipher::new(key);
        let other_cipher = CredentialCipher::new(other_key);

        assert_eq!(format!("{cipher:?}"), "<redacted>");

        let aad = row_aad("uuid-1", "anthropic", "oauth");
        let plaintext = br#"{"access_token":"sk-ant-oat-secret"}"#;

        let sealed_first = cipher.seal_row(plaintext, &aad).unwrap();
        let sealed_second = cipher.seal_row(plaintext, &aad).unwrap();
        assert_ne!(sealed_first.salt_b64, sealed_second.salt_b64);
        assert_ne!(sealed_first.ciphertext_b64, sealed_second.ciphertext_b64);

        let opened = cipher.unseal_row(&sealed_first, &aad).unwrap();
        assert_eq!(opened.as_slice(), plaintext);

        // Wrong master key must fail closed.
        assert!(matches!(
            other_cipher.unseal_row(&sealed_first, &aad),
            Err(AuthError::CryptoTampered { .. })
        ));

        // Altered AAD (ciphertext transplantation across rows/providers) must fail closed.
        let wrong_aad = row_aad("uuid-2", "anthropic", "oauth");
        assert!(matches!(
            cipher.unseal_row(&sealed_first, &wrong_aad),
            Err(AuthError::CryptoTampered { .. })
        ));

        // Flipped bit in ciphertext must fail closed.
        let mut raw_ct = BASE64_STANDARD
            .decode(&sealed_first.ciphertext_b64)
            .unwrap();
        raw_ct[0] ^= 0x01;
        let tampered_ct = SealedPayload {
            salt_b64: sealed_first.salt_b64.clone(),
            ciphertext_b64: BASE64_STANDARD.encode(raw_ct),
        };
        assert!(matches!(
            cipher.unseal_row(&tampered_ct, &aad),
            Err(AuthError::CryptoTampered { .. })
        ));

        // Flipped bit in salt must fail closed.
        let mut raw_salt = BASE64_STANDARD.decode(&sealed_first.salt_b64).unwrap();
        raw_salt[0] ^= 0x80;
        let tampered_salt = SealedPayload {
            salt_b64: BASE64_STANDARD.encode(raw_salt),
            ciphertext_b64: sealed_first.ciphertext_b64.clone(),
        };
        assert!(matches!(
            cipher.unseal_row(&tampered_salt, &aad),
            Err(AuthError::CryptoTampered { .. })
        ));
    }

    #[test]
    fn bundle_domain_separation_rejects_row_sealed_payloads() {
        let key = MasterKeyBytes::generate().unwrap();
        let cipher = CredentialCipher::new(key);
        let aad = b"shared-aad";
        let sealed_row = cipher.seal_row(b"payload", aad).unwrap();
        assert!(matches!(
            cipher.unseal_bundle(&sealed_row, aad),
            Err(AuthError::CryptoTampered { .. })
        ));
    }

    #[test]
    fn unseal_enforces_encoded_base64_bounds_before_decoding_and_accepts_exact_limits() {
        let key = MasterKeyBytes::generate().unwrap();
        let cipher = CredentialCipher::new(key);
        let aad = row_aad("uuid-bounds", "anthropic", "api_key");

        // Exact empty plaintext (tag-only 16-byte ciphertext -> 24 base64 chars) round-trips.
        let empty_sealed = cipher.seal_row(b"", &aad).unwrap();
        assert_eq!(empty_sealed.salt_b64.len(), base64_encoded_len(SALT_LEN));
        assert_eq!(
            empty_sealed.ciphertext_b64.len(),
            base64_encoded_len(GCM_TAG_LEN)
        );
        assert!(cipher.unseal_row(&empty_sealed, &aad).unwrap().is_empty());

        // Exact maximum row plaintext round-trips.
        let max_plaintext = vec![0x5A_u8; MAX_ROW_PLAINTEXT_BYTES];
        let max_sealed = cipher.seal_row(&max_plaintext, &aad).unwrap();
        assert_eq!(
            cipher.unseal_row(&max_sealed, &aad).unwrap().as_slice(),
            max_plaintext.as_slice()
        );

        // Oversized salt_b64 and ciphertext_b64 (invalid or valid base64) fail closed immediately.
        let oversized_salt = SealedPayload {
            salt_b64: "A".repeat(base64_encoded_len(SALT_LEN) + 4),
            ciphertext_b64: empty_sealed.ciphertext_b64.clone(),
        };
        assert!(matches!(
            cipher.unseal_row(&oversized_salt, &aad),
            Err(AuthError::CryptoTampered { .. })
        ));

        let oversized_row_ct = SealedPayload {
            salt_b64: empty_sealed.salt_b64.clone(),
            ciphertext_b64: "A"
                .repeat(base64_encoded_len(MAX_ROW_PLAINTEXT_BYTES + GCM_TAG_LEN) + 4),
        };
        assert!(matches!(
            cipher.unseal_row(&oversized_row_ct, &aad),
            Err(AuthError::CryptoTampered { .. })
        ));

        let undersized_ct = SealedPayload {
            salt_b64: empty_sealed.salt_b64,
            ciphertext_b64: "AAAA".to_owned(),
        };
        assert!(matches!(
            cipher.unseal_row(&undersized_ct, &aad),
            Err(AuthError::CryptoTampered { .. })
        ));
    }
}
