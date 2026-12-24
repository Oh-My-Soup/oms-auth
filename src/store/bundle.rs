//! Encrypted credential bundle export and import (`export_bundle` / `import_bundle`).
//!
//! Bundles are authenticated with AES-256-GCM + HKDF-SHA256 under a caller-supplied 256-bit
//! [`MasterKeyBytes`] (separate from the database's active master key, or derived from a
//! passphrase). Bundle metadata (`version`, `exported_at_unix_ms`, `credential_count`) is bound
//! into the AEAD associated data so any tampering fails closed before any database write occurs.

use serde::{Deserialize, Serialize};
use zeroize::Zeroize as _;

use crate::{
    crypto::{CredentialCipher, SealedPayload, bundle_aad},
    error::AuthError,
    secret::{CredentialKind, CredentialSecret},
    store::PlaintextPayload,
    types::{AccountIdentityKey, ProviderId},
};

/// Current encrypted bundle envelope format version.
pub const BUNDLE_FORMAT_VERSION: u32 = 1;

/// Maximum number of credentials permitted in a single export/import bundle (`CS-37`).
pub const MAX_BUNDLE_CREDENTIALS: usize = 512;

/// Portable, encrypted credential export bundle sealed with AES-256-GCM + HKDF-SHA256.
///
/// Safe to serialize to disk or transmit across machines — contains zero plaintext secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedCredentialBundle {
    /// Format version (must equal [`BUNDLE_FORMAT_VERSION`]).
    pub version: u32,
    /// Export timestamp in Unix epoch milliseconds (bound into AEAD AAD).
    pub exported_at_unix_ms: u64,
    /// Number of credentials sealed inside the payload (bound into AEAD AAD).
    pub credential_count: usize,
    /// Base64-encoded 32-byte random HKDF salt.
    pub salt_b64: String,
    /// Base64-encoded AES-256-GCM ciphertext and authentication tag.
    pub ciphertext_b64: String,
}

/// Strategy controlling how [`crate::CredentialStore::import_bundle`] merges imported rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportMode {
    /// Upsert imported credentials by `(provider, identity_key)`, preserving unrelated rows.
    Merge,
    /// Atomically replace all existing credentials in the store with the bundle contents.
    ReplaceAll,
}

/// Summary returned after importing an [`EncryptedCredentialBundle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportReport {
    /// Total number of credentials decoded from the bundle.
    pub total_in_bundle: usize,
    /// Number of newly inserted rows.
    pub inserted: usize,
    /// Number of existing rows updated in place.
    pub updated: usize,
    /// Number of pre-existing rows removed (non-zero only for [`ImportMode::ReplaceAll`]).
    pub removed: usize,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct BundleInnerPayload {
    pub(crate) entries: Vec<BundleInnerEntry>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct BundleInnerEntry {
    pub(crate) provider: ProviderId,
    pub(crate) kind: CredentialKind,
    pub(crate) identity_key: AccountIdentityKey,
    pub(crate) disabled_reason: Option<String>,
    pub(crate) secret: PlaintextPayload,
}

pub(crate) struct DecodedBundleEntry {
    pub(crate) provider: ProviderId,
    pub(crate) identity_key: AccountIdentityKey,
    pub(crate) disabled_reason: Option<String>,
    pub(crate) secret: CredentialSecret,
}

pub(crate) fn seal_bundle_entries(
    entries: Vec<BundleInnerEntry>,
    bundle_key: &oms_platform_user::vault::MasterKeyBytes,
    exported_at_unix_ms: u64,
) -> Result<EncryptedCredentialBundle, AuthError> {
    if entries.len() > MAX_BUNDLE_CREDENTIALS {
        return Err(AuthError::InvalidBundle(format!(
            "cannot export {} credentials; exceeds max {MAX_BUNDLE_CREDENTIALS}",
            entries.len()
        )));
    }
    let credential_count = entries.len();
    let payload = BundleInnerPayload { entries };
    let mut plaintext = serde_json::to_vec(&payload)
        .map_err(|error| AuthError::InvalidBundle(format!("failed to encode bundle: {error}")))?;
    let cipher = CredentialCipher::new(bundle_key.clone());
    let aad = bundle_aad(BUNDLE_FORMAT_VERSION, exported_at_unix_ms, credential_count);
    let sealed_result = cipher.seal_bundle(&plaintext, &aad);
    plaintext.zeroize();
    let sealed = sealed_result?;
    Ok(EncryptedCredentialBundle {
        version: BUNDLE_FORMAT_VERSION,
        exported_at_unix_ms,
        credential_count,
        salt_b64: sealed.salt_b64,
        ciphertext_b64: sealed.ciphertext_b64,
    })
}

pub(crate) fn open_bundle_entries(
    bundle: &EncryptedCredentialBundle,
    bundle_key: &oms_platform_user::vault::MasterKeyBytes,
) -> Result<Vec<DecodedBundleEntry>, AuthError> {
    if bundle.version != BUNDLE_FORMAT_VERSION {
        return Err(AuthError::InvalidBundle(format!(
            "unsupported bundle version {}; expected {BUNDLE_FORMAT_VERSION}",
            bundle.version
        )));
    }
    if bundle.credential_count > MAX_BUNDLE_CREDENTIALS {
        return Err(AuthError::InvalidBundle(format!(
            "bundle credential count {} exceeds max {MAX_BUNDLE_CREDENTIALS}",
            bundle.credential_count
        )));
    }
    let cipher = CredentialCipher::new(bundle_key.clone());
    let aad = bundle_aad(
        bundle.version,
        bundle.exported_at_unix_ms,
        bundle.credential_count,
    );
    let sealed = SealedPayload {
        salt_b64: bundle.salt_b64.clone(),
        ciphertext_b64: bundle.ciphertext_b64.clone(),
    };
    let decrypted = cipher.unseal_bundle(&sealed, &aad)?;
    let inner: BundleInnerPayload = serde_json::from_slice(decrypted.as_slice()).map_err(|_| {
        AuthError::InvalidBundle("decrypted bundle payload was malformed JSON".to_owned())
    })?;
    drop(decrypted);

    if inner.entries.len() != bundle.credential_count {
        return Err(AuthError::InvalidBundle(
            "bundle header credential_count did not match payload entry count".to_owned(),
        ));
    }

    let mut decoded = Vec::with_capacity(inner.entries.len());
    for entry in inner.entries {
        let secret = entry.secret.into_secret()?;
        if secret.kind() != entry.kind {
            return Err(AuthError::InvalidBundle(
                "bundle entry credential kind did not match secret variant".to_owned(),
            ));
        }
        secret.validate()?;
        decoded.push(DecodedBundleEntry {
            provider: entry.provider,
            identity_key: entry.identity_key,
            disabled_reason: entry.disabled_reason,
            secret,
        });
    }
    Ok(decoded)
}
