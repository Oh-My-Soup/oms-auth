//! Internal SQLite row sealing, unsealing, and metadata conversion helpers for `agent.db`.

use std::{collections::BTreeMap, str::FromStr as _};

use rusqlite::{Connection, OptionalExtension as _, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize as _;

use crate::{
    crypto::{CredentialCipher, SealedPayload, generate_row_uuid, row_aad},
    error::AuthError,
    secret::{
        ApiKeySecret, CredentialKind, CredentialSecret, CustomHeadersSecret, OAuthTokenSecret,
        SecretString, ZeroizingBytes,
    },
    store::schema::db_error,
    types::{AccountIdentityKey, CredentialId, ProviderId, StoredCredentialMeta},
};

#[derive(Serialize, Deserialize)]
pub(super) struct OAuthPlaintextPayload {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_at_unix_ms: Option<u64>,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    account_id: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    org_id: Option<String>,
    #[serde(default)]
    org_name: Option<String>,
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    enterprise_url: Option<String>,
    #[serde(default)]
    api_endpoint: Option<String>,
    #[serde(default)]
    custom_headers: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum PlaintextPayload {
    ApiKey {
        api_key: String,
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        base_url: Option<String>,
        #[serde(default)]
        custom_headers: BTreeMap<String, String>,
    },
    OAuth(Box<OAuthPlaintextPayload>),
    CustomHeaders {
        headers: BTreeMap<String, String>,
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        base_url: Option<String>,
    },
}

impl PlaintextPayload {
    fn from_secret(secret: &CredentialSecret) -> Self {
        match secret {
            CredentialSecret::ApiKey(api_key) => Self::ApiKey {
                api_key: api_key.api_key.expose_secret().to_owned(),
                label: api_key.label.clone(),
                base_url: api_key.base_url.clone(),
                custom_headers: api_key
                    .custom_headers
                    .iter()
                    .map(|(name, val)| (name.clone(), val.expose_secret().to_owned()))
                    .collect(),
            },
            CredentialSecret::OAuth(oauth) => Self::OAuth(Box::new(OAuthPlaintextPayload {
                access_token: oauth.access_token.expose_secret().to_owned(),
                refresh_token: oauth
                    .refresh_token
                    .as_ref()
                    .map(|tok| tok.expose_secret().to_owned()),
                expires_at_unix_ms: oauth.expires_at_unix_ms,
                scopes: oauth.scopes.clone(),
                account_id: oauth.account_id.clone(),
                email: oauth.email.clone(),
                label: oauth.label.clone(),
                org_id: oauth.org_id.clone(),
                org_name: oauth.org_name.clone(),
                project_id: oauth.project_id.clone(),
                enterprise_url: oauth.enterprise_url.clone(),
                api_endpoint: oauth.api_endpoint.clone(),
                custom_headers: oauth
                    .custom_headers
                    .iter()
                    .map(|(name, val)| (name.clone(), val.expose_secret().to_owned()))
                    .collect(),
            })),
            CredentialSecret::CustomHeaders(custom) => Self::CustomHeaders {
                headers: custom
                    .headers
                    .iter()
                    .map(|(name, val)| (name.clone(), val.expose_secret().to_owned()))
                    .collect(),
                label: custom.label.clone(),
                base_url: custom.base_url.clone(),
            },
        }
    }

    pub(super) fn into_secret(mut self) -> Result<CredentialSecret, AuthError> {
        match &mut self {
            Self::ApiKey {
                api_key,
                label,
                base_url,
                custom_headers,
            } => {
                let key = SecretString::new(std::mem::take(api_key))?;
                let mut map = BTreeMap::new();
                for (name, val) in std::mem::take(custom_headers) {
                    map.insert(name, SecretString::new(val)?);
                }
                let secret = ApiKeySecret {
                    api_key: key,
                    label: label.take(),
                    base_url: base_url.take(),
                    custom_headers: map,
                };
                secret.validate()?;
                Ok(CredentialSecret::ApiKey(secret))
            }
            Self::OAuth(oauth) => {
                let access = SecretString::new(std::mem::take(&mut oauth.access_token))?;
                let refresh = oauth
                    .refresh_token
                    .take()
                    .map(SecretString::new)
                    .transpose()?;
                let mut map = BTreeMap::new();
                for (name, val) in std::mem::take(&mut oauth.custom_headers) {
                    map.insert(name, SecretString::new(val)?);
                }
                let secret = OAuthTokenSecret {
                    access_token: access,
                    refresh_token: refresh,
                    expires_at_unix_ms: oauth.expires_at_unix_ms,
                    scopes: std::mem::take(&mut oauth.scopes),
                    account_id: oauth.account_id.take(),
                    email: oauth.email.take(),
                    label: oauth.label.take(),
                    org_id: oauth.org_id.take(),
                    org_name: oauth.org_name.take(),
                    project_id: oauth.project_id.take(),
                    enterprise_url: oauth.enterprise_url.take(),
                    api_endpoint: oauth.api_endpoint.take(),
                    custom_headers: map,
                };
                secret.validate()?;
                Ok(CredentialSecret::oauth(secret))
            }
            Self::CustomHeaders {
                headers,
                label,
                base_url,
            } => {
                let mut map = BTreeMap::new();
                for (name, val) in std::mem::take(headers) {
                    map.insert(name, SecretString::new(val)?);
                }
                let mut secret = CustomHeadersSecret::new(map)?;
                secret.label = label.take();
                secret.base_url = base_url.take();
                secret.validate()?;
                Ok(CredentialSecret::CustomHeaders(secret))
            }
        }
    }
}

impl Drop for PlaintextPayload {
    fn drop(&mut self) {
        match self {
            Self::ApiKey {
                api_key,
                custom_headers,
                ..
            } => {
                api_key.zeroize();
                for val in custom_headers.values_mut() {
                    val.zeroize();
                }
            }
            Self::OAuth(oauth) => {
                oauth.access_token.zeroize();
                if let Some(tok) = &mut oauth.refresh_token {
                    tok.zeroize();
                }
                for val in oauth.custom_headers.values_mut() {
                    val.zeroize();
                }
            }
            Self::CustomHeaders { headers, .. } => {
                for val in headers.values_mut() {
                    val.zeroize();
                }
            }
        }
    }
}

pub(super) struct ExtractedMetaFields {
    pub(super) account_id: Option<String>,
    pub(super) email: Option<String>,
    pub(super) label: Option<String>,
    pub(super) org_id: Option<String>,
    pub(super) org_name: Option<String>,
    pub(super) scopes_json: String,
    pub(super) custom_header_names_json: String,
    pub(super) expires_at_i64: Option<i64>,
}

impl ExtractedMetaFields {
    pub(super) fn from_secret(secret: &CredentialSecret) -> Result<Self, AuthError> {
        let header_names = secret.custom_header_names();
        let custom_header_names_json = serde_json::to_string(&header_names).map_err(|error| {
            AuthError::InvalidCredential(format!("failed to encode custom header names: {error}"))
        })?;
        match secret {
            CredentialSecret::ApiKey(api_key) => Ok(Self {
                account_id: None,
                email: None,
                label: api_key.label.clone(),
                org_id: None,
                org_name: None,
                scopes_json: "[]".to_owned(),
                custom_header_names_json,
                expires_at_i64: None,
            }),
            CredentialSecret::OAuth(oauth) => {
                let scopes_json = serde_json::to_string(&oauth.scopes).map_err(|error| {
                    AuthError::InvalidCredential(format!("failed to encode scopes: {error}"))
                })?;
                Ok(Self {
                    account_id: oauth.account_id.clone(),
                    email: oauth.email.as_deref().map(str::to_ascii_lowercase),
                    label: oauth.label.clone(),
                    org_id: oauth.org_id.clone(),
                    org_name: oauth.org_name.clone(),
                    scopes_json,
                    custom_header_names_json,
                    expires_at_i64: oauth.expires_at_unix_ms.map(u64_to_i64),
                })
            }
            CredentialSecret::CustomHeaders(custom) => Ok(Self {
                account_id: None,
                email: None,
                label: custom.label.clone(),
                org_id: None,
                org_name: None,
                scopes_json: "[]".to_owned(),
                custom_header_names_json,
                expires_at_i64: None,
            }),
        }
    }
}

pub(super) struct UnsealedRawRow {
    pub(super) id: i64,
    pub(super) row_uuid: String,
    pub(super) provider: String,
    pub(super) credential_kind: String,
    pub(super) plaintext: ZeroizingBytes,
}

pub(super) fn seal_secret_for_row(
    cipher: &CredentialCipher,
    row_uuid: &str,
    provider: &str,
    kind_str: &str,
    secret: &CredentialSecret,
) -> Result<SealedPayload, AuthError> {
    let payload = PlaintextPayload::from_secret(secret);
    let mut plaintext = serde_json::to_vec(&payload).map_err(|error| {
        AuthError::Crypto(format!("failed to encode credential payload: {error}"))
    })?;
    drop(payload);
    let aad = row_aad(row_uuid, provider, kind_str);
    let sealed = cipher.seal_row(&plaintext, &aad);
    plaintext.zeroize();
    sealed
}

/// Replace the secret of an existing row, keeping its `row_uuid`, identity and disabled state.
pub(super) fn update_secret_locked(
    connection: &Connection,
    cipher: &CredentialCipher,
    credential_id: CredentialId,
    secret: &CredentialSecret,
    now_ms: u64,
) -> Result<StoredCredentialMeta, AuthError> {
    let existing: Option<(String, String)> = connection
        .query_row(
            "SELECT row_uuid, provider FROM auth_credentials WHERE id = ?1",
            [u64_to_i64(credential_id.as_u64())],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|error| db_error("lookup credential for update", &error))?;

    let Some((row_uuid, provider_raw)) = existing else {
        return Err(AuthError::CredentialNotFound { credential_id });
    };

    let kind_str = secret.kind().as_str();
    let sealed = seal_secret_for_row(cipher, &row_uuid, &provider_raw, kind_str, secret)?;
    let fields = ExtractedMetaFields::from_secret(secret)?;

    connection
        .execute(
            "UPDATE auth_credentials
             SET credential_kind = ?1,
                 sealed_data = ?2,
                 salt = ?3,
                 account_id = ?4,
                 email = ?5,
                 label = ?6,
                 org_id = ?7,
                 org_name = ?8,
                 scopes_json = ?9,
                 custom_header_names_json = ?10,
                 expires_at_unix_ms = ?11,
                 updated_at_unix_ms = ?12
             WHERE id = ?13",
            params![
                kind_str,
                sealed.ciphertext_b64,
                sealed.salt_b64,
                fields.account_id,
                fields.email,
                fields.label,
                fields.org_id,
                fields.org_name,
                fields.scopes_json,
                fields.custom_header_names_json,
                fields.expires_at_i64,
                u64_to_i64(now_ms),
                u64_to_i64(credential_id.as_u64()),
            ],
        )
        .map_err(|error| db_error("update sealed credential row", &error))?;

    fetch_meta_by_id_locked(connection, credential_id)?
        .ok_or(AuthError::CredentialNotFound { credential_id })
}

pub(super) fn upsert_row_locked(
    connection: &Connection,
    cipher: &CredentialCipher,
    provider: &ProviderId,
    identity_key: &AccountIdentityKey,
    secret: &CredentialSecret,
    disabled_reason: Option<&str>,
    now_ms: u64,
) -> Result<StoredCredentialMeta, AuthError> {
    let kind_str = secret.kind().as_str();
    let fields = ExtractedMetaFields::from_secret(secret)?;

    if let Some((existing_id, existing_uuid)) =
        existing_id_for_identity_locked(connection, provider, identity_key)?
    {
        let sealed =
            seal_secret_for_row(cipher, &existing_uuid, provider.as_str(), kind_str, secret)?;
        connection
            .execute(
                "UPDATE auth_credentials
                 SET credential_kind = ?1,
                     sealed_data = ?2,
                     salt = ?3,
                     account_id = ?4,
                     email = ?5,
                     label = ?6,
                     org_id = ?7,
                     org_name = ?8,
                     scopes_json = ?9,
                     custom_header_names_json = ?10,
                     expires_at_unix_ms = ?11,
                     disabled_reason = ?12,
                     updated_at_unix_ms = ?13
                 WHERE id = ?14",
                params![
                    kind_str,
                    sealed.ciphertext_b64,
                    sealed.salt_b64,
                    fields.account_id,
                    fields.email,
                    fields.label,
                    fields.org_id,
                    fields.org_name,
                    fields.scopes_json,
                    fields.custom_header_names_json,
                    fields.expires_at_i64,
                    disabled_reason,
                    u64_to_i64(now_ms),
                    u64_to_i64(existing_id.as_u64()),
                ],
            )
            .map_err(|error| db_error("update existing credential row", &error))?;

        return fetch_meta_by_id_locked(connection, existing_id)?.ok_or(
            AuthError::CredentialNotFound {
                credential_id: existing_id,
            },
        );
    }

    let row_uuid = generate_row_uuid()?;
    let sealed = seal_secret_for_row(cipher, &row_uuid, provider.as_str(), kind_str, secret)?;
    connection
        .execute(
            "INSERT INTO auth_credentials (
                row_uuid, provider, credential_kind, identity_key, sealed_data, salt,
                account_id, email, label, org_id, org_name, scopes_json, custom_header_names_json,
                expires_at_unix_ms, disabled_reason, created_at_unix_ms, updated_at_unix_ms
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                ?14, ?15, ?16, ?17
             )",
            params![
                row_uuid,
                provider.as_str(),
                kind_str,
                identity_key.as_str(),
                sealed.ciphertext_b64,
                sealed.salt_b64,
                fields.account_id,
                fields.email,
                fields.label,
                fields.org_id,
                fields.org_name,
                fields.scopes_json,
                fields.custom_header_names_json,
                fields.expires_at_i64,
                disabled_reason,
                u64_to_i64(now_ms),
                u64_to_i64(now_ms),
            ],
        )
        .map_err(|error| db_error("insert sealed credential row", &error))?;

    let inserted_id = i64_to_credential_id(connection.last_insert_rowid())?;
    fetch_meta_by_id_locked(connection, inserted_id)?.ok_or(AuthError::CredentialNotFound {
        credential_id: inserted_id,
    })
}

pub(super) fn existing_id_for_identity_locked(
    connection: &Connection,
    provider: &ProviderId,
    identity_key: &AccountIdentityKey,
) -> Result<Option<(CredentialId, String)>, AuthError> {
    let found: Option<(i64, String)> = connection
        .query_row(
            "SELECT id, row_uuid FROM auth_credentials WHERE provider = ?1 AND identity_key = ?2",
            params![provider.as_str(), identity_key.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|error| db_error("lookup credential by identity_key", &error))?;
    match found {
        Some((raw_id, row_uuid)) => Ok(Some((i64_to_credential_id(raw_id)?, row_uuid))),
        None => Ok(None),
    }
}

pub(super) fn fetch_meta_by_id_locked(
    connection: &Connection,
    credential_id: CredentialId,
) -> Result<Option<StoredCredentialMeta>, AuthError> {
    let row = connection
        .query_row(
            "SELECT id, row_uuid, provider, credential_kind, identity_key,
                    account_id, email, label, org_id, org_name, scopes_json,
                    custom_header_names_json, expires_at_unix_ms, disabled_reason,
                    created_at_unix_ms, updated_at_unix_ms
             FROM auth_credentials
             WHERE id = ?1",
            [u64_to_i64(credential_id.as_u64())],
            row_to_meta,
        )
        .optional()
        .map_err(|error| db_error("fetch credential metadata by id", &error))?;
    row.transpose()
}

pub(super) fn list_meta_locked(
    connection: &Connection,
    provider: Option<&ProviderId>,
    include_disabled: bool,
) -> Result<Vec<StoredCredentialMeta>, AuthError> {
    let sql = match (provider.is_some(), include_disabled) {
        (true, true) => {
            "SELECT id, row_uuid, provider, credential_kind, identity_key,
                    account_id, email, label, org_id, org_name, scopes_json,
                    custom_header_names_json, expires_at_unix_ms, disabled_reason,
                    created_at_unix_ms, updated_at_unix_ms
             FROM auth_credentials
             WHERE provider = ?1
             ORDER BY id ASC"
        }
        (true, false) => {
            "SELECT id, row_uuid, provider, credential_kind, identity_key,
                    account_id, email, label, org_id, org_name, scopes_json,
                    custom_header_names_json, expires_at_unix_ms, disabled_reason,
                    created_at_unix_ms, updated_at_unix_ms
             FROM auth_credentials
             WHERE provider = ?1 AND disabled_reason IS NULL
             ORDER BY id ASC"
        }
        (false, true) => {
            "SELECT id, row_uuid, provider, credential_kind, identity_key,
                    account_id, email, label, org_id, org_name, scopes_json,
                    custom_header_names_json, expires_at_unix_ms, disabled_reason,
                    created_at_unix_ms, updated_at_unix_ms
             FROM auth_credentials
             ORDER BY id ASC"
        }
        (false, false) => {
            "SELECT id, row_uuid, provider, credential_kind, identity_key,
                    account_id, email, label, org_id, org_name, scopes_json,
                    custom_header_names_json, expires_at_unix_ms, disabled_reason,
                    created_at_unix_ms, updated_at_unix_ms
             FROM auth_credentials
             WHERE disabled_reason IS NULL
             ORDER BY id ASC"
        }
    };

    let mut statement = connection
        .prepare(sql)
        .map_err(|error| db_error("prepare list metadata query", &error))?;

    let mut results = Vec::new();
    if let Some(provider_id) = provider {
        let rows = statement
            .query_map([provider_id.as_str()], row_to_meta)
            .map_err(|error| db_error("query provider credential metadata", &error))?;
        for item in rows {
            results.push(item.map_err(|error| db_error("read metadata row", &error))??);
        }
    } else {
        let rows = statement
            .query_map([], row_to_meta)
            .map_err(|error| db_error("query all credential metadata", &error))?;
        for item in rows {
            results.push(item.map_err(|error| db_error("read metadata row", &error))??);
        }
    }
    Ok(results)
}

pub(super) fn load_secret_locked(
    connection: &Connection,
    cipher: &CredentialCipher,
    credential_id: CredentialId,
) -> Result<(StoredCredentialMeta, CredentialSecret), AuthError> {
    let row_data: Option<(StoredCredentialMeta, String, String)> = connection
        .query_row(
            "SELECT id, row_uuid, provider, credential_kind, identity_key,
                    account_id, email, label, org_id, org_name, scopes_json,
                    custom_header_names_json, expires_at_unix_ms, disabled_reason,
                    created_at_unix_ms, updated_at_unix_ms, sealed_data, salt
             FROM auth_credentials
             WHERE id = ?1",
            [u64_to_i64(credential_id.as_u64())],
            |row| {
                let meta = row_to_meta(row)?;
                let sealed_data: String = row.get(16)?;
                let salt: String = row.get(17)?;
                Ok(meta.map(|parsed| (parsed, sealed_data, salt)))
            },
        )
        .optional()
        .map_err(|error| db_error("load sealed credential row", &error))?
        .transpose()?;

    let Some((meta, sealed_data, salt)) = row_data else {
        return Err(AuthError::CredentialNotFound { credential_id });
    };

    let aad = row_aad(&meta.row_uuid, meta.provider.as_str(), meta.kind.as_str());
    let sealed = SealedPayload {
        salt_b64: salt,
        ciphertext_b64: sealed_data,
    };
    let decrypted = cipher.unseal_row(&sealed, &aad)?;
    let payload: PlaintextPayload =
        serde_json::from_slice(decrypted.as_slice()).map_err(|_| AuthError::CryptoTampered {
            context: "credential row payload",
        })?;
    drop(decrypted);

    let secret = payload.into_secret()?;
    if secret.kind() != meta.kind {
        return Err(AuthError::CryptoTampered {
            context: "credential row kind mismatch",
        });
    }
    Ok((meta, secret))
}

pub(super) fn unseal_all_rows_locked(
    connection: &Connection,
    cipher: &CredentialCipher,
) -> Result<Vec<UnsealedRawRow>, AuthError> {
    let mut statement = connection
        .prepare(
            "SELECT id, row_uuid, provider, credential_kind, sealed_data, salt
             FROM auth_credentials
             ORDER BY id ASC",
        )
        .map_err(|error| db_error("prepare unseal_all query", &error))?;

    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
            ))
        })
        .map_err(|error| db_error("query rows for key rotation", &error))?;

    let mut opened = Vec::new();
    for item in rows {
        let (id, row_uuid, provider, credential_kind, sealed_data, salt) =
            item.map_err(|error| db_error("read row for key rotation", &error))?;
        let aad = row_aad(&row_uuid, &provider, &credential_kind);
        let sealed = SealedPayload {
            salt_b64: salt,
            ciphertext_b64: sealed_data,
        };
        let plaintext = cipher.unseal_row(&sealed, &aad)?;
        opened.push(UnsealedRawRow {
            id,
            row_uuid,
            provider,
            credential_kind,
            plaintext,
        });
    }
    Ok(opened)
}

fn row_to_meta(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<StoredCredentialMeta, AuthError>> {
    let raw_id: i64 = row.get(0)?;
    let row_uuid: String = row.get(1)?;
    let provider_raw: String = row.get(2)?;
    let kind_raw: String = row.get(3)?;
    let identity_raw: String = row.get(4)?;
    let account_id: Option<String> = row.get(5)?;
    let email: Option<String> = row.get(6)?;
    let label: Option<String> = row.get(7)?;
    let org_id: Option<String> = row.get(8)?;
    let org_name: Option<String> = row.get(9)?;
    let scopes_json: String = row.get(10)?;
    let custom_header_names_json: String = row.get(11)?;
    let expires_at_raw: Option<i64> = row.get(12)?;
    let disabled_reason: Option<String> = row.get(13)?;
    let created_raw: i64 = row.get(14)?;
    let updated_raw: i64 = row.get(15)?;

    let parsed = (|| -> Result<StoredCredentialMeta, AuthError> {
        let id = i64_to_credential_id(raw_id)?;
        let provider = ProviderId::new(provider_raw)?;
        let kind = CredentialKind::from_str(&kind_raw)?;
        let identity_key = AccountIdentityKey::new(identity_raw)?;
        let account_affinity = identity_key.to_affinity()?;
        let scopes: Vec<String> =
            serde_json::from_str(&scopes_json).map_err(|error| AuthError::Database {
                context: "decode scopes_json",
                message: error.to_string(),
            })?;
        let custom_header_names: Vec<String> = serde_json::from_str(&custom_header_names_json)
            .map_err(|error| AuthError::Database {
                context: "decode custom_header_names_json",
                message: error.to_string(),
            })?;
        Ok(StoredCredentialMeta {
            id,
            row_uuid,
            provider,
            kind,
            identity_key,
            account_affinity,
            account_id,
            email,
            label,
            org_id,
            org_name,
            scopes,
            expires_at_unix_ms: expires_at_raw.map(i64_to_u64),
            custom_header_names,
            disabled_reason,
            created_at_unix_ms: i64_to_u64(created_raw),
            updated_at_unix_ms: i64_to_u64(updated_raw),
        })
    })();
    Ok(parsed)
}

pub(crate) fn u64_to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

pub(crate) fn i64_to_u64(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

pub(crate) fn i64_to_credential_id(value: i64) -> Result<CredentialId, AuthError> {
    let raw = u64::try_from(value).map_err(|_| AuthError::InvalidIdentifier {
        field: "credential_id",
        reason: "negative SQLite row id".to_owned(),
    })?;
    CredentialId::new(raw)
}
