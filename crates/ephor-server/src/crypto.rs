//! Rotatable AEAD (`AES-256-GCM`) application-level encryption for integration secrets.

use std::collections::BTreeMap;
use std::fmt;

use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine as _;
use sqlx::PgPool;
use subtle::ConstantTimeEq as _;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{ServerError, ServerResult};

/// Default key identifier assigned when a raw base64 key is supplied without a `key_id:` prefix.
pub const DEFAULT_KEY_ID: &str = "v1";

/// AES-256-GCM key length in bytes (256 bits).
pub const KEY_LEN: usize = 32;

/// AES-256-GCM nonce length in bytes (96 bits).
pub const NONCE_LEN: usize = 12;

/// AES-256-GCM authentication tag length in bytes (128 bits).
pub const GCM_TAG_LEN: usize = 16;

/// Default number of `encrypted_secrets` rows re-encrypted per transaction batch during key rotation.
pub const DEFAULT_ROTATION_BATCH_SIZE: i64 = 100;

/// Environment variable storing the active encryption key (`[key_id:]<base64-32-bytes>`).
pub const ENV_ENCRYPTION_KEY: &str = "EPHOR_ENCRYPTION_KEY";

/// Environment variable storing comma-separated encryption/decryption keys (`v2:<b64>,v1:<b64>`).
pub const ENV_ENCRYPTION_KEYS: &str = "EPHOR_ENCRYPTION_KEYS";

/// Versioned AEAD ciphertext container usable in `encrypted_secrets` or directly on integration tables.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptedBlob {
    /// Identifier of the key that produced this ciphertext (used for zero-downtime rotation).
    pub key_id: String,
    /// Random 96-bit AES-GCM nonce.
    pub nonce: [u8; NONCE_LEN],
    /// Ciphertext bytes including the 16-byte GCM authentication tag.
    pub ciphertext: Vec<u8>,
}

impl EncryptedBlob {
    /// Constructs a validated [`EncryptedBlob`] from database column parts.
    pub fn from_parts(key_id: String, nonce: &[u8], ciphertext: Vec<u8>) -> ServerResult<Self> {
        validate_key_id(&key_id)?;
        let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| {
            ServerError::Crypto(format!(
                "invalid AEAD nonce length: expected {NONCE_LEN} bytes, got {}",
                nonce.len()
            ))
        })?;
        if ciphertext.len() < GCM_TAG_LEN {
            return Err(ServerError::Crypto(format!(
                "invalid AEAD ciphertext length: expected at least {GCM_TAG_LEN} bytes, got {}",
                ciphertext.len()
            )));
        }
        Ok(Self {
            key_id,
            nonce,
            ciphertext,
        })
    }

    /// Returns the 12-byte nonce as a byte slice (convenient for `SQLx` `BYTEA` bindings).
    pub fn nonce_bytes(&self) -> &[u8] {
        &self.nonce
    }
}

impl fmt::Debug for EncryptedBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedBlob")
            .field("key_id", &self.key_id)
            .field("nonce", &"[REDACTED]")
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

/// Rotatable keyring holding an active encryption key and optional previous decryption keys.
#[derive(Clone)]
pub struct KeyRing {
    active_key_id: String,
    keys: BTreeMap<String, Zeroizing<[u8; KEY_LEN]>>,
}

impl fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key_ids: Vec<&str> = self.keys.keys().map(String::as_str).collect();
        f.debug_struct("KeyRing")
            .field("active_key_id", &self.active_key_id)
            .field("key_ids", &key_ids)
            .finish()
    }
}

impl PartialEq for KeyRing {
    fn eq(&self, other: &Self) -> bool {
        if self.active_key_id != other.active_key_id || self.keys.len() != other.keys.len() {
            return false;
        }
        self.keys.iter().all(|(id, bytes)| {
            other
                .keys
                .get(id)
                .is_some_and(|other_bytes| bool::from(bytes.ct_eq(&**other_bytes)))
        })
    }
}

impl Eq for KeyRing {}

impl KeyRing {
    /// Loads a [`KeyRing`] from `EPHOR_ENCRYPTION_KEY` and/or `EPHOR_ENCRYPTION_KEYS`.
    pub fn from_env() -> ServerResult<Self> {
        let active = std::env::var(ENV_ENCRYPTION_KEY).ok();
        let list = std::env::var(ENV_ENCRYPTION_KEYS).ok();
        Self::from_config(active.as_deref(), list.as_deref())
    }

    /// Parses a keyring from optional active key and comma-separated key list strings.
    ///
    /// Supported formats:
    /// - `active_key`: `"<key_id>:<base64-32-bytes>"` or `"<base64-32-bytes>"` (defaults to `"v1"`).
    /// - `key_list`: comma-separated list of key specs (`"v2:<b64>,v1:<b64>"`). When `active_key`
    ///   is omitted, the first entry in `key_list` becomes the active encryption key.
    pub fn from_config(active_key: Option<&str>, key_list: Option<&str>) -> ServerResult<Self> {
        let mut keys: BTreeMap<String, Zeroizing<[u8; KEY_LEN]>> = BTreeMap::new();
        let mut active_key_id: Option<String> = None;

        if let Some(raw_active) = active_key.map(str::trim).filter(|s| !s.is_empty()) {
            let (id, bytes) = parse_key_spec(raw_active)?;
            active_key_id = Some(id.clone());
            insert_checked_key(&mut keys, id, bytes)?;
        }

        if let Some(raw_list) = key_list.map(str::trim).filter(|s| !s.is_empty()) {
            for part in raw_list.split(',') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    return Err(ServerError::Config(
                        "encryption key list contains an empty entry".to_string(),
                    ));
                }
                let (id, bytes) = parse_key_spec(trimmed)?;
                if active_key_id.is_none() {
                    active_key_id = Some(id.clone());
                }
                insert_checked_key(&mut keys, id, bytes)?;
            }
        }

        let active_key_id = active_key_id.ok_or_else(|| {
            ServerError::Config(format!(
                "missing encryption key: set {ENV_ENCRYPTION_KEY} or {ENV_ENCRYPTION_KEYS}"
            ))
        })?;

        Ok(Self {
            active_key_id,
            keys,
        })
    }

    /// Constructs a single-key [`KeyRing`] from raw 32-byte key material.
    pub fn from_raw_key(key_id: impl Into<String>, key: [u8; KEY_LEN]) -> ServerResult<Self> {
        let key_id = key_id.into();
        validate_key_id(&key_id)?;
        let mut keys = BTreeMap::new();
        keys.insert(key_id.clone(), Zeroizing::new(key));
        Ok(Self {
            active_key_id: key_id,
            keys,
        })
    }

    /// Constructs a multi-key [`KeyRing`] from raw 32-byte keys with an explicit active key.
    pub fn from_raw_keys(
        active_key_id: impl Into<String>,
        raw_keys: impl IntoIterator<Item = (String, [u8; KEY_LEN])>,
    ) -> ServerResult<Self> {
        let active_key_id = active_key_id.into();
        validate_key_id(&active_key_id)?;
        let mut keys = BTreeMap::new();
        for (id, bytes) in raw_keys {
            validate_key_id(&id)?;
            insert_checked_key(&mut keys, id, Zeroizing::new(bytes))?;
        }
        if !keys.contains_key(&active_key_id) {
            return Err(ServerError::Config(format!(
                "active encryption key_id '{active_key_id}' is not present in keyring"
            )));
        }
        Ok(Self {
            active_key_id,
            keys,
        })
    }

    /// Returns the identifier of the currently active encryption key.
    pub fn active_key_id(&self) -> &str {
        &self.active_key_id
    }

    /// Returns whether this keyring can decrypt blobs encrypted with `key_id`.
    pub fn has_key(&self, key_id: &str) -> bool {
        self.keys.contains_key(key_id)
    }

    /// Encrypts `plaintext` with `AES-256-GCM`, binding `aad` to the authentication tag.
    pub fn encrypt(&self, aad: &[u8], plaintext: &[u8]) -> ServerResult<EncryptedBlob> {
        let key_bytes = self.keys.get(&self.active_key_id).ok_or_else(|| {
            ServerError::Crypto(format!(
                "active encryption key_id '{}' not found in keyring",
                self.active_key_id
            ))
        })?;
        let cipher = Aes256Gcm::new_from_slice(&**key_bytes)
            .map_err(|_| ServerError::Crypto("failed to initialize AES-256-GCM cipher".into()))?;
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| ServerError::Crypto("AES-256-GCM encryption failed".into()))?;

        let mut nonce_arr = [0u8; NONCE_LEN];
        nonce_arr.copy_from_slice(nonce.as_slice());

        Ok(EncryptedBlob {
            key_id: self.active_key_id.clone(),
            nonce: nonce_arr,
            ciphertext,
        })
    }

    /// Decrypts `blob` using the key matching `blob.key_id` and verifies `aad`.
    pub fn decrypt(&self, aad: &[u8], blob: &EncryptedBlob) -> ServerResult<Zeroizing<Vec<u8>>> {
        if blob.ciphertext.len() < GCM_TAG_LEN {
            return Err(ServerError::Crypto(
                "AES-256-GCM decryption failed: ciphertext shorter than authentication tag".into(),
            ));
        }
        let key_bytes = self.keys.get(&blob.key_id).ok_or_else(|| {
            ServerError::Crypto(format!(
                "unknown encryption key_id '{}' in keyring",
                blob.key_id
            ))
        })?;
        let cipher = Aes256Gcm::new_from_slice(&**key_bytes)
            .map_err(|_| ServerError::Crypto("failed to initialize AES-256-GCM cipher".into()))?;
        let nonce = Nonce::from_slice(&blob.nonce);
        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &blob.ciphertext,
                    aad,
                },
            )
            .map_err(|_| {
                ServerError::Crypto(
                    "AES-256-GCM authentication failed (wrong key, tampered ciphertext, or mismatched AAD)"
                        .into(),
                )
            })?;
        Ok(Zeroizing::new(plaintext))
    }
}

fn validate_key_id(key_id: &str) -> ServerResult<()> {
    if key_id.is_empty() || key_id.len() > 64 {
        return Err(ServerError::Config(
            "encryption key_id must be 1..=64 ASCII characters".to_string(),
        ));
    }
    let valid = key_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !valid {
        return Err(ServerError::Config(
            "encryption key_id may contain only ASCII letters, digits, '.', '_', or '-'"
                .to_string(),
        ));
    }
    Ok(())
}

fn parse_key_spec(spec: &str) -> ServerResult<(String, Zeroizing<[u8; KEY_LEN]>)> {
    let (key_id, encoded) = match spec.split_once(':') {
        Some((id, rest)) => (id.trim().to_string(), rest.trim()),
        None => (DEFAULT_KEY_ID.to_string(), spec.trim()),
    };
    validate_key_id(&key_id)?;

    let decoded = STANDARD
        .decode(encoded)
        .or_else(|_| STANDARD_NO_PAD.decode(encoded))
        .map(Zeroizing::new)
        .map_err(|_| {
            ServerError::Config(format!(
                "invalid base64 key material for encryption key_id '{key_id}'"
            ))
        })?;

    if decoded.len() != KEY_LEN {
        return Err(ServerError::Config(format!(
            "encryption key_id '{key_id}' must decode to exactly {KEY_LEN} bytes (got {} bytes)",
            decoded.len()
        )));
    }

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&decoded);
    Ok((key_id, key))
}

fn insert_checked_key(
    keys: &mut BTreeMap<String, Zeroizing<[u8; KEY_LEN]>>,
    key_id: String,
    bytes: Zeroizing<[u8; KEY_LEN]>,
) -> ServerResult<()> {
    if let Some(existing) = keys.get(&key_id) {
        if !bool::from(existing.ct_eq(&*bytes)) {
            return Err(ServerError::Config(format!(
                "conflicting key material supplied for duplicate encryption key_id '{key_id}'"
            )));
        }
        return Ok(());
    }
    keys.insert(key_id, bytes);
    Ok(())
}

/// Summary statistics returned by [`rotate_encrypted_secrets`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotateStats {
    /// Active key identifier that all rotated rows now use.
    pub active_key_id: String,
    /// Total number of `encrypted_secrets` rows re-encrypted to the active key.
    pub rotated: u64,
    /// Number of transactional batches committed during rotation.
    pub batches: u64,
}

/// Computes canonical AAD for a row in `encrypted_secrets`, binding row ID, organization, and purpose.
pub fn secret_row_aad(secret_id: Uuid, organization_id: Uuid, purpose: &str) -> Vec<u8> {
    format!("ephor:encrypted_secret:v1:{secret_id}:{organization_id}:{purpose}").into_bytes()
}

/// Computes canonical AAD for an [`EncryptedBlob`] stored directly on an integration table.
pub fn integration_aad(organization_id: Uuid, purpose: &str, record_id: Uuid) -> Vec<u8> {
    format!("ephor:integration:v1:{organization_id}:{purpose}:{record_id}").into_bytes()
}

#[derive(sqlx::FromRow)]
struct EncryptedSecretRow {
    id: Uuid,
    organization_id: Uuid,
    purpose: String,
    key_id: String,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
}

/// Encrypts `plaintext` with the active key and inserts a new row into `encrypted_secrets`.
pub async fn store_encrypted_secret(
    pool: &PgPool,
    keyring: &KeyRing,
    organization_id: Uuid,
    purpose: &str,
    plaintext: &[u8],
) -> ServerResult<Uuid> {
    let purpose = purpose.trim();
    if purpose.is_empty() {
        return Err(ServerError::Config(
            "encrypted secret purpose must not be empty".to_string(),
        ));
    }

    let id = Uuid::new_v4();
    let aad = secret_row_aad(id, organization_id, purpose);
    let blob = keyring.encrypt(&aad, plaintext)?;

    sqlx::query(
        "INSERT INTO encrypted_secrets (id, organization_id, purpose, key_id, nonce, ciphertext)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(organization_id)
    .bind(purpose)
    .bind(&blob.key_id)
    .bind(blob.nonce_bytes())
    .bind(&blob.ciphertext)
    .execute(pool)
    .await?;

    Ok(id)
}

/// Loads and decrypts an `encrypted_secrets` row scoped to `(organization_id, purpose, secret_id)`.
pub async fn load_encrypted_secret(
    pool: &PgPool,
    keyring: &KeyRing,
    organization_id: Uuid,
    purpose: &str,
    secret_id: Uuid,
) -> ServerResult<Option<Zeroizing<Vec<u8>>>> {
    let purpose = purpose.trim();
    let row: Option<EncryptedSecretRow> = sqlx::query_as(
        "SELECT id, organization_id, purpose, key_id, nonce, ciphertext
         FROM encrypted_secrets
         WHERE id = $1 AND organization_id = $2 AND purpose = $3",
    )
    .bind(secret_id)
    .bind(organization_id)
    .bind(purpose)
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let aad = secret_row_aad(row.id, row.organization_id, &row.purpose);
    let blob = EncryptedBlob::from_parts(row.key_id, &row.nonce, row.ciphertext)?;
    let plaintext = keyring.decrypt(&aad, &blob)?;
    Ok(Some(plaintext))
}

/// Re-encrypts and replaces an existing `encrypted_secrets` row in place.
pub async fn update_encrypted_secret(
    pool: &PgPool,
    keyring: &KeyRing,
    organization_id: Uuid,
    purpose: &str,
    secret_id: Uuid,
    plaintext: &[u8],
) -> ServerResult<bool> {
    let purpose = purpose.trim();
    if purpose.is_empty() {
        return Err(ServerError::Config(
            "encrypted secret purpose must not be empty".to_string(),
        ));
    }

    let aad = secret_row_aad(secret_id, organization_id, purpose);
    let blob = keyring.encrypt(&aad, plaintext)?;

    let res = sqlx::query(
        "UPDATE encrypted_secrets
         SET key_id = $4, nonce = $5, ciphertext = $6, updated_at = now()
         WHERE id = $1 AND organization_id = $2 AND purpose = $3",
    )
    .bind(secret_id)
    .bind(organization_id)
    .bind(purpose)
    .bind(&blob.key_id)
    .bind(blob.nonce_bytes())
    .bind(&blob.ciphertext)
    .execute(pool)
    .await?;

    Ok(res.rows_affected() > 0)
}

/// Deletes an `encrypted_secrets` row scoped to `(organization_id, purpose, secret_id)`.
pub async fn delete_encrypted_secret(
    pool: &PgPool,
    organization_id: Uuid,
    purpose: &str,
    secret_id: Uuid,
) -> ServerResult<bool> {
    let res = sqlx::query(
        "DELETE FROM encrypted_secrets
         WHERE id = $1 AND organization_id = $2 AND purpose = $3",
    )
    .bind(secret_id)
    .bind(organization_id)
    .bind(purpose.trim())
    .execute(pool)
    .await?;

    Ok(res.rows_affected() > 0)
}

/// Re-encrypts all `encrypted_secrets` rows whose `key_id != keyring.active_key_id()` in batches.
pub async fn rotate_encrypted_secrets(
    pool: &PgPool,
    keyring: &KeyRing,
) -> ServerResult<RotateStats> {
    rotate_encrypted_secrets_with_batch_size(pool, keyring, DEFAULT_ROTATION_BATCH_SIZE).await
}

/// Re-encrypts stale `encrypted_secrets` rows in transactional batches of `batch_size`.
pub async fn rotate_encrypted_secrets_with_batch_size(
    pool: &PgPool,
    keyring: &KeyRing,
    batch_size: i64,
) -> ServerResult<RotateStats> {
    if batch_size <= 0 {
        return Err(ServerError::Config(
            "rotation batch_size must be greater than zero".to_string(),
        ));
    }

    let mut rotated: u64 = 0;
    let mut batches: u64 = 0;

    loop {
        let mut tx = pool.begin().await?;
        let rows: Vec<EncryptedSecretRow> = sqlx::query_as(
            "SELECT id, organization_id, purpose, key_id, nonce, ciphertext
             FROM encrypted_secrets
             WHERE key_id <> $1
             ORDER BY id ASC
             LIMIT $2
             FOR UPDATE SKIP LOCKED",
        )
        .bind(keyring.active_key_id())
        .bind(batch_size)
        .fetch_all(&mut *tx)
        .await?;

        if rows.is_empty() {
            tx.commit().await?;
            break;
        }

        for row in &rows {
            let aad = secret_row_aad(row.id, row.organization_id, &row.purpose);
            let old_blob =
                EncryptedBlob::from_parts(row.key_id.clone(), &row.nonce, row.ciphertext.clone())?;
            let plaintext = keyring.decrypt(&aad, &old_blob)?;
            let new_blob = keyring.encrypt(&aad, &plaintext)?;

            sqlx::query(
                "UPDATE encrypted_secrets
                 SET key_id = $2, nonce = $3, ciphertext = $4, updated_at = now()
                 WHERE id = $1",
            )
            .bind(row.id)
            .bind(&new_blob.key_id)
            .bind(new_blob.nonce_bytes())
            .bind(&new_blob.ciphertext)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        rotated += rows.len() as u64;
        batches += 1;
    }

    Ok(RotateStats {
        active_key_id: keyring.active_key_id().to_string(),
        rotated,
        batches,
    })
}
