//! Encrypted key lifecycle and short-lived mutual-TLS certificates.

use crate::application_crypto::{Signature, VerifyingKey};
use crate::selective_disclosure::{WinnerPrivateKey, X25519PrivateKey};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::SigningKey;
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private};
use openssl::symm::{Cipher, Crypter, Mode};
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    SubjectKeyIdentifier,
};
use openssl::x509::{X509NameBuilder, X509Req, X509};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 8] = b"QOMMKEY1";
const AAD: &[u8] = b"QOMM:KEYSTORE:v1";
const MANIFEST_DOMAIN: &[u8] = b"QOMM:KEY-MANIFEST:v2";
const SALT_BYTES: usize = 16;
const NONCE_BYTES: usize = 12;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyKind {
    Ed25519,
    MlDsa65,
    #[serde(rename = "ed25519_mldsa65")]
    HybridSignature,
    X25519,
    #[serde(rename = "x25519_mlkem768")]
    HybridKem,
    /// A Ristretto scalar used as an anonymous legal-entity credential.
    /// Its public field is the corresponding compressed base-point multiple.
    Ristretto,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct KeyRecord {
    key_id: String,
    purpose: String,
    purpose_generation: u64,
    kind: KeyKind,
    public: String,
    private: String,
    created_at: u64,
    not_after: u64,
    state: String,
    retired_at: Option<u64>,
    revoked_at: Option<u64>,
    revocation_reason: Option<String>,
    metadata: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct StoreData {
    version: u8,
    generation: u64,
    keys: Vec<KeyRecord>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PublicKeyRecord {
    pub key_id: String,
    pub purpose: String,
    pub purpose_generation: u64,
    pub kind: KeyKind,
    pub public: String,
    pub created_at: u64,
    pub not_after: u64,
    pub state: String,
    pub retired_at: Option<u64>,
    pub revoked_at: Option<u64>,
    pub revocation_reason: Option<String>,
    pub metadata: BTreeMap<String, Value>,
}

impl From<&KeyRecord> for PublicKeyRecord {
    fn from(record: &KeyRecord) -> Self {
        Self {
            key_id: record.key_id.clone(),
            purpose: record.purpose.clone(),
            purpose_generation: record.purpose_generation,
            kind: record.kind,
            public: record.public.clone(),
            created_at: record.created_at,
            not_after: record.not_after,
            state: record.state.clone(),
            retired_at: record.retired_at,
            revoked_at: record.revoked_at,
            revocation_reason: record.revocation_reason.clone(),
            metadata: record.metadata.clone(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct PublicSnapshot {
    pub version: u8,
    pub generation: u64,
    pub keys: Vec<PublicKeyRecord>,
}

#[derive(Clone)]
pub enum StoredPrivateKey {
    Ed25519(Box<SigningKey>),
    HybridSignature(Box<crate::application_crypto::SigningKey>),
    MlDsa65(std::sync::Arc<zkfmi_crypto::backend::MlDsa65Signer>),
    X25519(X25519PrivateKey),
    HybridKem(WinnerPrivateKey),
    Ristretto(Scalar),
}

impl fmt::Debug for StoredPrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::HybridSignature(_) => "StoredPrivateKey::HybridSignature([redacted])",
            Self::Ed25519(_) => "StoredPrivateKey::Ed25519([redacted])",
            Self::MlDsa65(_) => "StoredPrivateKey::MlDsa65([redacted])",
            Self::X25519(_) => "StoredPrivateKey::X25519([redacted])",
            Self::HybridKem(_) => "StoredPrivateKey::HybridKem([redacted])",
            Self::Ristretto(_) => "StoredPrivateKey::Ristretto([redacted])",
        })
    }
}

impl StoredPrivateKey {
    pub fn raw_private_key(&self) -> Result<[u8; 32], String> {
        match self {
            Self::Ed25519(key) => Ok(key.to_bytes()),
            Self::X25519(key) => key.raw_private_key(),
            Self::HybridKem(_) => {
                Err("hybrid KEM seeds cannot be exported as a 32-byte key".into())
            }
            Self::HybridSignature(_) => {
                Err("hybrid signature seeds cannot be exported as a 32-byte key".into())
            }
            Self::MlDsa65(_) => Err("ML-DSA custody seeds are not generic exported keys".into()),
            Self::Ristretto(secret) => Ok(secret.to_bytes()),
        }
    }

    pub fn ed25519(&self) -> Option<&SigningKey> {
        match self {
            Self::Ed25519(key) => Some(key),
            Self::X25519(_)
            | Self::HybridKem(_)
            | Self::Ristretto(_)
            | Self::MlDsa65(_)
            | Self::HybridSignature(_) => None,
        }
    }

    pub fn ristretto_scalar(&self) -> Option<&Scalar> {
        match self {
            Self::Ristretto(secret) => Some(secret),
            Self::Ed25519(_)
            | Self::X25519(_)
            | Self::HybridKem(_)
            | Self::MlDsa65(_)
            | Self::HybridSignature(_) => None,
        }
    }

    pub fn hybrid_kem(&self) -> Option<&WinnerPrivateKey> {
        match self {
            Self::HybridKem(key) => Some(key),
            _ => None,
        }
    }

    pub fn hybrid_signature(&self) -> Option<&crate::application_crypto::SigningKey> {
        match self {
            Self::HybridSignature(key) => Some(key.as_ref()),
            _ => None,
        }
    }

    pub fn ml_dsa65(&self) -> Option<&zkfmi_crypto::backend::MlDsa65Signer> {
        match self {
            Self::MlDsa65(key) => Some(key),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct PublicManifest {
    pub generation: u64,
    pub issued_at: u64,
    pub records: Vec<PublicKeyRecord>,
    pub signer_id: String,
    pub signature: Signature,
}

impl PublicManifest {
    pub fn unsigned(&self) -> Result<Vec<u8>, String> {
        let value = serde_json::json!({
            "generation": self.generation,
            "issued_at": self.issued_at,
            "records": self.records,
            "signer_id": self.signer_id,
        });
        let mut body = MANIFEST_DOMAIN.to_vec();
        body.extend(serde_json::to_vec(&value).map_err(|error| error.to_string())?);
        Ok(body)
    }

    pub fn verify(&self, trusted: &VerifyingKey) -> bool {
        self.unsigned()
            .is_ok_and(|body| trusted.verify(&body, &self.signature).is_ok())
    }
}

/// Service-owned exclusive state-file lock shared by committee and venue stores.
pub struct FileLock(File);

impl FileLock {
    pub fn acquire(path: &Path) -> Result<Self, String> {
        let lock_path = PathBuf::from(format!("{}.lock", path.display()));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(lock_path)
            .map_err(|error| error.to_string())?;
        let metadata = file.metadata().map_err(|error| error.to_string())?;
        // SAFETY: geteuid has no preconditions and reveals no secret.
        let effective_uid = unsafe { libc::geteuid() };
        if !metadata.is_file() || metadata.uid() != effective_uid {
            return Err("state lock must be a regular file owned by the service user".into());
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|error| error.to_string())?;
        // SAFETY: flock receives a live descriptor owned by this guard.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(Self(file))
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // SAFETY: the descriptor stays valid until after this drop body.
        let _ = unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Derive the existing encrypted-store key format from a passphrase and salt.
pub fn derive_secret_key(passphrase: &[u8], salt: &[u8]) -> Result<[u8; 32], String> {
    let mut key = [0_u8; 32];
    openssl::pkcs5::scrypt(passphrase, salt, 1 << 15, 8, 1, 64 * 1024 * 1024, &mut key)
        .map_err(|error| error.to_string())?;
    Ok(key)
}

/// Seal store bytes with authenticated context. The caller must use a fresh nonce.
pub fn encrypt_authenticated(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    clear: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher = Cipher::aes_256_gcm();
    let mut crypter =
        Crypter::new(cipher, Mode::Encrypt, key, Some(nonce)).map_err(|e| e.to_string())?;
    crypter.aad_update(aad).map_err(|e| e.to_string())?;
    let mut out = vec![0_u8; clear.len() + cipher.block_size()];
    let mut written = crypter.update(clear, &mut out).map_err(|e| e.to_string())?;
    written += crypter
        .finalize(&mut out[written..])
        .map_err(|e| e.to_string())?;
    out.truncate(written);
    let mut tag = [0_u8; 16];
    crypter.get_tag(&mut tag).map_err(|e| e.to_string())?;
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Open store bytes only after authenticating the complete ciphertext and context.
pub fn decrypt_authenticated(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    encrypted: &[u8],
) -> Result<Vec<u8>, String> {
    if encrypted.len() < 16 {
        return Err("key-store authentication failed".into());
    }
    let (ciphertext, tag) = encrypted.split_at(encrypted.len() - 16);
    let cipher = Cipher::aes_256_gcm();
    let mut crypter =
        Crypter::new(cipher, Mode::Decrypt, key, Some(nonce)).map_err(|e| e.to_string())?;
    crypter.aad_update(aad).map_err(|e| e.to_string())?;
    crypter.set_tag(tag).map_err(|e| e.to_string())?;
    let mut out = vec![0_u8; ciphertext.len() + cipher.block_size()];
    let mut written = crypter
        .update(ciphertext, &mut out)
        .map_err(|e| e.to_string())?;
    written += crypter
        .finalize(&mut out[written..])
        .map_err(|_| "key-store authentication failed".to_string())?;
    out.truncate(written);
    Ok(out)
}

mod store;
mod tls;

use store::secure_write;
pub use store::EncryptedKeyStore;
pub use tls::{
    create_ca, create_mutual_tls_request, issue_mutual_tls_certificate,
    issue_mutual_tls_certificate_from_csr, write_tls_bundle, write_tls_request_bundle,
};

#[cfg(test)]
mod file_lock_tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn state_lock_never_follows_a_symbolic_link() {
        let directory = tempfile::tempdir().unwrap();
        let state = directory.path().join("state");
        let target = directory.path().join("target");
        fs::write(&target, b"do-not-open").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target, PathBuf::from(format!("{}.lock", state.display()))).unwrap();
        assert!(FileLock::acquire(&state)
            .err()
            .unwrap()
            .to_ascii_lowercase()
            .contains("symbolic link"));
    }
}
