//! Resident mutually-authenticated node service with durable idempotency.

use crate::application_crypto::{Signature, SigningKey, VerifyingKey};
use crate::executor::{ProgramRegistry, SealedExecution};
use crate::key_management::EncryptedKeyStore;
use crate::order::{
    admission_principal_digest, principal_ticket_id, AdmissionTicket, FixedSlotSealer,
    NodeAdmissionAttestation, NodeExecutionAttestation, RandomnessBeacon,
    ZERO as ZERO_MANIFEST_DIGEST,
};
use crate::wire::{frame_is_authentic, Frame, FRAME_BYTES};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use curve25519_dalek::ristretto::RistrettoPoint;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{SslAcceptor, SslConnector, SslMethod, SslStream, SslVerifyMode};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zkpi_proofs::kyb::{
    verify_presentation, verify_registry, EntityLimits, KybPresentation, SignedCohortRegistry,
};

pub const VERSION: u64 = 2;
// A v2 application signature is 5,371 bytes (10,742 hex characters).
// Admission and execution receipts, including their fixed metadata, fit in 16 KiB.
pub const RECORD_BYTES: usize = 16 * 1024;
pub const LENGTH_BYTES: usize = 4;
pub const MAX_JSON_BYTES: usize = RECORD_BYTES - LENGTH_BYTES;
const MAX_RESIDENT_CONNECTIONS: usize = 256;

pub fn certificate_fingerprint(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

/// Return a deployment-scoped identifier for the OS installation serving a
/// node. This detects seven aliases or seven processes on one installation;
/// it is deliberately not described as hardware attestation. A production
/// claim about distinct physical machines additionally needs a TPM/TEE or an
/// independently audited host inventory.
pub fn os_installation_boundary_id(deployment_id: &str) -> Result<[u8; 32], String> {
    if deployment_id.is_empty()
        || deployment_id.len() > 128
        || !deployment_id.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'/' | b'+' | b'-')
        })
    {
        return Err("deployment id is invalid for OS-boundary attestation".into());
    }
    #[cfg(target_os = "linux")]
    let raw = fs::read("/etc/machine-id")
        .or_else(|_| fs::read("/var/lib/dbus/machine-id"))
        .map_err(|error| format!("OS installation id is unavailable: {error}"))?;
    #[cfg(target_os = "macos")]
    let raw = {
        let output = Command::new("/usr/sbin/sysctl")
            .args(["-n", "kern.uuid"])
            .env_clear()
            .output()
            .map_err(|error| format!("OS installation id is unavailable: {error}"))?;
        if !output.status.success() {
            return Err("OS installation id command failed".into());
        }
        output.stdout
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let raw: Vec<u8> = return Err("OS installation id is unsupported on this platform".into());
    let raw = raw
        .into_iter()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect::<Vec<_>>();
    if !(16..=256).contains(&raw.len()) {
        return Err("OS installation id has an invalid size".into());
    }
    Ok(Sha256::new()
        .chain_update(b"QOMM:OS-INSTALLATION-BOUNDARY:v1")
        .chain_update((deployment_id.len() as u32).to_be_bytes())
        .chain_update(deployment_id.as_bytes())
        .chain_update((raw.len() as u32).to_be_bytes())
        .chain_update(raw)
        .finalize()
        .into())
}

pub fn encode_record(message: &Value) -> Result<[u8; RECORD_BYTES], String> {
    if !message.is_object() {
        return Err("control message must be a JSON object".into());
    }
    let raw = serde_json::to_vec(message).map_err(|error| error.to_string())?;
    if raw.len() > MAX_JSON_BYTES {
        return Err("control message exceeds the fixed record size".into());
    }
    let mut record = [0_u8; RECORD_BYTES];
    record[..4].copy_from_slice(&(raw.len() as u32).to_be_bytes());
    record[4..4 + raw.len()].copy_from_slice(&raw);
    OsRng.fill_bytes(&mut record[4 + raw.len()..]);
    Ok(record)
}

pub fn decode_record(record: &[u8]) -> Result<Value, String> {
    if record.len() != RECORD_BYTES {
        return Err("control record has the wrong fixed size".into());
    }
    let length = u32::from_be_bytes(record[..4].try_into().expect("four-byte length")) as usize;
    if length > MAX_JSON_BYTES {
        return Err("control record declares an invalid JSON length".into());
    }
    let message: Value = serde_json::from_slice(&record[4..4 + length])
        .map_err(|_| "control record does not contain valid JSON".to_string())?;
    if !message.is_object() {
        return Err("control message must be a JSON object".into());
    }
    Ok(message)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Client,
    Coordinator,
    Observer,
}

#[derive(Clone, Debug)]
pub struct Principal {
    pub role: Role,
    pub frame_key: Option<Vec<u8>>,
    /// Stable inside the venue/epoch scope and shared by every wallet of one
    /// legal entity.  It is assigned by the authenticated server config, not
    /// supplied in a request.
    pub scope_nullifier: Option<[u8; 32]>,
    kyb_presentation: Option<KybPresentation>,
}

impl Principal {
    pub fn client(
        frame_key: Vec<u8>,
        scope_nullifier: &RistrettoPoint,
        presentation: KybPresentation,
    ) -> Result<Self, String> {
        if frame_key.len() < 32 {
            return Err("client principals need a frame authentication key".into());
        }
        if presentation.proof.nullifier != *scope_nullifier {
            return Err("configured scope nullifier does not match the KYB presentation".into());
        }
        Ok(Self {
            role: Role::Client,
            frame_key: Some(frame_key),
            scope_nullifier: Some(scope_nullifier.compress().to_bytes()),
            kyb_presentation: Some(presentation),
        })
    }

    /// Construct an invalid client record so configuration loaders and tests
    /// can verify that the resident server fails closed before listening.
    pub fn client_without_kyb(
        frame_key: Vec<u8>,
        scope_nullifier: &RistrettoPoint,
    ) -> Result<Self, String> {
        if frame_key.len() < 32 {
            return Err("client principals need a frame authentication key".into());
        }
        Ok(Self {
            role: Role::Client,
            frame_key: Some(frame_key),
            scope_nullifier: Some(scope_nullifier.compress().to_bytes()),
            kyb_presentation: None,
        })
    }

    pub const fn coordinator() -> Self {
        Self {
            role: Role::Coordinator,
            frame_key: None,
            scope_nullifier: None,
            kyb_presentation: None,
        }
    }

    pub const fn observer() -> Self {
        Self {
            role: Role::Observer,
            frame_key: None,
            scope_nullifier: None,
            kyb_presentation: None,
        }
    }
}

#[derive(Clone)]
pub struct KybPolicy {
    venue_scope: Vec<u8>,
    required_cohort: String,
    registry: Arc<RwLock<SignedCohortRegistry>>,
    trusted_issuer: zkpi_proofs::kyb::KybIssuerKey,
}

impl KybPolicy {
    pub fn new(
        venue_scope: Vec<u8>,
        required_cohort: impl Into<String>,
        registry: SignedCohortRegistry,
        trusted_issuer: zkpi_proofs::kyb::KybIssuerKey,
    ) -> Result<Self, String> {
        if venue_scope.is_empty() {
            return Err("KYB venue scope must not be empty".into());
        }
        let required_cohort = required_cohort.into();
        if required_cohort.is_empty() {
            return Err("KYB required cohort must not be empty".into());
        }
        verify_registry(&registry, &trusted_issuer, unix_seconds())
            .map_err(|error| format!("KYB registry is invalid: {error:?}"))?;
        Ok(Self {
            venue_scope,
            required_cohort,
            registry: Arc::new(RwLock::new(registry)),
            trusted_issuer,
        })
    }

    /// Install only a newer issuer-signed registry. All already-issued
    /// presentations name the old registry id and stop verifying immediately,
    /// which is how revocation and group merge reach a running venue.
    pub fn update_registry(&self, registry: SignedCohortRegistry) -> Result<(), String> {
        verify_registry(&registry, &self.trusted_issuer, unix_seconds())
            .map_err(|error| format!("KYB registry is invalid: {error:?}"))?;
        if registry.cohort != self.required_cohort {
            return Err("KYB registry update names another cohort".into());
        }
        let mut current = self
            .registry
            .write()
            .map_err(|_| "KYB registry cache lock is poisoned".to_string())?;
        if registry.registry_epoch <= current.registry_epoch {
            return Err("KYB registry update is stale or replayed".into());
        }
        *current = registry;
        Ok(())
    }

    pub fn registry_epoch(&self) -> Result<u64, String> {
        self.registry
            .read()
            .map(|registry| registry.registry_epoch)
            .map_err(|_| "KYB registry cache lock is poisoned".to_string())
    }

    fn verify_principal(
        &self,
        fingerprint: &str,
        principal: &Principal,
    ) -> Result<[u8; 32], String> {
        let presentation = principal
            .kyb_presentation
            .as_ref()
            .ok_or_else(|| "client principal has no KYB presentation".to_string())?;
        let registry = self
            .registry
            .read()
            .map_err(|_| "KYB registry cache lock is poisoned".to_string())?;
        verify_presentation(
            presentation,
            &registry,
            &self.trusted_issuer,
            &self.venue_scope,
            fingerprint.as_bytes(),
            unix_seconds(),
            &self.required_cohort,
        )
        .map_err(|error| format!("KYB presentation is invalid for this venue scope: {error:?}"))?;
        let proved = presentation.proof.nullifier.compress().to_bytes();
        if principal.scope_nullifier != Some(proved) {
            return Err("configured scope nullifier does not match the KYB presentation".into());
        }
        Ok(proved)
    }
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(u128::from(u64::MAX)) as u64
}

#[derive(Clone, Copy, Debug)]
pub struct RateLimitPolicy {
    pub limits: EntityLimits,
    pub slots_per_epoch: u32,
}

impl RateLimitPolicy {
    pub fn current_epoch(self) -> u64 {
        // The resident node owns the one-second slot schedule. A request's
        // frame.slot chooses storage only; it cannot move this cap window.
        unix_seconds() / u64::from(self.slots_per_epoch)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdmissionPosition {
    pub sequence: u64,
    pub ticket_id: [u8; 32],
    pub batch_digest: [u8; 32],
    pub order_digest: [u8; 32],
    pub claim_digest: [u8; 32],
}

/// Durable node identities for admission, ordering, and sealed-batch receipts.
/// Production callers load these from protected storage and pass them into the
/// server explicitly, so a restart cannot silently change the verification
/// keys for already-issued receipts.
#[derive(Clone)]
pub struct NodeSealingKeys {
    authority: SigningKey,
    beacon: SigningKey,
    node: SigningKey,
}

impl NodeSealingKeys {
    pub fn from_signing_keys(authority: SigningKey, beacon: SigningKey, node: SigningKey) -> Self {
        Self {
            authority,
            beacon,
            node,
        }
    }

    pub fn from_encrypted_store(
        store: &EncryptedKeyStore,
        authority_key_id: &str,
        beacon_key_id: &str,
        node_key_id: &str,
        at: u64,
    ) -> Result<Self, String> {
        fn signing(
            store: &EncryptedKeyStore,
            key_id: &str,
            at: u64,
            purpose: &str,
        ) -> Result<SigningKey, String> {
            store
                .private_key(key_id, at, false)?
                .hybrid_signature()
                .cloned()
                .ok_or_else(|| format!("{purpose} key is not a v2 hybrid application signing key"))
        }
        Ok(Self {
            authority: signing(store, authority_key_id, at, "admission authority")?,
            beacon: signing(store, beacon_key_id, at, "ordering beacon")?,
            node: signing(store, node_key_id, at, "node receipt")?,
        })
    }

    /// Convenience for isolated tests. The production `serve_node` binary
    /// requires an encrypted persistent key store instead.
    pub fn generate_for_testing() -> Self {
        Self {
            authority: SigningKey::generate(&mut OsRng),
            beacon: SigningKey::generate(&mut OsRng),
            node: SigningKey::generate(&mut OsRng),
        }
    }

    pub fn public_keys(&self) -> [VerifyingKey; 3] {
        [
            self.authority.verifying_key(),
            self.beacon.verifying_key(),
            self.node.verifying_key(),
        ]
    }
}

impl Default for RateLimitPolicy {
    fn default() -> Self {
        Self {
            limits: EntityLimits::default(),
            slots_per_epoch: 60,
        }
    }
}

mod dispatch;
mod server;
mod store;

use dispatch::dispatch;
pub use dispatch::ResidentNodeClient;
pub use server::{
    client_ssl_context, load_owner_private_key, server_ssl_context, ClientTlsConfig,
    ResidentNodeLocalClient, ResidentNodeServer, ServerTlsConfig,
};
pub use store::NodeStore;
use store::*;

#[cfg(test)]
mod tls_tests;

#[cfg(test)]
mod atomic_tests {
    use super::*;
    use crate::wire::PAYLOAD_BYTES;
    use std::os::unix::fs::symlink;

    #[test]
    fn crash_between_idempotency_row_and_submit_effect_rolls_back_both() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("node.sqlite3");
        let key = vec![b'k'; 32];
        let frame = Frame::new(7, 0, [0; PAYLOAD_BYTES], &key).unwrap();
        let raw = frame.encode();
        {
            let store = NodeStore::open(&path).unwrap();
            let error = store
                .submit_frame_request_inner(
                    0,
                    "principal",
                    "request",
                    &[1; 32],
                    &frame,
                    &raw,
                    &[4; 32],
                    &[2; 32],
                    9,
                    EntityLimits::default(),
                    &[3; 32],
                    1,
                    true,
                )
                .unwrap_err();
            assert!(error.contains("injected crash"));
        }
        let reopened = NodeStore::open(path).unwrap();
        assert_eq!(reopened.request_count().unwrap(), 0);
        assert_eq!(reopened.frame_count().unwrap(), 0);
        assert_eq!(reopened.entity_usage(&[2; 32], 9).unwrap(), (0, 0));
    }

    #[test]
    fn tls_private_key_loader_rejects_links_and_excess_permissions() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("node.key");
        let encoded = PKey::generate_ed25519()
            .unwrap()
            .private_key_to_pem_pkcs8()
            .unwrap();
        fs::write(&path, encoded).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_owner_private_key(&path).is_ok());

        let linked = directory.path().join("linked.key");
        symlink(&path, &linked).unwrap();
        assert!(load_owner_private_key(&linked)
            .unwrap_err()
            .contains("safely"));

        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(load_owner_private_key(&path)
            .unwrap_err()
            .contains("owner-only"));
    }
}
