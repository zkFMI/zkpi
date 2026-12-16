//! Crash-safe corporate request outbox used while the MPC committee is unavailable.
//!
//! The outbox is deliberately not a local execution engine. It preserves the exact
//! signed request bytes and releases them, in their original order, only to the MPC
//! path. A request remains durable until a canonical DeFMI settlement or release
//! receipt has been recorded.

use crate::key_management::{
    decrypt_authenticated, derive_secret_key, encrypt_authenticated, FileLock,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"QOMMOUT1";
const AAD: &[u8] = b"QOMM:CORPORATE-OUTBOX:v1";
const SALT_BYTES: usize = 16;
const NONCE_BYTES: usize = 12;
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_REQUEST_ID_BYTES: usize = 128;
const MAX_RECEIPT_ID_BYTES: usize = 256;
const MAX_REASON_BYTES: usize = 512;
const MAX_AUTOMATIC_DISPATCH_ATTEMPTS: u32 = 10;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxState {
    Queued,
    Dispatching {
        attempt: u32,
        started_at: u64,
    },
    MpcAdmitted {
        attempt: u32,
        admitted_at: u64,
        receipt: MpcAdmissionReceipt,
    },
    Settled {
        receipt: CanonicalReceipt,
    },
    Expired {
        expired_at: u64,
    },
    ReleasePending {
        requested_at: u64,
    },
    Released {
        receipt: CanonicalReceipt,
    },
    /// Terminal local state used only when the participant module has read
    /// canonical DeFMI and proved that the signed reserve never existed. No
    /// synthetic ledger receipt is created because no ledger value moved.
    AbortedBeforeReserve {
        finalized_at: u64,
    },
    ManualReview {
        marked_at: u64,
        reason: String,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MpcAdmissionReceipt {
    pub committee_id: String,
    pub job_id: String,
    pub admitted_request_digest: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CanonicalReceipt {
    pub defmi_network_id: String,
    pub transaction_id: String,
    pub ledger_height: u64,
    pub request_digest: [u8; 32],
    pub finalized_at: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct OutboxEntry {
    request_id: String,
    sequence: u64,
    accepted_at: u64,
    expires_at: u64,
    request_digest: [u8; 32],
    signed_request: Vec<u8>,
    state: OutboxState,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct OutboxData {
    version: u8,
    generation: u64,
    next_sequence: u64,
    next_cover_slot: u64,
    next_cover_due_at: Option<u64>,
    entries: BTreeMap<String, OutboxEntry>,
}

impl Default for OutboxData {
    fn default() -> Self {
        Self {
            version: 1,
            generation: 0,
            next_sequence: 0,
            next_cover_slot: 0,
            next_cover_due_at: None,
            entries: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EnqueueOutcome {
    Enqueued { sequence: u64 },
    AlreadyPresent { sequence: u64 },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimedRequest {
    pub request_id: String,
    pub sequence: u64,
    pub accepted_at: u64,
    pub expires_at: u64,
    pub request_digest: [u8; 32],
    /// The exact bytes originally signed by the corporate participant.
    pub signed_request: Vec<u8>,
    pub attempt: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QueueAction {
    Dispatch(ClaimedRequest),
    /// The reserve must be released or escalated; it must never be executed.
    Expire {
        request_id: String,
        request_digest: [u8; 32],
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CoverAction {
    Real(ClaimedRequest),
    Dummy,
    Expire {
        request_id: String,
        request_digest: [u8; 32],
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoverSlot {
    pub slot: u64,
    pub due_at: u64,
    /// This distinction is local only. The caller must encrypt and pad real and
    /// dummy packets to the same wire size before sending them.
    pub action: CoverAction,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OutboxEntrySummary {
    pub request_id: String,
    pub sequence: u64,
    pub accepted_at: u64,
    pub expires_at: u64,
    pub request_digest: [u8; 32],
    pub state: OutboxState,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct OutboxMetrics {
    pub queued: usize,
    pub dispatching: usize,
    pub mpc_admitted: usize,
    pub settled: usize,
    pub expired: usize,
    pub release_pending: usize,
    pub released: usize,
    pub aborted_before_reserve: usize,
    pub manual_review: usize,
    pub oldest_unfinalized_age_seconds: Option<u64>,
}

/// Encrypted, owner-only and crash-atomic corporate outbox.
pub struct CorporateOutbox {
    path: PathBuf,
    passphrase: Vec<u8>,
    max_entries: usize,
    max_request_bytes: usize,
}

impl fmt::Debug for CorporateOutbox {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CorporateOutbox")
            .field("path", &self.path)
            .field("passphrase", &"[redacted]")
            .field("max_entries", &self.max_entries)
            .field("max_request_bytes", &self.max_request_bytes)
            .finish()
    }
}

mod helpers;
mod store;
#[cfg(test)]
mod tests;

use helpers::{
    atomic_private_write, claim_oldest, ensure_private_parent, matching_entry,
    same_canonical_transition, validate_canonical_receipt, validate_identifier,
    validate_private_file,
};
