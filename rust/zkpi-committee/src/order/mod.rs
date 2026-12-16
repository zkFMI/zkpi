//! Content-independent admission and ordering for one fixed market slot.

use crate::application_crypto::{Signature, SigningKey, VerifyingKey, SIGNATURE_BYTES};
use crate::wire::Frame;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

const TICKET_DOMAIN: &[u8] = b"QOMM:ORDER:TICKET:v2";
const RECEIPT_DOMAIN: &[u8] = b"QOMM:ORDER:RECEIPT:v2";
const BEACON_DOMAIN: &[u8] = b"QOMM:ORDER:BEACON:v2";
const MANIFEST_DOMAIN: &[u8] = b"QOMM:ORDER:MANIFEST:v2";
const ORDER_DOMAIN: &[u8] = b"QOMM:ORDER:KEY:v1";
const ORDERED_ADMISSION_DOMAIN: &[u8] = b"QOMM:ORDER:ADMISSION:v1";
const CERTIFIED_ADMISSION_DOMAIN: &[u8] = b"QOMM:ORDER:CERTIFIED-ADMISSION:v1";
const NODE_ADMISSION_DOMAIN: &[u8] = b"QOMM:ORDER:NODE-ADMISSION:v2";
const NODE_EXECUTION_DOMAIN: &[u8] = b"QOMM:ORDER:NODE-EXECUTION:v2";
const EXECUTION_RECEIPT_DOMAIN: &[u8] = b"QOMM:MPC:EXECUTION-RECEIPT:v1";
const EXECUTION_LANE_DOMAIN: &[u8] = b"QOMM:ORDER:EXECUTION-LANE:v1";
const EXECUTION_WIRE_MAGIC: &[u8] = b"QOMM:EXECUTION-ATTESTATIONS:v2";
const ADMISSION_WIRE_MAGIC: &[u8] = b"QOMM:ADMISSION-ATTESTATIONS:v2";
const CLUSTER_BATCH_DOMAIN: &[u8] = b"QOMM:ORDER:CLUSTER-BATCH:v1";
const PRINCIPAL_TICKET_DOMAIN: &[u8] = b"QOMM:NODE:PRINCIPAL-TICKET:v1";
const PRINCIPAL_DIGEST_DOMAIN: &[u8] = b"QOMM:ORDER:PRINCIPAL:v1";
const QUOTE_PROOF_JOB_DOMAIN: &[u8] = b"QOMM:LIVE-QUOTE-PROOF:v1";
const LIVE_PROOF_JOB_DOMAIN: &[u8] = b"QOMM:LIVE-PROOF-JOB:v1";
const COMPLETE_QUOTE_CONTEXT_DOMAIN: &[u8] = b"QOMM:LIVE:COMPLETE-QUOTE-CONTEXT:v1";
pub const COMMITTEE_NODES: usize = 7;
pub const ZERO: [u8; 32] = [0; 32];

/// Canonical quote-proof identifier for a lane in one seven-node batch.
pub fn quote_proof_job_digest(cluster_digest: [u8; 32], lane: usize) -> Result<[u8; 32], String> {
    if cluster_digest == ZERO || lane > 4095 {
        return Err("quote proof job is outside its cluster or lane bound".into());
    }
    Ok(Sha256::new()
        .chain_update(QUOTE_PROOF_JOB_DOMAIN)
        .chain_update(cluster_digest)
        .chain_update((lane as u64).to_be_bytes())
        .finalize()
        .into())
}

/// Identifier persisted independently by each proof party. It binds the
/// proof transcript to the closed slot, its lane, and the quote proof digest.
pub fn live_proof_job_id(
    slot: u32,
    lane: usize,
    quote_digest: [u8; 32],
) -> Result<[u8; 32], String> {
    if quote_digest == ZERO || lane > 4095 {
        return Err("live proof job is outside its quote or lane bound".into());
    }
    Ok(Sha256::new()
        .chain_update(LIVE_PROOF_JOB_DOMAIN)
        .chain_update(slot.to_be_bytes())
        .chain_update((lane as u64).to_be_bytes())
        .chain_update(quote_digest)
        .finalize()
        .into())
}

/// Public transcript context recomputed by both proof nodes and Avalanche
/// validators after the signed execution-receipt lane has been verified.
pub fn complete_quote_context(job_id: [u8; 32], request_context: [u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(COMPLETE_QUOTE_CONTEXT_DOMAIN)
        .chain_update(job_id)
        .chain_update(request_context)
        .finalize()
        .into()
}

fn digest(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u32).to_be_bytes());
        hash.update(part);
    }
    hash.finalize().into()
}

fn hmac(key: &[u8], body: &[u8]) -> [u8; 32] {
    let mut block = [0_u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36_u8; 64];
    let mut outer_pad = [0x5c_u8; 64];
    for index in 0..64 {
        inner_pad[index] ^= block[index];
        outer_pad[index] ^= block[index];
    }
    let inner = Sha256::new()
        .chain_update(inner_pad)
        .chain_update(body)
        .finalize();
    Sha256::new()
        .chain_update(outer_pad)
        .chain_update(inner)
        .finalize()
        .into()
}

mod admission;
mod attestations;

pub use admission::{
    prove_omission, AdmissionAuthority, AdmissionReceipt, AdmissionTicket, BatchManifest,
    FixedSlotSealer, OrderedAdmission, RandomnessBeacon,
};
pub use attestations::{
    admission_principal_digest, cluster_batch_digest, decode_admission_attestations,
    decode_execution_attestations, decode_node_execution_attestation, derive_execution_lane,
    encode_admission_attestations, encode_execution_attestations,
    encode_node_execution_attestation, principal_ticket_id, verify_admission_lane,
    verify_execution_lane, CertifiedAdmissionLane, CertifiedExecutionLane,
    NodeAdmissionAttestation, NodeExecutionAttestation,
};
