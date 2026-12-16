//! Process-isolated threshold-proof participant.
//!
//! A coordinator may send public exponent evaluations, statements and Fiat-
//! Shamir challenges. It cannot request a scalar share or a first-round nonce:
//! neither has a request/response representation. Each process opens only its
//! own MP-SPDZ persistence file below a configured root.

mod pqc;
use crate::mpc_result::NodePublicResultAttestation;
use crate::order::{
    admission_principal_digest, encode_node_execution_attestation, principal_ticket_id,
    NodeAdmissionAttestation, NodeExecutionAttestation,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use merlin::Transcript;
use qomm_audit::distributed_dp::DpMechanism;
use qomm_audit::publication::{NodePublicationEvidence, PublicationStatement};
use qomm_mpc::persistence::{
    quote_proof_values_per_run, read as read_mpspdz, read_local_dvp_handoff,
    read_local_dvp_handoff_from_quote, read_local_quote_proof_handoff,
    read_local_zkpi_handoff_from_dvp, read_local_zkpi_handoff_from_quote,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;
use zkfmi_crypto::suite::Suite;
use zkfmi_crypto::{
    backend::{MlDsa65Signer, MlDsa65Verifier},
    key::{KeyPurpose, KeyRecord},
    quorum::QuorumPolicy,
    traits::{Signer as PqSigner, Verifier as PqVerifier},
};
use zkfmi_zk::pedersen::Pedersen;
use zkfmi_zk::sigma::verify_product;
use zkpi::{
    frost, typed, typed_wire, wire as payment_wire, Bounds, PartialInstruction, QuoteBinding,
    Venue, DEFAULT_DOMAIN,
};
use zkpi_proofs::opening_envelope::{encrypt_opening_share, opening_context};
use zkpi_proofs::quote_proof::{
    quote_proof_digest, registered_policy_digest, Public as QuotePublic, QuoteCircuit,
    RegisteredPolicy,
};
use zkpi_proofs::threshold_gadgets::coefficient_commitments_from_evaluations;
use zkpi_proofs::threshold_quote::{
    assemble_quote_from_rounds, quote_relation_statements_from_evaluations,
    quote_statement_from_evaluations, QuoteNodeContribution, QuoteNodeEvaluations,
    QuoteNodeStatement, QuoteRelationStatements, QuoteRound1Secrets,
};
use zkpi_proofs::threshold_range::verify_threshold_range;

use sha2::{Digest, Sha256};

use crate::dvp_issuer::{
    statements_from_evaluations as dvp_statements, BoundMpcDvpNode, DvpRound1Secrets, MpcDvpNode,
    DVP_CASH_REMAINDER_CONTEXT, DVP_PRODUCT_CONTEXT, DVP_SECURITIES_REMAINDER_CONTEXT,
};
use crate::dvp_wire::{
    decode as decode_dvp, encode as encode_dvp, Envelope as DvpEnvelope, Message as DvpMessage,
};
use crate::key_management::{
    decrypt_authenticated, derive_secret_key, encrypt_authenticated, FileLock,
};
use crate::limit_issuer::{
    statement_from_evaluations as limit_statement, BoundMpcLimitNode, MpcLimitNode,
};
use crate::limit_wire::{
    decode as decode_limit, encode as encode_limit, Envelope as LimitEnvelope,
    Message as LimitMessage,
};
use crate::mandate::{MakerPolicyMandate, TakerExecutionMandate};
use crate::pretrade_authority::{decode_ack, ReservationParty};
use crate::proof_codec::decode_dvp_proofs;
use crate::proof_codec::decode_threshold_range;
use crate::quote_issuer::MpcQuoteNode;
use crate::quote_wire::{
    decode as decode_quote, encode as encode_quote, Envelope as QuoteEnvelope,
    Message as QuoteMessage,
};
use crate::selective_disclosure::{
    open_if_winner, seal_for_winner, WinnerEnvelope, WinnerPrivateKey, WinnerPublicKey,
    WinnerSenderAuth, KEM_SUITE,
};
use crate::standing_pool::{
    standing_note_pool_delegation_digest, standing_note_pool_id, threshold_dvp_package_digest,
    threshold_dvp_sides, threshold_range_proof_digest, StandingPoolAllocationBinding,
    STANDING_POOL_REMAINDER_CONTEXT,
};
use crate::zkpi_issuer::{
    field_scalar, statements_from_evaluations as zkpi_statements, BoundMpcZkpiNode, MpcZkpiNode,
    ZkpiRound1Secrets, ZkpiStatements,
};
use crate::zkpi_wire::{
    decode as decode_zkpi, encode as encode_zkpi, Envelope as ZkpiEnvelope, Message as ZkpiMessage,
};

const MAX_JOBS: usize = 64;
const MAX_COMPLETED_EVIDENCE: usize = 4096;
const MAX_WIRES: usize = 64;
const MAX_WIRE_BYTES: usize = 1 << 20;
const MAX_REQUEST_BYTES: usize = 8 << 20;
const MAX_RESPONSE_BYTES: usize = 8 << 20;
const MAX_PROOF_STATE_BYTES: usize = 32 << 20;
const FROST_IDENTITY_DOMAIN: &[u8] = b"QOMM:FROST:PEER-IDENTITY:v3";
const FROST_MANIFEST_DOMAIN: &[u8] = b"QOMM:FROST:PEER-MANIFEST:v3";
const FROST_CONFIRM_DOMAIN: &[u8] = b"QOMM:FROST:PEER-CONFIRM:v3";
/// Ed25519 (32) ‖ ML-DSA-65 (1952) hybrid publication/application public key.
pub const FROST_PUBLICATION_PUBLIC_BYTES: usize = 32 + 1952;
const FROST_EXCHANGE_DOMAIN: &[u8] = b"QOMM:FROST:DKG-EXCHANGE:v2";
const PROOF_STATE_MAGIC: &[u8; 8] = b"QOMMPS01";
/// v7: persisted FROST peer manifests carry each peer's publication key under
/// the v3 identity domains.  Older state fails startup explicitly.
const PROOF_STATE_VERSION: u8 = 7;
const PROOF_STATE_AAD: &[u8] = b"QOMM:PROOF-PARTY-STATE:v1";
const PROOF_STATE_SALT_BYTES: usize = 16;
const PROOF_STATE_NONCE_BYTES: usize = 12;

mod dispatch_authorize;
mod dispatch_frost;
mod dispatch_quote;
mod dispatch_settlement;
mod helpers;
mod lifecycle;
mod types;

use types::*;
pub use types::{
    verify_peer_identity, ApplicationControlAuthorization, ApplicationControlVerifier,
    ApplicationStatementAuthorization, ApplicationStatementVerifier, CompletedApplicationProof,
    FrostPeerEntry, ProofPartyConfig, ProofRequest, ProofResponse, RecipientOpeningKey,
    VerifiedPeerIdentity,
};

pub struct ProofParty {
    config: ProofPartyConfig,
    allowed_root: PathBuf,
    key: Pedersen,
    jobs: BTreeMap<[u8; 32], ProofJob>,
    reserved: BTreeSet<[u8; 32]>,
    completed: BTreeSet<[u8; 32]>,
    completed_evidence: BTreeMap<[u8; 32], CompletedProof>,
    application_controls: BTreeMap<[u8; 32], [u8; 32]>,
    identity: SigningKey,
    application_identity: crate::application_crypto::SigningKey,
    exchange: WinnerPrivateKey,
    exchange_seed: Zeroizing<[u8; 96]>,
    pq_seed: Zeroizing<[u8; 32]>,
    pq_signer: MlDsa65Signer,
    pq_key: KeyRecord,
    pq_committee: Option<QuorumPolicy>,
    pq_identity_cache: BTreeMap<String, String>,
    pending_peers: Option<PendingPeers>,
    peers: Option<PendingPeers>,
    dkg_round1: Option<PendingDkgRound1>,
    dkg_round2: Option<PendingDkgRound2>,
    frost_key: Option<frost::keys::KeyPackage>,
    frost_public: Option<frost::keys::PublicKeyPackage>,
    frost_session: Option<[u8; 32]>,
    frost_dkg_finalize_digest: Option<[u8; 32]>,
    frost_nonces: BTreeMap<[u8; 32], FrostNonceState>,
    frost_reserved: BTreeSet<[u8; 32]>,
    frost_consumed: BTreeSet<[u8; 32]>,
    /// signing job -> SHA-256(message), persisted before nonce generation.
    frost_authorized: BTreeMap<[u8; 32], [u8; 32]>,
    publication_consumed: BTreeSet<[u8; 32]>,
    optimistic_proposals: BTreeMap<String, crate::optimistic::Proposal>,
    quote_recovery: BTreeMap<[u8; 32], DurableQuoteRecovery>,
    recovered_quote_jobs: BTreeSet<[u8; 32]>,
    state_store: ProofStateStore,
    state_generation: u64,
    state_healthy: bool,
}

impl ProofParty {
    pub fn handle(&mut self, request: ProofRequest) -> ProofResponse {
        let result = self.dispatch(&request.method, &request.params);
        match result {
            Ok(result) => ProofResponse {
                id: request.id,
                ok: true,
                result: Some(result),
                error: None,
            },
            Err(error) => ProofResponse {
                id: request.id,
                ok: false,
                result: None,
                error: Some(error.chars().take(512).collect()),
            },
        }
    }

    fn dispatch(&mut self, method: &str, params: &Value) -> Result<Value, String> {
        if !self.state_healthy {
            return Err("proof-party durable state is unavailable; node is fail-closed".into());
        }
        match method {
            "frost_status"
            | "frost_identity"
            | "frost_configure_peers"
            | "frost_confirm_peers"
            | "frost_dkg_round1"
            | "frost_dkg_round2"
            | "frost_dkg_finalize"
            | "frost_commit"
            | "frost_sign" => self.dispatch_frost(method, params),
            "authorize_reserve_payment"
            | "authorize_reserve_typed"
            | "authorize_standing_pool_allocation"
            | "authorize_zkpi"
            | "authorize_typed"
            | "sign_publication"
            | "authorize_health" => self.dispatch_authorize(method, params),
            "load"
            | "resume_quote"
            | "load_or_resume_quote"
            | "maker_handle_evaluation"
            | "quote_evaluations"
            | "quote_bind"
            | "quote_relation_bind"
            | "quote_round1"
            | "quote_round2"
            | "optimistic_quote_propose"
            | "optimistic_quote_accept"
            | "quote_finalize" => self.dispatch_quote(method, params),
            "zkpi_evaluations"
            | "zkpi_bind"
            | "zkpi_round1"
            | "zkpi_round2"
            | "limit_evaluations"
            | "limit_bind"
            | "limit_round1"
            | "limit_round2"
            | "pool_remainder_evaluations"
            | "pool_remainder_bind"
            | "pool_remainder_round1"
            | "pool_remainder_round2"
            | "dvp_evaluations"
            | "dvp_bind"
            | "dvp_round1"
            | "dvp_round2"
            | "claim_opening_share"
            | "sign_admission_attestation"
            | "sign_execution_attestation"
            | "complete"
            | "complete_observer"
            | "health" => self.dispatch_settlement(method, params),
            _ => Err("unknown proof-party operation".into()),
        }
    }
}

/// Serve bounded newline-delimited JSON on already-authenticated streams.
/// Production deployments wrap these streams in the node service's mutual
/// TLS channel; the acceptance runner uses an OS child process pipe.
pub fn read_bounded_request_line<R: BufRead>(reader: &mut R) -> Result<Option<Vec<u8>>, String> {
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf().map_err(|error| error.to_string())?;
        if available.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Err("proof-party request ended before its newline".into())
            };
        }
        let take = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(available.len(), |position| position + 1);
        if line.len().saturating_add(take) > MAX_REQUEST_BYTES {
            return Err("proof-party request exceeds its fixed bound".into());
        }
        let terminated = available[take - 1] == b'\n';
        line.extend_from_slice(&available[..take]);
        reader.consume(take);
        if terminated {
            return Ok(Some(line));
        }
    }
}

pub fn encode_bounded_response(response: &ProofResponse) -> Result<Vec<u8>, String> {
    let encoded = serde_json::to_vec(response).map_err(|error| error.to_string())?;
    if encoded.len().saturating_add(1) > MAX_RESPONSE_BYTES {
        return Err("proof-party response exceeds its fixed bound".into());
    }
    Ok(encoded)
}

pub fn serve<R: BufRead, W: Write>(
    party: &mut ProofParty,
    mut reader: R,
    mut writer: W,
) -> Result<(), String> {
    loop {
        let Some(line) = read_bounded_request_line(&mut reader)? else {
            return Ok(());
        };
        let request: ProofRequest = serde_json::from_slice(&line)
            .map_err(|_| "proof-party request is not valid JSON".to_string())?;
        let response = party.handle(request);
        let encoded = encode_bounded_response(&response)?;
        writer
            .write_all(&encoded)
            .map_err(|error| error.to_string())?;
        writer.write_all(b"\n").map_err(|error| error.to_string())?;
        writer.flush().map_err(|error| error.to_string())?;
    }
}

#[cfg(test)]
mod application_signing_tests;

#[cfg(test)]
mod bounded_request_tests {
    use super::*;
    use std::io::{BufReader, Cursor};

    #[test]
    fn request_reader_never_buffers_past_its_fixed_limit() {
        let mut valid = BufReader::with_capacity(3, Cursor::new(b"{}\nnext".to_vec()));
        assert_eq!(
            read_bounded_request_line(&mut valid).unwrap().unwrap(),
            b"{}\n"
        );
        let mut partial = BufReader::new(Cursor::new(b"{}".to_vec()));
        assert!(read_bounded_request_line(&mut partial)
            .unwrap_err()
            .contains("newline"));
        let mut oversized =
            BufReader::with_capacity(1024, Cursor::new(vec![b'x'; MAX_REQUEST_BYTES + 1]));
        assert!(read_bounded_request_line(&mut oversized)
            .unwrap_err()
            .contains("fixed bound"));
    }

    #[test]
    fn response_encoder_rejects_an_oversized_record_before_writing() {
        let response = ProofResponse {
            id: 1,
            ok: true,
            result: Some(Value::String("x".repeat(MAX_RESPONSE_BYTES))),
            error: None,
        };
        assert!(encode_bounded_response(&response)
            .unwrap_err()
            .contains("fixed bound"));
    }
}

#[cfg(test)]
mod quote_recovery_checkpoint_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn config(root: &Path) -> ProofPartyConfig {
        ProofPartyConfig {
            recipient_opening_keys: Vec::new(),
            node: 0,
            allowed_root: root.to_path_buf(),
            state_file: root.join("proof-state.qps"),
            state_passphrase: vec![0x63; 32],
            n_mm: 4,
            n_parties: 7,
            threshold: 2,
            amount_bits: 16,
            price_bits: 32,
            remainder_bits: 32,
            complete_quote_proof: true,
            quote_eligibility_bits: 34,
            quote_span_bits: 32,
            trusted_defmi_receipt_public: None,
            allow_health_signing: false,
        }
    }

    #[test]
    fn encrypted_quote_checkpoint_and_burned_round_ids_survive_restart() {
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let job = [0x21; 32];
        let round = [0x42; 32];
        let mut party = ProofParty::new(config(root.path())).unwrap();
        party.reserved.insert(job);
        party.quote_recovery.insert(
            job,
            DurableQuoteRecovery {
                persistence_digest: hex::encode([0x11; 32]),
                persistence_run: 2,
                persistence_run_digest: hex::encode([0x55; 32]),
                expected_quote_digest: hex::encode([0x22; 32]),
                optimistic_accepted: true,
                quote_bind_digest: hex::encode([0x33; 32]),
                quote_evaluation_digest: hex::encode([0x44; 32]),
                used_round_ids: vec![hex::encode(round)],
            },
        );
        party.persist().unwrap();

        let recovered = ProofParty::new(config(root.path())).unwrap();
        assert!(recovered.reserved.contains(&job));
        let checkpoint = recovered.quote_recovery.get(&job).unwrap();
        assert_eq!(checkpoint.persistence_digest, hex::encode([0x11; 32]));
        assert_eq!(checkpoint.persistence_run, 2);
        assert_eq!(checkpoint.persistence_run_digest, hex::encode([0x55; 32]));
        assert_eq!(checkpoint.expected_quote_digest, hex::encode([0x22; 32]));
        assert!(checkpoint.optimistic_accepted);
        assert_eq!(checkpoint.quote_bind_digest, hex::encode([0x33; 32]));
        assert_eq!(checkpoint.quote_evaluation_digest, hex::encode([0x44; 32]));
        assert_eq!(checkpoint.used_round_ids, vec![hex::encode(round)]);
    }

    #[test]
    fn quote_statement_binding_is_stable_and_covers_public_inputs() {
        let params = json!({
            "job_id": hex::encode([0x21; 32]),
            "public": {"qty_commitment": "same", "market": 7},
            "winner_index": 0,
            "winner_value": 19,
            "quote_context": "request-bound-context",
        });
        let expected = ProofParty::quote_bind_digest(&params).unwrap();
        assert_eq!(expected, ProofParty::quote_bind_digest(&params).unwrap());
        let mut changed = params;
        changed["winner_value"] = json!(20);
        assert_ne!(expected, ProofParty::quote_bind_digest(&changed).unwrap());
    }

    #[test]
    fn resume_accepts_only_the_saved_quote_digest_or_stable_job_id() {
        let job = [0x21; 32];
        let accepted = [0x42; 32];
        assert_eq!(
            ProofParty::authenticated_resume_digest(job, accepted, accepted).unwrap(),
            accepted
        );
        assert_eq!(
            ProofParty::authenticated_resume_digest(job, accepted, job).unwrap(),
            accepted
        );
        assert!(ProofParty::authenticated_resume_digest(job, accepted, [0x63; 32]).is_err());
    }

    #[test]
    fn sealed_quote_run_digest_survives_later_appended_runs() {
        let root = tempfile::tempdir().unwrap();
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/persistence/Transactions-P0.data");
        let original = fs::read(fixture).unwrap();
        let header_len =
            usize::try_from(u64::from_le_bytes(original[..8].try_into().unwrap())).unwrap();
        let data_offset = 8 + header_len;
        let sample = original[data_offset..].to_vec();
        let config = ProofPartyConfig {
            n_mm: 1,
            amount_bits: 1,
            price_bits: 1,
            remainder_bits: 1,
            quote_eligibility_bits: 1,
            quote_span_bits: 1,
            ..config(root.path())
        };
        let per_run = quote_proof_values_per_run(
            config.n_mm,
            config.amount_bits,
            config.price_bits,
            config.remainder_bits,
            config.quote_eligibility_bits,
            config.quote_span_bits,
        )
        .unwrap();
        let path = root.path().join("Transactions-P0.data");
        let mut bytes = original[..data_offset].to_vec();
        for _ in 0..per_run {
            bytes.extend_from_slice(&sample);
        }
        let second_run_start = bytes.len();
        for _ in 0..per_run {
            let mut changed = sample.clone();
            changed[0] ^= 1;
            bytes.extend_from_slice(&changed);
        }
        fs::write(&path, &bytes).unwrap();
        let first_digest = ProofParty::persistence_run_digest(&path, &config, 0).unwrap();
        let second_digest = ProofParty::persistence_run_digest(&path, &config, 1).unwrap();
        assert_ne!(first_digest, second_digest);

        for _ in 0..per_run {
            bytes.extend_from_slice(&sample);
        }
        fs::write(&path, &bytes).unwrap();
        assert_eq!(
            first_digest,
            ProofParty::persistence_run_digest(&path, &config, 0).unwrap()
        );
        assert_eq!(
            second_digest,
            ProofParty::persistence_run_digest(&path, &config, 1).unwrap()
        );
        assert!(bytes.len() > second_run_start);
    }
}
