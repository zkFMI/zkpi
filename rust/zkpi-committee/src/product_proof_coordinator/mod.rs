//! Coordinator-side assembly of verifier-complete product proofs.
//!
//! The coordinator relays commitments and public proof messages.  It never
//! receives a Shamir share, pricing-policy opening, quote, reserve opening, or
//! a FROST signing-key share.  Stateful proof operations live in seven
//! independent [`ProofPartyRpc`] implementations.

use crate::application_crypto::{Signature, VerifyingKey};
use crate::dvp_issuer::{
    assemble_proofs as assemble_dvp_proofs, make_challenge as make_dvp_challenge,
    relation_statements_from_evaluations as dvp_relation_statements,
    statements_from_evaluations as dvp_statements, DVP_CASH_REMAINDER_CONTEXT, DVP_PRODUCT_CONTEXT,
    DVP_SECURITIES_REMAINDER_CONTEXT,
};
use crate::dvp_wire::{
    decode as decode_dvp, encode as encode_dvp, Envelope as DvpEnvelope, Message as DvpMessage,
};
use crate::frost_coordinator::{
    distributed_hybrid_sign, frost_signing_job, DistributedHybridSignature,
};
use crate::limit_issuer::{
    assemble as assemble_limit, challenge as make_limit_challenge,
    relation_from_evaluations as limit_relations, statement_from_evaluations as limit_statement,
};
use crate::limit_wire::{
    decode as decode_limit, encode as encode_limit, Envelope as LimitEnvelope,
    Message as LimitMessage,
};
use crate::mandate::MakerPolicyMandate;
use crate::order::{
    complete_quote_context, decode_node_execution_attestation, derive_execution_lane,
    encode_execution_attestations, live_proof_job_id, verify_execution_lane,
    NodeExecutionAttestation,
};
use crate::pretrade_authority::{encode_ack, PretradeAcknowledgement};
use crate::proof_client::{map_parties, ProofPartyRpc};
use crate::proof_codec::{encode_dvp_proofs, encode_threshold_range, QuoteVerificationBundle};
use crate::quote_wire::{
    decode as decode_quote, encode as encode_quote, Envelope as QuoteEnvelope,
    Message as QuoteMessage,
};
use crate::settlement_handoff::SettlementHandoff;
use crate::standing_pool::{StandingPoolAllocationBinding, STANDING_POOL_REMAINDER_CONTEXT};
use crate::zkpi_issuer::{
    assemble_ranges, build_partial_instruction, make_challenge as make_zkpi_challenge,
    relation_statements_from_evaluations as zkpi_relation_statements,
    statements_from_evaluations as zkpi_statements,
};
use crate::zkpi_wire::{
    decode as decode_zkpi, encode as encode_zkpi, Envelope as ZkpiEnvelope, Message as ZkpiMessage,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use merlin::Transcript;
use qomm_mpc::program::{PRODUCT_ZKPI_AMOUNT_BITS, PRODUCT_ZKPI_PRICE_BITS};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use zkfmi_zk::pedersen::Pedersen;
use zkfmi_zk::sigma::verify_product;
use zkpi::{
    asset_scalar, frost, typed, typed_wire, Bounds, PartialInstruction, QuoteBinding, Venue,
    DEFAULT_DOMAIN,
};
use zkpi_proofs::opening_envelope::{opening_context, EncryptedOpeningShare, OpeningEnvelope};
use zkpi_proofs::price_limit::{
    from_threshold as threshold_price_limit, threshold_context as price_limit_context,
    PriceLimitDirection,
};
use zkpi_proofs::quote_proof::{
    registry_digest, Public as QuotePublic, QuoteCircuit, RegisteredPolicy,
};
use zkpi_proofs::threshold_gadgets::coefficient_commitments_from_evaluations;
use zkpi_proofs::threshold_quote::{
    assemble_quote_from_rounds, make_quote_challenges, quote_relation_statements_from_evaluations,
    quote_statement_from_evaluations, QuoteChallengeTranscript,
};
use zkpi_proofs::threshold_range::verify_threshold_range;

const COMMITTEE_SIZE: usize = 7;
const SHAMIR_THRESHOLD: usize = 2;
const SIGNING_QUORUM: [usize; 3] = [1, 4, 7];
const MAX_PUBLIC_WIRE_BYTES: usize = 1 << 20;

mod quote;
mod settlement;
#[cfg(test)]
mod tests;
mod types;

pub use quote::{
    accept_optimistic_quote, prepare_complete_quote, propose_optimistic_quote,
    prove_complete_quote, prove_prepared_quote, PreparedQuote,
};
pub use settlement::{prove_product_settlement, prove_standing_pool_remainder};
pub use types::{
    authorize_standing_pool_allocation, complete_product_proof, complete_quote_request,
    finalize_product_settlement, CompleteQuotePublicInput, CompleteQuoteRequest,
    ExecutionAttestationInput, ProductExecutionRequest, ProductSettlementProof,
    ProductSettlementRequest, RegisteredPolicyOpening,
};
use types::{cross_quote, public_json, public_wire, wire_array};
