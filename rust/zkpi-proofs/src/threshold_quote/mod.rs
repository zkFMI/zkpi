//! Whole quote proofs assembled by a quorum that holds only Shamir shares.
//!
//! `deal_quote_shares` models the output shape of the MPC: every multiplication
//! output has been degree-reduced, every bit decomposition has been shared, and
//! the public winner is available. `joint_prove_quote` accepts that handoff and
//! the public statement, never a [`MakerWitness`]. It emits the same
//! [`QuoteProof`] accepted by [`QuoteCircuit::verify`].

use std::collections::BTreeMap;

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use merlin::Transcript;
use rand_core::{CryptoRng, RngCore};
use zkfmi_zk::pedersen::Pedersen;

use crate::quote_proof::{
    registry_digest, scalar, BitValidityProof, EligibilityProof, Gate, MakerCommitments,
    MakerProof, MakerWitness, MinimalityProof, Public, QuoteCircuit, QuoteProof, Registered,
    RegisteredPolicy,
};
use crate::threshold_gadgets::{
    add, answer_product_challenge, assemble_product_from_rounds_with_transcript,
    joint_prove_product_from_contributions, make_product_challenge_with_transcript, negate,
    prepare_product_round1, product_statement_from_evaluations, scale, shift, sub,
    wire_statement_from_evaluations, LocalShared, NodeShared, ProductAssemblyTranscript,
    ProductChallenge, ProductEvaluations, ProductNodeContribution, ProductRound1,
    ProductRound1Seal, ProductRound1Secret, ProductRound2, ProductStatement, Shared,
    WireEvaluation, WireStatement,
};
use crate::threshold_range::{
    answer_range_challenge, assemble_range_from_rounds, bits_for,
    joint_prove_range_from_contributions, make_range_challenge, prepare_range_round1,
    range_relations_from_evaluations, range_statement_from_evaluations, LocalRangeShares,
    NodeValueShares, RangeAssemblyTranscript, RangeChallenge, RangeEvaluations,
    RangeRelationEvaluations, RangeRelationStatement, RangeRound1, RangeRound1Seal,
    RangeRound1Secret, RangeRound2, RangeStatement, ThresholdRangeProof, ValueShares,
};
use crate::threshold_sigma::{
    answer_opening_challenge, assemble_zero_opening_from_rounds_with_transcript, deal,
    joint_zero_opening_from_contributions, make_zero_opening_challenge_with_transcript,
    prepare_zero_opening_round1, share_scalar, OpeningAssemblyTranscript, OpeningChallenge,
    OpeningNodeContribution, OpeningRound1, OpeningRound1Seal, OpeningRound1Secret, OpeningRound2,
    PartyId, ScalarShares,
};

fn checked_add(a: i64, b: i64, message: &'static str) -> Result<i64, String> {
    a.checked_add(b).ok_or_else(|| message.to_string())
}

fn checked_sub(a: i64, b: i64, message: &'static str) -> Result<i64, String> {
    a.checked_sub(b).ok_or_else(|| message.to_string())
}

fn checked_mul(a: i64, b: i64, message: &'static str) -> Result<i64, String> {
    a.checked_mul(b).ok_or_else(|| message.to_string())
}

fn scalar_to_u64(value: i64, message: &'static str) -> Result<u64, String> {
    u64::try_from(value).map_err(|_| message.to_string())
}

mod deal;
mod dealer;
mod joint;
mod local;
mod rounds;
mod statements;
#[cfg(test)]
mod tests;

use deal::node_maker;
pub use deal::{deal_quote_shares, deal_quote_shares_with_qty_blinding};
use dealer::{
    Dealer, DealerGateShares, DealerMakerShares, DealerPolicyShares, DealerQuoteShares,
    NodeGateShares, NodeMakerShares, NodePolicyShares,
};
pub use dealer::{NodeQuoteView, QuoteNodeContribution, QuoteShares};
pub use joint::{
    check_circuit_field, joint_prove_quote, shares_from_circuit, CircuitWires,
    QuoteAssemblyTranscript, RISTRETTO_SCALAR_ORDER_LE,
};
pub use local::{LocalQuoteGateInput, LocalQuoteMakerInput, LocalQuoteNode, LocalQuotePolicyInput};
use local::{LOCAL_RANGES_PER_MAKER, LOCAL_WIRES_PER_MAKER};
pub use rounds::{
    assemble_quote_from_rounds, make_quote_challenges, QuoteChallengeTranscript, QuoteChallenges,
    QuoteRound1, QuoteRound1Seals, QuoteRound1Secrets, QuoteRound2,
};
use statements::{
    product_round_context, quote_product_transcript, quote_range_context, winner_round_context,
    winner_statement, PRODUCTS_PER_MAKER,
};
pub use statements::{
    quote_relation_statements_from_evaluations, quote_statement_from_evaluations,
    QuoteNodeEvaluations, QuoteNodeStatement, QuoteRelationEvaluations, QuoteRelationStatements,
};
