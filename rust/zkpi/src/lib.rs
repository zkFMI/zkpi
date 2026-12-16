//! zkPI: a payment instruction that can be verified without being read.
//!
//! The point of the construction is that a settlement venue runs exactly two
//! operations --- verify the instruction, and check the nullifier has not been
//! seen --- and neither depends on how the price was reached. That makes it
//! pluggable: a venue with its own matching engine can accept instructions from
//! this issuer, or from any issuer speaking the same interface, without
//! adopting the rest of the design.
//!
//! The quorum signature is FROST rather than the threshold sigma protocol the
//! audit behind it; there was no reason to keep a hand-rolled one.

pub mod cross_domain_dvp;
pub mod handles;
pub mod typed;
pub mod typed_wire;
pub mod wire;
pub mod wire_vectors;

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use merlin::Transcript;
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, HashSet};
use zkfmi_zk::pedersen::Pedersen;
use zkfmi_zk::range::RangeCtx;
use zkpi_proofs::threshold_range::{verify_threshold_range, ThresholdRangeProof};

pub use frost_ristretto255 as frost;
pub use zkfmi_crypto::commitment::HashCommitment;
pub use zkfmi_crypto::mode::{DeploymentCryptoPolicy, PqcMode, ProofSecurity};
pub use zkfmi_crypto::pqc_proof::{
    prove_range as prove_pqc_range, verify_range as verify_pqc_range, AmountOpening,
    CommittedValue, RangeStatement, DEFAULT_PQC_PROOF_LEVEL,
};
pub use zkfmi_crypto::quorum::{QuorumApproval, QuorumPolicy};

/// Check a caller-enrolled PQ policy against the same classical committee.
/// This validates binding, not the caller's authority to enroll those keys.
pub fn validate_settlement_committee(
    policy: &QuorumPolicy,
    public: &frost::keys::PublicKeyPackage,
) -> Result<(), &'static str> {
    use sha2::Sha256;
    policy.validate().map_err(|_| "PQ committee is invalid")?;
    let bytes = public
        .serialize()
        .map_err(|_| "FROST public package is invalid")?;
    let binding: [u8; 32] = Sha256::digest(bytes).into();
    if policy.purpose != zkfmi_crypto::key::KeyPurpose::SettlementInstruction
        || policy.classical_binding != binding
        || policy.members.len() != public.verifying_shares().len()
        || policy.members.iter().any(|member| {
            frost::Identifier::try_from(member.node)
                .ok()
                .is_none_or(|node| !public.verifying_shares().contains_key(&node))
        })
    {
        return Err("PQ committee differs from the registered FROST committee");
    }
    Ok(())
}

pub const AMOUNT_RANGE_CONTEXT: &[u8] = b"qomm:zkpi:ranges:amount";
pub const PRICE_RANGE_CONTEXT: &[u8] = b"qomm:zkpi:ranges:price";

/// Public evidence that the hidden amount and price fit the venue's bounds.
///
/// `Bulletproof` is the backwards-compatible single-prover form. `Threshold`
/// is assembled by the MPC nodes and can be verified without any process ever
/// receiving the clear amount, price, or their Pedersen blindings.
#[derive(Clone, Debug)]
pub enum RangeEvidence {
    Bulletproof {
        amount: bulletproofs::RangeProof,
        price: bulletproofs::RangeProof,
        commitments: Vec<curve25519_dalek::ristretto::CompressedRistretto>,
    },
    Threshold {
        amount: ThresholdRangeProof,
        price: ThresholdRangeProof,
    },
    /// Post-quantum VOLE-in-the-head range proofs over salted SHA-512 commitments.
    PostQuantum {
        policy: DeploymentCryptoPolicy,
        amount_context: [u8; 32],
        amount_commitment: [u8; 64],
        amount_proof: Vec<u8>,
        price_context: [u8; 32],
        price_commitment: [u8; 64],
        price_proof: Vec<u8>,
    },
}

/// What ties a zkPI to the quote computation that produced it.
///
/// Version 1 exposed the packed winner key, which contains the price and maker
/// index. Version 2 signs only the digest of the public zero-knowledge quote
/// statement. The proof itself binds the hidden winner and price commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuoteBinding {
    LegacyPackedKey(u64),
    ProofDigest([u8; 32]),
}

impl RangeEvidence {
    pub fn is_threshold(&self) -> bool {
        matches!(self, Self::Threshold { .. })
    }

    pub fn is_post_quantum(&self) -> bool {
        matches!(self, Self::PostQuantum { .. })
    }

    pub fn commitment_count(&self) -> usize {
        match self {
            Self::Bulletproof { commitments, .. } => commitments.len(),
            Self::Threshold { amount, price } => {
                amount.bit_commitments.len() + price.bit_commitments.len()
            }
            Self::PostQuantum { .. } => 2,
        }
    }

    pub fn proof_bytes_len(&self) -> usize {
        match self {
            Self::Bulletproof { amount, price, .. } => {
                amount.to_bytes().len() + price.to_bytes().len()
            }
            Self::Threshold { amount, price } => {
                wire::threshold_range_encoded_len(amount) + wire::threshold_range_encoded_len(price)
            }
            Self::PostQuantum {
                amount_proof,
                price_proof,
                ..
            } => amount_proof.len() + price_proof.len(),
        }
    }
}

/// The bounds a venue publishes in advance.
#[derive(Clone, Debug)]
pub struct Bounds {
    pub amount_bits: usize,
    pub price_bits: usize,
    /// How far ahead a venue will accept a deadline, from the moment it checks.
    ///
    /// The nullifier set is bounded by instructions in flight in one deadline
    /// window, which is the argument that state grows with activity and not
    /// with history. That argument needs an upper bound on the window and there
    /// was none: only "not expired" was checked, so an instruction dated a
    /// century out kept its nullifier for a century.
    pub max_horizon: u64,
}

impl Default for Bounds {
    fn default() -> Self {
        Bounds {
            amount_bits: 32,
            price_bits: 32,
            max_horizon: 86_400,
        }
    }
}

/// What the quorum issues. Nothing here reveals the trade.
#[derive(Clone)]
pub struct Instruction {
    pub amount_commitment: RistrettoPoint,
    pub price_commitment: RistrettoPoint,
    pub asset_commitment: RistrettoPoint,
    /// One proof per rail. Production issuance uses the threshold form; the
    /// legacy Bulletproof form remains decodable during migration.
    pub ranges: RangeEvidence,
    pub payer_handle: RistrettoPoint,
    pub payee_handle: RistrettoPoint,
    pub deadline: u64,
    pub nonce: [u8; 32],
    pub quote_binding: QuoteBinding,
    pub signature: frost::Signature,
    /// Present only in the explicit hybrid wire version. Production venues
    /// verify against an enrolled policy, never a policy sent with this value.
    pub pq_approval: Option<zkfmi_crypto::quorum::QuorumApproval>,
}

/// What the issuer keeps: the openings, which the counterparties need.
pub struct Openings {
    pub amount: Scalar,
    pub price: Scalar,
    pub asset: Scalar,
}

/// The domain a venue uses when it declares none. Naming it here rather than
/// leaving the field out is the point: a deployment that shares a quorum across
/// two rails has to choose two domains, and one that forgets gets this one for
/// both and can see that it did.
pub const DEFAULT_DOMAIN: &[u8] = b"qomm:default-venue";

/// Canonical field encoding of a DeFMI asset identifier.  Both issuance and
/// settlement use this function, so the hidden zkPI asset cannot be relabelled
/// as another security rail.
pub fn asset_scalar(asset_id: &[u8; 32]) -> Scalar {
    let wide: [u8; 64] = Sha512::new()
        .chain_update(b"QOMM:DEFMI:ASSET-SCALAR:v1")
        .chain_update(asset_id)
        .finalize()
        .into();
    Scalar::from_bytes_mod_order_wide(&wide)
}

impl Instruction {
    pub fn range_commitment_count(&self) -> usize {
        self.ranges.commitment_count()
    }

    pub fn range_proof_bytes_len(&self) -> usize {
        self.ranges.proof_bytes_len()
    }

    pub fn legacy_quote_key(&self) -> Option<u64> {
        match self.quote_binding {
            QuoteBinding::LegacyPackedKey(value) => Some(value),
            QuoteBinding::ProofDigest(_) => None,
        }
    }

    pub fn quote_proof_digest(&self) -> Option<[u8; 32]> {
        match self.quote_binding {
            QuoteBinding::LegacyPackedKey(_) => None,
            QuoteBinding::ProofDigest(value) => Some(value),
        }
    }

    /// Binds the signature to the instruction; a signature cannot be replayed
    /// onto a different one.
    /// The venue, chain, rail and protocol version an instruction is for.
    ///
    /// Without it a signed instruction is valid at every venue that shares the
    /// quorum, so a payment authorised for one rail settles on another. It is
    /// a field rather than a constant because the venue supplies it, and the
    /// digest covers it because that is what stops it being changed.
    pub fn digest(&self) -> [u8; 64] {
        self.digest_for(DEFAULT_DOMAIN)
    }

    pub fn digest_for(&self, domain: &[u8]) -> [u8; 64] {
        let mut hasher = Sha512::new();
        hasher.update(b"QOMM:ZKPI:v2");
        hasher.update((domain.len() as u64).to_be_bytes());
        hasher.update(domain);
        for point in [
            &self.amount_commitment,
            &self.price_commitment,
            &self.asset_commitment,
            &self.payer_handle,
            &self.payee_handle,
        ] {
            hasher.update(point.compress().as_bytes());
        }
        hasher.update(self.deadline.to_be_bytes());
        hasher.update(self.nonce);
        match self.quote_binding {
            QuoteBinding::LegacyPackedKey(value) => hasher.update(value.to_be_bytes()),
            QuoteBinding::ProofDigest(value) => {
                hasher.update(b"QOMM:QUOTE-PROOF-DIGEST:v1");
                hasher.update(value);
            }
        }
        if let RangeEvidence::PostQuantum {
            policy,
            amount_context,
            amount_commitment,
            price_context,
            price_commitment,
            ..
        } = &self.ranges
        {
            hasher.update(b"QOMM:ZKPI:PQC-COMMITMENTS:v1");
            if let Ok(encoded_policy) = policy.encode() {
                hasher.update((encoded_policy.len() as u64).to_be_bytes());
                hasher.update(&encoded_policy);
            }
            hasher.update(amount_context);
            hasher.update(amount_commitment);
            hasher.update(price_context);
            hasher.update(price_commitment);
        }
        hasher.finalize().into()
    }

    /// Spent once. Derived from the nonce and the handles, so it reveals
    /// neither.
    pub fn nullifier(&self) -> [u8; 32] {
        let mut hasher = Sha512::new();
        hasher.update(b"QOMM:ZKPI:NUL:v1");
        hasher.update(self.nonce);
        hasher.update(self.payer_handle.compress().as_bytes());
        hasher.update(self.payee_handle.compress().as_bytes());
        let full: [u8; 64] = hasher.finalize().into();
        let mut out = [0u8; 32];
        out.copy_from_slice(&full[..32]);
        out
    }
}

pub struct Issuer {
    pub key: Pedersen,
    pub bounds: Bounds,
    /// One context per field. A single aggregated proof covers both at one
    /// width, so declaring a 24-bit amount beside a 64-bit price proved the
    /// amount at 64 and the narrow declaration bought nothing. Two proofs cost
    /// more than one aggregated pair; buying the width back is what they buy.
    pub amount_ranges: RangeCtx,
    pub price_ranges: RangeCtx,
    /// The venue this issuer signs for. Must match the venue's own.
    pub domain: Vec<u8>,
}

impl Issuer {
    pub fn new(key: Pedersen, bounds: Bounds) -> Self {
        let bits = bounds.amount_bits.max(bounds.price_bits);
        let _ = bits;
        Issuer {
            domain: DEFAULT_DOMAIN.to_vec(),
            key,
            amount_ranges: RangeCtx::new(bounds.amount_bits, 1),
            price_ranges: RangeCtx::new(bounds.price_bits, 1),
            bounds,
        }
    }

    /// Everything except the signature, which the quorum adds.
    #[allow(clippy::too_many_arguments)]
    pub fn build<R: RngCore + CryptoRng>(
        &self,
        amount: u64,
        price: u64,
        asset: u32,
        payer_handle: RistrettoPoint,
        payee_handle: RistrettoPoint,
        deadline: u64,
        nonce: [u8; 32],
        quote_key: u64,
        rng: &mut R,
    ) -> Result<(Vec<u8>, Openings, PartialInstruction), &'static str> {
        self.build_with_asset_scalar(
            amount,
            price,
            Scalar::from(asset as u64),
            payer_handle,
            payee_handle,
            deadline,
            nonce,
            quote_key,
            rng,
        )
    }

    /// Product issuer for a DeFMI asset ID rather than a local numeric test
    /// code.  The asset remains hidden in the instruction; an asset-link proof
    /// later binds it to the selected security rail.
    #[allow(clippy::too_many_arguments)]
    pub fn build_for_asset_id<R: RngCore + CryptoRng>(
        &self,
        amount: u64,
        price: u64,
        asset_id: [u8; 32],
        payer_handle: RistrettoPoint,
        payee_handle: RistrettoPoint,
        deadline: u64,
        nonce: [u8; 32],
        quote_key: u64,
        rng: &mut R,
    ) -> Result<(Vec<u8>, Openings, PartialInstruction), &'static str> {
        self.build_with_asset_scalar(
            amount,
            price,
            asset_scalar(&asset_id),
            payer_handle,
            payee_handle,
            deadline,
            nonce,
            quote_key,
            rng,
        )
    }

    /// Build a reserve instruction around an amount commitment already
    /// signed by a Maker or Taker mandate. The caller supplies only the
    /// commitment openings it owns; no later party may substitute a fresh
    /// amount blinding and still satisfy the pre-trade authority.
    #[allow(clippy::too_many_arguments)]
    pub fn build_for_asset_id_with_openings<R: RngCore + CryptoRng>(
        &self,
        amount: u64,
        price: u64,
        asset_id: [u8; 32],
        payer_handle: RistrettoPoint,
        payee_handle: RistrettoPoint,
        deadline: u64,
        nonce: [u8; 32],
        quote_key: u64,
        openings: Openings,
        _rng: &mut R,
    ) -> Result<(Vec<u8>, Openings, PartialInstruction), &'static str> {
        self.build_with_asset_scalar_and_openings(
            amount,
            price,
            asset_scalar(&asset_id),
            payer_handle,
            payee_handle,
            deadline,
            nonce,
            quote_key,
            openings,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_with_asset_scalar<R: RngCore + CryptoRng>(
        &self,
        amount: u64,
        price: u64,
        asset_value: Scalar,
        payer_handle: RistrettoPoint,
        payee_handle: RistrettoPoint,
        deadline: u64,
        nonce: [u8; 32],
        quote_key: u64,
        rng: &mut R,
    ) -> Result<(Vec<u8>, Openings, PartialInstruction), &'static str> {
        let openings = Openings {
            amount: Scalar::random(rng),
            price: Scalar::random(rng),
            asset: Scalar::random(rng),
        };
        self.build_with_asset_scalar_and_openings(
            amount,
            price,
            asset_value,
            payer_handle,
            payee_handle,
            deadline,
            nonce,
            quote_key,
            openings,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_with_asset_scalar_and_openings(
        &self,
        amount: u64,
        price: u64,
        asset_value: Scalar,
        payer_handle: RistrettoPoint,
        payee_handle: RistrettoPoint,
        deadline: u64,
        nonce: [u8; 32],
        quote_key: u64,
        openings: Openings,
    ) -> Result<(Vec<u8>, Openings, PartialInstruction), &'static str> {
        let mut transcript = Transcript::new(AMOUNT_RANGE_CONTEXT);
        let (amount_range, amount_commitments) =
            self.amount_ranges
                .prove(&mut transcript, &[amount], &[openings.amount])?;
        let mut transcript = Transcript::new(PRICE_RANGE_CONTEXT);
        let (price_range, price_commitments) =
            self.price_ranges
                .prove(&mut transcript, &[price], &[openings.price])?;
        let range_commitments = [amount_commitments, price_commitments].concat();
        let partial = PartialInstruction {
            amount_commitment: self.key.commit_u64(amount, &openings.amount),
            price_commitment: self.key.commit_u64(price, &openings.price),
            asset_commitment: self.key.commit(&asset_value, &openings.asset),
            ranges: RangeEvidence::Bulletproof {
                amount: amount_range,
                price: price_range,
                commitments: range_commitments,
            },
            payer_handle,
            payee_handle,
            deadline,
            nonce,
            quote_binding: QuoteBinding::LegacyPackedKey(quote_key),
        };
        Ok((partial.digest_for(&self.domain).to_vec(), openings, partial))
    }
}

/// The instruction before the quorum has signed it.
pub struct PartialInstruction {
    pub amount_commitment: RistrettoPoint,
    pub price_commitment: RistrettoPoint,
    pub asset_commitment: RistrettoPoint,
    pub ranges: RangeEvidence,
    pub payer_handle: RistrettoPoint,
    pub payee_handle: RistrettoPoint,
    pub deadline: u64,
    pub nonce: [u8; 32],
    pub quote_binding: QuoteBinding,
}

impl PartialInstruction {
    /// Recompute the signed payment statement from public fields only.
    ///
    /// Range evidence is deliberately not part of the signature digest (a
    /// venue verifies it separately).  Durable threshold signers use this
    /// helper to check that the coordinator has not substituted any signed
    /// field without needing an instruction opening or a single-process
    /// issuer.
    #[allow(clippy::too_many_arguments)]
    pub fn digest_public_fields_for(
        domain: &[u8],
        amount_commitment: &RistrettoPoint,
        price_commitment: &RistrettoPoint,
        asset_commitment: &RistrettoPoint,
        payer_handle: &RistrettoPoint,
        payee_handle: &RistrettoPoint,
        deadline: u64,
        nonce: [u8; 32],
        quote_binding: QuoteBinding,
    ) -> [u8; 64] {
        let mut hasher = Sha512::new();
        hasher.update(b"QOMM:ZKPI:v2");
        hasher.update((domain.len() as u64).to_be_bytes());
        hasher.update(domain);
        for point in [
            amount_commitment,
            price_commitment,
            asset_commitment,
            payer_handle,
            payee_handle,
        ] {
            hasher.update(point.compress().as_bytes());
        }
        hasher.update(deadline.to_be_bytes());
        hasher.update(nonce);
        match quote_binding {
            QuoteBinding::LegacyPackedKey(value) => hasher.update(value.to_be_bytes()),
            QuoteBinding::ProofDigest(value) => {
                hasher.update(b"QOMM:QUOTE-PROOF-DIGEST:v1");
                hasher.update(value);
            }
        }
        hasher.finalize().into()
    }

    /// Construct the production form from public commitments and threshold
    /// range proofs emitted by the MPC proof protocol. No opening is accepted
    /// by this API, which prevents an issuer process from becoming a hidden
    /// cleartext reconstruction point.
    #[allow(clippy::too_many_arguments)]
    pub fn from_threshold_ranges(
        key: &Pedersen,
        bounds: &Bounds,
        amount_commitment: RistrettoPoint,
        price_commitment: RistrettoPoint,
        asset_commitment: RistrettoPoint,
        amount_range: ThresholdRangeProof,
        price_range: ThresholdRangeProof,
        payer_handle: RistrettoPoint,
        payee_handle: RistrettoPoint,
        deadline: u64,
        nonce: [u8; 32],
        quote_proof_digest: [u8; 32],
    ) -> Result<Self, &'static str> {
        if amount_range.bits != bounds.amount_bits
            || !verify_threshold_range(key, &amount_commitment, &amount_range, AMOUNT_RANGE_CONTEXT)
        {
            return Err("the threshold amount proof is outside the published bounds");
        }
        if price_range.bits != bounds.price_bits
            || !verify_threshold_range(key, &price_commitment, &price_range, PRICE_RANGE_CONTEXT)
        {
            return Err("the threshold price proof is outside the published bounds");
        }
        if payer_handle.compress() == payee_handle.compress() {
            return Err("the payer and the payee are the same handle");
        }
        Ok(Self {
            amount_commitment,
            price_commitment,
            asset_commitment,
            ranges: RangeEvidence::Threshold {
                amount: amount_range,
                price: price_range,
            },
            payer_handle,
            payee_handle,
            deadline,
            nonce,
            quote_binding: QuoteBinding::ProofDigest(quote_proof_digest),
        })
    }

    /// The venue, chain, rail and protocol version an instruction is for.
    ///
    /// Without it a signed instruction is valid at every venue that shares the
    /// quorum, so a payment authorised for one rail settles on another. It is
    /// a field rather than a constant because the venue supplies it, and the
    /// digest covers it because that is what stops it being changed.
    pub fn digest(&self) -> [u8; 64] {
        self.digest_for(DEFAULT_DOMAIN)
    }

    /// Deterministically bind a 64-byte PQC SHA-512 commitment into the 32-byte
    /// instruction commitment slot via Ristretto255 hash-to-group, eliminating any
    /// split-brain between the proved PQC commitment and the instruction commitment field.
    pub fn pqc_commitment_point(
        label: &[u8],
        policy: &DeploymentCryptoPolicy,
        context: &[u8; 32],
        commitment: &[u8; 64],
    ) -> Result<RistrettoPoint, &'static str> {
        let policy_bytes = policy.encode().map_err(|_| "invalid PQC policy")?;
        let mut hasher = Sha512::new();
        hasher.update(b"QOMM:ZKPI:PQC-COMMITMENT-POINT:v1");
        hasher.update((label.len() as u64).to_be_bytes());
        hasher.update(label);
        hasher.update((policy_bytes.len() as u64).to_be_bytes());
        hasher.update(&policy_bytes);
        hasher.update(context);
        hasher.update(commitment);
        let uniform: [u8; 64] = hasher.finalize().into();
        Ok(RistrettoPoint::from_uniform_bytes(&uniform))
    }

    /// Construct a post-quantum payment instruction draft backed by SHAKE256
    /// VOLE-in-the-head range proofs over salted SHA-512 commitments.
    ///
    /// The instruction's `amount_commitment` and `price_commitment` fields are
    /// derived deterministically from the proved PQC commitments so no unrelated
    /// classical Ristretto commitment can be substituted.
    #[allow(clippy::too_many_arguments)]
    pub fn from_pqc_ranges(
        bounds: &Bounds,
        policy: DeploymentCryptoPolicy,
        amount_context: [u8; 32],
        amount_opening: &AmountOpening,
        price_context: [u8; 32],
        price_opening: &AmountOpening,
        asset_commitment: RistrettoPoint,
        payer_handle: RistrettoPoint,
        payee_handle: RistrettoPoint,
        deadline: u64,
        nonce: [u8; 32],
        quote_proof_digest: [u8; 32],
    ) -> Result<Self, &'static str> {
        policy
            .require_proof_security(ProofSecurity::PostQuantum)
            .map_err(|_| "PQC draft requires PqcMode::On")?;
        if payer_handle.compress() == payee_handle.compress() {
            return Err("the payer and the payee are the same handle");
        }
        let amount_bits =
            u8::try_from(bounds.amount_bits).map_err(|_| "invalid amount bit width")?;
        let price_bits = u8::try_from(bounds.price_bits).map_err(|_| "invalid price bit width")?;
        let amount_comm = amount_opening
            .commit(&policy, &amount_context)
            .map_err(|_| "invalid PQC amount commitment")?;
        let price_comm = price_opening
            .commit(&policy, &price_context)
            .map_err(|_| "invalid PQC price commitment")?;
        let amount_commitment =
            Self::pqc_commitment_point(b"amount", &policy, &amount_context, &amount_comm.0)?;
        let price_commitment =
            Self::pqc_commitment_point(b"price", &policy, &price_context, &price_comm.0)?;
        let amount_stmt = RangeStatement {
            policy: policy.clone(),
            target: CommittedValue::new(amount_context, amount_comm),
            bit_width: amount_bits,
        };
        let amount_proof = prove_pqc_range(DEFAULT_PQC_PROOF_LEVEL, &amount_stmt, amount_opening)
            .map_err(|_| "the PQC amount is outside the published bounds")?;
        let price_stmt = RangeStatement {
            policy: policy.clone(),
            target: CommittedValue::new(price_context, price_comm),
            bit_width: price_bits,
        };
        let price_proof = prove_pqc_range(DEFAULT_PQC_PROOF_LEVEL, &price_stmt, price_opening)
            .map_err(|_| "the PQC price is outside the published bounds")?;
        Ok(Self {
            amount_commitment,
            price_commitment,
            asset_commitment,
            ranges: RangeEvidence::PostQuantum {
                policy,
                amount_context,
                amount_commitment: amount_comm.0,
                amount_proof,
                price_context,
                price_commitment: price_comm.0,
                price_proof,
            },
            payer_handle,
            payee_handle,
            deadline,
            nonce,
            quote_binding: QuoteBinding::ProofDigest(quote_proof_digest),
        })
    }

    pub fn digest_for(&self, domain: &[u8]) -> [u8; 64] {
        let mut hasher = Sha512::new();
        hasher.update(b"QOMM:ZKPI:v2");
        hasher.update((domain.len() as u64).to_be_bytes());
        hasher.update(domain);
        for point in [
            &self.amount_commitment,
            &self.price_commitment,
            &self.asset_commitment,
            &self.payer_handle,
            &self.payee_handle,
        ] {
            hasher.update(point.compress().as_bytes());
        }
        hasher.update(self.deadline.to_be_bytes());
        hasher.update(self.nonce);
        match self.quote_binding {
            QuoteBinding::LegacyPackedKey(value) => hasher.update(value.to_be_bytes()),
            QuoteBinding::ProofDigest(value) => {
                hasher.update(b"QOMM:QUOTE-PROOF-DIGEST:v1");
                hasher.update(value);
            }
        }
        if let RangeEvidence::PostQuantum {
            policy,
            amount_context,
            amount_commitment,
            price_context,
            price_commitment,
            ..
        } = &self.ranges
        {
            hasher.update(b"QOMM:ZKPI:PQC-COMMITMENTS:v1");
            if let Ok(encoded_policy) = policy.encode() {
                hasher.update((encoded_policy.len() as u64).to_be_bytes());
                hasher.update(&encoded_policy);
            }
            hasher.update(amount_context);
            hasher.update(amount_commitment);
            hasher.update(price_context);
            hasher.update(price_commitment);
        }
        hasher.finalize().into()
    }

    pub fn sealed(self, signature: frost::Signature) -> Instruction {
        Instruction {
            amount_commitment: self.amount_commitment,
            price_commitment: self.price_commitment,
            asset_commitment: self.asset_commitment,
            ranges: self.ranges,
            payer_handle: self.payer_handle,
            payee_handle: self.payee_handle,
            deadline: self.deadline,
            nonce: self.nonce,
            quote_binding: self.quote_binding,
            signature,
            pq_approval: None,
        }
    }

    pub fn sealed_hybrid(
        self,
        signature: frost::Signature,
        pq_approval: zkfmi_crypto::quorum::QuorumApproval,
    ) -> Instruction {
        let mut instruction = self.sealed(signature);
        instruction.pq_approval = Some(pq_approval);
        instruction
    }
}

/// The settlement side: verify, then spend once.
#[derive(Clone)]
pub struct Venue {
    pub key: Pedersen,
    /// Which venue, chain, rail and protocol version this is. See `digest_for`.
    pub domain: Vec<u8>,
    pub amount_ranges: RangeCtx,
    pub price_ranges: RangeCtx,
    pub group_public: frost::keys::PublicKeyPackage,
    spent: HashSet<[u8; 32]>,
    max_horizon: u64,
    require_threshold_ranges: bool,
    pq_policy: Option<zkfmi_crypto::quorum::QuorumPolicy>,
    deployment_crypto_policy: Option<DeploymentCryptoPolicy>,
}

impl Venue {
    pub fn new(
        key: Pedersen,
        bounds: &Bounds,
        group_public: frost::keys::PublicKeyPackage,
    ) -> Self {
        let bits = bounds.amount_bits.max(bounds.price_bits);
        let _ = bits;
        Venue {
            key,
            domain: DEFAULT_DOMAIN.to_vec(),
            amount_ranges: RangeCtx::new(bounds.amount_bits, 1),
            price_ranges: RangeCtx::new(bounds.price_bits, 1),
            group_public,
            spent: HashSet::new(),
            max_horizon: bounds.max_horizon,
            require_threshold_ranges: false,
            pq_policy: None,
            deployment_crypto_policy: None,
        }
    }

    /// Production venues can reject legacy single-prover range evidence even
    /// when it is mathematically valid. This is a provenance policy: the MPC
    /// quorum, not a later cleartext issuer, must have produced the zkPI.
    pub fn require_threshold_ranges(mut self) -> Self {
        self.require_threshold_ranges = true;
        self
    }

    /// The caller authenticates enrollment. Every member must belong to the
    /// same canonical FROST committee; both signature components are required.
    pub fn require_pq_committee(
        mut self,
        policy: zkfmi_crypto::quorum::QuorumPolicy,
    ) -> Result<Self, &'static str> {
        validate_settlement_committee(&policy, &self.group_public)?;
        self.pq_policy = Some(policy);
        Ok(self)
    }

    /// Bind this venue to a deployment-wide cryptographic policy.
    /// Under `PqcMode::On`, an enrolled PQ committee is mandatory and classical
    /// range proofs / classical-only approvals are rejected fail-closed.
    pub fn require_deployment_policy(
        mut self,
        policy: DeploymentCryptoPolicy,
    ) -> Result<Self, &'static str> {
        policy
            .validate()
            .map_err(|_| "deployment crypto policy is invalid")?;
        if policy.mode == PqcMode::On && self.pq_policy.is_none() {
            return Err("PQC-on venue requires an enrolled PQ committee");
        }
        self.deployment_crypto_policy = Some(policy);
        Ok(self)
    }

    pub fn deployment_crypto_policy(&self) -> Option<&DeploymentCryptoPolicy> {
        self.deployment_crypto_policy.as_ref()
    }

    /// Verify an application-owned canonical context with this venue's
    /// enrolled committee. The base payment is verified separately.
    pub fn verify_authorization(
        &self,
        message: &[u8],
        classical: &frost::Signature,
        pq: &Option<QuorumApproval>,
        now: u64,
    ) -> Result<(), &'static str> {
        self.group_public
            .verifying_key()
            .verify(message, classical)
            .map_err(|_| "application classical authorization does not verify")?;
        self.verify_pq_approval(pq, message, now)
    }

    fn verify_pq_approval(
        &self,
        approval: &Option<zkfmi_crypto::quorum::QuorumApproval>,
        message: &[u8],
        now: u64,
    ) -> Result<(), &'static str> {
        self.verify_pq_approval_at(approval, message, Some(now))
    }

    fn verify_pq_approval_at(
        &self,
        approval: &Option<QuorumApproval>,
        message: &[u8],
        now: Option<u64>,
    ) -> Result<(), &'static str> {
        match (&self.pq_policy, approval) {
            (Some(policy), Some(value)) => match now {
                Some(now) => policy.verify(value, message, now),
                None => policy.verify_archived_signatures(value, message),
            }
            .map_err(|_| "PQ quorum approval does not verify"),
            (Some(_), None) => Err("this venue requires the PQ quorum approval"),
            (None, Some(_)) => Err("a hybrid instruction requires an enrolled PQ committee"),
            (None, None) => {
                if self
                    .deployment_crypto_policy
                    .as_ref()
                    .is_some_and(|p| p.mode == PqcMode::On)
                {
                    Err("PQC-on deployment requires an enrolled PQ committee and approval")
                } else {
                    Ok(()) // Explicit classical compatibility format under PqcMode::Off.
                }
            }
        }
    }

    pub fn verify(&self, instruction: &Instruction, now: u64) -> Result<(), &'static str> {
        self.verify_at(instruction, now, false)
    }

    /// Verify cryptographic integrity of a previously accepted record.
    /// This does not authorize a new settlement or establish its execution time.
    pub fn verify_archived(&self, instruction: &Instruction) -> Result<(), &'static str> {
        self.verify_at(instruction, instruction.deadline, true)
    }

    fn verify_at(
        &self,
        instruction: &Instruction,
        now: u64,
        archived: bool,
    ) -> Result<(), &'static str> {
        if instruction.deadline > now.saturating_add(self.max_horizon) {
            return Err("the deadline is further out than this venue will hold a \
nullifier for");
        }
        if now > instruction.deadline {
            return Err("past the deadline");
        }
        // A payment from a handle to itself moves nothing and burns a
        // nullifier, and both rails would net to zero while the settlement
        // still counted as one. Nothing downstream refused it.
        if instruction.payer_handle.compress() == instruction.payee_handle.compress() {
            return Err("the payer and the payee are the same handle");
        }
        if self.spent.contains(&instruction.nullifier()) {
            return Err("already settled");
        }
        let proof_security = match &instruction.ranges {
            RangeEvidence::PostQuantum { .. } => ProofSecurity::PostQuantum,
            RangeEvidence::Bulletproof { .. } | RangeEvidence::Threshold { .. } => {
                ProofSecurity::Classical
            }
        };
        if let Some(policy) = &self.deployment_crypto_policy {
            policy
                .require_proof_security(proof_security)
                .map_err(|_| "instruction range proof does not satisfy deployment PQC policy")?;
        }
        match &instruction.ranges {
            RangeEvidence::Bulletproof {
                amount,
                price,
                commitments,
            } => {
                if self.require_threshold_ranges {
                    return Err("this venue requires range proofs produced by the MPC quorum");
                }
                if commitments.len() != 2 {
                    return Err("the range proof has the wrong number of commitments");
                }
                let mut transcript = Transcript::new(AMOUNT_RANGE_CONTEXT);
                if !self
                    .amount_ranges
                    .verify(&mut transcript, amount, &commitments[..1])
                {
                    return Err("the amount is outside the published bounds");
                }
                let mut transcript = Transcript::new(PRICE_RANGE_CONTEXT);
                if !self
                    .price_ranges
                    .verify(&mut transcript, price, &commitments[1..2])
                {
                    return Err("the price is outside the published bounds");
                }
                if commitments.first() != Some(&instruction.amount_commitment.compress())
                    || commitments.get(1) != Some(&instruction.price_commitment.compress())
                {
                    return Err("the range proof does not cover this instruction");
                }
            }
            RangeEvidence::Threshold { amount, price } => {
                if amount.bits != self.amount_ranges.bits
                    || !verify_threshold_range(
                        &self.key,
                        &instruction.amount_commitment,
                        amount,
                        AMOUNT_RANGE_CONTEXT,
                    )
                {
                    return Err("the amount is outside the published bounds");
                }
                if price.bits != self.price_ranges.bits
                    || !verify_threshold_range(
                        &self.key,
                        &instruction.price_commitment,
                        price,
                        PRICE_RANGE_CONTEXT,
                    )
                {
                    return Err("the price is outside the published bounds");
                }
            }
            RangeEvidence::PostQuantum {
                policy,
                amount_context,
                amount_commitment,
                amount_proof,
                price_context,
                price_commitment,
                price_proof,
            } => {
                policy
                    .require_proof_security(ProofSecurity::PostQuantum)
                    .map_err(|_| "PQC range evidence requires PqcMode::On")?;
                if let Some(expected) = &self.deployment_crypto_policy {
                    expected
                        .require_same(policy)
                        .map_err(|_| "instruction PQC policy differs from venue policy")?;
                }
                let expected_amount_pt = PartialInstruction::pqc_commitment_point(
                    b"amount",
                    policy,
                    amount_context,
                    amount_commitment,
                )?;
                let expected_price_pt = PartialInstruction::pqc_commitment_point(
                    b"price",
                    policy,
                    price_context,
                    price_commitment,
                )?;
                if instruction.amount_commitment.compress() != expected_amount_pt.compress()
                    || instruction.price_commitment.compress() != expected_price_pt.compress()
                {
                    return Err("instruction commitment differs from proved PQC commitment");
                }
                let amount_bits = u8::try_from(self.amount_ranges.bits)
                    .map_err(|_| "invalid venue amount bit width")?;
                let price_bits = u8::try_from(self.price_ranges.bits)
                    .map_err(|_| "invalid venue price bit width")?;
                let amount_stmt = RangeStatement {
                    policy: policy.clone(),
                    target: CommittedValue::new(
                        *amount_context,
                        HashCommitment(*amount_commitment),
                    ),
                    bit_width: amount_bits,
                };
                verify_pqc_range(DEFAULT_PQC_PROOF_LEVEL, &amount_stmt, amount_proof)
                    .map_err(|_| "the PQC amount range proof does not verify")?;
                let price_stmt = RangeStatement {
                    policy: policy.clone(),
                    target: CommittedValue::new(*price_context, HashCommitment(*price_commitment)),
                    bit_width: price_bits,
                };
                verify_pqc_range(DEFAULT_PQC_PROOF_LEVEL, &price_stmt, price_proof)
                    .map_err(|_| "the PQC price range proof does not verify")?;
            }
        }
        self.group_public
            .verifying_key()
            .verify(
                &instruction.digest_for(&self.domain),
                &instruction.signature,
            )
            .map_err(|_| "the quorum signature does not verify")?;
        self.verify_pq_approval_at(
            &instruction.pq_approval,
            &instruction.digest_for(&self.domain),
            (!archived).then_some(now),
        )?;
        Ok(())
    }

    pub fn settle(&mut self, instruction: &Instruction, now: u64) -> Result<(), &'static str> {
        self.verify(instruction, now)?;
        self.spent.insert(instruction.nullifier());
        Ok(())
    }

    /// Atomically verify, invoke a caller-supplied durable nullifier persister,
    /// and record the nullifier in memory so restarts cannot replay settled instructions.
    pub fn settle_with_persist<E>(
        &mut self,
        instruction: &Instruction,
        now: u64,
        persist: impl FnOnce([u8; 32]) -> Result<(), E>,
    ) -> Result<(), String>
    where
        E: std::fmt::Display,
    {
        self.verify(instruction, now).map_err(str::to_owned)?;
        let nullifier = instruction.nullifier();
        persist(nullifier).map_err(|e| format!("failed to persist nullifier: {e}"))?;
        self.spent.insert(nullifier);
        Ok(())
    }

    /// Export all consumed nullifiers for durable snapshotting.
    pub fn export_spent_nullifiers(&self) -> Vec<[u8; 32]> {
        self.spent.iter().copied().collect()
    }

    /// Restore previously persisted nullifiers after a venue restart.
    pub fn restore_spent_nullifiers(&mut self, spent: impl IntoIterator<Item = [u8; 32]>) {
        self.spent.extend(spent);
    }

    pub fn spent(&self) -> usize {
        self.spent.len()
    }
}

#[derive(Default)]
struct NullifierJournalIndex {
    #[cfg(unix)]
    file_id: Option<(u64, u64)>,
    synced_offset: u64,
    seen: std::collections::HashSet<[u8; 32]>,
}

/// Durable append-only binary nullifier journal (`32 bytes` per spent nullifier,
/// flushed with `sync_data`) guarded by an exclusive cross-process lockfile so
/// concurrent settlements cannot double-spend the same nullifier.
///
/// Maintains an in-process `(dev, ino, synced_offset, HashSet)` index synced
/// incrementally under `LOCK_EX`, avoiding `O(N)` full-journal re-reads on
/// every append while remaining safe across concurrent processes and file swaps.
pub struct FileNullifierStore {
    path: std::path::PathBuf,
    index: std::sync::Mutex<NullifierJournalIndex>,
}

#[cfg(unix)]
fn open_locked_nullifier_file(path: &std::path::Path) -> Result<std::fs::File, String> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    use std::os::unix::io::AsRawFd as _;

    const MAX_LOCK_RETRIES: usize = 8;
    for _ in 0..MAX_LOCK_RETRIES {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| format!("failed to open nullifier journal safely: {e}"))?;
        let fd_meta = file
            .metadata()
            .map_err(|e| format!("failed to stat nullifier journal fd: {e}"))?;
        if !fd_meta.is_file() {
            return Err("nullifier journal path is not a regular file".into());
        }
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(format!(
                "failed to acquire OS exclusive lock on nullifier journal: {}",
                std::io::Error::last_os_error()
            ));
        }
        // Re-verify canonical path -> (dev, ino) AFTER acquiring LOCK_EX to eliminate
        // TOCTOU swaps while waiting on the lock.
        let path_meta = std::fs::symlink_metadata(path)
            .map_err(|e| format!("failed to lstat nullifier journal path after lock: {e}"))?;
        if !path_meta.file_type().is_file() {
            return Err("nullifier journal path is not a regular file after lock".into());
        }
        if path_meta.dev() == fd_meta.dev() && path_meta.ino() == fd_meta.ino() {
            return Ok(file);
        }
        // Path was replaced while waiting for the lock; drop stale fd and retry.
    }
    Err("nullifier journal path changed repeatedly while acquiring exclusive lock".into())
}

#[cfg(not(unix))]
fn open_locked_nullifier_file(path: &std::path::Path) -> Result<std::fs::File, String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(path)
        .map_err(|e| format!("failed to open nullifier journal: {e}"))?;
    if !file
        .metadata()
        .map_err(|e| format!("failed to stat nullifier journal: {e}"))?
        .is_file()
    {
        return Err("nullifier journal path is not a regular file".into());
    }
    Ok(file)
}

fn read_nullifiers_from_offset(
    file: &mut std::fs::File,
    offset: u64,
) -> Result<(Vec<[u8; 32]>, u64), String> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("failed to seek nullifier journal: {e}"))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| format!("failed to read nullifier journal: {e}"))?;
    if !bytes.len().is_multiple_of(32) {
        return Err("corrupted nullifier journal: length not divisible by 32".into());
    }
    let records = bytes
        .chunks_exact(32)
        .map(|c| {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(c);
            arr
        })
        .collect();
    let new_offset = offset
        .checked_add(bytes.len() as u64)
        .ok_or_else(|| "nullifier journal offset overflow".to_string())?;
    Ok((records, new_offset))
}

fn read_nullifiers_from_locked_file(file: &mut std::fs::File) -> Result<Vec<[u8; 32]>, String> {
    let (records, _) = read_nullifiers_from_offset(file, 0)?;
    Ok(records)
}

impl FileNullifierStore {
    pub fn open(path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            path: path.into(),
            index: std::sync::Mutex::new(NullifierJournalIndex::default()),
        }
    }

    /// Load all previously persisted 32-byte nullifiers under an OS exclusive file lock.
    pub fn load(&self) -> Result<Vec<[u8; 32]>, String> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let mut file = open_locked_nullifier_file(&self.path)?;
        read_nullifiers_from_locked_file(&mut file)
    }

    /// Atomically verify `nullifier` is absent, append it, and `sync_data` under an OS
    /// exclusive file lock (`flock`) with `O_NOFOLLOW` and inode verification.
    pub fn check_and_append(&self, nullifier: [u8; 32]) -> Result<(), String> {
        use std::io::{Seek as _, SeekFrom, Write as _};
        let mut file = open_locked_nullifier_file(&self.path)?;
        let meta = file
            .metadata()
            .map_err(|e| format!("failed to stat locked nullifier journal: {e}"))?;
        let file_len = meta.len();
        if !file_len.is_multiple_of(32) {
            return Err("corrupted nullifier journal: length not divisible by 32".into());
        }
        #[cfg(unix)]
        let current_file_id = {
            use std::os::unix::fs::MetadataExt as _;
            Some((meta.dev(), meta.ino()))
        };

        let mut idx = self
            .index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let cache_valid = {
            #[cfg(unix)]
            {
                idx.file_id == current_file_id && file_len >= idx.synced_offset
            }
            #[cfg(not(unix))]
            {
                idx.synced_offset > 0 && file_len >= idx.synced_offset
            }
        };

        if cache_valid {
            if file_len > idx.synced_offset {
                let (delta, new_offset) =
                    read_nullifiers_from_offset(&mut file, idx.synced_offset)?;
                idx.seen.extend(delta);
                idx.synced_offset = new_offset;
            }
        } else {
            let (all, new_offset) = read_nullifiers_from_offset(&mut file, 0)?;
            idx.seen.clear();
            idx.seen.extend(all);
            idx.synced_offset = new_offset;
            #[cfg(unix)]
            {
                idx.file_id = current_file_id;
            }
        }

        if idx.seen.contains(&nullifier) {
            return Err("nullifier already spent in durable journal".into());
        }
        file.seek(SeekFrom::End(0))
            .and_then(|_| file.write_all(&nullifier))
            .and_then(|()| file.sync_data())
            .map_err(|e| format!("failed to sync nullifier journal: {e}"))?;
        idx.seen.insert(nullifier);
        idx.synced_offset = idx
            .synced_offset
            .checked_add(32)
            .ok_or_else(|| "nullifier journal offset overflow".to_string())?;
        Ok(())
    }
}

/// A trusted-dealer quorum, which is what a computing node set is.
/// A quorum from a trusted dealer. **A fixture, not a deployment.**
///
/// One call makes every secret share and hands them all back to the caller, so
/// whoever runs it can sign alone --- which is the property the quorum exists
/// to remove. It is here because every test and every measurement needs a
/// quorum and none of them is testing the setup.
///
/// A deployment runs `distributed_key_generation` below instead: each node
/// draws its own polynomial, and no party ever holds the group secret. The
/// difference is the whole trust model, so the name says which this is.
pub fn deal_quorum<R: RngCore + CryptoRng>(
    nodes: u16,
    threshold: u16,
    rng: &mut R,
) -> Result<
    (
        BTreeMap<frost::Identifier, frost::keys::SecretShare>,
        frost::keys::PublicKeyPackage,
    ),
    &'static str,
> {
    frost::keys::generate_with_dealer(nodes, threshold, frost::keys::IdentifierList::Default, rng)
        .map_err(|_| "dealing failed")
}

/// A quorum nobody dealt: two rounds of FROST DKG, run to completion.
///
/// Each node commits to its own polynomial in round one, exchanges shares in
/// round two, and derives the group public key from what it received. No party
/// holds the group secret at any point, which is what `deal_quorum` gives away.
pub fn distributed_key_generation<R: RngCore + CryptoRng>(
    nodes: u16,
    threshold: u16,
    rng: &mut R,
) -> Result<
    (
        BTreeMap<frost::Identifier, frost::keys::KeyPackage>,
        frost::keys::PublicKeyPackage,
    ),
    &'static str,
> {
    use frost::keys::dkg;
    let ids: Vec<frost::Identifier> = (1..=nodes)
        .map(|i| frost::Identifier::try_from(i).expect("identifier"))
        .collect();

    let mut secrets_one = BTreeMap::new();
    let mut broadcast = BTreeMap::new();
    for id in &ids {
        let (secret, package) =
            dkg::part1(*id, nodes, threshold, &mut *rng).map_err(|_| "dkg round one failed")?;
        secrets_one.insert(*id, secret);
        broadcast.insert(*id, package);
    }

    let mut secrets_two = BTreeMap::new();
    let mut directed: BTreeMap<frost::Identifier, BTreeMap<frost::Identifier, _>> =
        ids.iter().map(|id| (*id, BTreeMap::new())).collect();
    for id in &ids {
        let others: BTreeMap<_, _> = broadcast
            .iter()
            .filter(|(other, _)| *other != id)
            .map(|(other, package)| (*other, package.clone()))
            .collect();
        let (secret, to_send) =
            dkg::part2(secrets_one[id].clone(), &others).map_err(|_| "dkg round two failed")?;
        secrets_two.insert(*id, secret);
        for (receiver, package) in to_send {
            directed
                .get_mut(&receiver)
                .ok_or("dkg addressed an absent node")?
                .insert(*id, package);
        }
    }

    let mut packages = BTreeMap::new();
    let mut group = None;
    for id in &ids {
        let others: BTreeMap<_, _> = broadcast
            .iter()
            .filter(|(other, _)| *other != id)
            .map(|(other, package)| (*other, package.clone()))
            .collect();
        let (key_package, public) = dkg::part3(&secrets_two[id], &others, &directed[id])
            .map_err(|_| "dkg round three failed")?;
        packages.insert(*id, key_package);
        group = Some(public);
    }
    Ok((packages, group.ok_or("no nodes")?))
}

#[cfg(test)]
mod nullifier_store_tests {
    use super::FileNullifierStore;

    #[test]
    fn incremental_index_detects_local_and_cross_handle_duplicates_and_file_replacement() {
        let dir = std::env::temp_dir().join(format!(
            "zkpi-nullifier-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nullifiers.bin");

        let store_a = FileNullifierStore::open(&path);
        let store_b = FileNullifierStore::open(&path);

        let n1 = [1u8; 32];
        let n2 = [2u8; 32];
        let n3 = [3u8; 32];

        store_a.check_and_append(n1).unwrap();
        // Local duplicate caught via in-memory index
        assert!(store_a.check_and_append(n1).is_err());
        // Separate handle appends n2 -> store_a catches n2 via incremental delta read
        store_b.check_and_append(n2).unwrap();
        assert!(store_a.check_and_append(n2).is_err());
        store_a.check_and_append(n3).unwrap();
        assert_eq!(store_b.load().unwrap(), vec![n1, n2, n3]);

        // Replacing the file on disk invalidates the inode cache and reloads cleanly
        std::fs::remove_file(&path).unwrap();
        store_a.check_and_append(n1).unwrap();
        assert_eq!(store_a.load().unwrap(), vec![n1]);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
