//! Private pre-trade authority exchange between asset owners, DeFMI, and the
//! QOMM proof committee.
//!
//! The authority bundle is created before an RFQ is evaluated. It carries the
//! already-signed Maker policy mandates and Taker execution mandates together
//! with their anonymous legal-entity proofs. The optional openings exist only
//! for the executable acceptance fixture, where this file stands in for owner
//! wallets; production owners submit reserve proofs directly to DeFMI.
//!
//! DeFMI answers with a signed acknowledgement containing only commitments,
//! reservation identifiers, and reservation receipt digests. Proof nodes pin
//! the DeFMI receipt public key and must verify this acknowledgement before
//! authorising the final typed zkPI. Neither file contains a quote or an MPC
//! policy/inventory share.

use crate::application_crypto::{Signature, SigningKey, VerifyingKey, SIGNATURE_BYTES};
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zkfmi_zk::or_dleq::Proof as MembershipProof;
use zkpi::frost;
use zkpi_proofs::kyb::{KybPresentation, SignedCohortRegistry};

use crate::mandate::{Direction, MakerPolicyMandate, TakerExecutionMandate, ZERO};
use crate::order::{verify_admission_lane, NodeAdmissionAttestation, COMMITTEE_NODES};

const AUTHORITY_VERSION: u8 = 6;
const ACK_VERSION: u8 = 2;
const ACK_DOMAIN: &[u8] = b"QOMM:DEFMI:PRETRADE-ACK:v2";
const MAX_AUTHORITIES: usize = 4096;
const MAX_FILE: u64 = 32 << 20;

#[derive(Clone, Debug)]
pub struct AcceptanceOpening {
    pub amount: u64,
    pub blinding: Scalar,
}

#[derive(Clone, Debug)]
pub struct MakerPretradeAuthority {
    pub maker_index: u16,
    pub mandate: MakerPolicyMandate,
    pub identity_context: Vec<u8>,
    pub presentation: KybPresentation,
    pub acceptance_opening: AcceptanceOpening,
}

#[derive(Clone, Debug)]
pub struct TakerPretradeAuthority {
    pub client_index: u16,
    pub mandate: TakerExecutionMandate,
    pub identity_context: Vec<u8>,
    pub presentation: KybPresentation,
    pub acceptance_opening: AcceptanceOpening,
}

#[derive(Clone, Debug)]
pub struct PretradeAuthorityBundle {
    pub created_at: u64,
    pub venue_id: [u8; 32],
    pub defmi_id: [u8; 32],
    pub traded_asset_id: [u8; 32],
    pub cash_asset_id: [u8; 32],
    pub identity_scope: Vec<u8>,
    pub required_cohort: String,
    /// Public audit metadata for the external identity verification boundary.
    /// The digest commits to provider-signed assertions; neither raw provider
    /// subjects nor legal-entity names enter this bundle.
    pub identity_provider: String,
    pub identity_evidence_digest: [u8; 32],
    pub registry: SignedCohortRegistry,
    /// Present once the fixed-population slot is closed and before any MPC
    /// lane is evaluated. DeFMI consumes these lanes in their certified order.
    pub admission: Option<PretradeAdmission>,
    /// Verifier trust anchor fixed before quote evaluation. DeFMI registers
    /// this package and eligible-Maker registry on Avalanche under governance
    /// quorum, so a settlement cannot bring its own FROST key or omit Makers.
    pub settlement_verifier: PretradeSettlementVerifier,
    pub makers: Vec<MakerPretradeAuthority>,
    pub takers: Vec<TakerPretradeAuthority>,
}

#[derive(Clone, Debug)]
pub struct PretradeSettlementVerifier {
    pub epoch: u64,
    pub quote_registry_digest: [u8; 32],
    pub quote_eligibility_bits: u16,
    pub quote_span_bits: u16,
    pub amount_bits: u16,
    pub price_bits: u16,
    pub max_horizon: u64,
    pub frost_public: frost::keys::PublicKeyPackage,
    pub pq_committee: zkpi::QuorumPolicy,
    pub valid_from: u64,
    pub valid_until: u64,
}

#[derive(Clone, Debug)]
pub struct PretradeAdmission {
    pub epoch: u64,
    pub node_keys: Vec<[u8; 32]>,
    pub lanes: Vec<Vec<NodeAdmissionAttestation>>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum ReservationParty {
    Maker = 1,
    Taker = 2,
}

impl TryFrom<u8> for ReservationParty {
    type Error = String;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Maker),
            2 => Ok(Self::Taker),
            _ => Err("pre-trade reservation party is invalid".into()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PretradeReservationBinding {
    pub party: ReservationParty,
    pub owner_index: u16,
    pub direction: Direction,
    pub owner_handle: [u8; 32],
    /// Authoritative confidential-cap line consumed by this reservation.
    pub facility_id: [u8; 32],
    pub reserve_id: [u8; 32],
    pub mandate_digest: [u8; 32],
    /// Zero for a Taker; a Maker must name the registered policy digest.
    pub policy_digest: [u8; 32],
    pub amount_commitment: [u8; 32],
    pub reserve_receipt_digest: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct PretradeAcknowledgement {
    pub authority_digest: [u8; 32],
    pub defmi_id: [u8; 32],
    pub after_state_root: [u8; 32],
    pub bindings: Vec<PretradeReservationBinding>,
    pub signer_public: [u8; 32],
    pub signature: Signature,
}

fn nonzero(value: &[u8; 32], name: &str) -> Result<(), String> {
    if *value == ZERO {
        Err(format!("{name} cannot be zero"))
    } else {
        Ok(())
    }
}

fn parse32(value: &str, name: &str) -> Result<[u8; 32], String> {
    hex::decode(value)
        .map_err(|_| format!("{name} is not hexadecimal"))?
        .try_into()
        .map_err(|_| format!("{name} is not 32 bytes"))
}

fn parse_signature(value: &str, name: &str) -> Result<Vec<u8>, String> {
    if value.len() != SIGNATURE_BYTES * 2 {
        return Err(format!("{name} requires a v2 hybrid envelope"));
    }
    let bytes = hex::decode(value).map_err(|_| format!("{name} is not hexadecimal"))?;
    Signature::try_from(bytes.as_slice()).map_err(|error| format!("{name}: {error}"))?;
    Ok(bytes)
}

fn point(value: &str, name: &str) -> Result<RistrettoPoint, String> {
    CompressedRistretto(parse32(value, name)?)
        .decompress()
        .ok_or_else(|| format!("{name} is not a canonical Ristretto point"))
}

fn scalar(value: &str, name: &str) -> Result<Scalar, String> {
    Option::<Scalar>::from(Scalar::from_canonical_bytes(parse32(value, name)?))
        .ok_or_else(|| format!("{name} is not a canonical scalar"))
}

fn direction(value: u8) -> Result<Direction, String> {
    match value {
        1 => Ok(Direction::TakerBuys),
        2 => Ok(Direction::TakerSells),
        _ => Err("pre-trade direction is invalid".into()),
    }
}

impl PretradeAuthorityBundle {
    pub fn digest(&self) -> Result<[u8; 32], String> {
        Ok(Sha256::digest(
            serde_json::to_vec(&authority_wire(self)?).map_err(|error| error.to_string())?,
        )
        .into())
    }
}

mod ack;
mod wire;

pub use ack::{
    decode_ack, encode_ack, read_ack_private, read_authority_private, write_ack_private,
    write_authority_private,
};
use wire::{authority_from_wire, authority_wire, WireAuthorityBundle};
