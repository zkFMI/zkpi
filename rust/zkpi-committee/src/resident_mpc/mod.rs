//! Node-local handoff from a sealed fixed-population slot to stock MP-SPDZ.
//!
//! The node sees only its additive input shares.  Maker-policy and reservation
//! shares live in an authenticated encrypted store; Taker shares arrive in the
//! fixed-size frames already authenticated by `node_service`.  One runner
//! process writes exactly one party input, starts exactly one stock MP-SPDZ
//! party, and retains only that party's Persistence output.

use crate::key_management::{
    decrypt_authenticated, derive_secret_key, encrypt_authenticated, FileLock,
};
use crate::wire::{FieldElement, Frame, FRAME_BYTES};
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use qomm_mpc::inputs::DvpInputs;
use qomm_mpc::persistence::{
    read_local_dvp_handoff_from_quote, FieldElement as DecimalFieldElement,
};
use qomm_mpc::program::ed25519_lagrange_at_zero;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use zkfmi_zk::pedersen::Pedersen;

mod hex32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let value = String::deserialize(deserializer)?;
        hex::decode(&value)
            .map_err(serde::de::Error::custom)?
            .try_into()
            .map_err(|_| serde::de::Error::custom("digest must contain exactly 32 bytes"))
    }
}

const SEALED_MAGIC: &[u8] = b"QOMM:SEALED:BATCH:v1";
const EXECUTION_RECEIPT_DOMAIN: &[u8] = b"QOMM:MPC:EXECUTION-RECEIPT:v1";
const STATE_MAGIC: &[u8; 8] = b"QOMMMPC1";
const STATE_AAD: &[u8] = b"QOMM:MPC-SECRET-STATE:v1";
const SALT_BYTES: usize = 16;
const NONCE_BYTES: usize = 12;
const MAX_FRAMES: usize = 4096;
// asset, quantity, direction, entity, real/cover flag, response mask,
// committed limit, secret limit blinding, fill mask, quantity commitment
// blinding, then the Taker's securities reserve, its blinding, cash reserve,
// and its blinding. The latter four are per-RFQ values bound to the signed
// pre-trade acknowledgement; they must not live in standing Maker state.
const REQUEST_VALUES: usize = 14;
const REQUEST_PUBLIC_AND_ADMISSION_VALUES: usize = 6;
const REQUEST_LIMIT_VALUES_START: usize = 6;
const REQUEST_LIMIT_VALUES_END: usize = 10;
const REQUEST_TAKER_DVP_START: usize = 10;
const POLICY_FIELDS: usize = 10;
const QUOTE_POLICY_BLINDING_FIELDS: usize = 9;
const ED25519_ORDER: &str =
    "7237005577332262213973186563042994240857116359379907606001950938285454250989";

mod execute;
mod state;
mod store;
#[cfg(test)]
mod tests;

pub(crate) use execute::read_bounded;
pub use execute::{
    aggregate_request_shares, assemble_party_input, decode_sealed_batch, execute_resident_party,
    request_shares_for_lane, ResidentExecutionReceipt, ResidentMpcConfig,
};
use execute::{atomic_private_write, protected_persistence, read_private_secret};
pub use state::{
    combine_partial_commitments, decimal_to_scalar, node_lagrange_coefficient,
    resident_share_from_evaluation, scalar_to_decimal, splice_standing_maker_shares, InputSharing,
    MpcSecretState, StandingPoolBinding, STANDING_SHARES_OFFSET,
};
use state::{is_decimal, is_digest};
pub use store::{
    commit_standing_pool_remainder, commit_standing_pool_remainder_with_store,
    rebind_standing_pool, EncryptedMpcStateStore, StandingPoolCommitRequest,
    StandingPoolStateReceipt,
};
