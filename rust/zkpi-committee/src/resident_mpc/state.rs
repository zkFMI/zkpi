use super::*;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MpcSecretState {
    pub version: u8,
    pub node: u16,
    pub generation: u64,
    pub source_sha256: String,
    /// Local shares, in circuit order, for every Maker's two standing reserve
    /// rails and settlement handle. Taker reserve shares arrive in each signed
    /// RFQ frame, so arbitrary pre-authorized Takers do not have to share one
    /// long-lived amount or blinding.
    pub dvp_input_shares: Vec<String>,
    /// Ten local shares per Maker, in `qomm_mpc::program::FIELDS` order.
    pub policy_input_shares: Vec<String>,
    /// Nine registered Pedersen-blinding shares per Maker. Empty for legacy
    /// circuits; complete quote-proof circuits require exactly this vector.
    #[serde(default)]
    pub quote_policy_blinding_input_shares: Vec<String>,
    /// Which canonical DeFMI standing pool each Maker reserve slot mirrors.
    /// The coordinator compares these against DeFMI before every execution;
    /// a slot without a binding is either padding or not yet registered.
    #[serde(default)]
    pub standing_pool_bindings: Vec<StandingPoolBinding>,
}

/// The DeFMI standing pool one Maker slot of the resident state currently
/// mirrors. `pool_sequence` is the canonical pool sequence whose remainder
/// opening this node's shares (together with the other nodes') reconstruct.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct StandingPoolBinding {
    pub maker: usize,
    /// `0`: securities pool used when the Taker buys; `1`: cash pool used when
    /// the Taker sells.  This is the circuit's rail order, not a trade side.
    pub direction: u8,
    #[serde(with = "hex32")]
    pub pool_id: [u8; 32],
    pub pool_sequence: u64,
}

/// How the compiled circuit combines the seven party inputs of one secret.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InputSharing {
    /// `secret_input()` multiplies party `p`'s input by its Lagrange
    /// coefficient, so the state stores raw Shamir evaluations.
    Shamir,
    /// `secret_input()` sums the party inputs, so the state stores each Shamir
    /// evaluation already scaled by the node's Lagrange coefficient. Summing the
    /// seven stored values reconstructs the secret exactly as the Lagrange
    /// circuit would, without any node learning more than its own share.
    Additive,
}

impl MpcSecretState {
    pub fn verify(&self, node: u16, source_sha256: &str, n_mm: usize) -> Result<(), String> {
        // Maker policies are either resident (ten shares per padded Maker, as
        // in the WAN deployment) or delivered per RFQ as mandate-bound inputs
        // (the Docker demo). The blinding vector may only exist alongside
        // resident policies.
        let resident_policies = !self.policy_input_shares.is_empty();
        if self.version != 1
            || self.node != node
            || self.source_sha256 != source_sha256
            || !is_digest(&self.source_sha256)
            || self.dvp_input_shares.len() != DvpInputs::standing_value_count(n_mm)
            || (resident_policies
                && self.policy_input_shares.len() != n_mm.saturating_mul(POLICY_FIELDS))
            || (!resident_policies && !self.quote_policy_blinding_input_shares.is_empty())
            || !(self.quote_policy_blinding_input_shares.is_empty()
                || self.quote_policy_blinding_input_shares.len()
                    == n_mm.saturating_mul(QUOTE_POLICY_BLINDING_FIELDS))
            || self
                .dvp_input_shares
                .iter()
                .chain(&self.policy_input_shares)
                .chain(&self.quote_policy_blinding_input_shares)
                .any(|value| !is_decimal(value))
        {
            return Err(
                "encrypted MPC state does not match the approved node/circuit shape".into(),
            );
        }
        let mut seen = std::collections::BTreeSet::new();
        for binding in &self.standing_pool_bindings {
            if binding.maker >= n_mm
                || binding.direction > 1
                || binding.pool_id == [0; 32]
                || !seen.insert((binding.maker, binding.direction))
            {
                return Err(
                    "encrypted MPC state names an invalid or duplicate standing pool".into(),
                );
            }
        }
        Ok(())
    }

    /// True when every Maker policy is a resident share rather than a per-RFQ
    /// input.  The WAN runner requires this; the Docker demo does not use it.
    pub fn has_resident_policies(&self) -> bool {
        !self.policy_input_shares.is_empty()
    }

    /// Index of the amount share for one Maker rail inside `dvp_input_shares`.
    /// The blinding share follows it immediately.
    pub fn standing_share_offset(maker: usize, direction: u8) -> Result<usize, String> {
        if direction > 1 {
            return Err("standing pool direction is outside its rail bound".into());
        }
        maker
            .checked_mul(5)
            .and_then(|value| value.checked_add(usize::from(direction) * 2))
            .ok_or_else(|| "standing-pool MPC state offset overflowed".to_string())
    }

    pub fn standing_pool_binding(
        &self,
        maker: usize,
        direction: u8,
    ) -> Option<&StandingPoolBinding> {
        self.standing_pool_bindings
            .iter()
            .find(|binding| binding.maker == maker && binding.direction == direction)
    }

    /// Pedersen commitment to this node's stored (amount, blinding) share pair
    /// for one Maker rail under the DeFMI settlement key.  Combining the seven
    /// nodes' values with [`combine_partial_commitments`] yields the commitment
    /// of the reconstructed opening, so the coordinator can audit that the
    /// resident state still equals the canonical DeFMI pool note without any
    /// node revealing its share or the coordinator learning the opening.
    pub fn standing_pool_partial_commitment(
        &self,
        maker: usize,
        direction: u8,
    ) -> Result<[u8; 32], String> {
        let offset = Self::standing_share_offset(maker, direction)?;
        let amount = self
            .dvp_input_shares
            .get(offset)
            .ok_or_else(|| "standing-pool amount share is outside node state".to_string())?;
        let blinding = self
            .dvp_input_shares
            .get(offset + 1)
            .ok_or_else(|| "standing-pool blinding share is outside node state".to_string())?;
        Ok(Pedersen::new(b"qomm:defmi:v1")
            .commit(&decimal_to_scalar(amount)?, &decimal_to_scalar(blinding)?)
            .compress()
            .to_bytes())
    }

    pub(super) fn set_standing_pool_binding(&mut self, binding: StandingPoolBinding) {
        match self.standing_pool_bindings.iter_mut().find(|existing| {
            existing.maker == binding.maker && existing.direction == binding.direction
        }) {
            Some(existing) => *existing = binding,
            None => self.standing_pool_bindings.push(binding),
        }
        self.standing_pool_bindings
            .sort_by_key(|binding| (binding.maker, binding.direction));
    }
}

/// Lagrange coefficient at zero for MP-SPDZ party `node`, whose Shamir
/// evaluation point is `node + 1`.  This is the same convention the proof
/// parties use (`party = node + 1`) when they combine range-proof shares.
pub fn node_lagrange_coefficient(node: u16, n_parties: u16) -> Result<Scalar, String> {
    let coefficients =
        ed25519_lagrange_at_zero(usize::from(n_parties)).map_err(|error| error.to_string())?;
    coefficients
        .get(usize::from(node))
        .map(|value| decimal_to_scalar(value))
        .ok_or_else(|| "MPC node index is outside the Lagrange coefficient table".to_string())?
}

/// Parse a canonical decimal field element (optionally negative) into the
/// Ed25519 scalar field, which is the MP-SPDZ prime used by every QOMM circuit.
pub fn decimal_to_scalar(value: &str) -> Result<Scalar, String> {
    if !is_decimal(value) {
        return Err("field element is not a canonical decimal".into());
    }
    let (negative, digits) = match value.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, value),
    };
    let mut limbs = [0_u64; 8];
    for digit in digits.bytes() {
        let mut carry = u128::from(digit - b'0');
        for limb in limbs.iter_mut() {
            let wide = u128::from(*limb) * 10 + carry;
            *limb = wide as u64;
            carry = wide >> 64;
        }
        if carry != 0 {
            return Err("field element exceeds 512 bits".into());
        }
    }
    let mut bytes = [0_u8; 64];
    for (index, limb) in limbs.iter().enumerate() {
        bytes[index * 8..index * 8 + 8].copy_from_slice(&limb.to_le_bytes());
    }
    let scalar = Scalar::from_bytes_mod_order_wide(&bytes);
    Ok(if negative { -scalar } else { scalar })
}

/// Canonical (reduced, non-negative) decimal rendering of a scalar.
pub fn scalar_to_decimal(value: &Scalar) -> String {
    DecimalFieldElement::from_bytes_le(&value.to_bytes()).to_string()
}

/// Convert one Shamir evaluation read from this node's MP-SPDZ persistence
/// into the value the resident state must store for the configured circuit.
pub fn resident_share_from_evaluation(
    node: u16,
    n_parties: u16,
    sharing: InputSharing,
    evaluation: &DecimalFieldElement,
) -> Result<String, String> {
    let evaluation = decimal_to_scalar(&evaluation.to_string())?;
    Ok(match sharing {
        InputSharing::Shamir => scalar_to_decimal(&evaluation),
        InputSharing::Additive => {
            scalar_to_decimal(&(node_lagrange_coefficient(node, n_parties)? * evaluation))
        }
    })
}

/// Combine the seven nodes' partial commitments of one Maker rail into the
/// commitment of the reconstructed opening.
pub fn combine_partial_commitments(
    partials: &[[u8; 32]],
    sharing: InputSharing,
    n_parties: u16,
) -> Result<[u8; 32], String> {
    if partials.len() != usize::from(n_parties) {
        return Err("partial commitment set does not cover every MPC node".into());
    }
    let mut total = RistrettoPoint::identity();
    for (node, partial) in partials.iter().enumerate() {
        let point = CompressedRistretto(*partial).decompress().ok_or_else(|| {
            format!("MPC node {node} returned a non-canonical partial commitment")
        })?;
        total += match sharing {
            InputSharing::Additive => point,
            InputSharing::Shamir => {
                point
                    * node_lagrange_coefficient(
                        u16::try_from(node).map_err(|_| "node index exceeds u16")?,
                        n_parties,
                    )?
            }
        };
    }
    Ok(total.compress().to_bytes())
}

/// Offset of the standing Maker segment inside one party input file: six
/// public/admission values, then the four per-RFQ Taker reserve values.  This
/// is the order `qomm_mpc::inputs::build_inputs` deals and the circuit reads.
pub const STANDING_SHARES_OFFSET: usize = REQUEST_PUBLIC_AND_ADMISSION_VALUES + 4;

/// Replace the standing Maker segment of a coordinator-dealt party input with
/// this node's resident shares.  The coordinator's copy of that segment is
/// ignored, so a restarted coordinator cannot re-inject an initial balance.
pub fn splice_standing_maker_shares(
    inputs: &mut [String],
    state: &MpcSecretState,
    n_mm: usize,
) -> Result<(), String> {
    let count = DvpInputs::standing_value_count(n_mm);
    if state.dvp_input_shares.len() != count {
        return Err("resident Maker state does not match the circuit's Maker population".into());
    }
    let segment = inputs
        .get_mut(STANDING_SHARES_OFFSET..STANDING_SHARES_OFFSET + count)
        .ok_or_else(|| "party input is shorter than its standing Maker segment".to_string())?;
    for (slot, share) in segment.iter_mut().zip(&state.dvp_input_shares) {
        *slot = share.clone();
    }
    Ok(())
}

pub(super) fn is_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(super) fn is_decimal(value: &str) -> bool {
    let digits = value.strip_prefix('-').unwrap_or(value);
    !digits.is_empty()
        && digits.len() <= 80
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'))
        && value != "-0"
}
