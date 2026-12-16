use super::*;

#[derive(Clone, Debug)]
pub struct QuoteAssemblyTranscript {
    pub quorum: Vec<PartyId>,
    pub product_partials: Vec<(String, ProductAssemblyTranscript)>,
    pub range_partials: Vec<(String, RangeAssemblyTranscript)>,
    pub winner_partials: OpeningAssemblyTranscript,
}

pub(super) fn quote_quorum<'a>(
    contributions: &'a [QuoteNodeContribution],
    quorum: &[PartyId],
) -> Result<Vec<&'a QuoteNodeContribution>, String> {
    let indexed = contributions
        .iter()
        .map(|contribution| (contribution.party, contribution))
        .collect::<BTreeMap<_, _>>();
    if indexed.len() != contributions.len() {
        return Err("a party supplied more than one quote contribution".into());
    }
    let selected = quorum
        .iter()
        .map(|party| {
            indexed
                .get(party)
                .copied()
                .ok_or_else(|| format!("missing quote contribution from party {party}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let first = selected
        .first()
        .ok_or("a quote assembly needs at least one contribution")?;
    if quorum.len() < first.threshold + 1 {
        return Err(format!(
            "{} contributions cannot assemble threshold {}; {} are required",
            quorum.len(),
            first.threshold,
            first.threshold + 1
        ));
    }
    let first_wires = first.shared_wires();
    for node in &selected {
        if node.threshold != first.threshold
            || node.parties != first.parties
            || node.makers.len() != first.makers.len()
            || node.winner_index != first.winner_index
            || node.winner_value != first.winner_value
            || node.key_wires.len() != first.key_wires.len()
            || node.minimality.len() != first.minimality.len()
        {
            return Err(format!(
                "party {} supplied a different quote layout",
                node.party
            ));
        }
        let wires = node.shared_wires();
        if wires.len() != first_wires.len()
            || wires.iter().zip(&first_wires).any(|(wire, expected)| {
                wire.commitment().compress() != expected.commitment().compress()
                    || wire
                        .coefficient_commitments()
                        .iter()
                        .map(|point| point.compress())
                        .ne(expected
                            .coefficient_commitments()
                            .iter()
                            .map(|point| point.compress()))
            })
        {
            return Err(format!(
                "party {} supplied different public wire commitments",
                node.party
            ));
        }
    }
    Ok(selected)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn joint_gate_from_contributions<R: RngCore + CryptoRng>(
    circuit: &QuoteCircuit,
    gates: &[&NodeGateShares],
    quorum: &[PartyId],
    threshold: usize,
    proof_context: &[u8],
    maker_index: usize,
    name: &[u8],
    rng: &mut R,
    products: &mut Vec<(String, ProductAssemblyTranscript)>,
    ranges: &mut Vec<(String, RangeAssemblyTranscript)>,
) -> Result<(Gate, ThresholdRangeProof), String> {
    let first = gates.first().ok_or("a gate needs node contributions")?;
    let context = QuoteCircuit::gate_context(proof_context, maker_index, name);
    let bit_contributions = gates
        .iter()
        .map(|gate| ProductNodeContribution::new(gate.holds.clone(), gate.holds_cross))
        .collect::<Vec<_>>();
    let mut bit_transcript = Transcript::new(b"qomm:quote:gate:bit");
    bit_transcript.append_message(b"ctx", &context);
    let (bit_proof, bit_record) = joint_prove_product_from_contributions(
        &circuit.key,
        &first.holds.commitment(),
        &first.holds.commitment(),
        &bit_contributions,
        quorum,
        threshold,
        &mut bit_transcript,
        &mut *rng,
    )?;
    products.push((
        format!("maker {maker_index} {} bit", String::from_utf8_lossy(name)),
        bit_record,
    ));

    let product_contributions = gates
        .iter()
        .map(|gate| ProductNodeContribution::new(gate.value.clone(), gate.product_cross))
        .collect::<Vec<_>>();
    let mut product_transcript = Transcript::new(b"qomm:quote:gate:prod");
    product_transcript.append_message(b"ctx", &context);
    let (product_proof, product_record) = joint_prove_product_from_contributions(
        &circuit.key,
        &first.holds.commitment(),
        &first.product.commitment(),
        &product_contributions,
        quorum,
        threshold,
        &mut product_transcript,
        &mut *rng,
    )?;
    products.push((
        format!(
            "maker {maker_index} {} product",
            String::from_utf8_lossy(name)
        ),
        product_record,
    ));
    let range_contributions = gates
        .iter()
        .map(|gate| gate.bits.clone())
        .collect::<Vec<_>>();
    let range_context = QuoteCircuit::gate_range_context(proof_context, maker_index, name);
    let (range, range_record) = joint_prove_range_from_contributions(
        &circuit.key,
        &range_contributions,
        quorum,
        &range_context,
        &mut *rng,
    )?;
    ranges.push((
        format!(
            "maker {maker_index} {} range",
            String::from_utf8_lossy(name)
        ),
        range_record,
    ));
    Ok((
        Gate {
            commitment: first.holds.commitment(),
            bit_proof: BitValidityProof::Square(bit_proof),
            product: product_proof,
            product_commitment: first.product.commitment(),
            witness_commitment: first.witness.commitment(),
        },
        range,
    ))
}

/// Assemble a quote from independent recipient-scoped node contributions.
/// The assembler never accepts `ScalarShares` or any aggregate private object.
pub fn joint_prove_quote<R: RngCore + CryptoRng>(
    circuit: &QuoteCircuit,
    contributions: &[QuoteNodeContribution],
    public: &Public,
    quorum: &[PartyId],
    context: &[u8],
    rng: &mut R,
) -> Result<(QuoteProof, QuoteAssemblyTranscript), String> {
    let nodes = quote_quorum(contributions, quorum)?;
    let first = nodes[0];
    if first.makers.len() != public.registry.len() {
        return Err(
            "the node contributions and public registry have different maker counts".into(),
        );
    }
    if first.qty.commitment().compress() != public.qty_commitment.compress() {
        return Err("the node contributions are for a different quantity commitment".into());
    }
    let proof_context = QuoteCircuit::statement_context(context, public);
    let mut maker_proofs = Vec::with_capacity(first.makers.len());
    let mut product_partials = Vec::new();
    let mut range_partials = Vec::new();

    for index in 0..first.makers.len() {
        let maker = &first.makers[index];
        let depth_contributions = nodes
            .iter()
            .map(|node| {
                ProductNodeContribution::new(node.qty.clone(), node.makers[index].depth_cross)
            })
            .collect::<Vec<_>>();
        let (depth, depth_record) = joint_prove_product_from_contributions(
            &circuit.key,
            &maker.fields.slope.commitment(),
            &maker.depth.commitment(),
            &depth_contributions,
            quorum,
            first.threshold,
            &mut QuoteCircuit::tag(&proof_context, index, "depth"),
            &mut *rng,
        )?;
        product_partials.push((format!("maker {index} depth"), depth_record));

        let skew_contributions = nodes
            .iter()
            .map(|node| {
                ProductNodeContribution::new(
                    node.makers[index].fields.inv.clone(),
                    node.makers[index].skew_cross,
                )
            })
            .collect::<Vec<_>>();
        let (skew, skew_record) = joint_prove_product_from_contributions(
            &circuit.key,
            &maker.fields.invcoef.commitment(),
            &maker.skew.commitment(),
            &skew_contributions,
            quorum,
            first.threshold,
            &mut QuoteCircuit::tag(&proof_context, index, "skew"),
            &mut *rng,
        )?;
        product_partials.push((format!("maker {index} skew"), skew_record));

        let fits = nodes
            .iter()
            .map(|node| &node.makers[index].fits)
            .collect::<Vec<_>>();
        let (fits_gate, fits_range) = joint_gate_from_contributions(
            circuit,
            &fits,
            quorum,
            first.threshold,
            &proof_context,
            index,
            b"fits",
            &mut *rng,
            &mut product_partials,
            &mut range_partials,
        )?;
        let fresh = nodes
            .iter()
            .map(|node| &node.makers[index].fresh)
            .collect::<Vec<_>>();
        let (fresh_gate, fresh_range) = joint_gate_from_contributions(
            circuit,
            &fresh,
            quorum,
            first.threshold,
            &proof_context,
            index,
            b"fresh",
            &mut *rng,
            &mut product_partials,
            &mut range_partials,
        )?;

        let active_contributions = nodes
            .iter()
            .map(|node| {
                ProductNodeContribution::new(
                    node.makers[index].fields.active.clone(),
                    node.makers[index].active_cross,
                )
            })
            .collect::<Vec<_>>();
        let (active_bit, active_record) = joint_prove_product_from_contributions(
            &circuit.key,
            &maker.fields.active.commitment(),
            &maker.fields.active.commitment(),
            &active_contributions,
            quorum,
            first.threshold,
            &mut QuoteCircuit::tag(&proof_context, index, "active"),
            &mut *rng,
        )?;
        product_partials.push((format!("maker {index} active bit"), active_record));

        let reference_contributions = nodes
            .iter()
            .map(|node| {
                ProductNodeContribution::new(
                    node.makers[index].fields.use_ref.clone(),
                    node.makers[index].reference_cross,
                )
            })
            .collect::<Vec<_>>();
        let (reference_bit, reference_record) = joint_prove_product_from_contributions(
            &circuit.key,
            &maker.fields.use_ref.commitment(),
            &maker.fields.use_ref.commitment(),
            &reference_contributions,
            quorum,
            first.threshold,
            &mut QuoteCircuit::tag(&proof_context, index, "reference"),
            &mut *rng,
        )?;
        product_partials.push((format!("maker {index} reference bit"), reference_record));

        let first_contributions = nodes
            .iter()
            .map(|node| {
                ProductNodeContribution::new(
                    node.makers[index].fresh.holds.clone(),
                    node.makers[index].both_cross,
                )
            })
            .collect::<Vec<_>>();
        let (first_product, first_record) = joint_prove_product_from_contributions(
            &circuit.key,
            &maker.fits.holds.commitment(),
            &maker.both.commitment(),
            &first_contributions,
            quorum,
            first.threshold,
            &mut QuoteCircuit::tag(&proof_context, index, "ok1"),
            &mut *rng,
        )?;
        product_partials.push((format!("maker {index} conjunction 1"), first_record));

        let second_contributions = nodes
            .iter()
            .map(|node| {
                let asset_match = Scalar::from(u64::from(
                    public.registry[index].maker_asset == public.asset,
                ));
                ProductNodeContribution::new(
                    node.makers[index].fields.active.scaled(&asset_match),
                    node.makers[index].ok_cross,
                )
            })
            .collect::<Vec<_>>();
        let (second_product, second_record) = joint_prove_product_from_contributions(
            &circuit.key,
            &maker.both.commitment(),
            &maker.ok.commitment(),
            &second_contributions,
            quorum,
            first.threshold,
            &mut QuoteCircuit::tag(&proof_context, index, "ok2"),
            &mut *rng,
        )?;
        product_partials.push((format!("maker {index} conjunction 2"), second_record));

        let gate_contributions = nodes
            .iter()
            .map(|node| {
                ProductNodeContribution::new(
                    node.makers[index].shifted_cost.clone(),
                    node.makers[index].gated_cross,
                )
            })
            .collect::<Vec<_>>();
        let (gate_cost, gate_record) = joint_prove_product_from_contributions(
            &circuit.key,
            &maker.ok.commitment(),
            &maker.gated.commitment(),
            &gate_contributions,
            quorum,
            first.threshold,
            &mut QuoteCircuit::tag(&proof_context, index, "gate"),
            &mut *rng,
        )?;
        product_partials.push((format!("maker {index} gated cost"), gate_record));

        maker_proofs.push(MakerProof {
            depth,
            skew,
            gate_cost,
            eligibility: EligibilityProof::Threshold {
                fits: Box::new(fits_range),
                fresh: Box::new(fresh_range),
            },
            active_bit: BitValidityProof::Square(active_bit),
            reference_bit: BitValidityProof::Square(reference_bit),
            fits_gate,
            fresh_gate,
            conjunction: (first_product, second_product),
            commitments: MakerCommitments {
                slope: maker.fields.slope.commitment(),
                invcoef: maker.fields.invcoef.commitment(),
                inv: maker.fields.inv.commitment(),
                depth: maker.depth.commitment(),
                skew: maker.skew.commitment(),
                fits: maker.fits.value.commitment(),
                fresh: maker
                    .fields
                    .expiry
                    .shifted(&circuit.key, &-scalar(public.now))
                    .commitment(),
                active: maker.fields.active.commitment(),
                ok: maker.ok.commitment(),
                fresh_strict: maker.fresh.value.commitment(),
                both: maker.both.commitment(),
                cost: maker.cost.commitment(),
                gated: maker.gated.commitment(),
                shifted_cost: maker.shifted_cost.commitment(),
            },
        });
    }

    let winner_contributions = nodes
        .iter()
        .map(|node| {
            let winner = node
                .key_wires
                .get(first.winner_index)
                .ok_or_else(|| "winner index is outside the shared key vector".to_string())?
                .shifted(&circuit.key, &-Scalar::from(first.winner_value));
            let (value, blinding) = winner.own_evaluation();
            Ok(OpeningNodeContribution::new(node.party, value, blinding))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let winner_commitment = first.key_wires[first.winner_index]
        .shifted(&circuit.key, &-Scalar::from(first.winner_value))
        .commitment();
    let (winner_opening, winner_partials) = joint_zero_opening_from_contributions(
        &circuit.key,
        &winner_commitment,
        &winner_contributions,
        first.threshold,
        quorum,
        &mut QuoteCircuit::whole(&proof_context, "winner"),
        &mut *rng,
    )?;

    let mut minimality = Vec::with_capacity(first.minimality.len());
    for index in 0..first.minimality.len() {
        let range_contributions = nodes
            .iter()
            .map(|node| node.minimality[index].clone())
            .collect::<Vec<_>>();
        let range_context = QuoteCircuit::minimality_context(&proof_context, index);
        let (proof, record) = joint_prove_range_from_contributions(
            &circuit.key,
            &range_contributions,
            quorum,
            &range_context,
            &mut *rng,
        )?;
        minimality.push(proof);
        range_partials.push((format!("maker {index} minimality"), record));
    }
    Ok((
        QuoteProof {
            winner_index: first.winner_index,
            winner_value: first.winner_value,
            maker_proofs,
            winner_opening,
            minimality: MinimalityProof::Threshold(minimality),
            key_commitments: first.key_wires.iter().map(NodeShared::commitment).collect(),
        },
        QuoteAssemblyTranscript {
            quorum: quorum.to_vec(),
            product_partials,
            range_partials,
            winner_partials,
        },
    ))
}

// Circuit-wire metadata is checked here, but raw circuit shares are not a
// sufficient proof handoff: product cross terms, range bits, blindings and the
// public winner must be emitted by the MPC as recipient-scoped outputs.

/// Ristretto's scalar-field order, little endian, as recorded beside an MPC
/// wire export before those bytes are reduced to `Scalar` values.
pub const RISTRETTO_SCALAR_ORDER_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

#[derive(Clone, Debug)]
pub struct CircuitWires {
    pub prime_le: [u8; 32],
    pub qty: ScalarShares,
    pub makers: Vec<BTreeMap<String, ScalarShares>>,
}

/// Refuse an MPC field whose shares are not witnesses in Ristretto's scalar
/// field. Metadata is checked before any commitment is derived.
pub fn check_circuit_field(wires: &CircuitWires) -> Result<(), String> {
    if wires.prime_le != RISTRETTO_SCALAR_ORDER_LE {
        let written_bits = wires
            .prime_le
            .iter()
            .rposition(|byte| *byte != 0)
            .map_or(0, |index| {
                index * 8 + (u8::BITS - wires.prime_le[index].leading_zeros()) as usize
            });
        return Err(format!(
            "the circuit wrote in a field of {written_bits} bits and the commitments live in one of 253; run the circuit with --shamir-inputs so the two match"
        ));
    }
    Ok(())
}

/// Refuse an incomplete circuit handoff instead of reconstructing missing
/// auxiliary values in the assembler.
///
/// The MPC must emit recipient-scoped `QuoteNodeContribution` values containing all product
/// cross terms, range bits/blindings, and the public winner.  Raw wire maps do
/// not contain those outputs, so accepting them would require opening secrets.
#[allow(clippy::too_many_arguments)]
pub fn shares_from_circuit<R: RngCore + CryptoRng>(
    _circuit: &QuoteCircuit,
    wires: &CircuitWires,
    _quorum: &[PartyId],
    _parties: &[PartyId],
    _threshold: usize,
    _direction: u8,
    _now: i64,
    _sentinel: i64,
    _n_slots: i64,
    _rng: &mut R,
) -> Result<Vec<QuoteNodeContribution>, String> {
    check_circuit_field(wires)?;
    Err("circuit handoff omitted private MPC auxiliary outputs; refusing to reconstruct quantity, gates, active flags, costs, keys, or blindings in the proof assembler".into())
}
