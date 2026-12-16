use super::*;

/// Public, share-hiding group evaluations from one proof node.
#[derive(Clone, Debug)]
pub struct QuoteNodeEvaluations {
    pub party: PartyId,
    pub wires: Vec<WireEvaluation>,
    pub ranges: Vec<RangeEvaluations>,
}

/// Public VSS statement fixed before any proof nonce or challenge exists.
#[derive(Clone, Debug)]
pub struct QuoteNodeStatement {
    pub wires: Vec<WireStatement>,
    pub ranges: Vec<RangeStatement>,
    pub winner_index: usize,
    pub winner_value: u64,
    pub maker_count: usize,
    pub sentinel: i64,
    pub threshold: usize,
    pub parties: Vec<PartyId>,
}

pub(super) fn same_point(left: &RistrettoPoint, right: &RistrettoPoint) -> bool {
    left.compress() == right.compress()
}

/// Reconstruct the complete quote statement in the exponent and reject any
/// set of node evaluations that is not the registered policy computation.
/// No scalar share is accepted by this function.
#[allow(clippy::too_many_arguments)]
pub fn quote_statement_from_evaluations(
    circuit: &QuoteCircuit,
    evaluations: &[QuoteNodeEvaluations],
    public: &Public,
    winner_index: usize,
    winner_value: u64,
    parties: &[PartyId],
    threshold: usize,
) -> Result<QuoteNodeStatement, String> {
    let maker_count = public.registry.len();
    if maker_count == 0
        || winner_index >= maker_count
        || public.direction > 1
        || public.n_slots <= 0
        || usize::try_from(public.n_slots)
            .ok()
            .is_none_or(|slots| slots < maker_count)
        || public.registry_digest != registry_digest(&public.registry)
    {
        return Err("the public quote statement is malformed".into());
    }
    if parties.len() <= threshold
        || evaluations.len() < threshold + 1
        || parties
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != parties.len()
        || parties.contains(&0)
    {
        return Err("the quote committee cannot support its threshold".into());
    }
    let expected_wires = 1 + maker_count * LOCAL_WIRES_PER_MAKER;
    let expected_ranges = maker_count * LOCAL_RANGES_PER_MAKER;
    let mut seen = std::collections::BTreeSet::new();
    for node in evaluations {
        if !seen.insert(node.party)
            || !parties.contains(&node.party)
            || node.wires.len() != expected_wires
            || node.ranges.len() != expected_ranges
            || node.wires.iter().any(|wire| wire.party != node.party)
            || node.ranges.iter().any(|range| range.party != node.party)
        {
            return Err("quote node evaluations have different shapes or parties".into());
        }
    }
    let mut wires = Vec::with_capacity(expected_wires);
    for index in 0..expected_wires {
        wires.push(wire_statement_from_evaluations(
            &evaluations
                .iter()
                .map(|node| node.wires[index].clone())
                .collect::<Vec<_>>(),
            threshold,
        )?);
    }
    let mut ranges = Vec::with_capacity(expected_ranges);
    for index in 0..expected_ranges {
        ranges.push(range_statement_from_evaluations(
            &evaluations
                .iter()
                .map(|node| node.ranges[index].clone())
                .collect::<Vec<_>>(),
            threshold,
        )?);
    }
    if !same_point(&wires[0].commitment, &public.qty_commitment) {
        return Err("MPC quantity commitment differs from the request".into());
    }
    let key = &circuit.key;
    let maker_wire = |maker: usize, offset: usize| -> &WireStatement {
        &wires[1 + maker * LOCAL_WIRES_PER_MAKER + offset]
    };
    let maker_range = |maker: usize, offset: usize| -> &RangeStatement {
        &ranges[maker * LOCAL_RANGES_PER_MAKER + offset]
    };
    let strict_now = public
        .now
        .checked_add(1)
        .ok_or("strict expiry timestamp overflow")?;
    for (index, registered) in public.registry.iter().enumerate() {
        let registered_points = [
            registered.ask_level,
            registered.spread,
            registered.slope,
            registered.invcoef,
            registered.inv,
            registered.maxqty,
            registered.expiry,
            registered.active,
            registered.use_ref,
        ];
        for (offset, point) in registered_points.iter().enumerate() {
            if !same_point(&maker_wire(index, offset).commitment, point) {
                return Err(format!(
                    "maker {index} MPC policy wire {offset} differs from the registry"
                ));
            }
        }
        let depth = &maker_wire(index, 9).commitment;
        let skew = &maker_wire(index, 10).commitment;
        let fits_value = &maker_wire(index, 11).commitment;
        let fits_holds = &maker_wire(index, 12).commitment;
        let fits_product = &maker_wire(index, 13).commitment;
        let fresh_value = &maker_wire(index, 14).commitment;
        let fresh_holds = &maker_wire(index, 15).commitment;
        let fresh_product = &maker_wire(index, 16).commitment;
        let both = &maker_wire(index, 17).commitment;
        let ok = &maker_wire(index, 18).commitment;
        let gated = &maker_wire(index, 19).commitment;
        let cost = &maker_wire(index, 20).commitment;
        let packed = &maker_wire(index, 21).commitment;
        if !same_point(fits_value, &(registered.maxqty - public.qty_commitment)) {
            return Err(format!("maker {index} size margin is not maxqty - qty"));
        }
        if !same_point(
            fresh_value,
            &(registered.expiry - key.g * scalar(strict_now)),
        ) {
            return Err(format!("maker {index} freshness margin is incorrect"));
        }
        let fits_witness = fits_product + fits_product - fits_value + fits_holds - key.g;
        let fresh_witness = fresh_product + fresh_product - fresh_value + fresh_holds - key.g;
        if !same_point(&maker_range(index, 0).commitment, &fits_witness)
            || !same_point(&maker_range(index, 1).commitment, &fresh_witness)
            || maker_range(index, 0).bit_commitments.len() != circuit.eligibility_bits() + 2
            || maker_range(index, 1).bit_commitments.len() != circuit.eligibility_bits() + 2
            || maker_range(index, 2).bit_commitments.len() != circuit.span_bits()
        {
            return Err(format!(
                "maker {index} range statement is not the quote witness"
            ));
        }
        let anchor = registered.ask_level + registered.use_ref * scalar(public.reference_price);
        let ask = anchor + depth + skew;
        let bid = anchor - registered.spread - depth + skew;
        let expected_cost = if public.direction == 1 { -bid } else { ask };
        if !same_point(cost, &expected_cost) {
            return Err(format!(
                "maker {index} cost is not the registered price formula"
            ));
        }
        let constant = public
            .sentinel
            .checked_mul(2)
            .and_then(|value| value.checked_mul(public.n_slots))
            .and_then(|value| value.checked_add(index as i64))
            .ok_or("packed quote-key constant overflow")?;
        let expected_packed = gated * scalar(public.n_slots) + key.g * scalar(constant);
        if !same_point(packed, &expected_packed) {
            return Err(format!("maker {index} packed key is incorrect"));
        }
        // These commitments are referenced by later product proofs. Touching
        // them here makes the intended fixed layout explicit.
        let _ = (both, ok);
    }
    let winner_key = maker_wire(winner_index, 21).commitment;
    for index in 0..maker_count {
        let expected = maker_wire(index, 21).commitment - winner_key;
        if !same_point(&maker_range(index, 2).commitment, &expected) {
            return Err(format!(
                "maker {index} minimality value is not key - winner"
            ));
        }
    }
    Ok(QuoteNodeStatement {
        wires,
        ranges,
        winner_index,
        winner_value,
        maker_count,
        sentinel: public.sentinel,
        threshold,
        parties: parties.to_vec(),
    })
}

#[derive(Clone, Debug)]
pub struct QuoteRelationEvaluations {
    pub party: PartyId,
    pub products: Vec<ProductEvaluations>,
    pub ranges: Vec<RangeRelationEvaluations>,
}

#[derive(Clone, Debug)]
pub struct QuoteRelationStatements {
    pub products: Vec<ProductStatement>,
    pub ranges: Vec<RangeRelationStatement>,
}

#[derive(Clone, Copy)]
pub(super) struct ProductSpec {
    pub(super) multiplicand: RistrettoPoint,
    pub(super) factor: RistrettoPoint,
    pub(super) product: RistrettoPoint,
}

pub(super) fn quote_product_specs(
    circuit: &QuoteCircuit,
    statement: &QuoteNodeStatement,
    public: &Public,
) -> Result<Vec<ProductSpec>, String> {
    if statement.maker_count != public.registry.len() {
        return Err("quote relation statement has a different registry size".into());
    }
    let wire = |maker: usize, offset: usize| -> RistrettoPoint {
        statement.wires[1 + maker * LOCAL_WIRES_PER_MAKER + offset].commitment
    };
    let mut specs = Vec::with_capacity(statement.maker_count * 11);
    for maker in 0..statement.maker_count {
        let slope = wire(maker, 2);
        let invcoef = wire(maker, 3);
        let inv = wire(maker, 4);
        let active = wire(maker, 7);
        let use_ref = wire(maker, 8);
        let depth = wire(maker, 9);
        let skew = wire(maker, 10);
        let fits_value = wire(maker, 11);
        let fits_holds = wire(maker, 12);
        let fits_product = wire(maker, 13);
        let fresh_value = wire(maker, 14);
        let fresh_holds = wire(maker, 15);
        let fresh_product = wire(maker, 16);
        let both = wire(maker, 17);
        let ok = wire(maker, 18);
        let gated = wire(maker, 19);
        let cost = wire(maker, 20);
        let shifted_cost = cost - circuit.key.g * scalar(public.sentinel);
        let asset_match = Scalar::from(u64::from(
            public.registry[maker].maker_asset == public.asset,
        ));
        specs.extend([
            ProductSpec {
                multiplicand: slope,
                factor: statement.wires[0].commitment,
                product: depth,
            },
            ProductSpec {
                multiplicand: invcoef,
                factor: inv,
                product: skew,
            },
            ProductSpec {
                multiplicand: fits_holds,
                factor: fits_holds,
                product: fits_holds,
            },
            ProductSpec {
                multiplicand: fits_holds,
                factor: fits_value,
                product: fits_product,
            },
            ProductSpec {
                multiplicand: fresh_holds,
                factor: fresh_holds,
                product: fresh_holds,
            },
            ProductSpec {
                multiplicand: fresh_holds,
                factor: fresh_value,
                product: fresh_product,
            },
            ProductSpec {
                multiplicand: active,
                factor: active,
                product: active,
            },
            ProductSpec {
                multiplicand: use_ref,
                factor: use_ref,
                product: use_ref,
            },
            ProductSpec {
                multiplicand: fits_holds,
                factor: fresh_holds,
                product: both,
            },
            ProductSpec {
                multiplicand: both,
                factor: active * asset_match,
                product: ok,
            },
            ProductSpec {
                multiplicand: ok,
                factor: shifted_cost,
                product: gated,
            },
        ]);
    }
    Ok(specs)
}

impl QuoteNodeContribution {
    pub(super) fn product_contributions(
        &self,
        _circuit: &QuoteCircuit,
        public: &Public,
    ) -> Result<Vec<(ProductNodeContribution, RistrettoPoint)>, String> {
        if self.makers.len() != public.registry.len() {
            return Err("bound quote node has a different registry size".into());
        }
        let mut products = Vec::with_capacity(self.makers.len() * 11);
        for (index, maker) in self.makers.iter().enumerate() {
            let asset_match = Scalar::from(u64::from(
                public.registry[index].maker_asset == public.asset,
            ));
            products.extend([
                (
                    ProductNodeContribution::new(self.qty.clone(), maker.depth_cross),
                    maker.fields.slope.commitment(),
                ),
                (
                    ProductNodeContribution::new(maker.fields.inv.clone(), maker.skew_cross),
                    maker.fields.invcoef.commitment(),
                ),
                (
                    ProductNodeContribution::new(maker.fits.holds.clone(), maker.fits.holds_cross),
                    maker.fits.holds.commitment(),
                ),
                (
                    ProductNodeContribution::new(
                        maker.fits.value.clone(),
                        maker.fits.product_cross,
                    ),
                    maker.fits.holds.commitment(),
                ),
                (
                    ProductNodeContribution::new(
                        maker.fresh.holds.clone(),
                        maker.fresh.holds_cross,
                    ),
                    maker.fresh.holds.commitment(),
                ),
                (
                    ProductNodeContribution::new(
                        maker.fresh.value.clone(),
                        maker.fresh.product_cross,
                    ),
                    maker.fresh.holds.commitment(),
                ),
                (
                    ProductNodeContribution::new(maker.fields.active.clone(), maker.active_cross),
                    maker.fields.active.commitment(),
                ),
                (
                    ProductNodeContribution::new(
                        maker.fields.use_ref.clone(),
                        maker.reference_cross,
                    ),
                    maker.fields.use_ref.commitment(),
                ),
                (
                    ProductNodeContribution::new(maker.fresh.holds.clone(), maker.both_cross),
                    maker.fits.holds.commitment(),
                ),
                (
                    ProductNodeContribution::new(
                        maker.fields.active.scaled(&asset_match),
                        maker.ok_cross,
                    ),
                    maker.both.commitment(),
                ),
                (
                    ProductNodeContribution::new(maker.shifted_cost.clone(), maker.gated_cross),
                    maker.ok.commitment(),
                ),
            ]);
        }
        Ok(products)
    }

    pub(super) fn range_contributions(&self) -> Vec<&NodeValueShares> {
        let mut ranges = Vec::with_capacity(self.makers.len() * LOCAL_RANGES_PER_MAKER);
        for (maker, minimum) in self.makers.iter().zip(&self.minimality) {
            ranges.extend([&maker.fits.bits, &maker.fresh.bits, minimum]);
        }
        ranges
    }

    pub fn relation_evaluations(
        &self,
        circuit: &QuoteCircuit,
        public: &Public,
    ) -> Result<QuoteRelationEvaluations, String> {
        Ok(QuoteRelationEvaluations {
            party: self.party,
            products: self
                .product_contributions(circuit, public)?
                .into_iter()
                .map(|(product, multiplicand)| product.evaluations(&circuit.key, &multiplicand))
                .collect(),
            ranges: self
                .range_contributions()
                .into_iter()
                .map(|range| range.relation_evaluations(&circuit.key))
                .collect(),
        })
    }
}

pub fn quote_relation_statements_from_evaluations(
    circuit: &QuoteCircuit,
    statement: &QuoteNodeStatement,
    public: &Public,
    evaluations: &[QuoteRelationEvaluations],
) -> Result<QuoteRelationStatements, String> {
    let specs = quote_product_specs(circuit, statement, public)?;
    if evaluations.len() < statement.threshold + 1 {
        return Err("too few quote relation evaluations".into());
    }
    let expected_ranges = statement.maker_count * LOCAL_RANGES_PER_MAKER;
    let mut seen = std::collections::BTreeSet::new();
    for node in evaluations {
        if !seen.insert(node.party)
            || !statement.parties.contains(&node.party)
            || node.products.len() != specs.len()
            || node.ranges.len() != expected_ranges
            || node.products.iter().any(|value| value.party != node.party)
            || node.ranges.iter().any(|value| value.party != node.party)
        {
            return Err("quote relation evaluations have different shapes or parties".into());
        }
    }
    let mut products = Vec::with_capacity(specs.len());
    for (index, spec) in specs.iter().enumerate() {
        products.push(product_statement_from_evaluations(
            &spec.multiplicand,
            &spec.factor,
            &spec.product,
            &evaluations
                .iter()
                .map(|node| node.products[index].clone())
                .collect::<Vec<_>>(),
            statement.threshold,
        )?);
    }
    let mut ranges = Vec::with_capacity(expected_ranges);
    for index in 0..expected_ranges {
        ranges.push(range_relations_from_evaluations(
            &statement.ranges[index],
            &evaluations
                .iter()
                .map(|node| node.ranges[index].clone())
                .collect::<Vec<_>>(),
        )?);
    }
    Ok(QuoteRelationStatements { products, ranges })
}

pub(super) const PRODUCTS_PER_MAKER: usize = 11;

pub(super) fn product_round_context(
    proof_context: &[u8; 32],
    maker: usize,
    component: usize,
) -> Vec<u8> {
    let mut out = b"QOMM:QUOTE:PRODUCT-ROUND:v1".to_vec();
    out.extend_from_slice(proof_context);
    out.extend_from_slice(&(maker as u64).to_be_bytes());
    out.extend_from_slice(&(component as u64).to_be_bytes());
    out
}

pub(super) fn quote_product_transcript(
    proof_context: &[u8; 32],
    maker: usize,
    component: usize,
) -> Result<Transcript, String> {
    let tagged = |name: &str| QuoteCircuit::tag(proof_context, maker, name);
    let gate = |name: &[u8], label: &'static [u8]| {
        let context = QuoteCircuit::gate_context(proof_context, maker, name);
        let mut transcript = Transcript::new(label);
        transcript.append_message(b"ctx", &context);
        transcript
    };
    match component {
        0 => Ok(tagged("depth")),
        1 => Ok(tagged("skew")),
        2 => Ok(gate(b"fits", b"qomm:quote:gate:bit")),
        3 => Ok(gate(b"fits", b"qomm:quote:gate:prod")),
        4 => Ok(gate(b"fresh", b"qomm:quote:gate:bit")),
        5 => Ok(gate(b"fresh", b"qomm:quote:gate:prod")),
        6 => Ok(tagged("active")),
        7 => Ok(tagged("reference")),
        8 => Ok(tagged("ok1")),
        9 => Ok(tagged("ok2")),
        10 => Ok(tagged("gate")),
        _ => Err("quote product component is outside its fixed layout".into()),
    }
}

pub(super) fn quote_range_context(
    proof_context: &[u8; 32],
    maker: usize,
    component: usize,
) -> Result<Vec<u8>, String> {
    match component {
        0 => Ok(QuoteCircuit::gate_range_context(
            proof_context,
            maker,
            b"fits",
        )),
        1 => Ok(QuoteCircuit::gate_range_context(
            proof_context,
            maker,
            b"fresh",
        )),
        2 => Ok(QuoteCircuit::minimality_context(proof_context, maker)),
        _ => Err("quote range component is outside its fixed layout".into()),
    }
}

pub(super) fn winner_round_context(proof_context: &[u8; 32]) -> Vec<u8> {
    let mut out = b"QOMM:QUOTE:WINNER-ROUND:v1".to_vec();
    out.extend_from_slice(proof_context);
    out
}

pub(super) fn winner_statement(
    circuit: &QuoteCircuit,
    statement: &QuoteNodeStatement,
) -> Result<WireStatement, String> {
    let source = statement
        .wires
        .get(1 + statement.winner_index * LOCAL_WIRES_PER_MAKER + 21)
        .ok_or("winner key is outside the quote statement")?;
    let shift = circuit.key.g * Scalar::from(statement.winner_value);
    let mut coefficients = source.coefficient_commitments.clone();
    let constant = coefficients
        .first_mut()
        .ok_or("winner key has an empty VSS ladder")?;
    *constant -= shift;
    Ok(WireStatement {
        commitment: source.commitment - shift,
        coefficient_commitments: coefficients,
        threshold: source.threshold,
    })
}
