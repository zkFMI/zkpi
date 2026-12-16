use super::*;

pub(super) fn node_policy(
    source: &DealerPolicyShares,
    party: PartyId,
) -> Result<NodePolicyShares, String> {
    let get = |wire: &Shared, name: &str| {
        wire.node_share(party)
            .ok_or_else(|| format!("{name} omitted party {party}"))
    };
    Ok(NodePolicyShares {
        ask_level: get(&source.ask_level, "ask level")?,
        spread: get(&source.spread, "spread")?,
        slope: get(&source.slope, "slope")?,
        invcoef: get(&source.invcoef, "inventory coefficient")?,
        inv: get(&source.inv, "inventory")?,
        maxqty: get(&source.maxqty, "maximum quantity")?,
        expiry: get(&source.expiry, "expiry")?,
        active: get(&source.active, "active")?,
        use_ref: get(&source.use_ref, "reference flag")?,
    })
}

pub(super) fn node_gate(
    source: &DealerGateShares,
    party: PartyId,
) -> Result<NodeGateShares, String> {
    Ok(NodeGateShares {
        value: source
            .value
            .node_share(party)
            .ok_or_else(|| format!("gate value omitted party {party}"))?,
        holds: source
            .holds
            .node_share(party)
            .ok_or_else(|| format!("gate bit omitted party {party}"))?,
        holds_cross: *source
            .holds_cross
            .get(&party)
            .ok_or_else(|| format!("gate bit cross term omitted party {party}"))?,
        product: source
            .product
            .node_share(party)
            .ok_or_else(|| format!("gate product omitted party {party}"))?,
        product_cross: *source
            .product_cross
            .get(&party)
            .ok_or_else(|| format!("gate product cross term omitted party {party}"))?,
        witness: source
            .witness
            .node_share(party)
            .ok_or_else(|| format!("gate witness omitted party {party}"))?,
        bits: source
            .bits
            .node_contribution(party)
            .ok_or_else(|| format!("gate range omitted party {party}"))?,
    })
}

pub(super) fn node_maker(
    source: &DealerMakerShares,
    party: PartyId,
) -> Result<NodeMakerShares, String> {
    let get = |wire: &Shared, name: &str| {
        wire.node_share(party)
            .ok_or_else(|| format!("{name} omitted party {party}"))
    };
    let cross = |shares: &ScalarShares, name: &str| {
        shares
            .get(&party)
            .copied()
            .ok_or_else(|| format!("{name} omitted party {party}"))
    };
    Ok(NodeMakerShares {
        fields: node_policy(&source.fields, party)?,
        depth: get(&source.depth, "depth")?,
        depth_cross: cross(&source.depth_cross, "depth cross term")?,
        skew: get(&source.skew, "skew")?,
        skew_cross: cross(&source.skew_cross, "skew cross term")?,
        fits: node_gate(&source.fits, party)?,
        fresh: node_gate(&source.fresh, party)?,
        active_cross: cross(&source.active_cross, "active cross term")?,
        reference_cross: cross(&source.reference_cross, "reference cross term")?,
        both: get(&source.both, "both")?,
        both_cross: cross(&source.both_cross, "both cross term")?,
        ok: get(&source.ok, "ok")?,
        ok_cross: cross(&source.ok_cross, "ok cross term")?,
        gated: get(&source.gated, "gated")?,
        gated_cross: cross(&source.gated_cross, "gated cross term")?,
        cost: get(&source.cost, "cost")?,
        shifted_cost: get(&source.shifted_cost, "shifted cost")?,
        packed: get(&source.packed, "packed key")?,
    })
}

pub(super) fn gate<R: RngCore + CryptoRng>(
    dealer: &mut Dealer<'_, R>,
    value: Shared,
    actual: i64,
    width: usize,
) -> Result<DealerGateShares, String> {
    let holds_value = actual >= 0;
    let holds_scalar = Scalar::from(u64::from(holds_value));
    let holds_blinding = dealer.random_scalar();
    let holds = dealer.wire(i64::from(holds_value), holds_blinding)?;

    let product_value = if holds_value { actual } else { 0 };
    let product_blinding = dealer.random_scalar();
    let product = dealer.wire(product_value, product_blinding)?;
    let witness_value =
        i128::from(product_value) * 2 - i128::from(actual) + i128::from(i64::from(holds_value)) - 1;
    let witness_value =
        i64::try_from(witness_value).map_err(|_| "eligibility witness overflow".to_string())?;
    let witness = shift(
        dealer.key,
        &add(&sub(&scale(&product, &Scalar::from(2u64)), &value)?, &holds)?,
        &-Scalar::ONE,
    );
    let holds_cross = dealer.square_cross(&holds_blinding, holds_value)?;
    let product_cross = dealer.cross(&product_blinding, &holds_blinding, &scalar(actual))?;
    let bits = bits_for(
        dealer.key,
        &witness,
        scalar_to_u64(witness_value, "eligibility witness went negative")?,
        width,
        dealer.parties,
        dealer.threshold,
        &mut *dealer.rng,
    )?;
    // Keep the exact field equation visible at the handoff boundary.
    debug_assert_eq!(
        witness.commitment.compress(),
        (product.commitment + product.commitment - value.commitment + holds.commitment
            - dealer.key.g)
            .compress()
    );
    let _ = holds_scalar;
    Ok(DealerGateShares {
        value,
        holds,
        holds_cross,
        product,
        product_cross,
        witness,
        bits,
        holds_blinding,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn deal_quote_shares<R: RngCore + CryptoRng>(
    circuit: &QuoteCircuit,
    makers: &[MakerWitness],
    qty: i64,
    direction: u8,
    now: i64,
    sentinel: i64,
    n_slots: i64,
    parties: &[PartyId],
    threshold: usize,
    market_digest: [u8; 32],
    slot: u64,
    rng: &mut R,
) -> Result<(Vec<QuoteNodeContribution>, Public), String> {
    let qty_blinding = Scalar::random(&mut *rng);
    deal_quote_shares_with_qty_blinding(
        circuit,
        makers,
        qty,
        qty_blinding,
        direction,
        now,
        sentinel,
        n_slots,
        parties,
        threshold,
        market_digest,
        slot,
        rng,
    )
}

/// Deal the quote circuit while reusing the Taker's committed quantity
/// blinding. The complete quote proof and the eventual zkPI must expose the
/// same quantity commitment; generating an unrelated blinding here would make
/// that binding unverifiable even when both hidden values are numerically
/// equal.
#[allow(clippy::too_many_arguments)]
pub fn deal_quote_shares_with_qty_blinding<R: RngCore + CryptoRng>(
    circuit: &QuoteCircuit,
    makers: &[MakerWitness],
    qty: i64,
    qty_blinding: Scalar,
    direction: u8,
    now: i64,
    sentinel: i64,
    n_slots: i64,
    parties: &[PartyId],
    threshold: usize,
    market_digest: [u8; 32],
    slot: u64,
    rng: &mut R,
) -> Result<(Vec<QuoteNodeContribution>, Public), String> {
    if makers.is_empty() {
        return Err("a quote needs at least one registered maker".into());
    }
    if direction > 1 {
        return Err("direction must be 0 (buy) or 1 (sell)".into());
    }
    if n_slots <= 0
        || usize::try_from(n_slots)
            .ok()
            .is_none_or(|slots| slots < makers.len())
    {
        return Err("n_slots must provide a distinct low slot for every maker".into());
    }
    if parties.len() <= threshold {
        return Err(format!(
            "{} parties cannot support threshold {threshold}; at least {} are required",
            parties.len(),
            threshold + 1
        ));
    }
    if makers.iter().any(|maker| !maker.blindings.is_registered()) {
        return Err("a maker has no registered blindings: a quote proof is about policies that were put on the record, and a witness without them is a policy invented now".into());
    }

    let key = &circuit.key;
    let mut dealer = Dealer {
        key,
        parties,
        threshold,
        rng,
    };
    let qty_shared = dealer.wire(qty, qty_blinding)?;
    let mut maker_shares = Vec::with_capacity(makers.len());
    let mut keys = Vec::with_capacity(makers.len());
    let mut key_wires = Vec::with_capacity(makers.len());

    for (index, maker) in makers.iter().enumerate() {
        let Registered {
            ask_level: r_ask_level,
            spread: r_spread,
            slope: r_slope,
            invcoef: r_invcoef,
            inv: r_inv,
            maxqty: r_maxqty,
            expiry: r_expiry,
            active: r_active,
        } = maker.blindings;
        let fields = DealerPolicyShares {
            ask_level: dealer.wire(maker.ask_level, r_ask_level)?,
            spread: dealer.wire(maker.spread, r_spread)?,
            slope: dealer.wire(maker.slope, r_slope)?,
            invcoef: dealer.wire(maker.invcoef, r_invcoef)?,
            inv: dealer.wire(maker.inv, r_inv)?,
            maxqty: dealer.wire(maker.maxqty, r_maxqty)?,
            expiry: dealer.wire(maker.expiry, r_expiry)?,
            active: dealer.wire(i64::from(maker.active), r_active)?,
            use_ref: dealer.wire(0, Scalar::ZERO)?,
        };

        let depth_value = checked_mul(maker.slope, qty, "depth overflow")?;
        let depth_blinding = dealer.random_scalar();
        let depth = dealer.wire(depth_value, depth_blinding)?;
        let depth_cross = dealer.cross(&depth_blinding, &r_slope, &scalar(qty))?;

        let skew_value = checked_mul(maker.invcoef, maker.inv, "inventory skew overflow")?;
        let skew_blinding = dealer.random_scalar();
        let skew = dealer.wire(skew_value, skew_blinding)?;
        let skew_cross = dealer.cross(&skew_blinding, &r_invcoef, &scalar(maker.inv))?;

        let fits_value = checked_sub(maker.maxqty, qty, "size margin overflow")?;
        let fits_wire = sub(&fields.maxqty, &qty_shared)?;
        let fits = gate(
            &mut dealer,
            fits_wire,
            fits_value,
            circuit.eligibility_bits() + 2,
        )?;
        let fresh = checked_sub(maker.expiry, now, "expiry margin overflow")?;
        let fresh_value = checked_sub(fresh, 1, "strict expiry overflow")?;
        let fresh_wire = shift(
            key,
            &fields.expiry,
            &-scalar(checked_add(now, 1, "strict expiry overflow")?),
        );
        let fresh = gate(
            &mut dealer,
            fresh_wire,
            fresh_value,
            circuit.eligibility_bits() + 2,
        )?;

        let both_value = fits_value >= 0 && fresh_value >= 0;
        let both_blinding = dealer.random_scalar();
        let both = dealer.wire(i64::from(both_value), both_blinding)?;
        let both_cross = dealer.cross(
            &both_blinding,
            &fits.holds_blinding,
            &Scalar::from(u64::from(fresh_value >= 0)),
        )?;

        let ok_value = both_value && maker.active;
        let ok_blinding = dealer.random_scalar();
        let ok = dealer.wire(i64::from(ok_value), ok_blinding)?;
        let ok_cross = dealer.cross(
            &ok_blinding,
            &both_blinding,
            &Scalar::from(u64::from(maker.active)),
        )?;
        let active_cross = dealer.square_cross(&r_active, maker.active)?;
        let reference_cross = dealer.square_cross(&Scalar::ZERO, false)?;

        let ask = checked_add(
            checked_add(maker.ask_level, depth_value, "ask price overflow")?,
            skew_value,
            "ask price overflow",
        )?;
        let bid = checked_add(
            checked_sub(
                checked_sub(maker.ask_level, maker.spread, "bid price overflow")?,
                depth_value,
                "bid price overflow",
            )?,
            skew_value,
            "bid price overflow",
        )?;
        let ask_wire = add(&add(&fields.ask_level, &depth)?, &skew)?;
        let bid_wire = add(
            &sub(&sub(&fields.ask_level, &fields.spread)?, &depth)?,
            &skew,
        )?;
        let (cost_value, cost) = if direction == 1 {
            (
                bid.checked_neg()
                    .ok_or_else(|| "sell cost overflow".to_string())?,
                negate(&bid_wire),
            )
        } else {
            (ask, ask_wire)
        };
        let shifted_cost_value = checked_sub(cost_value, sentinel, "shifted cost overflow")?;
        let shifted_cost = shift(key, &cost, &-scalar(sentinel));

        let gated_value = if ok_value { shifted_cost_value } else { 0 };
        let gated_blinding = dealer.random_scalar();
        let gated = dealer.wire(gated_value, gated_blinding)?;
        let gated_cross =
            dealer.cross(&gated_blinding, &ok_blinding, &scalar(shifted_cost_value))?;

        let effective = checked_add(gated_value, sentinel, "effective cost overflow")?;
        let ranked = checked_add(effective, sentinel, "ranked cost overflow")?;
        let packed_value = checked_add(
            checked_mul(ranked, n_slots, "packed key overflow")?,
            i64::try_from(index).map_err(|_| "maker index does not fit i64")?,
            "packed key overflow",
        )?;
        if packed_value < 0 {
            return Err("the sentinel does not cover the signed quote cost".into());
        }
        let packed = shift(
            key,
            &scale(&gated, &scalar(n_slots)),
            &scalar(checked_add(
                checked_mul(
                    checked_mul(sentinel, 2, "packed key overflow")?,
                    n_slots,
                    "packed key overflow",
                )?,
                i64::try_from(index).map_err(|_| "maker index does not fit i64")?,
                "packed key overflow",
            )?),
        );
        keys.push(packed_value as u64);
        key_wires.push(packed.clone());
        maker_shares.push(DealerMakerShares {
            fields,
            depth,
            depth_cross,
            skew,
            skew_cross,
            fits,
            fresh,
            active_cross,
            reference_cross,
            both,
            both_cross,
            ok,
            ok_cross,
            gated,
            gated_cross,
            cost,
            shifted_cost,
            packed,
        });
    }

    let winner_index = (0..keys.len())
        .min_by_key(|index| keys[*index])
        .ok_or_else(|| "no makers".to_string())?;
    let winner_value = keys[winner_index];
    let mut minimality = Vec::with_capacity(keys.len());
    for index in 0..keys.len() {
        let difference = sub(&key_wires[index], &key_wires[winner_index])?;
        minimality.push(bits_for(
            key,
            &difference,
            keys[index] - winner_value,
            circuit.span_bits(),
            parties,
            threshold,
            &mut *dealer.rng,
        )?);
    }

    let registry: Vec<RegisteredPolicy> =
        makers.iter().map(|maker| maker.registered(key)).collect();
    let public = Public {
        qty_commitment: qty_shared.commitment,
        now,
        sentinel,
        n_slots,
        direction,
        asset: 0,
        reference_price: 0,
        registry_digest: registry_digest(&registry),
        registry,
        market_digest,
        slot,
    };
    let dealer_output = DealerQuoteShares {
        qty: qty_shared,
        makers: maker_shares,
        winner_index,
        winner_value,
        minimality,
        key_wires,
        threshold,
        parties: parties.to_vec(),
    };
    let node_contributions = dealer_output.node_contributions()?;
    Ok((node_contributions, public))
}
