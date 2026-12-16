use super::*;

/// Party-local quote material read from one MPC persistence file.  Every
/// committed wire is represented by exactly one Shamir evaluation and its
/// Pedersen-blinding evaluation; no map of other parties' shares can be stored
/// in this type.
#[derive(Clone, Debug)]
pub struct LocalQuotePolicyInput {
    pub ask_level: LocalShared,
    pub spread: LocalShared,
    pub slope: LocalShared,
    pub invcoef: LocalShared,
    pub inv: LocalShared,
    pub maxqty: LocalShared,
    pub expiry: LocalShared,
    pub active: LocalShared,
    pub use_ref: LocalShared,
}

impl LocalQuotePolicyInput {
    pub(super) fn wires(&self) -> [&LocalShared; 9] {
        [
            &self.ask_level,
            &self.spread,
            &self.slope,
            &self.invcoef,
            &self.inv,
            &self.maxqty,
            &self.expiry,
            &self.active,
            &self.use_ref,
        ]
    }
}

#[derive(Clone, Debug)]
pub struct LocalQuoteGateInput {
    pub value: LocalShared,
    pub holds: LocalShared,
    pub holds_cross: Scalar,
    pub product: LocalShared,
    pub product_cross: Scalar,
    /// Bit decomposition of `2 * product - value + holds - 1`.
    pub witness: LocalRangeShares,
}

#[derive(Clone, Debug)]
pub struct LocalQuoteMakerInput {
    pub fields: LocalQuotePolicyInput,
    pub depth: LocalShared,
    pub depth_cross: Scalar,
    pub skew: LocalShared,
    pub skew_cross: Scalar,
    pub fits: LocalQuoteGateInput,
    pub fresh: LocalQuoteGateInput,
    pub active_cross: Scalar,
    pub reference_cross: Scalar,
    pub both: LocalShared,
    pub both_cross: Scalar,
    pub ok: LocalShared,
    pub ok_cross: Scalar,
    pub gated: LocalShared,
    pub gated_cross: Scalar,
    pub cost: LocalShared,
    pub packed: LocalShared,
    pub minimality: LocalRangeShares,
}

impl LocalQuoteMakerInput {
    pub(super) fn wires(&self) -> Vec<&LocalShared> {
        let mut wires = self.fields.wires().to_vec();
        wires.extend([
            &self.depth,
            &self.skew,
            &self.fits.value,
            &self.fits.holds,
            &self.fits.product,
            &self.fresh.value,
            &self.fresh.holds,
            &self.fresh.product,
            &self.both,
            &self.ok,
            &self.gated,
            &self.cost,
            &self.packed,
        ]);
        wires
    }

    pub(super) fn ranges(&self) -> [&LocalRangeShares; 3] {
        [&self.fits.witness, &self.fresh.witness, &self.minimality]
    }
}

pub(super) const LOCAL_WIRES_PER_MAKER: usize = 22;
pub(super) const LOCAL_RANGES_PER_MAKER: usize = 3;

#[derive(Clone, Debug)]
pub struct LocalQuoteNode {
    pub(super) party: PartyId,
    pub(super) qty: LocalShared,
    pub(super) makers: Vec<LocalQuoteMakerInput>,
    pub(super) threshold: usize,
    pub(super) parties: Vec<PartyId>,
}

impl LocalQuoteNode {
    pub fn new(
        qty: LocalShared,
        makers: Vec<LocalQuoteMakerInput>,
        parties: Vec<PartyId>,
        threshold: usize,
    ) -> Result<Self, String> {
        if makers.is_empty() {
            return Err("a local quote handoff needs at least one maker".into());
        }
        let party = qty.party();
        if parties.len() <= threshold
            || !parties.contains(&party)
            || parties
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != parties.len()
            || parties.contains(&0)
        {
            return Err("the local quote committee is malformed".into());
        }
        if makers.iter().any(|maker| {
            maker.wires().iter().any(|wire| wire.party() != party)
                || maker.ranges().iter().any(|range| range.party() != party)
        }) {
            return Err("a local quote handoff mixes material from different parties".into());
        }
        Ok(Self {
            party,
            qty,
            makers,
            threshold,
            parties,
        })
    }

    pub fn party(&self) -> PartyId {
        self.party
    }

    pub(super) fn wires(&self) -> Vec<&LocalShared> {
        let mut wires = vec![&self.qty];
        for maker in &self.makers {
            wires.extend(maker.wires());
        }
        wires
    }

    pub(super) fn ranges(&self) -> Vec<&LocalRangeShares> {
        self.makers
            .iter()
            .flat_map(LocalQuoteMakerInput::ranges)
            .collect()
    }

    pub fn evaluations(&self, key: &Pedersen) -> QuoteNodeEvaluations {
        QuoteNodeEvaluations {
            party: self.party,
            wires: self
                .wires()
                .into_iter()
                .map(|wire| wire.evaluation(key))
                .collect(),
            ranges: self
                .ranges()
                .into_iter()
                .map(|range| range.evaluations(key))
                .collect(),
        }
    }

    /// Bind this node's private evaluations to a statement reconstructed only
    /// from public group points.  The returned contribution remains in this
    /// process and is suitable for the public multi-round proof APIs.
    pub fn bind(
        self,
        key: &Pedersen,
        statement: &QuoteNodeStatement,
    ) -> Result<QuoteNodeContribution, String> {
        if self.threshold != statement.threshold
            || self.parties != statement.parties
            || self.makers.len() != statement.maker_count
        {
            return Err(
                "the local quote handoff and public statement have different shapes".into(),
            );
        }
        let local_wires = self.wires();
        if local_wires.len() != statement.wires.len() {
            return Err("the local quote handoff has the wrong wire count".into());
        }
        // Consume the local inputs only after the shape check above.
        let LocalQuoteNode {
            party,
            qty,
            makers,
            threshold,
            parties,
        } = self;
        let mut wire_statements = statement.wires.iter();
        let qty = qty.bind(
            key,
            wire_statements
                .next()
                .ok_or("the quote statement omitted quantity")?,
        )?;
        let mut ranges = statement.ranges.iter();
        let mut bound_makers = Vec::with_capacity(makers.len());
        let mut minimality = Vec::with_capacity(makers.len());
        let mut key_wires = Vec::with_capacity(makers.len());
        for maker in makers {
            let mut bind_wire = |wire: LocalShared| -> Result<NodeShared, String> {
                wire.bind(
                    key,
                    wire_statements
                        .next()
                        .ok_or("the quote statement omitted a maker wire")?,
                )
            };
            let fields = NodePolicyShares {
                ask_level: bind_wire(maker.fields.ask_level)?,
                spread: bind_wire(maker.fields.spread)?,
                slope: bind_wire(maker.fields.slope)?,
                invcoef: bind_wire(maker.fields.invcoef)?,
                inv: bind_wire(maker.fields.inv)?,
                maxqty: bind_wire(maker.fields.maxqty)?,
                expiry: bind_wire(maker.fields.expiry)?,
                active: bind_wire(maker.fields.active)?,
                use_ref: bind_wire(maker.fields.use_ref)?,
            };
            let depth = bind_wire(maker.depth)?;
            let skew = bind_wire(maker.skew)?;
            let fits_value = bind_wire(maker.fits.value)?;
            let fits_holds = bind_wire(maker.fits.holds)?;
            let fits_product = bind_wire(maker.fits.product)?;
            let fresh_value = bind_wire(maker.fresh.value)?;
            let fresh_holds = bind_wire(maker.fresh.holds)?;
            let fresh_product = bind_wire(maker.fresh.product)?;
            let both = bind_wire(maker.both)?;
            let ok = bind_wire(maker.ok)?;
            let gated = bind_wire(maker.gated)?;
            let cost = bind_wire(maker.cost)?;
            let packed = bind_wire(maker.packed)?;
            let fits_bits = maker.fits.witness.bind(
                key,
                ranges
                    .next()
                    .ok_or("the quote statement omitted the fits range")?,
            )?;
            let fresh_bits = maker.fresh.witness.bind(
                key,
                ranges
                    .next()
                    .ok_or("the quote statement omitted the freshness range")?,
            )?;
            let minimum = maker.minimality.bind(
                key,
                ranges
                    .next()
                    .ok_or("the quote statement omitted a minimality range")?,
            )?;
            let shifted_cost = cost.shifted(key, &-scalar(statement.sentinel));
            let fits = NodeGateShares {
                value: fits_value,
                holds: fits_holds,
                holds_cross: maker.fits.holds_cross,
                product: fits_product,
                product_cross: maker.fits.product_cross,
                witness: fits_bits.as_node_shared(),
                bits: fits_bits,
            };
            let fresh = NodeGateShares {
                value: fresh_value,
                holds: fresh_holds,
                holds_cross: maker.fresh.holds_cross,
                product: fresh_product,
                product_cross: maker.fresh.product_cross,
                witness: fresh_bits.as_node_shared(),
                bits: fresh_bits,
            };
            key_wires.push(packed.clone());
            minimality.push(minimum);
            bound_makers.push(NodeMakerShares {
                fields,
                depth,
                depth_cross: maker.depth_cross,
                skew,
                skew_cross: maker.skew_cross,
                fits,
                fresh,
                active_cross: maker.active_cross,
                reference_cross: maker.reference_cross,
                both,
                both_cross: maker.both_cross,
                ok,
                ok_cross: maker.ok_cross,
                gated,
                gated_cross: maker.gated_cross,
                cost,
                shifted_cost,
                packed,
            });
        }
        if wire_statements.next().is_some() || ranges.next().is_some() {
            return Err("the quote statement contains unused wires".into());
        }
        Ok(QuoteNodeContribution {
            party,
            qty,
            makers: bound_makers,
            winner_index: statement.winner_index,
            winner_value: statement.winner_value,
            minimality,
            key_wires,
            threshold,
            parties,
        })
    }
}
