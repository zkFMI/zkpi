use super::*;

pub(super) struct Dealer<'a, R> {
    pub(super) key: &'a Pedersen,
    pub(super) parties: &'a [PartyId],
    pub(super) threshold: usize,
    pub(super) rng: &'a mut R,
}

impl<R: RngCore + CryptoRng> Dealer<'_, R> {
    pub(super) fn random_scalar(&mut self) -> Scalar {
        Scalar::random(&mut *self.rng)
    }

    pub(super) fn wire(&mut self, value: i64, blinding: Scalar) -> Result<Shared, String> {
        let value = scalar(value);
        let shared = deal(
            self.key,
            &value,
            &blinding,
            self.parties,
            self.threshold,
            &mut *self.rng,
        )?;
        Ok(Shared {
            commitment: shared.commitment,
            value: shared.value_shares,
            blinding: shared.blinding_shares,
            coefficient_commitments: shared.coefficient_commitments,
        })
    }

    pub(super) fn cross(
        &mut self,
        output_blinding: &Scalar,
        first_blinding: &Scalar,
        second_value: &Scalar,
    ) -> Result<ScalarShares, String> {
        share_scalar(
            &(output_blinding - first_blinding * second_value),
            self.parties,
            self.threshold,
            &mut *self.rng,
        )
    }

    pub(super) fn square_cross(
        &mut self,
        blinding: &Scalar,
        bit: bool,
    ) -> Result<ScalarShares, String> {
        self.square_cross_scalar(blinding, &Scalar::from(u64::from(bit)))
    }

    pub(super) fn square_cross_scalar(
        &mut self,
        blinding: &Scalar,
        bit: &Scalar,
    ) -> Result<ScalarShares, String> {
        share_scalar(
            &(blinding * (Scalar::ONE - bit)),
            self.parties,
            self.threshold,
            &mut *self.rng,
        )
    }

    #[cfg(any())]
    pub(super) fn blinded(
        &mut self,
        value: &ScalarShares,
        quorum: &[PartyId],
    ) -> Result<(Shared, ScalarShares), String> {
        let blinding = self.random_scalar();
        let blinding_shares =
            share_scalar(&blinding, self.parties, self.threshold, &mut *self.rng)?;
        let commitment = commitment_from_shares(self.key, value, &blinding_shares, quorum)?;
        let public_evaluations = value
            .iter()
            .map(|(party, value)| (*party, self.key.commit(value, &blinding_shares[party])))
            .collect();
        let coefficient_commitments =
            coefficient_commitments_from_evaluations(&public_evaluations, self.threshold)?;
        Ok((
            Shared {
                commitment,
                value: value.clone(),
                blinding: blinding_shares.clone(),
                coefficient_commitments,
            },
            blinding_shares,
        ))
    }
}

#[derive(Clone, Debug)]
pub(super) struct DealerPolicyShares {
    pub ask_level: Shared,
    pub spread: Shared,
    pub slope: Shared,
    pub invcoef: Shared,
    pub inv: Shared,
    pub maxqty: Shared,
    pub expiry: Shared,
    pub active: Shared,
    pub use_ref: Shared,
}

impl DealerPolicyShares {
    #[cfg(any())]
    pub(super) fn wires(&self) -> [&Shared; 9] {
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
pub(super) struct DealerGateShares {
    pub value: Shared,
    pub holds: Shared,
    pub holds_cross: ScalarShares,
    pub product: Shared,
    pub product_cross: ScalarShares,
    pub witness: Shared,
    pub bits: ValueShares,
    pub(super) holds_blinding: Scalar,
}

#[derive(Clone, Debug)]
pub(super) struct DealerMakerShares {
    pub fields: DealerPolicyShares,
    pub depth: Shared,
    pub depth_cross: ScalarShares,
    pub skew: Shared,
    pub skew_cross: ScalarShares,
    pub fits: DealerGateShares,
    pub fresh: DealerGateShares,
    pub active_cross: ScalarShares,
    pub reference_cross: ScalarShares,
    pub both: Shared,
    pub both_cross: ScalarShares,
    pub ok: Shared,
    pub ok_cross: ScalarShares,
    pub gated: Shared,
    pub gated_cross: ScalarShares,
    pub cost: Shared,
    pub shifted_cost: Shared,
    pub packed: Shared,
}

impl DealerMakerShares {
    #[cfg(any())]
    pub(super) fn shared_wires(&self) -> Vec<&Shared> {
        let mut wires = self.fields.wires().to_vec();
        wires.extend([
            &self.depth,
            &self.skew,
            &self.both,
            &self.ok,
            &self.gated,
            &self.cost,
            &self.shifted_cost,
            &self.packed,
            &self.fits.value,
            &self.fits.holds,
            &self.fits.product,
            &self.fits.witness,
            &self.fresh.value,
            &self.fresh.holds,
            &self.fresh.product,
            &self.fresh.witness,
        ]);
        wires
    }
}

#[derive(Clone, Debug)]
pub(super) struct DealerQuoteShares {
    pub qty: Shared,
    pub makers: Vec<DealerMakerShares>,
    pub winner_index: usize,
    pub winner_value: u64,
    pub minimality: Vec<ValueShares>,
    pub key_wires: Vec<Shared>,
    pub threshold: usize,
    pub parties: Vec<PartyId>,
}

impl DealerQuoteShares {
    pub(super) fn node_contributions(&self) -> Result<Vec<QuoteNodeContribution>, String> {
        self.parties
            .iter()
            .map(|party| self.node_contribution(*party))
            .collect()
    }

    pub(super) fn node_contribution(
        &self,
        party: PartyId,
    ) -> Result<QuoteNodeContribution, String> {
        Ok(QuoteNodeContribution {
            party,
            qty: self
                .qty
                .node_share(party)
                .ok_or_else(|| format!("quantity omitted party {party}"))?,
            makers: self
                .makers
                .iter()
                .map(|maker| node_maker(maker, party))
                .collect::<Result<Vec<_>, _>>()?,
            winner_index: self.winner_index,
            winner_value: self.winner_value,
            minimality: self
                .minimality
                .iter()
                .map(|range| {
                    range
                        .node_contribution(party)
                        .ok_or_else(|| format!("minimality range omitted party {party}"))
                })
                .collect::<Result<Vec<_>, _>>()?,
            key_wires: self
                .key_wires
                .iter()
                .map(|wire| {
                    wire.node_share(party)
                        .ok_or_else(|| format!("key wire omitted party {party}"))
                })
                .collect::<Result<Vec<_>, _>>()?,
            threshold: self.threshold,
            parties: self.parties.clone(),
        })
    }
}

#[derive(Clone, Debug)]
pub(super) struct NodePolicyShares {
    pub(super) ask_level: NodeShared,
    pub(super) spread: NodeShared,
    pub(super) slope: NodeShared,
    pub(super) invcoef: NodeShared,
    pub(super) inv: NodeShared,
    pub(super) maxqty: NodeShared,
    pub(super) expiry: NodeShared,
    pub(super) active: NodeShared,
    pub(super) use_ref: NodeShared,
}

impl NodePolicyShares {
    pub(super) fn wires(&self) -> [&NodeShared; 9] {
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
pub(super) struct NodeGateShares {
    pub(super) value: NodeShared,
    pub(super) holds: NodeShared,
    pub(super) holds_cross: Scalar,
    pub(super) product: NodeShared,
    pub(super) product_cross: Scalar,
    pub(super) witness: NodeShared,
    pub(super) bits: NodeValueShares,
}

#[derive(Clone, Debug)]
pub(super) struct NodeMakerShares {
    pub(super) fields: NodePolicyShares,
    pub(super) depth: NodeShared,
    pub(super) depth_cross: Scalar,
    pub(super) skew: NodeShared,
    pub(super) skew_cross: Scalar,
    pub(super) fits: NodeGateShares,
    pub(super) fresh: NodeGateShares,
    pub(super) active_cross: Scalar,
    pub(super) reference_cross: Scalar,
    pub(super) both: NodeShared,
    pub(super) both_cross: Scalar,
    pub(super) ok: NodeShared,
    pub(super) ok_cross: Scalar,
    pub(super) gated: NodeShared,
    pub(super) gated_cross: Scalar,
    pub(super) cost: NodeShared,
    pub(super) shifted_cost: NodeShared,
    pub(super) packed: NodeShared,
}

impl NodeMakerShares {
    pub(super) fn shared_wires(&self) -> Vec<&NodeShared> {
        let mut wires = self.fields.wires().to_vec();
        wires.extend([
            &self.depth,
            &self.skew,
            &self.both,
            &self.ok,
            &self.gated,
            &self.cost,
            &self.shifted_cost,
            &self.packed,
            &self.fits.value,
            &self.fits.holds,
            &self.fits.product,
            &self.fits.witness,
            &self.fresh.value,
            &self.fresh.holds,
            &self.fresh.product,
            &self.fresh.witness,
        ]);
        wires
    }
}

/// Exactly one party's private quote material plus the public commitments.
/// No field is a map keyed by another party.
#[derive(Clone, Debug)]
pub struct QuoteNodeContribution {
    pub(super) party: PartyId,
    pub(super) qty: NodeShared,
    pub(super) makers: Vec<NodeMakerShares>,
    pub(super) winner_index: usize,
    pub(super) winner_value: u64,
    pub(super) minimality: Vec<NodeValueShares>,
    pub(super) key_wires: Vec<NodeShared>,
    pub(super) threshold: usize,
    pub(super) parties: Vec<PartyId>,
}

impl QuoteNodeContribution {
    pub fn party(&self) -> PartyId {
        self.party
    }

    pub fn node_view(&self) -> NodeQuoteView {
        let wires = self.shared_wires();
        let (wire_shares, wire_blinding_shares): (Vec<_>, Vec<_>) =
            wires.iter().map(|wire| wire.own_evaluation()).unzip();
        let mut range_bit_shares = Vec::new();
        let mut range_bit_blinding_shares = Vec::new();
        let mut cross_shares = self
            .makers
            .iter()
            .flat_map(|maker| {
                [
                    maker.depth_cross,
                    maker.skew_cross,
                    maker.fits.holds_cross,
                    maker.fits.product_cross,
                    maker.fresh.holds_cross,
                    maker.fresh.product_cross,
                    maker.active_cross,
                    maker.reference_cross,
                    maker.both_cross,
                    maker.ok_cross,
                    maker.gated_cross,
                ]
            })
            .collect::<Vec<_>>();
        for range in self
            .makers
            .iter()
            .flat_map(|maker| [&maker.fits.bits, &maker.fresh.bits])
            .chain(self.minimality.iter())
        {
            for (value, blinding, cross) in range.bit_evaluations() {
                range_bit_shares.push(value);
                range_bit_blinding_shares.push(blinding);
                cross_shares.push(cross);
            }
        }
        NodeQuoteView {
            party: self.party,
            wire_shares,
            wire_blinding_shares,
            range_bit_shares,
            range_bit_blinding_shares,
            cross_shares,
        }
    }

    pub(super) fn shared_wires(&self) -> Vec<&NodeShared> {
        let mut wires = vec![&self.qty];
        for maker in &self.makers {
            wires.extend(maker.shared_wires());
        }
        wires.extend(self.key_wires.iter());
        wires
    }
}

/// Compatibility name for callers written before quote handoffs were made
/// explicitly recipient-scoped.  One value is still exactly one node's
/// contribution; it is not an aggregate share container.
pub type QuoteShares = QuoteNodeContribution;

/// Everything one hostile node legitimately receives.  Each vector contains
/// only evaluations at `party`; public commitments are obtained from `Public`.
#[derive(Clone, Debug)]
pub struct NodeQuoteView {
    pub party: PartyId,
    pub wire_shares: Vec<Scalar>,
    pub wire_blinding_shares: Vec<Scalar>,
    pub range_bit_shares: Vec<Scalar>,
    pub range_bit_blinding_shares: Vec<Scalar>,
    pub cross_shares: Vec<Scalar>,
}
