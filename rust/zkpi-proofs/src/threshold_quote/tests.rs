use super::*;

#[cfg(test)]
mod process_round_tests {
    use super::*;
    use rand_core::OsRng;

    fn local_wire(wire: &NodeShared, threshold: usize) -> LocalShared {
        let (value, blinding) = wire.own_evaluation();
        LocalShared::new(wire.party(), value, blinding, threshold).unwrap()
    }

    fn local_range(range: &NodeValueShares, threshold: usize) -> LocalRangeShares {
        let (value, blinding) = range.own_evaluation();
        LocalRangeShares::new(
            range.party(),
            value,
            blinding,
            range.bit_evaluations(),
            threshold,
        )
        .unwrap()
    }

    fn local_node(node: &QuoteNodeContribution) -> LocalQuoteNode {
        let makers = node
            .makers
            .iter()
            .zip(&node.minimality)
            .map(|(maker, minimum)| LocalQuoteMakerInput {
                fields: LocalQuotePolicyInput {
                    ask_level: local_wire(&maker.fields.ask_level, node.threshold),
                    spread: local_wire(&maker.fields.spread, node.threshold),
                    slope: local_wire(&maker.fields.slope, node.threshold),
                    invcoef: local_wire(&maker.fields.invcoef, node.threshold),
                    inv: local_wire(&maker.fields.inv, node.threshold),
                    maxqty: local_wire(&maker.fields.maxqty, node.threshold),
                    expiry: local_wire(&maker.fields.expiry, node.threshold),
                    active: local_wire(&maker.fields.active, node.threshold),
                    use_ref: local_wire(&maker.fields.use_ref, node.threshold),
                },
                depth: local_wire(&maker.depth, node.threshold),
                depth_cross: maker.depth_cross,
                skew: local_wire(&maker.skew, node.threshold),
                skew_cross: maker.skew_cross,
                fits: LocalQuoteGateInput {
                    value: local_wire(&maker.fits.value, node.threshold),
                    holds: local_wire(&maker.fits.holds, node.threshold),
                    holds_cross: maker.fits.holds_cross,
                    product: local_wire(&maker.fits.product, node.threshold),
                    product_cross: maker.fits.product_cross,
                    witness: local_range(&maker.fits.bits, node.threshold),
                },
                fresh: LocalQuoteGateInput {
                    value: local_wire(&maker.fresh.value, node.threshold),
                    holds: local_wire(&maker.fresh.holds, node.threshold),
                    holds_cross: maker.fresh.holds_cross,
                    product: local_wire(&maker.fresh.product, node.threshold),
                    product_cross: maker.fresh.product_cross,
                    witness: local_range(&maker.fresh.bits, node.threshold),
                },
                active_cross: maker.active_cross,
                reference_cross: maker.reference_cross,
                both: local_wire(&maker.both, node.threshold),
                both_cross: maker.both_cross,
                ok: local_wire(&maker.ok, node.threshold),
                ok_cross: maker.ok_cross,
                gated: local_wire(&maker.gated, node.threshold),
                gated_cross: maker.gated_cross,
                cost: local_wire(&maker.cost, node.threshold),
                packed: local_wire(&maker.packed, node.threshold),
                minimality: local_range(minimum, node.threshold),
            })
            .collect();
        LocalQuoteNode::new(
            local_wire(&node.qty, node.threshold),
            makers,
            node.parties.clone(),
            node.threshold,
        )
        .unwrap()
    }

    #[test]
    fn process_isolated_rounds_produce_the_ordinary_quote_proof() {
        let circuit = QuoteCircuit::new(8, 12);
        let parties = vec![1, 2, 3, 4, 5, 6, 7];
        let threshold = 2;
        let makers = (0..2)
            .map(|index| MakerWitness {
                ask_level: 10_000 + index * 5,
                spread: 20,
                slope: 1 + index,
                invcoef: 1,
                inv: 3,
                maxqty: 500,
                expiry: 2_000,
                active: true,
                blindings: Registered::fresh(&mut OsRng),
            })
            .collect::<Vec<_>>();
        let (dealt, public) = deal_quote_shares(
            &circuit,
            &makers,
            100,
            0,
            1_000,
            1 << 20,
            8,
            &parties,
            threshold,
            [7; 32],
            42,
            &mut OsRng,
        )
        .unwrap();
        let local = dealt.iter().map(local_node).collect::<Vec<_>>();
        let evaluations = local
            .iter()
            .map(|node| node.evaluations(&circuit.key))
            .collect::<Vec<_>>();
        let statement = quote_statement_from_evaluations(
            &circuit,
            &evaluations,
            &public,
            dealt[0].winner_index,
            dealt[0].winner_value,
            &parties,
            threshold,
        )
        .unwrap();
        let bound = local
            .into_iter()
            .map(|node| node.bind(&circuit.key, &statement))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let relation_evaluations = bound
            .iter()
            .map(|node| node.relation_evaluations(&circuit, &public))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let relations = quote_relation_statements_from_evaluations(
            &circuit,
            &statement,
            &public,
            &relation_evaluations,
        )
        .unwrap();
        let quorum = vec![1, 3, 6];
        let selected = quorum
            .iter()
            .map(|party| &bound[party - 1])
            .collect::<Vec<_>>();
        let prepared = selected
            .iter()
            .map(|node| {
                node.prepare_round1(&circuit, &public, b"process-isolated-quote", &mut OsRng)
            })
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let seals = prepared
            .iter()
            .map(|(seal, _, _)| seal.clone())
            .collect::<Vec<_>>();
        let rounds = prepared
            .iter()
            .map(|(_, _, round)| round.clone())
            .collect::<Vec<_>>();
        let challenges = make_quote_challenges(
            &circuit,
            &statement,
            &relations,
            &public,
            QuoteChallengeTranscript {
                rounds: &rounds,
                seals: &seals,
                quorum: &quorum,
                context: b"process-isolated-quote",
            },
        )
        .unwrap();
        let responses = selected
            .into_iter()
            .zip(prepared.into_iter().map(|(_, secret, _)| secret))
            .map(|(node, secret)| node.answer_round1(&circuit, &public, secret, &challenges))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let proof = assemble_quote_from_rounds(
            &circuit,
            &statement,
            &relations,
            &public,
            &rounds,
            &seals,
            &responses,
            &quorum,
            b"process-isolated-quote",
        )
        .unwrap();
        assert_eq!(
            circuit.verify(&proof, &public, b"process-isolated-quote"),
            Ok(())
        );
    }
}
