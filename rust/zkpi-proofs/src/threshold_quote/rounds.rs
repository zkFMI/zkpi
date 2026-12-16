use super::*;

#[derive(Clone, Debug)]
pub struct QuoteRound1Seals {
    pub party: PartyId,
    pub products: Vec<ProductRound1Seal>,
    pub ranges: Vec<RangeRound1Seal>,
    pub winner: OpeningRound1Seal,
}

#[derive(Clone, Debug)]
pub struct QuoteRound1 {
    pub party: PartyId,
    pub products: Vec<ProductRound1>,
    pub ranges: Vec<RangeRound1>,
    pub winner: OpeningRound1,
}

pub struct QuoteRound1Secrets {
    pub(super) party: PartyId,
    pub(super) products: Vec<ProductRound1Secret>,
    pub(super) ranges: Vec<RangeRound1Secret>,
    pub(super) winner: OpeningRound1Secret,
}

#[derive(Clone, Debug)]
pub struct QuoteChallenges {
    pub products: Vec<ProductChallenge>,
    pub ranges: Vec<RangeChallenge>,
    pub winner: OpeningChallenge,
}

#[derive(Clone, Debug)]
pub struct QuoteRound2 {
    pub party: PartyId,
    pub products: Vec<ProductRound2>,
    pub ranges: Vec<RangeRound2>,
    pub winner: OpeningRound2,
}

impl QuoteNodeContribution {
    pub(super) fn winner_contribution(
        &self,
        circuit: &QuoteCircuit,
    ) -> Result<OpeningNodeContribution, String> {
        let winner = self
            .key_wires
            .get(self.winner_index)
            .ok_or("winner index is outside the node's key vector")?
            .shifted(&circuit.key, &-Scalar::from(self.winner_value));
        let (value, blinding) = winner.own_evaluation();
        Ok(OpeningNodeContribution::new(self.party, value, blinding))
    }

    pub fn prepare_round1<R: RngCore + CryptoRng>(
        &self,
        circuit: &QuoteCircuit,
        public: &Public,
        context: &[u8],
        rng: &mut R,
    ) -> Result<(QuoteRound1Seals, QuoteRound1Secrets, QuoteRound1), String> {
        let proof_context = QuoteCircuit::statement_context(context, public);
        let products = self.product_contributions(circuit, public)?;
        let mut product_seals = Vec::with_capacity(products.len());
        let mut product_secrets = Vec::with_capacity(products.len());
        let mut product_rounds = Vec::with_capacity(products.len());
        for (index, (product, multiplicand)) in products.iter().enumerate() {
            let maker = index / PRODUCTS_PER_MAKER;
            let component = index % PRODUCTS_PER_MAKER;
            let round_context = product_round_context(&proof_context, maker, component);
            let (seal, secret, round) = prepare_product_round1(
                &circuit.key,
                product,
                multiplicand,
                &round_context,
                &mut *rng,
            );
            product_seals.push(seal);
            product_secrets.push(secret);
            product_rounds.push(round);
        }
        let ranges = self.range_contributions();
        let mut range_seals = Vec::with_capacity(ranges.len());
        let mut range_secrets = Vec::with_capacity(ranges.len());
        let mut range_rounds = Vec::with_capacity(ranges.len());
        for (index, range) in ranges.iter().enumerate() {
            let maker = index / LOCAL_RANGES_PER_MAKER;
            let component = index % LOCAL_RANGES_PER_MAKER;
            let range_context = quote_range_context(&proof_context, maker, component)?;
            let (seal, secret, round) =
                prepare_range_round1(&circuit.key, range, &range_context, &mut *rng);
            range_seals.push(seal);
            range_secrets.push(secret);
            range_rounds.push(round);
        }
        let winner = self.winner_contribution(circuit)?;
        let winner_context = winner_round_context(&proof_context);
        let (winner_seal, winner_secret, winner_round) =
            prepare_zero_opening_round1(&circuit.key, &winner, &winner_context, &mut *rng);
        Ok((
            QuoteRound1Seals {
                party: self.party,
                products: product_seals,
                ranges: range_seals,
                winner: winner_seal,
            },
            QuoteRound1Secrets {
                party: self.party,
                products: product_secrets,
                ranges: range_secrets,
                winner: winner_secret,
            },
            QuoteRound1 {
                party: self.party,
                products: product_rounds,
                ranges: range_rounds,
                winner: winner_round,
            },
        ))
    }

    pub fn answer_round1(
        &self,
        circuit: &QuoteCircuit,
        public: &Public,
        secrets: QuoteRound1Secrets,
        challenges: &QuoteChallenges,
    ) -> Result<QuoteRound2, String> {
        if secrets.party != self.party {
            return Err("quote round-one secrets belong to another node".into());
        }
        let products = self.product_contributions(circuit, public)?;
        let ranges = self.range_contributions();
        if products.len() != secrets.products.len()
            || products.len() != challenges.products.len()
            || ranges.len() != secrets.ranges.len()
            || ranges.len() != challenges.ranges.len()
        {
            return Err("quote challenge has a different relation layout".into());
        }
        let product_answers = products
            .into_iter()
            .zip(secrets.products)
            .zip(&challenges.products)
            .map(|(((product, _), secret), challenge)| {
                answer_product_challenge(&product, secret, challenge)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let range_answers = ranges
            .into_iter()
            .zip(secrets.ranges)
            .zip(&challenges.ranges)
            .map(|((range, secret), challenge)| answer_range_challenge(range, secret, challenge))
            .collect::<Result<Vec<_>, _>>()?;
        let winner = self.winner_contribution(circuit)?;
        let winner_answer = answer_opening_challenge(&winner, secrets.winner, &challenges.winner)?;
        Ok(QuoteRound2 {
            party: self.party,
            products: product_answers,
            ranges: range_answers,
            winner: winner_answer,
        })
    }
}

pub(super) fn check_quote_round_parties<T>(
    values: &[(PartyId, T)],
    quorum: &[PartyId],
    what: &str,
) -> Result<(), String> {
    let parties = values
        .iter()
        .map(|(party, _)| *party)
        .collect::<std::collections::BTreeSet<_>>();
    let expected = quorum
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    if values.len() != quorum.len() || parties != expected {
        return Err(format!("{what} do not exactly match the quote quorum"));
    }
    Ok(())
}

pub struct QuoteChallengeTranscript<'a> {
    pub rounds: &'a [QuoteRound1],
    pub seals: &'a [QuoteRound1Seals],
    pub quorum: &'a [PartyId],
    pub context: &'a [u8],
}

pub fn make_quote_challenges(
    circuit: &QuoteCircuit,
    statement: &QuoteNodeStatement,
    relations: &QuoteRelationStatements,
    public: &Public,
    transcript: QuoteChallengeTranscript<'_>,
) -> Result<QuoteChallenges, String> {
    let QuoteChallengeTranscript {
        rounds,
        seals,
        quorum,
        context,
    } = transcript;
    check_quote_round_parties(
        &rounds
            .iter()
            .map(|value| (value.party, ()))
            .collect::<Vec<_>>(),
        quorum,
        "quote round-one messages",
    )?;
    check_quote_round_parties(
        &seals
            .iter()
            .map(|value| (value.party, ()))
            .collect::<Vec<_>>(),
        quorum,
        "quote round-one seals",
    )?;
    let product_count = statement.maker_count * PRODUCTS_PER_MAKER;
    let range_count = statement.maker_count * LOCAL_RANGES_PER_MAKER;
    if relations.products.len() != product_count
        || relations.ranges.len() != range_count
        || rounds
            .iter()
            .any(|round| round.products.len() != product_count || round.ranges.len() != range_count)
        || seals
            .iter()
            .any(|seal| seal.products.len() != product_count || seal.ranges.len() != range_count)
    {
        return Err("quote proof rounds have different relation layouts".into());
    }
    let proof_context = QuoteCircuit::statement_context(context, public);
    let mut product_challenges = Vec::with_capacity(product_count);
    for index in 0..product_count {
        let maker = index / PRODUCTS_PER_MAKER;
        let component = index % PRODUCTS_PER_MAKER;
        let round_context = product_round_context(&proof_context, maker, component);
        let mut transcript = quote_product_transcript(&proof_context, maker, component)?;
        product_challenges.push(make_product_challenge_with_transcript(
            &relations.products[index],
            &rounds
                .iter()
                .map(|node| node.products[index].clone())
                .collect::<Vec<_>>(),
            &seals
                .iter()
                .map(|node| node.products[index].clone())
                .collect::<Vec<_>>(),
            quorum,
            &round_context,
            &mut transcript,
        )?);
    }
    let mut range_challenges = Vec::with_capacity(range_count);
    for index in 0..range_count {
        let maker = index / LOCAL_RANGES_PER_MAKER;
        let component = index % LOCAL_RANGES_PER_MAKER;
        let range_context = quote_range_context(&proof_context, maker, component)?;
        range_challenges.push(make_range_challenge(
            &statement.ranges[index],
            &rounds
                .iter()
                .map(|node| node.ranges[index].clone())
                .collect::<Vec<_>>(),
            &seals
                .iter()
                .map(|node| node.ranges[index].clone())
                .collect::<Vec<_>>(),
            quorum,
            &range_context,
        )?);
    }
    let winner = winner_statement(circuit, statement)?;
    let winner_context = winner_round_context(&proof_context);
    let mut winner_transcript = QuoteCircuit::whole(&proof_context, "winner");
    let winner_challenge = make_zero_opening_challenge_with_transcript(
        &winner.commitment,
        &rounds
            .iter()
            .map(|node| node.winner.clone())
            .collect::<Vec<_>>(),
        &seals
            .iter()
            .map(|node| node.winner.clone())
            .collect::<Vec<_>>(),
        quorum,
        &winner_context,
        &mut winner_transcript,
    )?;
    Ok(QuoteChallenges {
        products: product_challenges,
        ranges: range_challenges,
        winner: winner_challenge,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn assemble_quote_from_rounds(
    circuit: &QuoteCircuit,
    statement: &QuoteNodeStatement,
    relations: &QuoteRelationStatements,
    public: &Public,
    rounds: &[QuoteRound1],
    seals: &[QuoteRound1Seals],
    responses: &[QuoteRound2],
    quorum: &[PartyId],
    context: &[u8],
) -> Result<QuoteProof, String> {
    let challenges = make_quote_challenges(
        circuit,
        statement,
        relations,
        public,
        QuoteChallengeTranscript {
            rounds,
            seals,
            quorum,
            context,
        },
    )?;
    check_quote_round_parties(
        &responses
            .iter()
            .map(|value| (value.party, ()))
            .collect::<Vec<_>>(),
        quorum,
        "quote round-two responses",
    )?;
    if responses.iter().any(|response| {
        response.products.len() != challenges.products.len()
            || response.ranges.len() != challenges.ranges.len()
    }) {
        return Err("quote round-two responses have different relation layouts".into());
    }
    let proof_context = QuoteCircuit::statement_context(context, public);
    let mut product_proofs = Vec::with_capacity(challenges.products.len());
    for index in 0..challenges.products.len() {
        let maker = index / PRODUCTS_PER_MAKER;
        let component = index % PRODUCTS_PER_MAKER;
        let round_context = product_round_context(&proof_context, maker, component);
        let mut transcript = quote_product_transcript(&proof_context, maker, component)?;
        product_proofs.push(assemble_product_from_rounds_with_transcript(
            &circuit.key,
            &relations.products[index],
            &rounds
                .iter()
                .map(|node| node.products[index].clone())
                .collect::<Vec<_>>(),
            &seals
                .iter()
                .map(|node| node.products[index].clone())
                .collect::<Vec<_>>(),
            &responses
                .iter()
                .map(|node| node.products[index].clone())
                .collect::<Vec<_>>(),
            quorum,
            &round_context,
            &mut transcript,
        )?);
    }
    let mut range_proofs = Vec::with_capacity(challenges.ranges.len());
    for index in 0..challenges.ranges.len() {
        let maker = index / LOCAL_RANGES_PER_MAKER;
        let component = index % LOCAL_RANGES_PER_MAKER;
        let range_context = quote_range_context(&proof_context, maker, component)?;
        range_proofs.push(assemble_range_from_rounds(
            &circuit.key,
            &statement.ranges[index],
            &relations.ranges[index],
            &rounds
                .iter()
                .map(|node| node.ranges[index].clone())
                .collect::<Vec<_>>(),
            &seals
                .iter()
                .map(|node| node.ranges[index].clone())
                .collect::<Vec<_>>(),
            &responses
                .iter()
                .map(|node| node.ranges[index].clone())
                .collect::<Vec<_>>(),
            quorum,
            &range_context,
        )?);
    }
    let winner = winner_statement(circuit, statement)?;
    let winner_context = winner_round_context(&proof_context);
    let mut winner_transcript = QuoteCircuit::whole(&proof_context, "winner");
    let winner_opening = assemble_zero_opening_from_rounds_with_transcript(
        &circuit.key,
        &winner.commitment,
        &winner.coefficient_commitments,
        &rounds
            .iter()
            .map(|node| node.winner.clone())
            .collect::<Vec<_>>(),
        &seals
            .iter()
            .map(|node| node.winner.clone())
            .collect::<Vec<_>>(),
        &responses
            .iter()
            .map(|node| node.winner.clone())
            .collect::<Vec<_>>(),
        quorum,
        &winner_context,
        &mut winner_transcript,
    )?;
    let wire = |maker: usize, offset: usize| -> RistrettoPoint {
        statement.wires[1 + maker * LOCAL_WIRES_PER_MAKER + offset].commitment
    };
    let mut maker_proofs = Vec::with_capacity(statement.maker_count);
    let mut minimality = Vec::with_capacity(statement.maker_count);
    let mut key_commitments = Vec::with_capacity(statement.maker_count);
    for maker in 0..statement.maker_count {
        let product = maker * PRODUCTS_PER_MAKER;
        let range = maker * LOCAL_RANGES_PER_MAKER;
        let fits_holds = wire(maker, 12);
        let fits_product = wire(maker, 13);
        let fresh_holds = wire(maker, 15);
        let fresh_product = wire(maker, 16);
        let cost = wire(maker, 20);
        maker_proofs.push(MakerProof {
            depth: product_proofs[product].clone(),
            skew: product_proofs[product + 1].clone(),
            gate_cost: product_proofs[product + 10].clone(),
            eligibility: EligibilityProof::Threshold {
                fits: Box::new(range_proofs[range].clone()),
                fresh: Box::new(range_proofs[range + 1].clone()),
            },
            active_bit: BitValidityProof::Square(product_proofs[product + 6].clone()),
            reference_bit: BitValidityProof::Square(product_proofs[product + 7].clone()),
            fits_gate: Gate {
                commitment: fits_holds,
                bit_proof: BitValidityProof::Square(product_proofs[product + 2].clone()),
                product: product_proofs[product + 3].clone(),
                product_commitment: fits_product,
                witness_commitment: statement.ranges[range].commitment,
            },
            fresh_gate: Gate {
                commitment: fresh_holds,
                bit_proof: BitValidityProof::Square(product_proofs[product + 4].clone()),
                product: product_proofs[product + 5].clone(),
                product_commitment: fresh_product,
                witness_commitment: statement.ranges[range + 1].commitment,
            },
            conjunction: (
                product_proofs[product + 8].clone(),
                product_proofs[product + 9].clone(),
            ),
            commitments: MakerCommitments {
                slope: wire(maker, 2),
                invcoef: wire(maker, 3),
                inv: wire(maker, 4),
                depth: wire(maker, 9),
                skew: wire(maker, 10),
                fits: wire(maker, 11),
                fresh: wire(maker, 6) - circuit.key.g * scalar(public.now),
                active: wire(maker, 7),
                ok: wire(maker, 18),
                fresh_strict: wire(maker, 14),
                both: wire(maker, 17),
                cost,
                gated: wire(maker, 19),
                shifted_cost: cost - circuit.key.g * scalar(public.sentinel),
            },
        });
        minimality.push(range_proofs[range + 2].clone());
        key_commitments.push(wire(maker, 21));
    }
    let proof = QuoteProof {
        winner_index: statement.winner_index,
        winner_value: statement.winner_value,
        maker_proofs,
        winner_opening,
        minimality: MinimalityProof::Threshold(minimality),
        key_commitments,
    };
    circuit
        .verify(&proof, public, context)
        .map_err(|error| format!("assembled distributed quote proof is invalid: {error:?}"))?;
    Ok(proof)
}
