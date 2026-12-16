use super::*;

/// Assemble and independently verify a complete-quote proof from seven
/// resident proof parties.
/// Public preparation retained until the challenge window closes. Creating
/// it does not execute the joint proof or consume proof-round nonces.
pub struct PreparedQuote {
    pub(super) statement: zkpi_proofs::threshold_quote::QuoteNodeStatement,
    pub(super) relations: zkpi_proofs::threshold_quote::QuoteRelationStatements,
    pub(super) quote_context: [u8; 32],
}

pub fn prove_complete_quote<T: ProofPartyRpc + Send>(
    parties: &mut [T],
    request: &CompleteQuoteRequest,
) -> Result<QuoteVerificationBundle, String> {
    let prepared = prepare_complete_quote(parties, request)?;
    prove_prepared_quote(parties, request, prepared)
}

pub fn prepare_complete_quote<T: ProofPartyRpc + Send>(
    parties: &mut [T],
    request: &CompleteQuoteRequest,
) -> Result<PreparedQuote, String> {
    request.validate()?;
    if parties.len() != COMMITTEE_SIZE {
        return Err("complete quote proof requires exactly seven parties".into());
    }
    let circuit = QuoteCircuit::try_new(request.eligibility_bits - 2, request.span_bits)
        .map_err(str::to_string)?;
    let quote_context = complete_quote_context(request.job_id, request.request_context);
    let evaluation_wires = map_parties(parties, |party| {
        party
            .call(
                "quote_evaluations",
                json!({"job_id": hex::encode(request.job_id)}),
            )
            .and_then(|value| public_wire(&value, "quote evaluation"))
    })?;
    let evaluations = evaluation_wires
        .iter()
        .map(|raw| match decode_quote(raw)? {
            QuoteEnvelope {
                job_id,
                message: QuoteMessage::Evaluations(value),
            } if job_id == request.job_id => Ok(value),
            _ => Err("quote proof party returned another evaluation type".into()),
        })
        .collect::<Result<Vec<_>, String>>()?;
    let committee = (1..=parties.len()).collect::<Vec<_>>();
    let statement = quote_statement_from_evaluations(
        &circuit,
        &evaluations,
        &request.public,
        request.winner_index,
        request.winner_value,
        &committee,
        SHAMIR_THRESHOLD,
    )?;
    let public = public_json(request);
    let relation_wires = map_parties(parties, |party| {
        let value = party.call(
            "quote_bind",
            json!({
                "job_id": hex::encode(request.job_id),
                "evaluations": wire_array(&evaluation_wires),
                "public": public.clone(),
                "quote_context": BASE64.encode(quote_context),
            }),
        )?;
        public_wire(&value, "quote relation evaluation")
    })?;
    let relation_evaluations = relation_wires
        .iter()
        .map(|raw| match decode_quote(raw)? {
            QuoteEnvelope {
                job_id,
                message: QuoteMessage::RelationEvaluations(value),
            } if job_id == request.job_id => Ok(value),
            _ => Err("quote proof party returned another relation type".into()),
        })
        .collect::<Result<Vec<_>, String>>()?;
    let relations = quote_relation_statements_from_evaluations(
        &circuit,
        &statement,
        &request.public,
        &relation_evaluations,
    )?;
    map_parties(parties, |party| {
        let value = party.call(
            "quote_relation_bind",
            json!({
                "job_id": hex::encode(request.job_id),
                "evaluations": wire_array(&relation_wires),
            }),
        )?;
        if value.get("bound").and_then(Value::as_bool) != Some(true) {
            return Err("quote proof party did not bind its relation statement".into());
        }
        Ok(())
    })?;

    Ok(PreparedQuote {
        statement,
        relations,
        quote_context,
    })
}

/// Execute the original joint proof only when requested, including a
/// challenge to an already-proposed optimistic quote.
pub fn prove_prepared_quote<T: ProofPartyRpc + Send>(
    parties: &mut [T],
    request: &CompleteQuoteRequest,
    prepared: PreparedQuote,
) -> Result<QuoteVerificationBundle, String> {
    request.validate()?;
    if parties.len() != COMMITTEE_SIZE {
        return Err("quote proof requires seven parties".into());
    }
    let circuit = QuoteCircuit::try_new(request.eligibility_bits - 2, request.span_bits)
        .map_err(str::to_string)?;
    let PreparedQuote {
        statement,
        relations,
        quote_context,
    } = prepared;
    let mut seal_wires = Vec::with_capacity(SIGNING_QUORUM.len());
    let mut round_wires = Vec::with_capacity(SIGNING_QUORUM.len());
    let mut seals = Vec::with_capacity(SIGNING_QUORUM.len());
    let mut rounds = Vec::with_capacity(SIGNING_QUORUM.len());
    let mut round_id = [0_u8; 32];
    OsRng.fill_bytes(&mut round_id);
    for party in SIGNING_QUORUM {
        let value = parties[party - 1].call(
            "quote_round1",
            json!({"job_id": hex::encode(request.job_id), "round_id": hex::encode(round_id)}),
        )?;
        let seal_wire = public_wire(
            value
                .get("seal")
                .ok_or_else(|| "quote proof party omitted its round-one seal".to_string())?,
            "quote round-one seal",
        )?;
        let round_wire = public_wire(
            value
                .get("round")
                .ok_or_else(|| "quote proof party omitted round one".to_string())?,
            "quote round one",
        )?;
        seals.push(match decode_quote(&seal_wire)? {
            QuoteEnvelope {
                job_id,
                message: QuoteMessage::Round1Seal(value),
            } if job_id == request.job_id => value,
            _ => return Err("quote proof party returned another seal type".into()),
        });
        rounds.push(match decode_quote(&round_wire)? {
            QuoteEnvelope {
                job_id,
                message: QuoteMessage::Round1(value),
            } if job_id == request.job_id => value,
            _ => return Err("quote proof party returned another round-one type".into()),
        });
        seal_wires.push(seal_wire);
        round_wires.push(round_wire);
    }
    let challenge = make_quote_challenges(
        &circuit,
        &statement,
        &relations,
        &request.public,
        QuoteChallengeTranscript {
            rounds: &rounds,
            seals: &seals,
            quorum: &SIGNING_QUORUM,
            context: &quote_context,
        },
    )?;
    let challenge = match cross_quote(request.job_id, QuoteMessage::Challenge(challenge))? {
        QuoteMessage::Challenge(value) => value,
        _ => return Err("quote wire changed the challenge type".into()),
    };
    let challenge_wire = encode_quote(&QuoteEnvelope {
        job_id: request.job_id,
        message: QuoteMessage::Challenge(challenge),
    })?;
    let mut response_wires = Vec::with_capacity(SIGNING_QUORUM.len());
    let mut responses = Vec::with_capacity(SIGNING_QUORUM.len());
    for party in SIGNING_QUORUM {
        let value = parties[party - 1].call(
            "quote_round2",
            json!({
                "job_id": hex::encode(request.job_id),
                "round_id": hex::encode(round_id),
                "challenge": BASE64.encode(&challenge_wire),
            }),
        )?;
        let wire = public_wire(&value, "quote round two")?;
        responses.push(match decode_quote(&wire)? {
            QuoteEnvelope {
                job_id,
                message: QuoteMessage::Round2(value),
            } if job_id == request.job_id => value,
            _ => return Err("quote proof party returned another response type".into()),
        });
        response_wires.push(wire);
    }
    let proof = assemble_quote_from_rounds(
        &circuit,
        &statement,
        &relations,
        &request.public,
        &rounds,
        &seals,
        &responses,
        &SIGNING_QUORUM,
        &quote_context,
    )?;
    let bundle = QuoteVerificationBundle {
        context: quote_context,
        eligibility_bits: request.eligibility_bits - 2,
        span_bits: request.span_bits,
        public: request.public.clone(),
        proof,
    };
    let expected_digest = hex::encode(bundle.verify()?);
    map_parties(parties, |party| {
        let value = party.call(
            "quote_finalize",
            json!({
                "job_id": hex::encode(request.job_id),
                "rounds": wire_array(&round_wires),
                "seals": wire_array(&seal_wires),
                "responses": wire_array(&response_wires),
                "quorum": SIGNING_QUORUM,
            }),
        )?;
        if value.get("quote_digest").and_then(Value::as_str) != Some(expected_digest.as_str()) {
            return Err("proof parties finalized different complete quote proofs".into());
        }
        Ok(())
    })?;
    Ok(bundle)
}

/// Select the optimistic option using canonical admission. Returns immediately
/// after one proposal signature; retained preparation can produce the original
/// full proof on challenge. No client-carried status grants settlement.
pub fn propose_optimistic_quote<T: ProofPartyRpc + Send>(
    parties: &mut [T],
    request: &CompleteQuoteRequest,
    admission: &crate::optimistic::NodeExecutionAdmission,
    proposer_party: usize,
) -> Result<
    (
        crate::quote_authorization::QuoteAuthorization,
        PreparedQuote,
    ),
    String,
> {
    if proposer_party == 0 || proposer_party > parties.len() {
        return Err("optimistic proposer party is outside the committee".into());
    }
    let prepared = prepare_complete_quote(parties, request)?;
    let value = parties[proposer_party - 1].call(
        "optimistic_quote_propose",
        json!({
            "job_id":hex::encode(request.job_id), "admission":admission,
        }),
    )?;
    let raw = public_wire(&value, "optimistic quote authorization")?;
    let quote = crate::quote_authorization::decode_quote_authorization(&raw)?;
    accept_optimistic_quote(parties, request.job_id, admission, &quote)?;
    Ok((quote, prepared))
}

/// Rebind an existing signed proposal to each node's prepared MPC inputs. This
/// also upgrades checkpoints written before the assurance mode was persisted.
pub fn accept_optimistic_quote<T: ProofPartyRpc + Send>(
    parties: &mut [T],
    job_id: [u8; 32],
    admission: &crate::optimistic::NodeExecutionAdmission,
    quote: &crate::quote_authorization::QuoteAuthorization,
) -> Result<(), String> {
    if !matches!(quote, crate::quote_authorization::QuoteAuthorization::Optimistic(q)
        if q.proposal.context == admission.execution.context && q.policy == admission.policy)
    {
        return Err("optimistic quote signer returned another admitted execution".into());
    }
    let expected = hex::encode(quote.verify()?);
    let raw = crate::quote_authorization::encode_quote_authorization(quote)?;
    map_parties(parties, |party| {
        let accepted = party.call("optimistic_quote_accept", json!({
            "job_id":hex::encode(job_id), "admission":admission, "authorization":BASE64.encode(&raw),
        }))?;
        if accepted.get("quote_digest").and_then(Value::as_str) != Some(expected.as_str()) {
            return Err("proof node did not accept the same optimistic quote".into());
        }
        Ok(())
    })?;
    Ok(())
}
