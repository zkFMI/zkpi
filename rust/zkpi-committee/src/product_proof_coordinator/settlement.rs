use super::*;

pub(super) fn cross_zkpi(job_id: [u8; 32], message: ZkpiMessage) -> Result<ZkpiMessage, String> {
    let raw = encode_zkpi(&ZkpiEnvelope { job_id, message }).map_err(|error| error.to_string())?;
    let decoded = decode_zkpi(&raw).map_err(|error| error.to_string())?;
    if decoded.job_id != job_id {
        return Err("zkPI public message crossed into another job".into());
    }
    Ok(decoded.message)
}

pub(super) fn cross_dvp(job_id: [u8; 32], message: DvpMessage) -> Result<DvpMessage, String> {
    let raw = encode_dvp(&DvpEnvelope { job_id, message }).map_err(|error| error.to_string())?;
    let decoded = decode_dvp(&raw).map_err(|error| error.to_string())?;
    if decoded.job_id != job_id {
        return Err("DvP public message crossed into another job".into());
    }
    Ok(decoded.message)
}

pub(super) fn authorize_zkpi<T: ProofPartyRpc>(
    parties: &mut [T],
    job_id: [u8; 32],
    partial: &PartialInstruction,
    amount_range: &[u8],
    price_range: &[u8],
) -> Result<(), String> {
    let message = partial.digest();
    let signing_job = frost_signing_job(&message);
    let quote_digest = match partial.quote_binding {
        QuoteBinding::ProofDigest(value) => value,
        QuoteBinding::LegacyPackedKey(_) => {
            return Err("proof nodes refuse legacy clear quote-key signing".into())
        }
    };
    for party in SIGNING_QUORUM {
        parties[party - 1].call(
            "authorize_zkpi",
            json!({
                "job_id": hex::encode(job_id),
                "signing_job_id": hex::encode(signing_job),
                "message": BASE64.encode(message),
                "amount_range": BASE64.encode(amount_range),
                "price_range": BASE64.encode(price_range),
                "asset_commitment": hex::encode(partial.asset_commitment.compress().to_bytes()),
                "payer_handle": hex::encode(partial.payer_handle.compress().to_bytes()),
                "payee_handle": hex::encode(partial.payee_handle.compress().to_bytes()),
                "deadline": partial.deadline,
                "nonce": hex::encode(partial.nonce),
                "quote_digest": hex::encode(quote_digest),
            }),
        )?;
    }
    Ok(())
}

pub(super) fn opening_share(value: &Value) -> Result<EncryptedOpeningShare, String> {
    let party = value
        .get("party")
        .and_then(Value::as_u64)
        .and_then(|p| usize::try_from(p).ok())
        .ok_or("opening party is invalid")?;
    let share = EncryptedOpeningShare {
        party,
        recipient_public: serde_json::from_value(
            value
                .get("recipient_public")
                .cloned()
                .ok_or("opening recipient public key is absent")?,
        )
        .map_err(|e| e.to_string())?,
        sealed: serde_json::from_value(
            value
                .get("sealed")
                .cloned()
                .ok_or("authenticated opening payload is absent")?,
        )
        .map_err(|e| e.to_string())?,
        blinding_adjustment: Scalar::ZERO,
    };
    share.validate()?;
    Ok(share)
}

pub(super) fn collect_opening<T: ProofPartyRpc>(
    parties: &mut [T],
    job_id: [u8; 32],
    leg: &str,
    recipient: RistrettoPoint,
) -> Result<OpeningEnvelope, String> {
    let context = opening_context(&job_id, leg)?;
    let recipient_wire = hex::encode(recipient.compress().to_bytes());
    let context_wire = hex::encode(context);
    let shares = SIGNING_QUORUM
        .iter()
        .map(|party_id| {
            let value = parties[*party_id - 1].call(
                "claim_opening_share",
                json!({
                    "job_id": hex::encode(job_id),
                    "leg": leg,
                    "recipient_view": recipient_wire.clone(),
                }),
            )?;
            if value.get("context").and_then(Value::as_str) != Some(context_wire.as_str())
                || value.get("recipient_view").and_then(Value::as_str)
                    != Some(recipient_wire.as_str())
            {
                return Err("proof party changed a claim-opening context or recipient".into());
            }
            opening_share(&value)
        })
        .collect::<Result<Vec<_>, String>>()?;
    OpeningEnvelope::new(context, SHAMIR_THRESHOLD + 1, recipient, shares)
}

/// Prove that the selected Maker's standing parent pool remains non-negative
/// after subtracting this RFQ's exact delivery. The witness remains split
/// across the same seven MPC proof parties; this coordinator receives only the
/// public commitment and threshold range-proof messages.
pub fn prove_standing_pool_remainder<T: ProofPartyRpc + Send>(
    parties: &mut [T],
    key: &Pedersen,
    job_id: [u8; 32],
) -> Result<
    (
        RistrettoPoint,
        zkpi_proofs::threshold_range::ThresholdRangeProof,
    ),
    String,
> {
    let evaluation_wires = map_parties(parties, |party| {
        party
            .call(
                "pool_remainder_evaluations",
                json!({"job_id": hex::encode(job_id)}),
            )
            .and_then(|value| public_wire(&value, "standing-pool remainder evaluation"))
    })?;
    let evaluations = evaluation_wires
        .iter()
        .map(|raw| match decode_limit(raw)? {
            LimitEnvelope {
                job_id: wire_job,
                message: LimitMessage::Evaluations(value),
            } if wire_job == job_id => Ok(value),
            _ => Err("standing-pool proof party returned another evaluation type".into()),
        })
        .collect::<Result<Vec<_>, String>>()?;
    let statement = limit_statement(&evaluations, SHAMIR_THRESHOLD)?;
    let relation_evaluations = map_parties(parties, |party| {
        let value = party.call(
            "pool_remainder_bind",
            json!({
                "job_id": hex::encode(job_id),
                "evaluations": wire_array(&evaluation_wires),
            }),
        )?;
        match decode_limit(&public_wire(&value, "standing-pool remainder relation")?)? {
            LimitEnvelope {
                job_id: wire_job,
                message: LimitMessage::RelationEvaluations(value),
            } if wire_job == job_id => Ok(value),
            _ => Err("standing-pool proof party returned another relation type".into()),
        }
    })?;
    let relations = limit_relations(&statement, &relation_evaluations)?;

    let mut seals = Vec::with_capacity(SIGNING_QUORUM.len());
    let mut rounds = Vec::with_capacity(SIGNING_QUORUM.len());
    for party in SIGNING_QUORUM {
        let value = parties[party - 1].call(
            "pool_remainder_round1",
            json!({"job_id": hex::encode(job_id)}),
        )?;
        seals.push(
            match decode_limit(&public_wire(
                value.get("seal").ok_or_else(|| {
                    "proof party omitted standing-pool remainder seal".to_string()
                })?,
                "standing-pool remainder seal",
            )?)? {
                LimitEnvelope {
                    job_id: wire_job,
                    message: LimitMessage::Round1Seal(value),
                } if wire_job == job_id => value,
                _ => return Err("standing-pool proof party returned another seal".into()),
            },
        );
        rounds.push(
            match decode_limit(&public_wire(
                value.get("round").ok_or_else(|| {
                    "proof party omitted standing-pool remainder round one".to_string()
                })?,
                "standing-pool remainder round one",
            )?)? {
                LimitEnvelope {
                    job_id: wire_job,
                    message: LimitMessage::Round1(value),
                } if wire_job == job_id => value,
                _ => return Err("standing-pool proof party returned another first round".into()),
            },
        );
    }
    let challenge = make_limit_challenge(
        &statement,
        &rounds,
        &seals,
        &SIGNING_QUORUM,
        STANDING_POOL_REMAINDER_CONTEXT,
    )?;
    let challenge_wire = encode_limit(&LimitEnvelope {
        job_id,
        message: LimitMessage::Challenge(challenge),
    })?;
    let responses = SIGNING_QUORUM
        .iter()
        .map(|party| {
            let value = parties[*party - 1].call(
                "pool_remainder_round2",
                json!({
                    "job_id": hex::encode(job_id),
                    "challenge": BASE64.encode(&challenge_wire),
                }),
            )?;
            match decode_limit(&public_wire(&value, "standing-pool remainder round two")?)? {
                LimitEnvelope {
                    job_id: wire_job,
                    message: LimitMessage::Round2(value),
                } if wire_job == job_id => Ok(value),
                _ => Err("standing-pool proof party returned another second round".into()),
            }
        })
        .collect::<Result<Vec<_>, String>>()?;
    let proof = assemble_limit(
        key,
        &statement,
        &relations,
        &rounds,
        &seals,
        &responses,
        &SIGNING_QUORUM,
        STANDING_POOL_REMAINDER_CONTEXT,
    )?;
    if !verify_threshold_range(
        key,
        &statement.commitment,
        &proof,
        STANDING_POOL_REMAINDER_CONTEXT,
    ) {
        return Err("public verifier rejected the standing-pool remainder proof".into());
    }
    Ok((statement.commitment, proof))
}

/// Assemble every confidential settlement proof and its 3-of-7 zkPI
/// authorization from the same node-local MPC persistence used by the quote
/// proof.  The coordinator sees only public commitments and proof messages.
pub fn prove_product_settlement<T: ProofPartyRpc + Send>(
    parties: &mut [T],
    frost_public: &frost::keys::PublicKeyPackage,
    request: ProductSettlementRequest,
) -> Result<ProductSettlementProof, String> {
    if parties.len() != COMMITTEE_SIZE {
        return Err("product settlement proof requires exactly seven parties".into());
    }
    let quote_digest = request.validate()?;
    let key = Pedersen::new(b"qomm:defmi:v1");
    let bounds = Bounds {
        amount_bits: PRODUCT_ZKPI_AMOUNT_BITS,
        price_bits: PRODUCT_ZKPI_PRICE_BITS,
        max_horizon: 3_600,
    };

    let maker_handle_evaluations = map_parties(parties, |party| {
        party.call(
            "maker_handle_evaluation",
            json!({"job_id": hex::encode(request.job_id)}),
        )
    })?;
    let mut maker_handle_points = BTreeMap::new();
    for evaluation in &maker_handle_evaluations {
        let party = evaluation
            .get("party")
            .and_then(Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
            .ok_or_else(|| "winning Maker handle evaluation has an invalid party".to_string())?;
        let encoded: [u8; 32] = hex::decode(
            evaluation
                .get("point")
                .and_then(Value::as_str)
                .ok_or_else(|| "winning Maker handle evaluation omitted its point".to_string())?,
        )
        .map_err(|_| "winning Maker handle evaluation is not hexadecimal")?
        .try_into()
        .map_err(|_| "winning Maker handle evaluation is not 32 bytes")?;
        let point = CompressedRistretto(encoded)
            .decompress()
            .ok_or_else(|| "winning Maker handle evaluation is not canonical".to_string())?;
        if !(1..=parties.len()).contains(&party)
            || maker_handle_points.insert(party, point).is_some()
        {
            return Err("winning Maker handle evaluation duplicated a committee party".into());
        }
    }
    let maker_handle =
        coefficient_commitments_from_evaluations(&maker_handle_points, SHAMIR_THRESHOLD)?
            .first()
            .copied()
            .ok_or_else(|| "winning Maker handle coefficient ladder is empty".to_string())?;
    if maker_handle == RistrettoPoint::default() || maker_handle == request.taker_handle {
        return Err("winning Maker and Taker handles must be distinct non-identity points".into());
    }

    let zkpi_evaluation_wires = map_parties(parties, |party| {
        party
            .call(
                "zkpi_evaluations",
                json!({"job_id": hex::encode(request.job_id)}),
            )
            .and_then(|value| public_wire(&value, "zkPI evaluation"))
    })?;
    let zkpi_evaluations = zkpi_evaluation_wires
        .iter()
        .map(
            |raw| match decode_zkpi(raw).map_err(|error| error.to_string())? {
                ZkpiEnvelope {
                    job_id,
                    message: ZkpiMessage::Evaluations(value),
                } if job_id == request.job_id => Ok(value),
                _ => Err("zkPI proof party returned another evaluation type".into()),
            },
        )
        .collect::<Result<Vec<_>, String>>()?;
    let zkpi_statements = zkpi_statements(&zkpi_evaluations, SHAMIR_THRESHOLD)?;
    let zkpi_relations = map_parties(parties, |party| {
        let value = party.call(
            "zkpi_bind",
            json!({
                "job_id": hex::encode(request.job_id),
                "evaluations": wire_array(&zkpi_evaluation_wires),
                "maker_handle_evaluations": maker_handle_evaluations.clone(),
            }),
        )?;
        match decode_zkpi(&public_wire(&value, "zkPI relation")?)
            .map_err(|error| error.to_string())?
        {
            ZkpiEnvelope {
                job_id,
                message: ZkpiMessage::RelationEvaluations(value),
            } if job_id == request.job_id => Ok(value),
            _ => Err("zkPI proof party returned another relation type".into()),
        }
    })?;
    let zkpi_relation_statements = zkpi_relation_statements(&zkpi_statements, &zkpi_relations)?;
    let mut zkpi_seals = Vec::new();
    let mut zkpi_round1 = Vec::new();
    for party in SIGNING_QUORUM {
        let value = parties[party - 1].call(
            "zkpi_round1",
            json!({"job_id": hex::encode(request.job_id)}),
        )?;
        let seal = public_wire(
            value
                .get("seal")
                .ok_or_else(|| "proof party omitted zkPI round-one seal".to_string())?,
            "zkPI round-one seal",
        )?;
        let round = public_wire(
            value
                .get("round")
                .ok_or_else(|| "proof party omitted zkPI round one".to_string())?,
            "zkPI round one",
        )?;
        zkpi_seals.push(
            match decode_zkpi(&seal).map_err(|error| error.to_string())? {
                ZkpiEnvelope {
                    job_id,
                    message: ZkpiMessage::Round1Seal(value),
                } if job_id == request.job_id => value,
                _ => return Err("zkPI proof party returned another round-one seal".into()),
            },
        );
        zkpi_round1.push(
            match decode_zkpi(&round).map_err(|error| error.to_string())? {
                ZkpiEnvelope {
                    job_id,
                    message: ZkpiMessage::Round1(value),
                } if job_id == request.job_id => value,
                _ => return Err("zkPI proof party returned another round-one message".into()),
            },
        );
    }
    let zkpi_challenge =
        make_zkpi_challenge(&zkpi_statements, &zkpi_round1, &zkpi_seals, &SIGNING_QUORUM)?;
    let zkpi_challenge = match cross_zkpi(request.job_id, ZkpiMessage::Challenge(zkpi_challenge))? {
        ZkpiMessage::Challenge(value) => value,
        _ => return Err("zkPI wire changed the challenge type".into()),
    };
    let zkpi_challenge_wire = encode_zkpi(&ZkpiEnvelope {
        job_id: request.job_id,
        message: ZkpiMessage::Challenge(zkpi_challenge),
    })
    .map_err(|error| error.to_string())?;
    let zkpi_round2 = SIGNING_QUORUM
        .iter()
        .map(|party| {
            let value = parties[*party - 1].call(
                "zkpi_round2",
                json!({
                    "job_id": hex::encode(request.job_id),
                    "challenge": BASE64.encode(&zkpi_challenge_wire),
                }),
            )?;
            match decode_zkpi(&public_wire(&value, "zkPI round two")?)
                .map_err(|error| error.to_string())?
            {
                ZkpiEnvelope {
                    job_id,
                    message: ZkpiMessage::Round2(value),
                } if job_id == request.job_id => Ok(value),
                _ => Err("zkPI proof party returned another round-two message".into()),
            }
        })
        .collect::<Result<Vec<_>, String>>()?;
    let zkpi_proofs = assemble_ranges(
        &key,
        &zkpi_statements,
        &zkpi_relation_statements,
        &zkpi_round1,
        &zkpi_seals,
        &zkpi_round2,
        &SIGNING_QUORUM,
    )?;
    let amount_range_wire = encode_threshold_range(&zkpi_proofs.amount)?;
    let price_range_wire = encode_threshold_range(&zkpi_proofs.price)?;
    let asset_blinding = Scalar::random(&mut OsRng);
    let asset_commitment = key.commit(&asset_scalar(&request.asset_id), &asset_blinding);
    let (cash_payer, cash_payee) = match request.limit_direction {
        PriceLimitDirection::MaximumBuyPrice => (request.taker_handle, maker_handle),
        PriceLimitDirection::MinimumSellPrice => (maker_handle, request.taker_handle),
    };
    let partial = build_partial_instruction(
        &key,
        &bounds,
        &zkpi_statements,
        zkpi_proofs,
        asset_commitment,
        cash_payer,
        cash_payee,
        request.deadline,
        request.job_id,
        quote_digest,
    )?;
    authorize_zkpi(
        parties,
        request.job_id,
        &partial,
        &amount_range_wire,
        &price_range_wire,
    )?;
    let pq_committee = crate::frost_coordinator::read_pq_committee(parties, frost_public)?;
    let signed = crate::frost_coordinator::distributed_hybrid_sign(
        parties,
        &SIGNING_QUORUM,
        &partial.digest(),
        frost_public,
        &pq_committee,
    )?;
    let instruction = partial.sealed_hybrid(signed.classical, signed.pq);
    Venue::new(key.clone(), &bounds, frost_public.clone())
        .require_threshold_ranges()
        .require_pq_committee(pq_committee.clone())
        .map_err(str::to_string)?
        .verify(&instruction, request.now)
        .map_err(str::to_string)?;

    let limit_evaluation_wires = map_parties(parties, |party| {
        party
            .call(
                "limit_evaluations",
                json!({"job_id": hex::encode(request.job_id)}),
            )
            .and_then(|value| public_wire(&value, "hidden-limit evaluation"))
    })?;
    let limit_evaluations = limit_evaluation_wires
        .iter()
        .map(|raw| match decode_limit(raw)? {
            LimitEnvelope {
                job_id,
                message: LimitMessage::Evaluations(value),
            } if job_id == request.job_id => Ok(value),
            _ => Err("hidden-limit proof party returned another evaluation type".into()),
        })
        .collect::<Result<Vec<_>, String>>()?;
    let limit_statement = limit_statement(&limit_evaluations, SHAMIR_THRESHOLD)?;
    let expected_difference = match request.limit_direction {
        PriceLimitDirection::MaximumBuyPrice => {
            request.limit_commitment - instruction.price_commitment
        }
        PriceLimitDirection::MinimumSellPrice => {
            instruction.price_commitment - request.limit_commitment
        }
    };
    if limit_statement.commitment.compress() != expected_difference.compress() {
        return Err("MPC hidden-limit witness does not match quote and signed limit".into());
    }
    let limit_relation_evaluations = map_parties(parties, |party| {
        let value = party.call(
            "limit_bind",
            json!({
                "job_id": hex::encode(request.job_id),
                "evaluations": wire_array(&limit_evaluation_wires),
            }),
        )?;
        match decode_limit(&public_wire(&value, "hidden-limit relation")?)? {
            LimitEnvelope {
                job_id,
                message: LimitMessage::RelationEvaluations(value),
            } if job_id == request.job_id => Ok(value),
            _ => Err("hidden-limit proof party returned another relation type".into()),
        }
    })?;
    let limit_relations = limit_relations(&limit_statement, &limit_relation_evaluations)?;
    let bound_limit_context = price_limit_context(
        request.limit_direction,
        PRODUCT_ZKPI_PRICE_BITS,
        &instruction.price_commitment,
        &request.limit_commitment,
        &request.limit_context,
    );
    let mut limit_seals = Vec::new();
    let mut limit_round1 = Vec::new();
    for party in SIGNING_QUORUM {
        let value = parties[party - 1].call(
            "limit_round1",
            json!({
                "job_id": hex::encode(request.job_id),
                "context": hex::encode(bound_limit_context),
            }),
        )?;
        limit_seals.push(
            match decode_limit(&public_wire(
                value
                    .get("seal")
                    .ok_or_else(|| "proof party omitted hidden-limit seal".to_string())?,
                "hidden-limit seal",
            )?)? {
                LimitEnvelope {
                    job_id,
                    message: LimitMessage::Round1Seal(value),
                } if job_id == request.job_id => value,
                _ => return Err("hidden-limit proof party returned another seal".into()),
            },
        );
        limit_round1.push(
            match decode_limit(&public_wire(
                value
                    .get("round")
                    .ok_or_else(|| "proof party omitted hidden-limit round one".to_string())?,
                "hidden-limit round one",
            )?)? {
                LimitEnvelope {
                    job_id,
                    message: LimitMessage::Round1(value),
                } if job_id == request.job_id => value,
                _ => return Err("hidden-limit proof party returned another first round".into()),
            },
        );
    }
    let limit_challenge = make_limit_challenge(
        &limit_statement,
        &limit_round1,
        &limit_seals,
        &SIGNING_QUORUM,
        &bound_limit_context,
    )?;
    let limit_challenge_wire = encode_limit(&LimitEnvelope {
        job_id: request.job_id,
        message: LimitMessage::Challenge(limit_challenge),
    })?;
    let limit_round2 = SIGNING_QUORUM
        .iter()
        .map(|party| {
            let value = parties[*party - 1].call(
                "limit_round2",
                json!({
                    "job_id": hex::encode(request.job_id),
                    "challenge": BASE64.encode(&limit_challenge_wire),
                }),
            )?;
            match decode_limit(&public_wire(&value, "hidden-limit round two")?)? {
                LimitEnvelope {
                    job_id,
                    message: LimitMessage::Round2(value),
                } if job_id == request.job_id => Ok(value),
                _ => Err("hidden-limit proof party returned another second round".into()),
            }
        })
        .collect::<Result<Vec<_>, String>>()?;
    let price_limit_proof = assemble_limit(
        &key,
        &limit_statement,
        &limit_relations,
        &limit_round1,
        &limit_seals,
        &limit_round2,
        &SIGNING_QUORUM,
        &bound_limit_context,
    )?;
    threshold_price_limit(
        &key,
        &instruction.price_commitment,
        &request.limit_commitment,
        request.limit_direction,
        PRODUCT_ZKPI_PRICE_BITS,
        &request.limit_context,
        price_limit_proof.clone(),
    )?;

    let dvp_evaluation_wires = map_parties(parties, |party| {
        party
            .call(
                "dvp_evaluations",
                json!({"job_id": hex::encode(request.job_id)}),
            )
            .and_then(|value| public_wire(&value, "DvP evaluation"))
    })?;
    let dvp_evaluations = dvp_evaluation_wires
        .iter()
        .map(
            |raw| match decode_dvp(raw).map_err(|error| error.to_string())? {
                DvpEnvelope {
                    job_id,
                    message: DvpMessage::Evaluations(value),
                } if job_id == request.job_id => Ok(value),
                _ => Err("DvP proof party returned another evaluation type".into()),
            },
        )
        .collect::<Result<Vec<_>, String>>()?;
    let constant = |values: BTreeMap<usize, RistrettoPoint>| -> Result<RistrettoPoint, String> {
        coefficient_commitments_from_evaluations(&values, SHAMIR_THRESHOLD).and_then(|ladder| {
            ladder
                .first()
                .copied()
                .ok_or_else(|| "empty VSS ladder".into())
        })
    };
    let cash_commitment = constant(
        dvp_evaluations
            .iter()
            .map(|node| (node.party, node.product.relation))
            .collect(),
    )?;
    let securities_remainder = constant(
        dvp_evaluations
            .iter()
            .map(|node| (node.party, node.securities_remainder.value))
            .collect(),
    )?;
    let cash_remainder = constant(
        dvp_evaluations
            .iter()
            .map(|node| (node.party, node.cash_remainder.value))
            .collect(),
    )?;
    let dvp_statements = dvp_statements(
        &instruction.amount_commitment,
        &instruction.price_commitment,
        &cash_commitment,
        &securities_remainder,
        &cash_remainder,
        &dvp_evaluations,
        SHAMIR_THRESHOLD,
    )?;
    let dvp_relations = map_parties(parties, |party| {
        let value = party.call(
            "dvp_bind",
            json!({
                "job_id": hex::encode(request.job_id),
                "evaluations": wire_array(&dvp_evaluation_wires),
            }),
        )?;
        match decode_dvp(&public_wire(&value, "DvP relation")?)
            .map_err(|error| error.to_string())?
        {
            DvpEnvelope {
                job_id,
                message: DvpMessage::RelationEvaluations(value),
            } if job_id == request.job_id => Ok(value),
            _ => Err("DvP proof party returned another relation type".into()),
        }
    })?;
    let dvp_relation_statements = dvp_relation_statements(&dvp_statements, &dvp_relations)?;
    let mut dvp_seals = Vec::new();
    let mut dvp_round1 = Vec::new();
    for party in SIGNING_QUORUM {
        let value = parties[party - 1]
            .call("dvp_round1", json!({"job_id": hex::encode(request.job_id)}))?;
        let seal = public_wire(
            value
                .get("seal")
                .ok_or_else(|| "proof party omitted DvP round-one seal".to_string())?,
            "DvP round-one seal",
        )?;
        let round = public_wire(
            value
                .get("round")
                .ok_or_else(|| "proof party omitted DvP round one".to_string())?,
            "DvP round one",
        )?;
        dvp_seals.push(
            match decode_dvp(&seal).map_err(|error| error.to_string())? {
                DvpEnvelope {
                    job_id,
                    message: DvpMessage::Round1Seal(value),
                } if job_id == request.job_id => value,
                _ => return Err("DvP proof party returned another round-one seal".into()),
            },
        );
        dvp_round1.push(
            match decode_dvp(&round).map_err(|error| error.to_string())? {
                DvpEnvelope {
                    job_id,
                    message: DvpMessage::Round1(value),
                } if job_id == request.job_id => value,
                _ => return Err("DvP proof party returned another round-one message".into()),
            },
        );
    }
    let dvp_challenge =
        make_dvp_challenge(&dvp_statements, &dvp_round1, &dvp_seals, &SIGNING_QUORUM)?;
    let dvp_challenge = match cross_dvp(request.job_id, DvpMessage::Challenge(dvp_challenge))? {
        DvpMessage::Challenge(value) => value,
        _ => return Err("DvP wire changed the challenge type".into()),
    };
    let dvp_challenge_wire = encode_dvp(&DvpEnvelope {
        job_id: request.job_id,
        message: DvpMessage::Challenge(dvp_challenge),
    })
    .map_err(|error| error.to_string())?;
    let dvp_round2 = SIGNING_QUORUM
        .iter()
        .map(|party| {
            let value = parties[*party - 1].call(
                "dvp_round2",
                json!({
                    "job_id": hex::encode(request.job_id),
                    "challenge": BASE64.encode(&dvp_challenge_wire),
                }),
            )?;
            match decode_dvp(&public_wire(&value, "DvP round two")?)
                .map_err(|error| error.to_string())?
            {
                DvpEnvelope {
                    job_id,
                    message: DvpMessage::Round2(value),
                } if job_id == request.job_id => Ok(value),
                _ => Err("DvP proof party returned another round-two message".into()),
            }
        })
        .collect::<Result<Vec<_>, String>>()?;
    let dvp_proofs = assemble_dvp_proofs(
        &key,
        &dvp_statements,
        &dvp_relation_statements,
        &dvp_round1,
        &dvp_seals,
        &dvp_round2,
        &SIGNING_QUORUM,
    )?;
    if !verify_product(
        &key,
        &mut Transcript::new(DVP_PRODUCT_CONTEXT),
        &instruction.amount_commitment,
        &instruction.price_commitment,
        &cash_commitment,
        &dvp_proofs.product,
    ) || !verify_threshold_range(
        &key,
        &securities_remainder,
        &dvp_proofs.securities_remainder,
        DVP_SECURITIES_REMAINDER_CONTEXT,
    ) || !verify_threshold_range(
        &key,
        &cash_remainder,
        &dvp_proofs.cash_remainder,
        DVP_CASH_REMAINDER_CONTEXT,
    ) {
        return Err("public DvP verifier rejected the node-local MPC handoff".into());
    }

    let (maker_pool_remainder, maker_pool_remainder_proof) =
        prove_standing_pool_remainder(parties, &key, request.job_id)?;

    let securities_delivery_opening = collect_opening(
        parties,
        request.job_id,
        "securities_delivery",
        instruction.payer_handle,
    )?;
    let securities_refund_opening = collect_opening(
        parties,
        request.job_id,
        "securities_refund",
        instruction.payee_handle,
    )?;
    let cash_delivery_opening = collect_opening(
        parties,
        request.job_id,
        "cash_delivery",
        instruction.payee_handle,
    )?;
    let cash_refund_opening = collect_opening(
        parties,
        request.job_id,
        "cash_refund",
        instruction.payer_handle,
    )?;
    let mut execution_attestations = Vec::with_capacity(COMMITTEE_SIZE);
    let mut execution_node_keys = Vec::with_capacity(COMMITTEE_SIZE);
    for (node, (party, execution)) in parties.iter_mut().zip(&request.execution.nodes).enumerate() {
        let value = party.call(
            "sign_execution_attestation",
            json!({
                "job_id": hex::encode(request.job_id),
                "slot": request.execution.slot,
                "lane": request.execution.lane,
                "state_generation": request.execution.generation,
                "frame_count": request.execution.frame_count,
                "input_count": request.execution.input_count,
                "batch_digest": hex::encode(execution.batch_digest),
                "source_digest": hex::encode(execution.source_digest),
                "stdout_digest": hex::encode(execution.stdout_digest),
                "stderr_digest": hex::encode(execution.stderr_digest),
            }),
        )?;
        let public: [u8; 32] = hex::decode(
            value
                .get("identity_public")
                .and_then(Value::as_str)
                .ok_or_else(|| "proof party omitted its execution identity".to_string())?,
        )
        .map_err(|_| "proof-party execution identity is not hexadecimal")?
        .try_into()
        .map_err(|_| "proof-party execution identity is not 32 bytes")?;
        let key = VerifyingKey::from_bytes(&public)
            .map_err(|_| "proof-party execution identity is not Ed25519")?;
        let raw = BASE64
            .decode(
                value
                    .get("wire")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "proof party omitted its execution attestation".to_string())?,
            )
            .map_err(|_| "proof-party execution attestation is not base64")?;
        let decoded = decode_node_execution_attestation(&raw)?;
        let mut mismatches = Vec::new();
        if usize::from(decoded.node) != node {
            mismatches.push("node");
        }
        if decoded.slot != request.execution.slot {
            mismatches.push("slot");
        }
        if usize::try_from(decoded.lane).ok() != Some(request.execution.lane) {
            mismatches.push("lane");
        }
        if decoded.state_generation != request.execution.generation {
            mismatches.push("generation");
        }
        if decoded.frame_count != request.execution.frame_count {
            mismatches.push("frame_count");
        }
        if decoded.input_count != request.execution.input_count {
            mismatches.push("input_count");
        }
        if decoded.batch_digest != execution.batch_digest {
            mismatches.push("batch_digest");
        }
        if decoded.source_digest != execution.source_digest {
            mismatches.push("source_digest");
        }
        if decoded.stdout_digest != execution.stdout_digest {
            mismatches.push("stdout_digest");
        }
        if decoded.stderr_digest != execution.stderr_digest {
            mismatches.push("stderr_digest");
        }
        if decoded.persistence_digest != execution.persistence_digest {
            mismatches.push("persistence_digest");
        }
        if !decoded.verify(&key) {
            mismatches.push("signature");
        }
        if !mismatches.is_empty() {
            return Err(format!(
                "proof party {node} returned an execution attestation with mismatched fields: {}",
                mismatches.join(", ")
            ));
        }
        execution_node_keys.push(public);
        execution_attestations.push(decoded);
    }
    let trusted_execution_keys = execution_node_keys
        .iter()
        .map(|key| {
            VerifyingKey::from_bytes(key)
                .map_err(|_| "proof-party execution identity is not Ed25519".to_string())
        })
        .collect::<Result<Vec<_>, String>>()?;
    let certified_execution = verify_execution_lane(
        &execution_attestations,
        &trusted_execution_keys,
        request.execution.order_digest,
    )?;
    let certified_job_id = live_proof_job_id(
        u32::try_from(certified_execution.slot)
            .map_err(|_| "execution receipt slot is outside the MPC range".to_string())?,
        usize::try_from(certified_execution.lane)
            .map_err(|_| "execution receipt lane exceeds usize".to_string())?,
        certified_execution.digest,
    )?;
    if certified_job_id != request.job_id {
        return Err("signed MPC execution receipts derive another proof job".into());
    }
    let handoff = SettlementHandoff {
        pq_committee: Some(pq_committee),
        typed_pq_authorization: None,
        job_id: request.job_id,
        lane: request.execution.lane,
        admission_sequence: request.admission_sequence,
        admission_ticket_id: request.admission_ticket_id,
        instruction: instruction.clone(),
        frost_public: frost_public.clone(),
        quote_digest,
        quote_verification: request.quote_verification,
        limit_direction: request.limit_direction,
        limit_commitment: request.limit_commitment,
        limit_context: request.limit_context,
        price_limit_proof,
        dvp_proofs,
        cash_commitment,
        securities_remainder,
        cash_remainder,
        securities_reserve: instruction.amount_commitment + securities_remainder,
        cash_reserve: cash_commitment + cash_remainder,
        maker_pool_remainder,
        maker_pool_remainder_proof,
        securities_delivery_opening,
        securities_refund_opening,
        cash_delivery_opening,
        cash_refund_opening,
        asset_id: request.asset_id,
        asset_blinding,
        execution_context: None,
        typed_authorization: None,
    };
    Ok(ProductSettlementProof {
        handoff,
        execution_attestations: encode_execution_attestations(&execution_attestations)?,
        execution_node_keys,
    })
}
