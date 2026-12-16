use super::*;

/// Public inputs required to prove that the MPC-selected quote is complete and
/// minimal among all eligible registered policies.
pub struct CompleteQuoteRequest {
    pub job_id: [u8; 32],
    pub request_context: [u8; 32],
    pub public: QuotePublic,
    pub winner_index: usize,
    pub winner_value: u64,
    /// Proof-party configuration width.  Two bits are reserved for boolean
    /// eligibility gates; the remaining bits constrain the signed cost.
    pub eligibility_bits: usize,
    pub span_bits: usize,
}

#[derive(Clone, Debug)]
pub struct RegisteredPolicyOpening {
    pub maker_asset: u32,
    /// ask level, spread, slope, inventory coefficient, inventory, maximum
    /// quantity, expiry, active flag and reference-price flag.
    pub values: [i64; 9],
    pub blindings: [u64; 9],
}

pub struct CompleteQuotePublicInput {
    pub job_id: [u8; 32],
    pub request_context: [u8; 32],
    pub quantity: i64,
    pub quantity_blinding: u64,
    pub now: i64,
    pub sentinel: i64,
    pub direction: u8,
    pub asset: u32,
    pub reference_price: i64,
    pub policies: Vec<RegisteredPolicyOpening>,
    pub market_digest: [u8; 32],
    pub slot: u64,
    pub winner_index: usize,
    pub winner_value: u64,
    pub eligibility_bits: usize,
    pub span_bits: usize,
}

/// Public settlement metadata supplied after the complete-quote proof has
/// been accepted by all seven proof parties.  Amount, price, reserve openings,
/// selected Maker policy and inventory remain in node-local MPC persistence.
pub struct ProductSettlementRequest {
    pub job_id: [u8; 32],
    pub admission_sequence: u64,
    pub admission_ticket_id: [u8; 32],
    pub quote_verification: crate::quote_authorization::QuoteAuthorization,
    pub limit_direction: PriceLimitDirection,
    pub limit_commitment: RistrettoPoint,
    /// Signed Taker mandate digest.  It is also the price-limit transcript
    /// context and cannot be replaced after observing the match.
    pub limit_context: [u8; 32],
    pub taker_handle: RistrettoPoint,
    pub asset_id: [u8; 32],
    pub deadline: u64,
    pub now: u64,
    pub execution: ProductExecutionRequest,
}

/// Deterministic public fields of one seven-node MPC execution. The canonical
/// proof job identifier is derived from this statement before any quote or
/// settlement proof is created, then checked again against all seven signed
/// node attestations.
pub struct ProductExecutionRequest {
    pub lane: usize,
    pub slot: u64,
    pub generation: u64,
    pub frame_count: u64,
    pub input_count: u64,
    pub order_digest: [u8; 32],
    pub nodes: Vec<ExecutionAttestationInput>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionAttestationInput {
    pub batch_digest: [u8; 32],
    pub source_digest: [u8; 32],
    pub stdout_digest: [u8; 32],
    pub stderr_digest: [u8; 32],
    pub persistence_digest: [u8; 32],
}

pub struct ProductSettlementProof {
    pub handoff: SettlementHandoff,
    pub execution_attestations: Vec<u8>,
    pub execution_node_keys: Vec<[u8; 32]>,
}

/// Ask the same proof quorum that produced the quote and DvP evidence to
/// authorize one exact child allocation from the winning Maker's standing
/// DeFMI note pool.  Each selected node independently checks the signed Maker
/// mandate, winner, quote proof, DvP proof, parent conservation equation and
/// non-negative parent remainder before releasing a FROST share.
pub fn authorize_standing_pool_allocation<T: ProofPartyRpc>(
    parties: &mut [T],
    handoff: &SettlementHandoff,
    maker_mandate: &MakerPolicyMandate,
    binding: &StandingPoolAllocationBinding,
) -> Result<DistributedHybridSignature, String> {
    if parties.len() != COMMITTEE_SIZE {
        return Err("standing-pool authorization requires exactly seven parties".into());
    }
    binding.validate()?;
    if binding.proof_job_id != handoff.job_id
        || binding.quote_proof_digest != handoff.quote_digest
        || binding.remainder_note.value_commitment
            != handoff.maker_pool_remainder.compress().to_bytes()
    {
        return Err("standing-pool binding differs from the completed public proof".into());
    }
    let message = binding.signing_message()?;
    let signing_job = frost_signing_job(&message);
    let payment = zkpi::wire::encode(&handoff.instruction);
    let dvp_proofs = encode_dvp_proofs(&handoff.dvp_proofs)?;
    let pool_remainder_range = encode_threshold_range(&handoff.maker_pool_remainder_proof)?;
    let mandate_unsigned = maker_mandate.unsigned()?;
    let params = json!({
        "job_id": hex::encode(handoff.job_id),
        "signing_job_id": hex::encode(signing_job),
        "message": BASE64.encode(message),
        "allocation_binding": binding.body()?,
        "payment": BASE64.encode(payment),
        "dvp_proofs": BASE64.encode(dvp_proofs),
        "pool_remainder_range": BASE64.encode(pool_remainder_range),
        "role": "maker",
        "mandate_unsigned": BASE64.encode(mandate_unsigned),
        "mandate_signature": hex::encode(maker_mandate.signature.to_bytes()),
    });
    for party in SIGNING_QUORUM {
        let value =
            parties[party - 1].call("authorize_standing_pool_allocation", params.clone())?;
        if value.get("authorized").and_then(Value::as_bool) != Some(true) {
            return Err("proof party did not authorize the standing-pool allocation".into());
        }
    }
    distributed_hybrid_sign(
        parties,
        &SIGNING_QUORUM,
        &message,
        &handoff.frost_public,
        handoff
            .pq_committee
            .as_ref()
            .ok_or("standing pool handoff lacks its PQ committee")?,
    )
}

/// Durably close one active proof job after every pre-settlement authorization
/// that depends on its node-local commitments has been issued.  In particular,
/// a Maker standing-pool split must be authorized before this call; completed
/// records intentionally retain only the minimum typed-settlement evidence.
pub fn complete_product_proof<T: ProofPartyRpc>(
    parties: &mut [T],
    job_id: [u8; 32],
) -> Result<(), String> {
    if parties.len() != COMMITTEE_SIZE {
        return Err("product proof completion requires exactly seven parties".into());
    }
    for (index, party) in parties.iter_mut().enumerate() {
        let party_number = index + 1;
        let signer = SIGNING_QUORUM.contains(&party_number);
        let operation = if signer {
            "complete"
        } else {
            "complete_observer"
        };
        let value = party.call(operation, json!({"job_id": hex::encode(job_id)}))?;
        let accepted = if signer {
            value.get("completed")
        } else {
            value.get("observer_completed")
        };
        if accepted.and_then(Value::as_bool) != Some(true) {
            return Err(if signer {
                "signing proof party did not durably complete the product proof".into()
            } else {
                "observer proof party did not durably close the product proof".into()
            });
        }
    }
    Ok(())
}

/// Bind a completed MPC proof to authoritative DeFMI reservations and produce
/// the final typed 3-of-7 authorization.  This happens after proof parties
/// have durably completed the quote/zkPI/DvP proof, so they can refuse any
/// context that substitutes another Maker, Taker, policy, reservation receipt,
/// or DeFMI state root.
pub fn finalize_product_settlement<T: ProofPartyRpc>(
    parties: &mut [T],
    handoff: &mut SettlementHandoff,
    context: zkpi::typed::ExecutionContext,
    acknowledgement: &PretradeAcknowledgement,
    trusted_defmi: &VerifyingKey,
) -> Result<(), String> {
    if parties.len() != COMMITTEE_SIZE {
        return Err("typed product settlement requires exactly seven parties".into());
    }
    if handoff.execution_context.is_some() || handoff.typed_authorization.is_some() {
        return Err("product settlement handoff was already finalized".into());
    }
    acknowledgement.verify(trusted_defmi)?;
    context
        .validate_against(&handoff.instruction)
        .map_err(str::to_string)?;
    let message = typed::digest_for(&handoff.instruction, &context, DEFAULT_DOMAIN)
        .map_err(str::to_string)?;
    let signing_job = frost_signing_job(&message);
    let payment_wire = zkpi::wire::encode(&handoff.instruction);
    let context_wire = typed_wire::encode_context(&context);
    let acknowledgement_wire = encode_ack(acknowledgement)?;
    for party in SIGNING_QUORUM {
        let value = parties[party - 1].call(
            "authorize_typed",
            json!({
                "job_id": hex::encode(handoff.job_id),
                "signing_job_id": hex::encode(signing_job),
                "message": BASE64.encode(message),
                "payment": BASE64.encode(&payment_wire),
                "context": BASE64.encode(&context_wire),
                "pretrade_ack": BASE64.encode(&acknowledgement_wire),
            }),
        )?;
        if value.get("authorized").and_then(Value::as_bool) != Some(true) {
            return Err("proof party did not authorize the typed settlement".into());
        }
    }
    let policy = handoff
        .pq_committee
        .as_ref()
        .ok_or("typed settlement requires its PQ committee")?;
    let signed = crate::frost_coordinator::distributed_hybrid_sign(
        parties,
        &SIGNING_QUORUM,
        &message,
        &handoff.frost_public,
        policy,
    )?;
    let authorization = signed.classical;
    handoff
        .frost_public
        .verifying_key()
        .verify(&message, &authorization)
        .map_err(|_| "typed product settlement signature is invalid".to_string())?;
    handoff.execution_context = Some(context);
    handoff.typed_authorization = Some(authorization);
    handoff.typed_pq_authorization = Some(signed.pq);
    handoff.typed_instruction()?;
    Ok(())
}

impl ProductExecutionRequest {
    pub(super) fn receipt_statements(&self) -> Result<Vec<NodeExecutionAttestation>, String> {
        if self.lane > 4095
            || u32::try_from(self.slot).is_err()
            || self.generation == 0
            || self.frame_count == 0
            || self.input_count == 0
            || self.order_digest == [0_u8; 32]
            || self.nodes.len() != COMMITTEE_SIZE
            || self.nodes.iter().any(|node| {
                [
                    node.batch_digest,
                    node.source_digest,
                    node.stdout_digest,
                    node.stderr_digest,
                    node.persistence_digest,
                ]
                .contains(&[0_u8; 32])
            })
        {
            return Err("product execution request is outside its fixed bounds".into());
        }
        self.nodes
            .iter()
            .enumerate()
            .map(|(node, input)| {
                let mut statement = NodeExecutionAttestation {
                    node: u16::try_from(node)
                        .map_err(|_| "execution node index exceeds u16".to_string())?,
                    slot: self.slot,
                    lane: u64::try_from(self.lane)
                        .map_err(|_| "execution lane exceeds u64".to_string())?,
                    batch_digest: input.batch_digest,
                    source_digest: input.source_digest,
                    state_generation: self.generation,
                    frame_count: self.frame_count,
                    input_count: self.input_count,
                    stdout_digest: input.stdout_digest,
                    stderr_digest: input.stderr_digest,
                    persistence_digest: input.persistence_digest,
                    receipt_digest: [0_u8; 32],
                    signature: Signature::from_bytes(&[0_u8; 64]),
                };
                statement.receipt_digest = statement.recompute_receipt_digest()?;
                Ok(statement)
            })
            .collect()
    }

    /// Canonical one-use proof identifier expected by proof parties and the
    /// DeFMI/Avalanche verifier for this exact signed execution lane.
    pub fn job_id(&self) -> Result<[u8; 32], String> {
        let lane = derive_execution_lane(&self.receipt_statements()?, self.order_digest)?;
        live_proof_job_id(
            u32::try_from(lane.slot)
                .map_err(|_| "execution receipt slot is outside the MPC range".to_string())?,
            usize::try_from(lane.lane)
                .map_err(|_| "execution receipt lane exceeds usize".to_string())?,
            lane.digest,
        )
    }
}

impl ProductSettlementRequest {
    pub(super) fn validate(&self) -> Result<[u8; 32], String> {
        if self.job_id == [0_u8; 32]
            || self.admission_sequence == 0
            || self.admission_ticket_id == [0_u8; 32]
            || self.limit_context == [0_u8; 32]
            || self.asset_id == [0_u8; 32]
            || self.taker_handle == RistrettoPoint::default()
            || self.deadline < self.now
            || self.deadline > self.now.saturating_add(3_600)
            || self.execution.job_id()? != self.job_id
        {
            return Err("product settlement request is outside its fixed bounds".into());
        }
        self.quote_verification.verify()
    }
}

pub(super) fn signed_scalar(value: i64) -> Scalar {
    if value < 0 {
        -Scalar::from(value.unsigned_abs())
    } else {
        Scalar::from(value as u64)
    }
}

/// Commit clear registration inputs before discarding their openings from the
/// coordinator. Production deployments receive the same commitments from the
/// DeFMI policy registry; the Docker demonstration builds them locally from
/// the Maker-submitted shares.
pub fn complete_quote_request(
    input: CompleteQuotePublicInput,
) -> Result<CompleteQuoteRequest, String> {
    if input.policies.is_empty()
        || input.policies.len() > 4096
        || input.direction > 1
        || input.winner_index >= input.policies.len()
        || input
            .policies
            .iter()
            .any(|policy| !matches!(policy.values[7], 0 | 1) || !matches!(policy.values[8], 0 | 1))
    {
        return Err("quote registration openings are outside their fixed bounds".into());
    }
    let key = Pedersen::new(b"qomm:policy:v1");
    let registry = input
        .policies
        .iter()
        .map(|policy| {
            let commit = |field: usize| {
                key.commit(
                    &signed_scalar(policy.values[field]),
                    &Scalar::from(policy.blindings[field]),
                )
            };
            RegisteredPolicy {
                maker_asset: policy.maker_asset,
                ask_level: commit(0),
                spread: commit(1),
                slope: commit(2),
                invcoef: commit(3),
                inv: commit(4),
                maxqty: commit(5),
                expiry: commit(6),
                active: commit(7),
                use_ref: commit(8),
            }
        })
        .collect::<Vec<_>>();
    let public = QuotePublic {
        qty_commitment: key.commit(
            &signed_scalar(input.quantity),
            &Scalar::from(input.quantity_blinding),
        ),
        now: input.now,
        sentinel: input.sentinel,
        n_slots: i64::try_from(registry.len()).map_err(|_| "quote registry length exceeds i64")?,
        direction: input.direction,
        asset: input.asset,
        reference_price: input.reference_price,
        registry_digest: registry_digest(&registry),
        registry,
        market_digest: input.market_digest,
        slot: input.slot,
    };
    let request = CompleteQuoteRequest {
        job_id: input.job_id,
        request_context: input.request_context,
        public,
        winner_index: input.winner_index,
        winner_value: input.winner_value,
        eligibility_bits: input.eligibility_bits,
        span_bits: input.span_bits,
    };
    request.validate()?;
    Ok(request)
}

impl CompleteQuoteRequest {
    pub(super) fn validate(&self) -> Result<(), String> {
        if self.job_id == [0_u8; 32]
            || self.request_context == [0_u8; 32]
            || self.public.registry.is_empty()
            || self.public.registry.len() > 4096
            || usize::try_from(self.public.n_slots).ok() != Some(self.public.registry.len())
            || self.winner_index >= self.public.registry.len()
            || self.eligibility_bits < 3
            || self.eligibility_bits > 64
            || !(1..=64).contains(&self.span_bits)
        {
            return Err("complete quote request is outside its fixed bounds".into());
        }
        Ok(())
    }
}

pub(super) fn public_wire(value: &Value, name: &str) -> Result<Vec<u8>, String> {
    let raw = BASE64
        .decode(
            value
                .as_str()
                .ok_or_else(|| format!("proof-party {name} is not a public wire"))?,
        )
        .map_err(|_| format!("proof-party {name} is not valid base64"))?;
    if raw.is_empty() || raw.len() > MAX_PUBLIC_WIRE_BYTES {
        return Err(format!("proof-party {name} exceeds its fixed bound"));
    }
    Ok(raw)
}

pub(super) fn wire_array(wires: &[Vec<u8>]) -> Value {
    Value::Array(
        wires
            .iter()
            .map(|wire| Value::String(BASE64.encode(wire)))
            .collect(),
    )
}

pub(super) fn public_json(request: &CompleteQuoteRequest) -> Value {
    let public = &request.public;
    let registry = public
        .registry
        .iter()
        .map(|policy| {
            json!({
                "maker_asset": policy.maker_asset,
                "ask_level": hex::encode(policy.ask_level.compress().to_bytes()),
                "spread": hex::encode(policy.spread.compress().to_bytes()),
                "slope": hex::encode(policy.slope.compress().to_bytes()),
                "invcoef": hex::encode(policy.invcoef.compress().to_bytes()),
                "inv": hex::encode(policy.inv.compress().to_bytes()),
                "maxqty": hex::encode(policy.maxqty.compress().to_bytes()),
                "expiry": hex::encode(policy.expiry.compress().to_bytes()),
                "active": hex::encode(policy.active.compress().to_bytes()),
                "use_ref": hex::encode(policy.use_ref.compress().to_bytes()),
            })
        })
        .collect::<Vec<_>>();
    json!({
        "qty_commitment": hex::encode(public.qty_commitment.compress().to_bytes()),
        "now": public.now,
        "sentinel": public.sentinel,
        "n_slots": public.n_slots,
        "direction": public.direction,
        "asset": public.asset,
        "reference_price": public.reference_price,
        "registry": registry,
        "registry_digest": hex::encode(public.registry_digest),
        "market_digest": hex::encode(public.market_digest),
        "slot": public.slot,
        "winner_index": request.winner_index,
        "winner_value": request.winner_value,
    })
}

pub(super) fn cross_quote(job_id: [u8; 32], message: QuoteMessage) -> Result<QuoteMessage, String> {
    let raw = encode_quote(&QuoteEnvelope { job_id, message })?;
    let decoded = decode_quote(&raw)?;
    if decoded.job_id != job_id {
        return Err("quote public message crossed into another job".into());
    }
    Ok(decoded.message)
}
