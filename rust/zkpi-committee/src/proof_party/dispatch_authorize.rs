use super::*;

impl ProofParty {
    pub(super) fn dispatch_authorize(
        &mut self,
        method: &str,
        params: &Value,
    ) -> Result<Value, String> {
        match method {
            "authorize_reserve_payment" => {
                let signing_job = Self::hex32(params.get("signing_job_id"), "signing_job_id")?;
                let message = Self::one_wire(params, "message")?;
                if message.len() != 64 {
                    return Err("reserve payment message must be one SHA-512 digest".into());
                }
                let mandate = ReserveMandate::from_params(params)?;
                let amount_commitment =
                    Self::point(params.get("amount_commitment"), "amount_commitment")?;
                let price_commitment =
                    Self::point(params.get("price_commitment"), "price_commitment")?;
                let asset_commitment =
                    Self::point(params.get("asset_commitment"), "asset_commitment")?;
                let payer_handle = Self::point(params.get("payer_handle"), "payer_handle")?;
                let payee_handle = Self::point(params.get("payee_handle"), "payee_handle")?;
                if payer_handle == payee_handle {
                    return Err("reserve payment cannot pay its owner handle".into());
                }
                let deadline = params
                    .get("deadline")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "deadline must be an unsigned timestamp".to_string())?;
                let nonce = Self::hex32(params.get("nonce"), "nonce")?;
                let quote_binding = match params.get("quote_kind").and_then(Value::as_str) {
                    Some("legacy") => QuoteBinding::LegacyPackedKey(
                        params
                            .get("quote_key")
                            .and_then(Value::as_u64)
                            .filter(|value| *value != 0)
                            .ok_or_else(|| "reserve quote key must be non-zero".to_string())?,
                    ),
                    Some("proof") => QuoteBinding::ProofDigest(Self::hex32(
                        params.get("quote_digest"),
                        "quote_digest",
                    )?),
                    _ => return Err("reserve quote binding kind is invalid".into()),
                };
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| "system clock is before the Unix epoch")?
                    .as_secs();
                if deadline < now || deadline > now.saturating_add(86_400) {
                    return Err("reserve deadline is outside the signer horizon".into());
                }
                mandate.verify_payment(&amount_commitment, &payer_handle, deadline, now)?;
                let expected = PartialInstruction::digest_public_fields_for(
                    DEFAULT_DOMAIN,
                    &amount_commitment,
                    &price_commitment,
                    &asset_commitment,
                    &payer_handle,
                    &payee_handle,
                    deadline,
                    nonce,
                    quote_binding,
                );
                if message.as_slice() != expected.as_slice() {
                    return Err("reserve payment signing request changed a signed field".into());
                }
                self.authorize_frost(signing_job, &message)?;
                Ok(json!({"authorized": true, "kind": "pretrade-reserve-payment"}))
            }
            "authorize_reserve_typed" => {
                let signing_job = Self::hex32(params.get("signing_job_id"), "signing_job_id")?;
                let message = Self::one_wire(params, "message")?;
                if message.len() != 64 {
                    return Err("typed reserve message must be one SHA-512 digest".into());
                }
                let mandate = ReserveMandate::from_params(params)?;
                let payment = payment_wire::decode(&Self::one_wire(params, "payment")?)
                    .map_err(|_| "reserve payment wire is invalid".to_string())?;
                let public = self
                    .frost_public
                    .as_ref()
                    .ok_or_else(|| "FROST key generation is incomplete".to_string())?;
                public
                    .verifying_key()
                    .verify(&payment.digest(), &payment.signature)
                    .map_err(|_| "reserve payment lacks this committee's signature".to_string())?;
                let context =
                    typed_wire::decode_context(&Self::one_wire(params, "context")?, &payment)
                        .map_err(|_| "typed reserve context wire is invalid".to_string())?;
                if context.operation != typed::OperationKind::Reserve {
                    return Err("reserve signer received a non-reserve operation".into());
                }
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| "system clock is before the Unix epoch")?
                    .as_secs();
                mandate.verify_context(&payment, &context, now)?;
                let expected = typed::digest_for(&payment, &context, DEFAULT_DOMAIN)
                    .map_err(str::to_string)?;
                if message.as_slice() != expected.as_slice() {
                    return Err("typed reserve signing request changed its context".into());
                }
                self.authorize_frost(signing_job, &message)?;
                Ok(json!({"authorized": true, "kind": "pretrade-reserve-context"}))
            }
            "authorize_standing_pool_allocation" => {
                let proof_job = Self::job_id(params)?;
                let signing_job = Self::hex32(params.get("signing_job_id"), "signing_job_id")?;
                let message = Self::one_wire(params, "message")?;
                if message.len() != 64 {
                    return Err("standing pool signing message must be one SHA-512 digest".into());
                }
                let binding = StandingPoolAllocationBinding::from_body(
                    params
                        .get("allocation_binding")
                        .ok_or_else(|| "standing pool allocation binding is absent".to_string())?,
                )?;
                if binding.proof_job_id != proof_job
                    || binding.signing_message()?.as_slice() != message.as_slice()
                {
                    return Err(
                        "standing pool signing request changed its canonical allocation".into(),
                    );
                }
                let maker = match ReserveMandate::from_params(params)? {
                    ReserveMandate::Maker(value) => value,
                    ReserveMandate::Taker(_) => {
                        return Err("a Taker mandate cannot allocate a Maker standing pool".into())
                    }
                };
                let instruction = payment_wire::decode(&Self::one_wire(params, "payment")?)
                    .map_err(|_| "standing pool payment wire is invalid".to_string())?;
                let dvp_proofs = decode_dvp_proofs(&Self::one_wire(params, "dvp_proofs")?)?;
                let pool_remainder_proof =
                    decode_threshold_range(&Self::one_wire(params, "pool_remainder_range")?)?;
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| "system clock is before the Unix epoch")?
                    .as_secs();
                maker.verify_signature_at(now)?;
                let maker_mandate_digest = maker.digest()?;
                if binding.authorization.entity_commitment != maker.entity_commitment
                    || binding.authorization.asset_id != maker.asset_id
                    || binding.authorization.direction != maker.direction as u8
                    || binding.authorization.policy_digest != maker.policy_digest
                    || binding.authorization.mandate_digest != maker_mandate_digest
                    || binding.authorization.policy_version != maker.policy_version
                    || binding.pool_id
                        != standing_note_pool_id(
                            maker.entity_commitment,
                            maker.policy_digest,
                            maker_mandate_digest,
                            maker.asset_id,
                            maker.direction as u8,
                        )?
                    || binding.delegation_digest
                        != standing_note_pool_delegation_digest(
                            binding.pool_id,
                            maker.venue_id,
                            maker.defmi_id,
                            binding.committee_epoch,
                            maker.valid_until,
                        )?
                    || (binding.expected_pool_sequence == 0
                        && binding.previous_amount_commitment != maker.maximum_amount_commitment)
                {
                    return Err(
                        "standing pool allocation differs from the signed Maker mandate".into(),
                    );
                }
                let public = self
                    .frost_public
                    .as_ref()
                    .ok_or_else(|| "FROST key generation is incomplete".to_string())?;
                public
                    .verifying_key()
                    .verify(&instruction.digest(), &instruction.signature)
                    .map_err(|_| {
                        "standing pool payment lacks this committee's signature".to_string()
                    })?;
                self.pq_committee
                    .as_ref()
                    .ok_or("proof node lacks its PQ committee")?
                    .verify(
                        instruction
                            .pq_approval
                            .as_ref()
                            .ok_or("standing pool payment lacks PQ approval")?,
                        &instruction.digest(),
                        now,
                    )
                    .map_err(|error| {
                        format!("standing pool payment PQ approval is invalid: {error}")
                    })?;
                let (
                    expected_quote_digest,
                    winning_policy_digest,
                    selected_maker_handle,
                    authorized_payment_digest,
                    maker_is_payer,
                    quantity_commitment,
                    cash_commitment,
                    securities_remainder,
                    cash_remainder,
                    securities_reserve,
                    cash_reserve,
                    pool_remainder_commitment,
                ) = {
                    let job = self.jobs.get(&proof_job).ok_or_else(|| {
                        "standing pool authorization proof job is not active".to_string()
                    })?;
                    if (!job.quote_verified && job.optimistic_quote.is_none())
                        || !job.dvp_response_issued
                        || !job.pool_remainder_response_issued
                    {
                        return Err(
                            "standing pool cannot be allocated before quote, DvP, and pool-remainder proofs"
                                .into(),
                        );
                    }
                    (
                        job.expected_quote_digest,
                        job.winning_policy_digest.ok_or_else(|| {
                            "standing pool proof has no winning policy".to_string()
                        })?,
                        job.selected_maker_handle.ok_or_else(|| {
                            "standing pool proof has no winning Maker".to_string()
                        })?,
                        job.authorized_payment_digest.ok_or_else(|| {
                            "standing pool proof has no authorized zkPI".to_string()
                        })?,
                        job.maker_is_payer.ok_or_else(|| {
                            "standing pool proof has no Maker payment side".to_string()
                        })?,
                        job.quantity_commitment.ok_or_else(|| {
                            "standing pool proof has no quantity commitment".to_string()
                        })?,
                        job.cash_commitment.ok_or_else(|| {
                            "standing pool proof has no cash commitment".to_string()
                        })?,
                        job.securities_remainder.ok_or_else(|| {
                            "standing pool proof has no securities remainder".to_string()
                        })?,
                        job.cash_remainder.ok_or_else(|| {
                            "standing pool proof has no cash remainder".to_string()
                        })?,
                        job.securities_reserve.ok_or_else(|| {
                            "standing pool proof has no securities reserve".to_string()
                        })?,
                        job.cash_reserve
                            .ok_or_else(|| "standing pool proof has no cash reserve".to_string())?,
                        job.pool_remainder_commitment.ok_or_else(|| {
                            "standing pool proof has no parent-pool remainder commitment"
                                .to_string()
                        })?,
                    )
                };
                let maker_handle = CompressedRistretto(maker.maker_handle)
                    .decompress()
                    .ok_or_else(|| "Maker mandate handle is not canonical".to_string())?;
                let expected_direction = if maker_is_payer { 2 } else { 1 };
                if maker.policy_digest != winning_policy_digest
                    || maker_handle.compress() != selected_maker_handle.compress()
                    || binding.authorization.direction != expected_direction
                    || instruction.digest() != authorized_payment_digest
                    || instruction.quote_proof_digest() != Some(expected_quote_digest)
                    || binding.quote_proof_digest != expected_quote_digest
                    || instruction.amount_commitment.compress() != quantity_commitment.compress()
                    || (maker_is_payer
                        && instruction.payer_handle.compress() != selected_maker_handle.compress())
                    || (!maker_is_payer
                        && instruction.payee_handle.compress() != selected_maker_handle.compress())
                {
                    return Err(
                        "standing pool allocation differs from the MPC-selected Maker quote".into(),
                    );
                }
                if !verify_product(
                    &self.key,
                    &mut Transcript::new(DVP_PRODUCT_CONTEXT),
                    &quantity_commitment,
                    &instruction.price_commitment,
                    &cash_commitment,
                    &dvp_proofs.product,
                ) || !verify_threshold_range(
                    &self.key,
                    &securities_remainder,
                    &dvp_proofs.securities_remainder,
                    DVP_SECURITIES_REMAINDER_CONTEXT,
                ) || !verify_threshold_range(
                    &self.key,
                    &cash_remainder,
                    &dvp_proofs.cash_remainder,
                    DVP_CASH_REMAINDER_CONTEXT,
                ) {
                    return Err("standing pool received an invalid public DvP proof".into());
                }
                let sides = threshold_dvp_sides(&instruction);
                if binding.dvp_proof_digest
                    != threshold_dvp_package_digest(
                        &instruction,
                        &sides,
                        &cash_commitment,
                        &securities_remainder,
                        &cash_remainder,
                        &dvp_proofs,
                    )
                {
                    return Err("standing pool names another DvP proof package".into());
                }
                let expected_child = if maker_is_payer {
                    cash_reserve
                } else {
                    securities_reserve
                };
                let pool_remainder = CompressedRistretto(binding.remainder_note.value_commitment)
                    .decompress()
                    .ok_or_else(|| "standing pool remainder is not canonical".to_string())?;
                if binding.escrow_note.value_commitment != expected_child.compress().to_bytes()
                    || pool_remainder.compress() != pool_remainder_commitment.compress()
                    || binding.remainder_range_proof_digest
                        != threshold_range_proof_digest(&pool_remainder_proof)
                    || !verify_threshold_range(
                        &self.key,
                        &pool_remainder,
                        &pool_remainder_proof,
                        STANDING_POOL_REMAINDER_CONTEXT,
                    )
                {
                    return Err(
                        "standing pool split differs from the proved Maker reserve or remainder"
                            .into(),
                    );
                }
                self.authorize_frost(signing_job, &message)?;
                Ok(json!({"authorized": true, "kind": "standing-pool-allocation"}))
            }
            "authorize_zkpi" => {
                let proof_job = Self::job_id(params)?;
                let signing_job = Self::hex32(params.get("signing_job_id"), "signing_job_id")?;
                let message = Self::one_wire(params, "message")?;
                if message.len() != 64 {
                    return Err("zkPI signing message must be one SHA-512 digest".into());
                }
                let amount_range =
                    decode_threshold_range(&Self::one_wire(params, "amount_range")?)?;
                let price_range = decode_threshold_range(&Self::one_wire(params, "price_range")?)?;
                let asset_commitment =
                    Self::point(params.get("asset_commitment"), "asset_commitment")?;
                let payer_handle = Self::point(params.get("payer_handle"), "payer_handle")?;
                let payee_handle = Self::point(params.get("payee_handle"), "payee_handle")?;
                let deadline = params
                    .get("deadline")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "deadline must be an unsigned timestamp".to_string())?;
                let nonce = Self::hex32(params.get("nonce"), "nonce")?;
                let quote_digest = Self::hex32(params.get("quote_digest"), "quote_digest")?;
                let (
                    amount_commitment,
                    price_commitment,
                    expected_quote_digest,
                    selected_maker_handle,
                    quote_verified,
                ) = {
                    let job = self
                        .jobs
                        .get(&proof_job)
                        .ok_or_else(|| "zkPI authorization proof job is not active".to_string())?;
                    let statements = job
                        .zkpi_statements
                        .as_ref()
                        .ok_or_else(|| "zkPI proof statement is not ready".to_string())?;
                    (
                        statements.amount.commitment,
                        statements.price.commitment,
                        job.expected_quote_digest,
                        job.selected_maker_handle.ok_or_else(|| {
                            "winning Maker handle is not bound to the zkPI job".to_string()
                        })?,
                        job.quote_verified,
                    )
                };
                if !quote_verified
                    && self
                        .jobs
                        .get(&proof_job)
                        .and_then(|j| j.optimistic_quote)
                        .is_none()
                {
                    return Err("zkPI cannot be authorized before the complete quote proof".into());
                }
                if quote_digest != expected_quote_digest {
                    return Err("zkPI quote digest differs from the loaded MPC job".into());
                }
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| "system clock is before the Unix epoch")?
                    .as_secs();
                if deadline < now || deadline > now.saturating_add(3_600) {
                    return Err("zkPI deadline is outside the proof-node horizon".into());
                }
                let maker_is_payer = payer_handle.compress() == selected_maker_handle.compress();
                let maker_is_payee = payee_handle.compress() == selected_maker_handle.compress();
                if maker_is_payer == maker_is_payee {
                    return Err(
                        "zkPI must bind the MPC-selected Maker to exactly one payment endpoint"
                            .into(),
                    );
                }
                let taker_handle = if maker_is_payer {
                    payee_handle
                } else {
                    payer_handle
                };
                let partial = PartialInstruction::from_threshold_ranges(
                    &self.key,
                    &Bounds {
                        amount_bits: self.config.amount_bits,
                        price_bits: self.config.price_bits,
                        max_horizon: 3_600,
                    },
                    amount_commitment,
                    price_commitment,
                    asset_commitment,
                    amount_range,
                    price_range,
                    payer_handle,
                    payee_handle,
                    deadline,
                    nonce,
                    quote_digest,
                )
                .map_err(str::to_string)?;
                if message.as_slice() != partial.digest().as_slice() {
                    return Err("FROST request is not the verified MPC-derived zkPI".into());
                }
                let payment_digest = partial.digest();
                let job = self
                    .jobs
                    .get_mut(&proof_job)
                    .ok_or_else(|| "zkPI authorization proof job is not active".to_string())?;
                match job.authorized_payment_digest {
                    Some(prior) if prior != payment_digest => {
                        return Err("proof job was rebound to another payment instruction".into())
                    }
                    Some(_) => {}
                    None => job.authorized_payment_digest = Some(payment_digest),
                }
                match (job.authorized_taker_handle, job.maker_is_payer) {
                    (Some(prior_handle), Some(prior_side))
                        if prior_handle.compress() != taker_handle.compress()
                            || prior_side != maker_is_payer =>
                    {
                        return Err(
                            "proof job was rebound to another Maker/Taker payment side".into()
                        )
                    }
                    (Some(_), Some(_)) => {}
                    (None, None) => {
                        job.authorized_taker_handle = Some(taker_handle);
                        job.maker_is_payer = Some(maker_is_payer);
                    }
                    _ => return Err("proof job has incomplete payment-side evidence".into()),
                }
                self.authorize_frost(signing_job, &message)?;
                Ok(json!({"authorized": true, "kind": "mpc-zkpi"}))
            }
            "authorize_typed" => {
                let proof_job = Self::job_id(params)?;
                let signing_job = Self::hex32(params.get("signing_job_id"), "signing_job_id")?;
                let message = Self::one_wire(params, "message")?;
                if message.len() != 64 {
                    return Err("typed zkPI signing message must be one SHA-512 digest".into());
                }
                let payment = payment_wire::decode(&Self::one_wire(params, "payment")?)
                    .map_err(|_| "typed authorization payment wire is invalid".to_string())?;
                let context =
                    typed_wire::decode_context(&Self::one_wire(params, "context")?, &payment)
                        .map_err(|_| "typed authorization context wire is invalid".to_string())?;
                if !matches!(
                    context.operation,
                    typed::OperationKind::Consume | typed::OperationKind::Settle
                ) || context.scope != typed::AuthorizationScope::Joint
                {
                    return Err("typed proof finalization must jointly settle a trade".into());
                }
                let completed = self
                    .completed_evidence
                    .get(&proof_job)
                    .cloned()
                    .ok_or_else(|| "typed authorization has no completed MPC proof".to_string())?;
                if payment.digest() != completed.payment_digest
                    || context.quote_proof_digest != completed.quote_digest
                {
                    return Err("typed authorization differs from the completed MPC quote".into());
                }
                let maker_handle = completed.maker_handle.ok_or_else(|| {
                    "completed proof predates winning-Maker settlement binding".to_string()
                })?;
                let taker_handle = completed.taker_handle.ok_or_else(|| {
                    "completed proof predates Taker settlement binding".to_string()
                })?;
                let maker_is_payer = completed.maker_is_payer.ok_or_else(|| {
                    "completed proof predates payment-side settlement binding".to_string()
                })?;
                let winning_policy_digest = completed.winning_policy_digest.ok_or_else(|| {
                    "completed proof predates winning-policy settlement binding".to_string()
                })?;
                let expected_direction = if maker_is_payer {
                    typed::TradeDirection::TakerSells
                } else {
                    typed::TradeDirection::TakerBuys
                };
                if context.maker_handle.compress().to_bytes() != maker_handle
                    || context.taker_handle.compress().to_bytes() != taker_handle
                    || context.direction != expected_direction
                {
                    return Err(
                        "typed settlement does not use the MPC-selected Maker/Taker roles".into(),
                    );
                }
                let trusted_defmi = crate::application_crypto::VerifyingKey::from_bytes(
                    &self.config.trusted_defmi_receipt_public.ok_or_else(|| {
                        "proof node has no pinned DeFMI reservation receipt key".to_string()
                    })?,
                )
                .map_err(|_| "pinned DeFMI reservation receipt key is malformed".to_string())?;
                let acknowledgement = decode_ack(&Self::one_wire(params, "pretrade_ack")?)?;
                acknowledgement.verify(&trusted_defmi)?;
                if acknowledgement.defmi_id != context.defmi_id
                    || acknowledgement.after_state_root != context.before_state_root
                {
                    return Err(
                        "typed settlement is not based on the acknowledged DeFMI state".into(),
                    );
                }
                let mandate_direction = match context.direction {
                    typed::TradeDirection::TakerBuys => crate::mandate::Direction::TakerBuys,
                    typed::TradeDirection::TakerSells => crate::mandate::Direction::TakerSells,
                };
                let maker_binding = acknowledgement.binding_for(
                    ReservationParty::Maker,
                    &maker_handle,
                    mandate_direction,
                )?;
                let taker_binding = acknowledgement.binding_for(
                    ReservationParty::Taker,
                    &taker_handle,
                    mandate_direction,
                )?;
                let securities_reserve = completed.securities_reserve.ok_or_else(|| {
                    "completed proof predates securities-reserve binding".to_string()
                })?;
                let cash_reserve = completed
                    .cash_reserve
                    .ok_or_else(|| "completed proof predates cash-reserve binding".to_string())?;
                let (maker_reserve, taker_reserve) = if maker_is_payer {
                    (cash_reserve, securities_reserve)
                } else {
                    (securities_reserve, cash_reserve)
                };
                if maker_binding.reserve_id != context.maker_reservation_id
                    || maker_binding.mandate_digest != context.maker_mandate_digest
                    || maker_binding.policy_digest != context.maker_policy_digest
                    || maker_binding.policy_digest != winning_policy_digest
                    || maker_binding.reserve_receipt_digest != context.maker_reserve_receipt_digest
                    || maker_binding.amount_commitment != maker_reserve
                    || taker_binding.reserve_id != context.taker_reservation_id
                    || taker_binding.mandate_digest != context.taker_mandate_digest
                    || taker_binding.reserve_receipt_digest != context.taker_reserve_receipt_digest
                    || taker_binding.amount_commitment != taker_reserve
                {
                    return Err(
                        "typed settlement differs from the acknowledged pre-trade reserves".into(),
                    );
                }
                let public = self
                    .frost_public
                    .clone()
                    .ok_or_else(|| "FROST DKG is not complete".to_string())?;
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| "system clock is before the Unix epoch")?
                    .as_secs();
                Venue::new(
                    self.key.clone(),
                    &Bounds {
                        amount_bits: self.config.amount_bits,
                        price_bits: self.config.price_bits,
                        max_horizon: 3_600,
                    },
                    public,
                )
                .require_threshold_ranges()
                .require_pq_committee(
                    self.pq_committee
                        .clone()
                        .ok_or("proof node lacks its PQ committee")?,
                )
                .map_err(str::to_string)?
                .verify(&payment, now)
                .map_err(|error| format!("typed authorization payment failed: {error}"))?;
                let expected = typed::digest_for(&payment, &context, DEFAULT_DOMAIN)
                    .map_err(str::to_string)?;
                if message.as_slice() != expected.as_slice() {
                    return Err("typed FROST message does not encode this execution context".into());
                }
                let message_digest: [u8; 32] = Sha256::digest(&message).into();
                match completed.typed_message_digest {
                    Some(prior) if prior != message_digest => {
                        return Err(
                            "completed MPC proof was already bound to another settlement".into(),
                        )
                    }
                    _ => {}
                }
                self.completed_evidence
                    .get_mut(&proof_job)
                    .expect("completed evidence checked above")
                    .typed_message_digest = Some(message_digest);
                self.authorize_frost(signing_job, &message)?;
                Ok(json!({"authorized": true, "kind": "typed-mpc-zkpi"}))
            }
            "sign_publication" => {
                let statement: PublicationStatement = serde_json::from_value(
                    params
                        .get("statement")
                        .cloned()
                        .ok_or_else(|| "publication statement is absent".to_string())?,
                )
                .map_err(|_| "publication statement is malformed")?;
                let sensitivity = params
                    .get("sensitivity")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| {
                        "publication sensitivity must be an unsigned integer".to_string()
                    })?;
                let support = params
                    .get("support")
                    .and_then(Value::as_u64)
                    .and_then(|value| u16::try_from(value).ok())
                    .ok_or_else(|| {
                        "publication support must be an unsigned 16-bit integer".to_string()
                    })?;
                let mechanism = DpMechanism::new(statement.epsilon_micros, sensitivity, support)?;
                let evidence_path = params
                    .get("evidence_path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "publication evidence_path is absent".to_string())?;
                if self.publication_consumed.contains(&statement.operation_id) {
                    return Err("publication operation was already signed by this node".into());
                }
                let node_id = format!("node-{}", self.config.node);
                self.publication_evidence(evidence_path)?
                    .validate_for(&node_id, &statement, &mechanism)?;
                let body = statement.body()?;
                let signer = self.application_identity.raw_hybrid_signer();
                let signature = zkfmi_crypto::traits::Signer::sign(
                    &signer,
                    zkfmi_crypto::key::KeyPurpose::AuditCheckpoint,
                    &body,
                )
                .map_err(|error| error.to_string())?;
                self.publication_consumed.insert(statement.operation_id);
                self.persist()?;
                Ok(json!({
                    "node_id": node_id,
                    "publication_public": hex::encode(self.application_identity.hybrid_public_key()),
                    "signature": hex::encode(signature),
                    "operation_id": hex::encode(statement.operation_id),
                }))
            }
            "authorize_health" => {
                if !self.config.allow_health_signing {
                    return Err("health signing is disabled on this proof node".into());
                }
                let signing_job = Self::hex32(params.get("signing_job_id"), "signing_job_id")?;
                let message = Self::one_wire(params, "message")?;
                let cluster = Self::hex32(params.get("cluster_digest"), "cluster_digest")?;
                let stage = match params.get("stage").and_then(Value::as_str) {
                    Some("pre-restart") => 1_u8,
                    Some("post-restart") => 2_u8,
                    _ => return Err("health signing stage is invalid".into()),
                };
                let session = self
                    .frost_session
                    .ok_or_else(|| "FROST DKG is not complete".to_string())?;
                let expected = Sha256::new()
                    .chain_update(b"QOMM:FROST:HEALTH:v1")
                    .chain_update(session)
                    .chain_update([stage])
                    .chain_update(cluster)
                    .finalize();
                if message.as_slice() != expected.as_slice() {
                    return Err("health signing message is not domain-separated".into());
                }
                self.authorize_frost(signing_job, &message)?;
                Ok(json!({"authorized": true, "kind": "health"}))
            }
            _ => Err("unknown proof-party operation".into()),
        }
    }
}
