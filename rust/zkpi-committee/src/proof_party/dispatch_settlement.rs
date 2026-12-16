use super::*;

impl ProofParty {
    pub(super) fn dispatch_settlement(
        &mut self,
        method: &str,
        params: &Value,
    ) -> Result<Value, String> {
        match method {
            "zkpi_evaluations" => {
                let job_id = Self::job_id(params)?;
                let key = self.key.clone();
                let job = self.job_mut(&job_id)?;
                let node = job
                    .zkpi
                    .as_ref()
                    .ok_or_else(|| "zkPI evaluation phase is closed".to_string())?;
                Self::encoded_zkpi(job_id, ZkpiMessage::Evaluations(node.evaluations(&key)))
            }
            "zkpi_bind" => {
                let job_id = Self::job_id(params)?;
                let evaluations = Self::decode_wires(params, "evaluations")?
                    .into_iter()
                    .map(
                        |raw| match decode_zkpi(&raw).map_err(|error| error.to_string())? {
                            ZkpiEnvelope {
                                job_id: wire_job,
                                message: ZkpiMessage::Evaluations(value),
                            } if wire_job == job_id => Ok(value),
                            _ => Err("zkPI bind received another job or message type".into()),
                        },
                    )
                    .collect::<Result<Vec<_>, String>>()?;
                let statements = zkpi_statements(&evaluations, self.config.threshold)?;
                let key = self.key.clone();
                let handle_values = params
                    .get("maker_handle_evaluations")
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        "maker_handle_evaluations must be the fixed committee array".to_string()
                    })?;
                if handle_values.len() != self.config.n_parties {
                    return Err("winning Maker handle omitted a configured proof party".into());
                }
                let mut handle_evaluations = BTreeMap::new();
                for entry in handle_values {
                    let party = entry
                        .get("party")
                        .and_then(Value::as_u64)
                        .and_then(|value| usize::try_from(value).ok())
                        .ok_or_else(|| {
                            "winning Maker handle has an invalid party identifier".to_string()
                        })?;
                    if !(1..=self.config.n_parties).contains(&party)
                        || handle_evaluations
                            .insert(
                                party,
                                Self::point(entry.get("point"), "maker handle evaluation")?,
                            )
                            .is_some()
                    {
                        return Err(
                            "winning Maker handle has a missing or duplicate committee party"
                                .into(),
                        );
                    }
                }
                let selected_maker_handle = coefficient_commitments_from_evaluations(
                    &handle_evaluations,
                    self.config.threshold,
                )?
                .first()
                .copied()
                .ok_or_else(|| "winning Maker handle coefficient ladder is empty".to_string())?;
                if selected_maker_handle == RistrettoPoint::default() {
                    return Err("winning Maker handle is the identity point".into());
                }
                let own_party = self.config.node as usize + 1;
                let own_evaluation = {
                    let job = self
                        .jobs
                        .get(&job_id)
                        .ok_or_else(|| "proof job is not loaded on this node".to_string())?;
                    key.g * job.maker_handle_share
                };
                if handle_evaluations
                    .get(&own_party)
                    .map(RistrettoPoint::compress)
                    != Some(own_evaluation.compress())
                {
                    return Err("coordinator changed this node's Maker handle evaluation".into());
                }
                let job = self.job_mut(&job_id)?;
                let node = job
                    .zkpi
                    .take()
                    .ok_or_else(|| "zkPI node was already bound".to_string())?
                    .bind(&key, &statements)?;
                let relation = node.relation_evaluations(&key);
                job.selected_maker_handle = Some(selected_maker_handle);
                job.zkpi_statements = Some(statements);
                job.zkpi_bound = Some(node);
                Self::encoded_zkpi(job_id, ZkpiMessage::RelationEvaluations(relation))
            }
            "zkpi_round1" => {
                let job_id = Self::job_id(params)?;
                let key = self.key.clone();
                let job = self.job_mut(&job_id)?;
                if job.zkpi_round1.is_some() {
                    return Err("zkPI round one was already issued for this job".into());
                }
                let node = job
                    .zkpi_bound
                    .as_ref()
                    .ok_or_else(|| "zkPI node is not bound".to_string())?;
                let (seal, secret, round) = node.prepare_round1(&key, &mut rand_core::OsRng);
                job.zkpi_round1 = Some(secret);
                Ok(json!({
                    "seal": Self::encoded_zkpi(job_id, ZkpiMessage::Round1Seal(seal))?,
                    "round": Self::encoded_zkpi(job_id, ZkpiMessage::Round1(round))?,
                }))
            }
            "zkpi_round2" => {
                let job_id = Self::job_id(params)?;
                let raw = Self::one_wire(params, "challenge")?;
                let challenge = match decode_zkpi(&raw).map_err(|error| error.to_string())? {
                    ZkpiEnvelope {
                        job_id: wire_job,
                        message: ZkpiMessage::Challenge(value),
                    } if wire_job == job_id => value,
                    _ => return Err("zkPI response received another job or message type".into()),
                };
                let job = self.job_mut(&job_id)?;
                let secret = job.zkpi_round1.take().ok_or_else(|| {
                    "zkPI first-round secret is absent or already consumed".to_string()
                })?;
                let response = job
                    .zkpi_bound
                    .as_ref()
                    .ok_or_else(|| "zkPI node is not bound".to_string())?
                    .answer(secret, &challenge)?;
                Self::encoded_zkpi(job_id, ZkpiMessage::Round2(response))
            }
            "limit_evaluations" => {
                let job_id = Self::job_id(params)?;
                let key = self.key.clone();
                let job = self.job_mut(&job_id)?;
                let node = job
                    .limit
                    .as_ref()
                    .ok_or_else(|| "hidden-limit evaluation phase is closed".to_string())?;
                Self::encoded_limit(job_id, LimitMessage::Evaluations(node.evaluations(&key)))
            }
            "limit_bind" => {
                let job_id = Self::job_id(params)?;
                let evaluations = Self::decode_wires(params, "evaluations")?
                    .into_iter()
                    .map(|raw| match decode_limit(&raw)? {
                        LimitEnvelope {
                            job_id: wire_job,
                            message: LimitMessage::Evaluations(value),
                        } if wire_job == job_id => Ok(value),
                        _ => Err("hidden-limit bind received another job or message type".into()),
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                let statement = limit_statement(&evaluations, self.config.threshold)?;
                let key = self.key.clone();
                let job = self.job_mut(&job_id)?;
                let node = job
                    .limit
                    .take()
                    .ok_or_else(|| "hidden-limit node was already bound".to_string())?
                    .bind(&key, &statement)?;
                let relation = node.relation_evaluations(&key);
                job.limit_bound = Some(node);
                Self::encoded_limit(job_id, LimitMessage::RelationEvaluations(relation))
            }
            "limit_round1" => {
                let job_id = Self::job_id(params)?;
                let context = Self::hex32(params.get("context"), "context")?;
                let key = self.key.clone();
                let job = self.job_mut(&job_id)?;
                if job.limit_round1.is_some() {
                    return Err("hidden-limit round one was already issued for this job".into());
                }
                let node = job
                    .limit_bound
                    .as_ref()
                    .ok_or_else(|| "hidden-limit node is not bound".to_string())?;
                let (seal, secret, round) =
                    node.prepare_round1(&key, &context, &mut rand_core::OsRng);
                job.limit_round1 = Some(secret);
                Ok(json!({
                    "seal": Self::encoded_limit(job_id, LimitMessage::Round1Seal(seal))?,
                    "round": Self::encoded_limit(job_id, LimitMessage::Round1(round))?,
                }))
            }
            "limit_round2" => {
                let job_id = Self::job_id(params)?;
                let raw = Self::one_wire(params, "challenge")?;
                let challenge = match decode_limit(&raw)? {
                    LimitEnvelope {
                        job_id: wire_job,
                        message: LimitMessage::Challenge(value),
                    } if wire_job == job_id => value,
                    _ => {
                        return Err(
                            "hidden-limit response received another job or message type".into()
                        )
                    }
                };
                let job = self.job_mut(&job_id)?;
                let secret = job.limit_round1.take().ok_or_else(|| {
                    "hidden-limit first-round secret is absent or already consumed".to_string()
                })?;
                let response = job
                    .limit_bound
                    .as_ref()
                    .ok_or_else(|| "hidden-limit node is not bound".to_string())?
                    .answer(secret, &challenge)?;
                Self::encoded_limit(job_id, LimitMessage::Round2(response))
            }
            "pool_remainder_evaluations" => {
                let job_id = Self::job_id(params)?;
                let key = self.key.clone();
                let job = self.job_mut(&job_id)?;
                let node = job.pool_remainder.as_ref().ok_or_else(|| {
                    "standing-pool remainder evaluation phase is closed".to_string()
                })?;
                Self::encoded_limit(job_id, LimitMessage::Evaluations(node.evaluations(&key)))
            }
            "pool_remainder_bind" => {
                let job_id = Self::job_id(params)?;
                let evaluations = Self::decode_wires(params, "evaluations")?
                    .into_iter()
                    .map(|raw| match decode_limit(&raw)? {
                        LimitEnvelope {
                            job_id: wire_job,
                            message: LimitMessage::Evaluations(value),
                        } if wire_job == job_id => Ok(value),
                        _ => Err(
                            "standing-pool remainder bind received another job or message type"
                                .into(),
                        ),
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                let statement = limit_statement(&evaluations, self.config.threshold)?;
                let key = self.key.clone();
                let job = self.job_mut(&job_id)?;
                let node = job
                    .pool_remainder
                    .take()
                    .ok_or_else(|| "standing-pool remainder node was already bound".to_string())?
                    .bind(&key, &statement)?;
                let relation = node.relation_evaluations(&key);
                job.pool_remainder_commitment = Some(statement.commitment);
                job.pool_remainder_bound = Some(node);
                Self::encoded_limit(job_id, LimitMessage::RelationEvaluations(relation))
            }
            "pool_remainder_round1" => {
                let job_id = Self::job_id(params)?;
                let key = self.key.clone();
                let job = self.job_mut(&job_id)?;
                if job.pool_remainder_round1.is_some() {
                    return Err(
                        "standing-pool remainder round one was already issued for this job".into(),
                    );
                }
                let node = job
                    .pool_remainder_bound
                    .as_ref()
                    .ok_or_else(|| "standing-pool remainder node is not bound".to_string())?;
                let (seal, secret, round) = node.prepare_round1(
                    &key,
                    STANDING_POOL_REMAINDER_CONTEXT,
                    &mut rand_core::OsRng,
                );
                job.pool_remainder_round1 = Some(secret);
                Ok(json!({
                    "seal": Self::encoded_limit(job_id, LimitMessage::Round1Seal(seal))?,
                    "round": Self::encoded_limit(job_id, LimitMessage::Round1(round))?,
                }))
            }
            "pool_remainder_round2" => {
                let job_id = Self::job_id(params)?;
                let raw = Self::one_wire(params, "challenge")?;
                let challenge =
                    match decode_limit(&raw)? {
                        LimitEnvelope {
                            job_id: wire_job,
                            message: LimitMessage::Challenge(value),
                        } if wire_job == job_id => value,
                        _ => return Err(
                            "standing-pool remainder response received another job or message type"
                                .into(),
                        ),
                    };
                let job = self.job_mut(&job_id)?;
                let secret = job.pool_remainder_round1.take().ok_or_else(|| {
                    "standing-pool remainder first-round secret is absent or already consumed"
                        .to_string()
                })?;
                let response = job
                    .pool_remainder_bound
                    .as_ref()
                    .ok_or_else(|| "standing-pool remainder node is not bound".to_string())?
                    .answer(secret, &challenge)?;
                job.pool_remainder_response_issued = true;
                Self::encoded_limit(job_id, LimitMessage::Round2(response))
            }
            "dvp_evaluations" => {
                let job_id = Self::job_id(params)?;
                let key = self.key.clone();
                let job = self.job_mut(&job_id)?;
                let quantity = job
                    .zkpi_statements
                    .as_ref()
                    .ok_or_else(|| "zkPI statements are not ready".to_string())?
                    .amount
                    .commitment;
                let node = job
                    .dvp
                    .as_ref()
                    .ok_or_else(|| "DvP evaluation phase is closed".to_string())?;
                Self::encoded_dvp(
                    job_id,
                    DvpMessage::Evaluations(node.evaluations(&key, &quantity)),
                )
            }
            "dvp_bind" => {
                let job_id = Self::job_id(params)?;
                let evaluations = Self::decode_wires(params, "evaluations")?
                    .into_iter()
                    .map(
                        |raw| match decode_dvp(&raw).map_err(|error| error.to_string())? {
                            DvpEnvelope {
                                job_id: wire_job,
                                message: DvpMessage::Evaluations(value),
                            } if wire_job == job_id => Ok(value),
                            _ => Err("DvP bind received another job or message type".into()),
                        },
                    )
                    .collect::<Result<Vec<_>, String>>()?;
                let constant =
                    |values: BTreeMap<usize, RistrettoPoint>| -> Result<RistrettoPoint, String> {
                        coefficient_commitments_from_evaluations(&values, self.config.threshold)?
                            .first()
                            .copied()
                            .ok_or_else(|| "empty DvP coefficient ladder".into())
                    };
                let cash = constant(
                    evaluations
                        .iter()
                        .map(|node| (node.party, node.product.relation))
                        .collect(),
                )?;
                let securities_remainder = constant(
                    evaluations
                        .iter()
                        .map(|node| (node.party, node.securities_remainder.value))
                        .collect(),
                )?;
                let cash_remainder = constant(
                    evaluations
                        .iter()
                        .map(|node| (node.party, node.cash_remainder.value))
                        .collect(),
                )?;
                let key = self.key.clone();
                let threshold = self.config.threshold;
                let job = self.job_mut(&job_id)?;
                let zkpi = job
                    .zkpi_statements
                    .as_ref()
                    .ok_or_else(|| "zkPI statements are not ready".to_string())?;
                let statements = dvp_statements(
                    &zkpi.amount.commitment,
                    &zkpi.price.commitment,
                    &cash,
                    &securities_remainder,
                    &cash_remainder,
                    &evaluations,
                    threshold,
                )?;
                let node = job
                    .dvp
                    .take()
                    .ok_or_else(|| "DvP node was already bound".to_string())?
                    .bind(&key, &statements)?;
                let relation = node.relation_evaluations(&key);
                job.quantity_commitment = Some(zkpi.amount.commitment);
                job.cash_commitment = Some(cash);
                job.securities_remainder = Some(securities_remainder);
                job.cash_remainder = Some(cash_remainder);
                job.securities_reserve = Some(zkpi.amount.commitment + securities_remainder);
                job.cash_reserve = Some(cash + cash_remainder);
                job.dvp_bound = Some(node);
                Self::encoded_dvp(job_id, DvpMessage::RelationEvaluations(relation))
            }
            "dvp_round1" => {
                let job_id = Self::job_id(params)?;
                let key = self.key.clone();
                let job = self.job_mut(&job_id)?;
                if job.dvp_round1.is_some() {
                    return Err("DvP round one was already issued for this job".into());
                }
                let quantity = job
                    .quantity_commitment
                    .as_ref()
                    .ok_or_else(|| "DvP quantity commitment is absent".to_string())?;
                let node = job
                    .dvp_bound
                    .as_ref()
                    .ok_or_else(|| "DvP node is not bound".to_string())?;
                let (seal, secret, round) =
                    node.prepare_round1(&key, quantity, &mut rand_core::OsRng);
                job.dvp_round1 = Some(secret);
                Ok(json!({
                    "seal": Self::encoded_dvp(job_id, DvpMessage::Round1Seal(seal))?,
                    "round": Self::encoded_dvp(job_id, DvpMessage::Round1(round))?,
                }))
            }
            "dvp_round2" => {
                let job_id = Self::job_id(params)?;
                let raw = Self::one_wire(params, "challenge")?;
                let challenge = match decode_dvp(&raw).map_err(|error| error.to_string())? {
                    DvpEnvelope {
                        job_id: wire_job,
                        message: DvpMessage::Challenge(value),
                    } if wire_job == job_id => value,
                    _ => return Err("DvP response received another job or message type".into()),
                };
                let job = self.job_mut(&job_id)?;
                let secret = job.dvp_round1.take().ok_or_else(|| {
                    "DvP first-round secret is absent or already consumed".to_string()
                })?;
                let response = job
                    .dvp_bound
                    .as_ref()
                    .ok_or_else(|| "DvP node is not bound".to_string())?
                    .answer(secret, &challenge)?;
                job.dvp_response_issued = true;
                Self::encoded_dvp(job_id, DvpMessage::Round2(response))
            }
            "claim_opening_share" => {
                let job_id = Self::job_id(params)?;
                let leg = params
                    .get("leg")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "claim opening leg is absent".to_string())?;
                let recipient_view = Self::point(params.get("recipient_view"), "recipient_view")?;
                let job = self
                    .jobs
                    .get(&job_id)
                    .ok_or_else(|| "claim opening proof job is not active".to_string())?;
                if job.authorized_payment_digest.is_none()
                    || !job.dvp_response_issued
                    || !job.pool_remainder_response_issued
                    || job.zkpi_round1.is_some()
                    || job.limit_round1.is_some()
                    || job.pool_remainder_round1.is_some()
                    || job.dvp_round1.is_some()
                    || job.quote_round1.is_some()
                {
                    return Err(
                        "claim opening is unavailable before authorization and completed proof rounds"
                            .into(),
                    );
                }
                let maker = job
                    .selected_maker_handle
                    .ok_or_else(|| "claim opening Maker handle is absent".to_string())?;
                let taker = job
                    .authorized_taker_handle
                    .ok_or_else(|| "claim opening Taker handle is absent".to_string())?;
                let maker_is_payer = job
                    .maker_is_payer
                    .ok_or_else(|| "claim opening payment side is absent".to_string())?;
                let expected_recipient = match (leg, maker_is_payer) {
                    ("securities_delivery", true) | ("securities_refund", false) => maker,
                    ("securities_delivery", false) | ("securities_refund", true) => taker,
                    ("cash_delivery", true) | ("cash_refund", false) => taker,
                    ("cash_delivery", false) | ("cash_refund", true) => maker,
                    _ => return Err("claim opening leg is invalid".into()),
                };
                if recipient_view.compress() != expected_recipient.compress() {
                    return Err(
                        "proof node refuses to encrypt a claim opening for another recipient"
                            .into(),
                    );
                }
                if let Some(prior) = job.opening_shares.get(leg) {
                    return Ok(prior.clone());
                }
                let (value_share, blinding_share) = match leg {
                    "securities_delivery" => job
                        .zkpi_bound
                        .as_ref()
                        .ok_or_else(|| "zkPI node is not bound".to_string())?
                        .amount_opening_share(),
                    "securities_refund" => job
                        .dvp_bound
                        .as_ref()
                        .ok_or_else(|| "DvP node is not bound".to_string())?
                        .securities_remainder_opening_share(),
                    "cash_delivery" => job
                        .dvp_bound
                        .as_ref()
                        .ok_or_else(|| "DvP node is not bound".to_string())?
                        .cash_opening_share()?,
                    "cash_refund" => job
                        .dvp_bound
                        .as_ref()
                        .ok_or_else(|| "DvP node is not bound".to_string())?
                        .cash_remainder_opening_share(),
                    _ => unreachable!("claim opening leg was validated above"),
                };
                let recipient_public = &self
                    .config
                    .recipient_opening_keys
                    .iter()
                    .find(|entry| entry.view == recipient_view.compress().to_bytes())
                    .ok_or("claim recipient has no independently enrolled hybrid opening key")?
                    .public;
                let encrypted = encrypt_opening_share(
                    opening_context(&job_id, leg)?,
                    self.config.node as usize + 1,
                    value_share,
                    blinding_share,
                    &recipient_view,
                    recipient_public,
                    &mut OsRng,
                )?;
                let response = json!({
                    "party": encrypted.party,
                    "context": hex::encode(opening_context(&job_id, leg)?),
                    "recipient_view": hex::encode(recipient_view.compress().to_bytes()),
                    "recipient_public": encrypted.recipient_public,
                    "sealed": encrypted.sealed,
                });
                self.jobs
                    .get_mut(&job_id)
                    .ok_or_else(|| "claim opening proof job disappeared".to_string())?
                    .opening_shares
                    .insert(leg.to_owned(), response.clone());
                Ok(response)
            }
            "sign_admission_attestation" => {
                let slot = params
                    .get("slot")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "admission slot must be an unsigned integer".to_string())?;
                let sequence = params
                    .get("sequence")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "admission sequence must be an unsigned integer".to_string())?;
                let principal = params
                    .get("principal")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "admission principal must be a string".to_string())?;
                let ticket_id = Self::hex32(params.get("ticket_id"), "ticket_id")?;
                let claim_digest = Self::hex32(params.get("claim_digest"), "claim_digest")?;
                let batch_digest = Self::hex32(params.get("batch_digest"), "batch_digest")?;
                let order_digest = Self::hex32(params.get("order_digest"), "order_digest")?;
                let (attestation, identity_public) = self.sign_admission_attestation(
                    slot,
                    sequence,
                    principal,
                    ticket_id,
                    claim_digest,
                    batch_digest,
                    order_digest,
                )?;
                Ok(json!({
                    "node": attestation.node,
                    "slot": attestation.slot,
                    "sequence": attestation.sequence,
                    "principal_digest": hex::encode(attestation.principal_digest),
                    "ticket_id": hex::encode(attestation.ticket_id),
                    "claim_digest": hex::encode(attestation.claim_digest),
                    "batch_digest": hex::encode(attestation.batch_digest),
                    "order_digest": hex::encode(attestation.order_digest),
                    "identity_public": hex::encode(identity_public),
                    "signature": hex::encode(attestation.signature.to_bytes()),
                }))
            }
            "sign_execution_attestation" => {
                let job_id = Self::job_id(params)?;
                let batch_digest = Self::hex32(params.get("batch_digest"), "batch_digest")?;
                let source_digest = Self::hex32(params.get("source_digest"), "source_digest")?;
                let stdout_digest = Self::hex32(params.get("stdout_digest"), "stdout_digest")?;
                let stderr_digest = Self::hex32(params.get("stderr_digest"), "stderr_digest")?;
                let slot = params
                    .get("slot")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "execution slot must be an unsigned integer".to_string())?;
                let lane = params
                    .get("lane")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "execution lane must be an unsigned integer".to_string())?;
                let state_generation = params
                    .get("state_generation")
                    .and_then(Value::as_u64)
                    .filter(|value| *value != 0)
                    .ok_or_else(|| "execution generation must be positive".to_string())?;
                let frame_count = params
                    .get("frame_count")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "execution frame count must be unsigned".to_string())?;
                let input_count = params
                    .get("input_count")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "execution input count must be unsigned".to_string())?;
                let persistence_digest = self
                    .jobs
                    .get(&job_id)
                    .ok_or_else(|| "execution attestation proof job is not active".to_string())?
                    .persistence_digest;
                let mut attestation = NodeExecutionAttestation {
                    node: self.config.node,
                    slot,
                    lane,
                    batch_digest,
                    source_digest,
                    state_generation,
                    frame_count,
                    input_count,
                    stdout_digest,
                    stderr_digest,
                    persistence_digest,
                    receipt_digest: [0_u8; 32],
                    signature: crate::application_crypto::Signature::from_bytes(&[0_u8; 64]),
                };
                attestation.receipt_digest = attestation.recompute_receipt_digest()?;
                let attestation = attestation.sign(&self.application_identity)?;
                Ok(json!({
                    "identity_public": hex::encode(self.application_identity.verifying_key().to_bytes()),
                    "wire": BASE64.encode(encode_node_execution_attestation(&attestation)?),
                }))
            }
            "complete" => {
                let job_id = Self::job_id(params)?;
                if self.completed_evidence.len() >= MAX_COMPLETED_EVIDENCE
                    && !self.completed_evidence.contains_key(&job_id)
                {
                    return Err("completed proof evidence has reached its retention bound".into());
                }
                let job = self
                    .jobs
                    .remove(&job_id)
                    .ok_or_else(|| "proof job is not active".to_string())?;
                if job.zkpi_round1.is_some()
                    || job.limit_round1.is_some()
                    || job.pool_remainder_round1.is_some()
                    || job.dvp_round1.is_some()
                    || job.quote_round1.is_some()
                {
                    self.jobs.insert(job_id, job);
                    return Err("proof job still has an unanswered first round".into());
                }
                if job.authorized_payment_digest.is_none()
                    || !job.dvp_response_issued
                    || !job.pool_remainder_response_issued
                {
                    self.jobs.insert(job_id, job);
                    return Err(
                        "proof job cannot complete before zkPI, DvP, and standing-pool remainder proofs"
                            .into(),
                    );
                }
                self.reserved.remove(&job_id);
                self.completed.insert(job_id);
                if let Some(payment_digest) = job.authorized_payment_digest {
                    self.completed_evidence.insert(
                        job_id,
                        CompletedProof {
                            payment_digest,
                            quote_digest: job.expected_quote_digest,
                            winning_policy_digest: job.winning_policy_digest,
                            typed_message_digest: None,
                            maker_handle: job
                                .selected_maker_handle
                                .map(|handle| handle.compress().to_bytes()),
                            taker_handle: job
                                .authorized_taker_handle
                                .map(|handle| handle.compress().to_bytes()),
                            maker_is_payer: job.maker_is_payer,
                            securities_reserve: job
                                .securities_reserve
                                .map(|value| value.compress().to_bytes()),
                            cash_reserve: job.cash_reserve.map(|value| value.compress().to_bytes()),
                            opening_shares: job.opening_shares,
                            application_action_digest: None,
                        },
                    );
                }
                self.persist()?;
                Ok(json!({"completed": true}))
            }
            // Four nodes contribute VSS evaluations and verify the complete
            // quote but deliberately do not consume one-use proof/FROST
            // nonces. Only the configured 3-of-7 signing quorum can satisfy
            // `complete`; observers close through this separate fail-closed
            // operation so their durable job identifiers cannot be reused.
            "complete_observer" => {
                let job_id = Self::job_id(params)?;
                if self.completed.contains(&job_id) {
                    return Ok(json!({
                        "observer_completed": true,
                        "already_completed": true,
                    }));
                }
                let job = self
                    .jobs
                    .remove(&job_id)
                    .ok_or_else(|| "observer proof job is not active".to_string())?;
                if job.zkpi_round1.is_some()
                    || job.limit_round1.is_some()
                    || job.pool_remainder_round1.is_some()
                    || job.dvp_round1.is_some()
                    || job.quote_round1.is_some()
                {
                    self.jobs.insert(job_id, job);
                    return Err("observer proof job still has an unanswered first round".into());
                }
                if job.authorized_payment_digest.is_some()
                    || job.dvp_response_issued
                    || job.pool_remainder_response_issued
                {
                    self.jobs.insert(job_id, job);
                    return Err(
                        "a signing proof job cannot be closed through the observer path".into(),
                    );
                }
                if (!job.quote_verified && job.optimistic_quote.is_none())
                    || job.zkpi_bound.is_none()
                    || job.zkpi_statements.is_none()
                    || job.limit_bound.is_none()
                    || job.dvp_bound.is_none()
                    || job.pool_remainder_bound.is_none()
                {
                    self.jobs.insert(job_id, job);
                    return Err(
                        "observer proof job did not participate in every public proof phase".into(),
                    );
                }
                self.reserved.remove(&job_id);
                self.completed.insert(job_id);
                self.persist()?;
                Ok(json!({
                    "observer_completed": true,
                    "already_completed": false,
                }))
            }
            "health" => {
                let frost_public_package_sha256 = self
                    .frost_public
                    .as_ref()
                    .map(|public| {
                        public
                            .serialize()
                            .map(|raw| hex::encode(Sha256::digest(raw)))
                            .map_err(|_| "FROST public package serialization failed".to_string())
                    })
                    .transpose()?;
                Ok(json!({
                    "node": self.config.node,
                    "instance_id": hex::encode(self.instance_id()),
                    "security_configuration_digest": hex::encode(self.config.security_digest()),
                    "protocol_version": 1,
                    "n_mm": self.config.n_mm,
                    "n_parties": self.config.n_parties,
                    "threshold": self.config.threshold,
                    "amount_bits": self.config.amount_bits,
                    "price_bits": self.config.price_bits,
                    "remainder_bits": self.config.remainder_bits,
                    "complete_quote_proof": self.config.complete_quote_proof,
                    "quote_eligibility_bits": self.config.quote_eligibility_bits,
                    "quote_span_bits": self.config.quote_span_bits,
                    "active_jobs": self.jobs.len(),
                    "reserved_jobs": self.reserved.len(),
                    "completed_jobs": self.completed.len(),
                    "frost_ready": self.frost_key.is_some(),
                    "frost_session": self.active_frost_session().map(hex::encode),
                    "frost_peer_manifest_persisted": self.peers.is_some(),
                    "frost_dkg_round1_persisted": self.dkg_round1.is_some(),
                    "frost_dkg_round2_persisted": self.dkg_round2.is_some(),
                    "frost_public_package_sha256": frost_public_package_sha256,
                    "frost_reserved_jobs": self.frost_reserved.len(),
                    "frost_consumed_jobs": self.frost_consumed.len(),
                    "frost_authorized_jobs": self.frost_authorized.len(),
                    "state_generation": self.state_generation,
                }))
            }
            _ => Err("unknown proof-party operation".into()),
        }
    }
}
