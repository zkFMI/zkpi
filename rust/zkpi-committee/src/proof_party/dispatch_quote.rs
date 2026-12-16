use super::*;

impl ProofParty {
    pub(super) fn dispatch_quote(&mut self, method: &str, params: &Value) -> Result<Value, String> {
        match method {
            "load" => {
                let job_id = Self::job_id(params)?;
                let expected_quote_digest =
                    Self::hex32(params.get("quote_digest"), "quote_digest")?;
                if expected_quote_digest == [0_u8; 32] {
                    return Err("proof job quote digest cannot be zero".into());
                }
                if self.completed.contains(&job_id) || self.jobs.contains_key(&job_id) {
                    return Err("proof job identifier was already used on this node".into());
                }
                let recovery = self.quote_recovery.get(&job_id).cloned();
                let is_recovery = self.reserved.contains(&job_id) && recovery.is_some();
                if self.reserved.contains(&job_id) && !is_recovery {
                    return Err("proof job identifier was already used on this node".into());
                }
                if self.jobs.len() >= MAX_JOBS {
                    return Err("proof party has reached its active-job bound".into());
                }
                let relative = params
                    .get("persistence")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "persistence must be a relative path".to_string())?;
                let path = self.safe_persistence(relative)?;
                let persistence = fs::read(&path)
                    .map_err(|error| format!("node-local persistence cannot be hashed: {error}"))?;
                if persistence.len() > 64 << 20 {
                    return Err("node-local persistence exceeds its proof bound".into());
                }
                let current_persistence_digest: [u8; 32] = Sha256::digest(&persistence).into();
                let (quote_handoff, persistence_run) = if self.config.complete_quote_proof {
                    let selected = recovery.as_ref().map_or(-1, |value| value.persistence_run);
                    let handoff = read_local_quote_proof_handoff(
                        &path,
                        self.config.node as usize,
                        self.config.n_mm,
                        self.config.amount_bits,
                        self.config.price_bits,
                        self.config.remainder_bits,
                        self.config.quote_eligibility_bits,
                        self.config.quote_span_bits,
                        selected,
                    )
                    .map_err(|error| error.to_string())?;
                    let run = if selected >= 0 {
                        selected
                    } else {
                        isize::try_from(handoff.runs_in_file.checked_sub(1).ok_or_else(|| {
                            "node-local quote persistence has no complete run".to_string()
                        })?)
                        .map_err(|_| "node-local quote run index exceeds isize".to_string())?
                    };
                    (Some(handoff), run)
                } else {
                    (None, -1)
                };
                let persistence_run_digest = if self.config.complete_quote_proof {
                    Self::persistence_run_digest(&path, &self.config, persistence_run)?
                } else {
                    [0; 32]
                };
                if let Some(recovery) = recovery.as_ref() {
                    if recovery.expected_quote_digest != hex::encode(expected_quote_digest)
                        || recovery.persistence_run != persistence_run
                        || recovery.persistence_run_digest != hex::encode(persistence_run_digest)
                    {
                        return Err("quote recovery does not match the sealed party-local MPC run and original quote".into());
                    }
                }
                let persistence_digest = recovery
                    .as_ref()
                    .map(|value| {
                        Self::hex32(
                            Some(&Value::String(value.persistence_digest.clone())),
                            "stored quote recovery persistence digest",
                        )
                    })
                    .transpose()?
                    .unwrap_or(current_persistence_digest);
                let (zkpi, dvp) = if self.config.complete_quote_proof {
                    (
                        read_local_zkpi_handoff_from_quote(
                            &path,
                            self.config.node as usize,
                            self.config.n_mm,
                            self.config.amount_bits,
                            self.config.price_bits,
                            self.config.remainder_bits,
                            self.config.quote_eligibility_bits,
                            self.config.quote_span_bits,
                            persistence_run,
                        ),
                        read_local_dvp_handoff_from_quote(
                            &path,
                            self.config.node as usize,
                            self.config.n_mm,
                            self.config.amount_bits,
                            self.config.price_bits,
                            self.config.remainder_bits,
                            self.config.quote_eligibility_bits,
                            self.config.quote_span_bits,
                            persistence_run,
                        ),
                    )
                } else {
                    (
                        read_local_zkpi_handoff_from_dvp(
                            &path,
                            self.config.node as usize,
                            self.config.n_mm,
                            self.config.amount_bits,
                            self.config.price_bits,
                            self.config.remainder_bits,
                            persistence_run,
                        ),
                        read_local_dvp_handoff(
                            &path,
                            self.config.node as usize,
                            self.config.n_mm,
                            self.config.amount_bits,
                            self.config.price_bits,
                            self.config.remainder_bits,
                            persistence_run,
                        ),
                    )
                };
                let quote = quote_handoff;
                let zkpi = zkpi.map_err(|error| error.to_string())?;
                let dvp = dvp.map_err(|error| error.to_string())?;
                let maker_handle_share = field_scalar(&zkpi.maker_handle_share)?;
                let limit = MpcLimitNode::from_handoff(zkpi.clone(), self.config.threshold)?;
                let zkpi = MpcZkpiNode::from_handoff(zkpi, self.config.threshold)?;
                let pool_remainder =
                    MpcLimitNode::from_pool_handoff(dvp.clone(), self.config.threshold)?;
                let dvp = MpcDvpNode::from_handoff(dvp, self.config.threshold)?;
                let quote = quote
                    .map(|handoff| {
                        MpcQuoteNode::from_handoff(
                            handoff,
                            (1..=self.config.n_parties).collect(),
                            self.config.threshold,
                        )
                    })
                    .transpose()?;
                if zkpi.party() != self.config.node as usize + 1
                    || limit.party() != self.config.node as usize + 1
                    || pool_remainder.party() != self.config.node as usize + 1
                    || dvp.party() != self.config.node as usize + 1
                    || quote
                        .as_ref()
                        .is_some_and(|quote| quote.party() != self.config.node as usize + 1)
                {
                    return Err("persistence handoff belongs to another proof party".into());
                }
                self.jobs.insert(
                    job_id,
                    ProofJob {
                        expected_quote_digest,
                        persistence_digest,
                        persistence_run_digest,
                        authorized_payment_digest: None,
                        authorized_taker_handle: None,
                        maker_is_payer: None,
                        maker_handle_share,
                        selected_maker_handle: None,
                        quote,
                        quote_bound: None,
                        quote_statement: None,
                        quote_relations: None,
                        quote_public: None,
                        winning_policy_digest: None,
                        quote_context: None,
                        quote_round1: None,
                        quote_round_attempt: None,
                        quote_evaluations: None,
                        persistence_run,
                        quote_verified: !self.config.complete_quote_proof,
                        optimistic_quote: recovery
                            .as_ref()
                            .filter(|record| record.optimistic_accepted)
                            .map(|_| expected_quote_digest),
                        zkpi: Some(zkpi),
                        zkpi_bound: None,
                        zkpi_statements: None,
                        zkpi_round1: None,
                        limit: Some(limit),
                        limit_bound: None,
                        limit_round1: None,
                        pool_remainder: Some(pool_remainder),
                        pool_remainder_bound: None,
                        pool_remainder_round1: None,
                        pool_remainder_commitment: None,
                        pool_remainder_response_issued: false,
                        dvp: Some(dvp),
                        dvp_bound: None,
                        dvp_round1: None,
                        quantity_commitment: None,
                        cash_commitment: None,
                        securities_remainder: None,
                        cash_remainder: None,
                        securities_reserve: None,
                        cash_reserve: None,
                        dvp_response_issued: false,
                        opening_shares: BTreeMap::new(),
                    },
                );
                self.reserved.insert(job_id);
                if is_recovery {
                    self.recovered_quote_jobs.insert(job_id);
                }
                self.persist()?;
                Ok(json!({"party": self.config.node as usize + 1}))
            }
            "resume_quote" => {
                if !self.state_healthy {
                    return Err(
                        "proof-party durable state is unavailable; node is fail-closed".into(),
                    );
                }
                let job_id = Self::job_id(params)?;
                let requested_quote_digest =
                    Self::hex32(params.get("quote_digest"), "quote_digest")?;
                let checkpoint = self
                    .quote_recovery
                    .get(&job_id)
                    .ok_or_else(|| "quote recovery checkpoint is absent".to_string())?;
                if checkpoint.expected_quote_digest != hex::encode(requested_quote_digest)
                    || !self.reserved.contains(&job_id)
                    || self.completed.contains(&job_id)
                {
                    return Err(
                        "quote resume does not match a pending authenticated proof job".into(),
                    );
                }
                let relative = params
                    .get("persistence")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "persistence must be a relative path".to_string())?;
                let path = self.safe_persistence(relative)?;
                let run_digest =
                    Self::persistence_run_digest(&path, &self.config, checkpoint.persistence_run)?;
                if checkpoint.persistence_run_digest != hex::encode(run_digest) {
                    return Err("quote resume party-local persistence run changed".into());
                }
                if let Some(job) = self.jobs.get(&job_id) {
                    let local_evaluation_digest = job
                        .quote_evaluations
                        .as_ref()
                        .map(|evaluations| Self::quote_evaluation_digest(job_id, evaluations))
                        .transpose()?;
                    if job.expected_quote_digest != requested_quote_digest
                        || job.persistence_run != checkpoint.persistence_run
                        || job.persistence_run_digest != run_digest
                        || job.quote_bound.is_none()
                        || job.quote_relations.is_none()
                        || job.quote_statement.is_none()
                        || job.quote_public.is_none()
                        || job.quote_context.is_none()
                        || local_evaluation_digest.is_some_and(|digest| {
                            hex::encode(digest) != checkpoint.quote_evaluation_digest
                        })
                    {
                        return Err(
                            "active quote job differs from its durable recovery checkpoint".into(),
                        );
                    }
                    return Ok(
                        json!({"ready":true,"reloaded":false,"party":self.config.node as usize + 1}),
                    );
                }
                self.dispatch("load", params)?;
                Ok(json!({"ready":true,"reloaded":true,"party":self.config.node as usize + 1}))
            }
            "load_or_resume_quote" => {
                let job_id = Self::job_id(params)?;
                if self.reserved.contains(&job_id) {
                    let Some(checkpoint) = self.quote_recovery.get(&job_id) else {
                        return Err(
                            "used proof job has no authenticated quote recovery checkpoint".into(),
                        );
                    };
                    let supplied = Self::hex32(params.get("quote_digest"), "quote_digest")?;
                    let accepted = Self::hex32(
                        Some(&Value::String(checkpoint.expected_quote_digest.clone())),
                        "stored quote recovery quote digest",
                    )?;
                    let authenticated_digest =
                        Self::authenticated_resume_digest(job_id, accepted, supplied)?;
                    if supplied == job_id && supplied != accepted {
                        // A gateway restart may only know the stable job id
                        // before it reconstructs the signed optimistic quote.
                        // Use the AEAD-authenticated accepted digest internally;
                        // never overwrite it with the caller's placeholder.
                        let mut authenticated = params.clone();
                        authenticated["quote_digest"] =
                            Value::String(hex::encode(authenticated_digest));
                        self.dispatch("resume_quote", &authenticated)
                    } else {
                        self.dispatch("resume_quote", params)
                    }
                } else {
                    if self.quote_recovery.contains_key(&job_id) || self.completed.contains(&job_id)
                    {
                        return Err("proof job state is inconsistent and cannot be reloaded".into());
                    }
                    let loaded = self.dispatch("load", params)?;
                    Ok(json!({
                        "ready":true,
                        "reloaded":true,
                        "party":loaded.get("party").and_then(Value::as_u64)
                            .ok_or_else(|| "proof-party load omitted its identity".to_string())?,
                    }))
                }
            }
            "maker_handle_evaluation" => {
                let job_id = Self::job_id(params)?;
                let key = self.key.clone();
                let job = self
                    .jobs
                    .get(&job_id)
                    .ok_or_else(|| "proof job is not loaded on this node".to_string())?;
                Ok(json!({
                    "party": self.config.node as usize + 1,
                    "point": hex::encode((key.g * job.maker_handle_share).compress().to_bytes()),
                }))
            }
            "quote_evaluations" => {
                let job_id = Self::job_id(params)?;
                let circuit = QuoteCircuit::try_new(
                    self.config.quote_eligibility_bits - 2,
                    self.config.quote_span_bits,
                )
                .map_err(str::to_string)?;
                let job = self.job_mut(&job_id)?;
                let evaluations = if let Some(evaluations) = job.quote_evaluations.as_ref() {
                    evaluations.clone()
                } else {
                    let node = job
                        .quote
                        .as_ref()
                        .ok_or_else(|| "complete quote evaluation phase is closed".to_string())?;
                    let evaluations = node.inner().evaluations(&circuit.key);
                    job.quote_evaluations = Some(evaluations.clone());
                    evaluations
                };
                if self.recovered_quote_jobs.contains(&job_id) {
                    let digest = hex::encode(Self::quote_evaluation_digest(job_id, &evaluations)?);
                    if self
                        .quote_recovery
                        .get(&job_id)
                        .is_none_or(|checkpoint| checkpoint.quote_evaluation_digest != digest)
                    {
                        self.state_healthy = false;
                        return Err("restarted party quote commitment differs from its sealed run checkpoint".into());
                    }
                }
                Self::encoded_quote(job_id, QuoteMessage::Evaluations(evaluations))
            }
            "quote_bind" => {
                let job_id = Self::job_id(params)?;
                let bind_digest = Self::quote_bind_digest(params)?;
                let evaluations = Self::decode_wires(params, "evaluations")?
                    .into_iter()
                    .map(|raw| match decode_quote(&raw)? {
                        QuoteEnvelope {
                            job_id: wire_job,
                            message: QuoteMessage::Evaluations(value),
                        } if wire_job == job_id => Ok(value),
                        _ => Err("quote bind received another job or message type".into()),
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                let (public, winner_index, winner_value, context) = Self::quote_public(params)?;
                let circuit = QuoteCircuit::try_new(
                    self.config.quote_eligibility_bits - 2,
                    self.config.quote_span_bits,
                )
                .map_err(str::to_string)?;
                let parties = (1..=self.config.n_parties).collect::<Vec<_>>();
                let statement = quote_statement_from_evaluations(
                    &circuit,
                    &evaluations,
                    &public,
                    winner_index,
                    winner_value,
                    &parties,
                    self.config.threshold,
                )?;
                let winning_policy_digest = registered_policy_digest(
                    winner_index,
                    public.registry.get(winner_index).ok_or_else(|| {
                        "quote winner is outside the registered policy set".to_string()
                    })?,
                );
                let (
                    relation,
                    persistence_digest,
                    persistence_run,
                    persistence_run_digest,
                    expected_quote_digest,
                    quote_evaluation_digest,
                    already_bound,
                ) = {
                    let job = self.job_mut(&job_id)?;
                    let quote_evaluation_digest = job
                        .quote_evaluations
                        .as_ref()
                        .ok_or_else(|| {
                            "quote evaluations were not checkpointed before binding".to_string()
                        })
                        .and_then(|evaluations| {
                            Self::quote_evaluation_digest(job_id, evaluations)
                        })?;
                    if let Some(node) = job.quote_bound.as_ref() {
                        let relation = node.relation_evaluations(&circuit, &public)?;
                        (
                            relation,
                            hex::encode(job.persistence_digest),
                            job.persistence_run,
                            hex::encode(job.persistence_run_digest),
                            hex::encode(job.expected_quote_digest),
                            hex::encode(quote_evaluation_digest),
                            true,
                        )
                    } else {
                        let node = job
                            .quote
                            .take()
                            .ok_or_else(|| "complete quote node was already bound".to_string())?
                            .into_inner()
                            .bind(&circuit.key, &statement)?;
                        let relation = node.relation_evaluations(&circuit, &public)?;
                        job.quote_bound = Some(node);
                        job.quote_statement = Some(statement);
                        job.quote_public = Some(public);
                        job.winning_policy_digest = Some(winning_policy_digest);
                        job.quote_context = Some(context);
                        (
                            relation,
                            hex::encode(job.persistence_digest),
                            job.persistence_run,
                            hex::encode(job.persistence_run_digest),
                            hex::encode(job.expected_quote_digest),
                            hex::encode(quote_evaluation_digest),
                            false,
                        )
                    }
                };
                if self.recovered_quote_jobs.remove(&job_id) || already_bound {
                    let expected = self
                        .quote_recovery
                        .get(&job_id)
                        .ok_or_else(|| "quote recovery checkpoint is absent".to_string())?;
                    if expected.persistence_digest != persistence_digest
                        || expected.persistence_run != persistence_run
                        || expected.persistence_run_digest != persistence_run_digest
                        || expected.expected_quote_digest != expected_quote_digest
                        || expected.quote_evaluation_digest != quote_evaluation_digest
                        || expected.quote_bind_digest != hex::encode(bind_digest)
                    {
                        self.state_healthy = false;
                        return Err(
                            "restarted quote statement differs from its sealed recovery checkpoint"
                                .into(),
                        );
                    }
                } else {
                    self.quote_recovery.insert(
                        job_id,
                        DurableQuoteRecovery {
                            persistence_digest,
                            persistence_run,
                            persistence_run_digest,
                            expected_quote_digest,
                            optimistic_accepted: false,
                            quote_bind_digest: hex::encode(bind_digest),
                            quote_evaluation_digest,
                            used_round_ids: Vec::new(),
                        },
                    );
                    self.persist()?;
                }
                Self::encoded_quote(job_id, QuoteMessage::RelationEvaluations(relation))
            }
            "quote_relation_bind" => {
                let job_id = Self::job_id(params)?;
                let evaluations = Self::decode_wires(params, "evaluations")?
                    .into_iter()
                    .map(|raw| match decode_quote(&raw)? {
                        QuoteEnvelope {
                            job_id: wire_job,
                            message: QuoteMessage::RelationEvaluations(value),
                        } if wire_job == job_id => Ok(value),
                        _ => Err("quote relation bind received another job or message type".into()),
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                let circuit = QuoteCircuit::try_new(
                    self.config.quote_eligibility_bits - 2,
                    self.config.quote_span_bits,
                )
                .map_err(str::to_string)?;
                let job = self.job_mut(&job_id)?;
                let statement = job
                    .quote_statement
                    .as_ref()
                    .ok_or_else(|| "quote base statement is not bound".to_string())?;
                let public = job
                    .quote_public
                    .as_ref()
                    .ok_or_else(|| "quote public statement is absent".to_string())?;
                let relations = quote_relation_statements_from_evaluations(
                    &circuit,
                    statement,
                    public,
                    &evaluations,
                )?;
                job.quote_relations = Some(relations);
                Ok(json!({"party": self.config.node as usize + 1, "bound": true}))
            }
            "quote_round1" => {
                let job_id = Self::job_id(params)?;
                let round_id = Self::hex32(params.get("round_id"), "round_id")?;
                let checkpoint = self
                    .quote_recovery
                    .get_mut(&job_id)
                    .ok_or_else(|| "quote recovery checkpoint is absent".to_string())?;
                if checkpoint.used_round_ids.contains(&hex::encode(round_id)) {
                    return Err("quote proof round identifier was already used on this node".into());
                }
                checkpoint.used_round_ids.push(hex::encode(round_id));
                self.persist()?;
                let circuit = QuoteCircuit::try_new(
                    self.config.quote_eligibility_bits - 2,
                    self.config.quote_span_bits,
                )
                .map_err(str::to_string)?;
                let job = self.job_mut(&job_id)?;
                if job.quote_relations.is_none() {
                    return Err("quote relation statement is not bound".into());
                }
                let node = job
                    .quote_bound
                    .as_ref()
                    .ok_or_else(|| "quote node is not bound".to_string())?;
                let public = job
                    .quote_public
                    .as_ref()
                    .ok_or_else(|| "quote public statement is absent".to_string())?;
                let context = job
                    .quote_context
                    .as_deref()
                    .ok_or_else(|| "quote context is absent".to_string())?;
                // Any old attempt is discarded. Its proof nonce is never used
                // in a response; only this fresh, uniquely burned attempt can complete.
                job.quote_round1 = None;
                let (seal, secret, round) =
                    node.prepare_round1(&circuit, public, context, &mut rand_core::OsRng)?;
                job.quote_round1 = Some(secret);
                job.quote_round_attempt = Some(round_id);
                Ok(json!({
                    "seal": Self::encoded_quote(job_id, QuoteMessage::Round1Seal(seal))?,
                    "round": Self::encoded_quote(job_id, QuoteMessage::Round1(round))?,
                }))
            }
            "quote_round2" => {
                let job_id = Self::job_id(params)?;
                let round_id = Self::hex32(params.get("round_id"), "round_id")?;
                let raw = Self::one_wire(params, "challenge")?;
                let challenge = match decode_quote(&raw)? {
                    QuoteEnvelope {
                        job_id: wire_job,
                        message: QuoteMessage::Challenge(value),
                    } if wire_job == job_id => value,
                    _ => return Err("quote response received another job or message type".into()),
                };
                let circuit = QuoteCircuit::try_new(
                    self.config.quote_eligibility_bits - 2,
                    self.config.quote_span_bits,
                )
                .map_err(str::to_string)?;
                let job = self.job_mut(&job_id)?;
                if job.quote_round_attempt != Some(round_id) {
                    return Err("quote response does not match the active proof round".into());
                }
                let secret = job.quote_round1.take().ok_or_else(|| {
                    "quote first-round secret is absent or already consumed".to_string()
                })?;
                let response = job
                    .quote_bound
                    .as_ref()
                    .ok_or_else(|| "quote node is not bound".to_string())?
                    .answer_round1(
                        &circuit,
                        job.quote_public
                            .as_ref()
                            .ok_or_else(|| "quote public statement is absent".to_string())?,
                        secret,
                        &challenge,
                    )?;
                job.quote_round_attempt = None;
                Self::encoded_quote(job_id, QuoteMessage::Round2(response))
            }
            "optimistic_quote_propose" => {
                let (admission, mut quote) = self.admitted_optimistic_quote(params)?;
                quote.proposal = self.sign_optimistic_execution(
                    &admission.policy,
                    admission.execution.context,
                    quote.proposal.output_root,
                    admission.execution.valid_until,
                )?;
                let raw = crate::quote_authorization::encode_quote_authorization(
                    &crate::quote_authorization::QuoteAuthorization::Optimistic(quote),
                )?;
                Ok(Value::String(BASE64.encode(raw)))
            }
            "optimistic_quote_accept" => {
                let job_id = Self::job_id(params)?;
                let (admission, expected) = self.admitted_optimistic_quote(params)?;
                let quote = crate::quote_authorization::decode_quote_authorization(
                    &Self::one_wire(params, "authorization")?,
                )?;
                let digest = quote.verify()?;
                match &quote {
                    crate::quote_authorization::QuoteAuthorization::Optimistic(q)
                        if q.policy == admission.policy
                            && q.proposal.context == admission.execution.context
                            && q.proposal.output_root == expected.proposal.output_root => {}
                    _ => {
                        return Err(
                            "optimistic quote differs from this node's admitted MPC statement"
                                .into(),
                        )
                    }
                }
                let job = self.job_mut(&job_id)?;
                if (job.quote_verified && job.optimistic_quote != Some(digest))
                    || job.optimistic_quote.is_some_and(|old| old != digest)
                {
                    return Err("quote job already has another assurance result".into());
                }
                job.expected_quote_digest = digest;
                job.optimistic_quote = Some(digest);
                let checkpoint = self.quote_recovery.get_mut(&job_id).ok_or_else(|| {
                    "optimistic quote has no durable proof recovery checkpoint".to_string()
                })?;
                checkpoint.expected_quote_digest = hex::encode(digest);
                checkpoint.optimistic_accepted = true;
                self.persist()?;
                Ok(json!({"quote_digest":hex::encode(digest),"assurance":"optimistic"}))
            }
            "quote_finalize" => {
                let job_id = Self::job_id(params)?;
                let decode_messages = |name: &str| -> Result<Vec<QuoteMessage>, String> {
                    Self::decode_wires(params, name)?
                        .into_iter()
                        .map(|raw| match decode_quote(&raw)? {
                            QuoteEnvelope {
                                job_id: wire_job,
                                message,
                            } if wire_job == job_id => Ok(message),
                            _ => Err(format!("{name} contains another quote job")),
                        })
                        .collect()
                };
                let rounds = decode_messages("rounds")?
                    .into_iter()
                    .map(|message| match message {
                        QuoteMessage::Round1(value) => Ok(value),
                        _ => Err("quote finalization received a non-round-one message".into()),
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                let seals = decode_messages("seals")?
                    .into_iter()
                    .map(|message| match message {
                        QuoteMessage::Round1Seal(value) => Ok(value),
                        _ => Err("quote finalization received a non-seal message".into()),
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                let responses = decode_messages("responses")?
                    .into_iter()
                    .map(|message| match message {
                        QuoteMessage::Round2(value) => Ok(value),
                        _ => Err("quote finalization received a non-response message".into()),
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                let quorum = params
                    .get("quorum")
                    .and_then(Value::as_array)
                    .ok_or_else(|| "quote quorum must be an array".to_string())?
                    .iter()
                    .map(|value| {
                        value
                            .as_u64()
                            .and_then(|value| usize::try_from(value).ok())
                            .filter(|value| (1..=self.config.n_parties).contains(value))
                            .ok_or_else(|| "quote quorum party is invalid".to_string())
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let circuit = QuoteCircuit::try_new(
                    self.config.quote_eligibility_bits - 2,
                    self.config.quote_span_bits,
                )
                .map_err(str::to_string)?;
                let job = self.job_mut(&job_id)?;
                if job.quote_verified {
                    return Err("quote proof was already finalized".into());
                }
                let public = job
                    .quote_public
                    .as_ref()
                    .ok_or_else(|| "quote public statement is absent".to_string())?;
                let proof = assemble_quote_from_rounds(
                    &circuit,
                    job.quote_statement
                        .as_ref()
                        .ok_or_else(|| "quote base statement is absent".to_string())?,
                    job.quote_relations
                        .as_ref()
                        .ok_or_else(|| "quote relation statement is absent".to_string())?,
                    public,
                    &rounds,
                    &seals,
                    &responses,
                    &quorum,
                    job.quote_context
                        .as_deref()
                        .ok_or_else(|| "quote context is absent".to_string())?,
                )?;
                let digest = quote_proof_digest(public, &proof);
                if job.optimistic_quote.is_none() {
                    job.expected_quote_digest = digest;
                }
                job.quote_verified = true;
                Ok(
                    json!({"party": self.config.node as usize + 1, "quote_digest": hex::encode(digest)}),
                )
            }
            _ => Err("unknown proof-party operation".into()),
        }
    }
}
