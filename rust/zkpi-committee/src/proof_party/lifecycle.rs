use super::*;

impl ProofParty {
    pub fn new(config: ProofPartyConfig) -> Result<Self, String> {
        config.validate()?;
        let allowed_root = fs::canonicalize(&config.allowed_root)
            .map_err(|error| format!("proof-party root is unavailable: {error}"))?;
        if !allowed_root.is_dir() {
            return Err("proof-party root is not a directory".into());
        }
        let state_store =
            ProofStateStore::resolve(&allowed_root, &config.state_file, &config.state_passphrase)?;
        let state = if state_store.path.exists() {
            state_store.read()?
        } else {
            let identity = SigningKey::generate(&mut OsRng);
            let application_identity = crate::application_crypto::SigningKey::generate(&mut OsRng);
            let mut exchange_seed = Zeroizing::new([0_u8; 96]);
            OsRng
                .try_fill_bytes(exchange_seed.as_mut())
                .map_err(|error| error.to_string())?;
            let mut pq_seed = Zeroizing::new([0_u8; 32]);
            OsRng
                .try_fill_bytes(pq_seed.as_mut())
                .map_err(|error| error.to_string())?;
            let pq_key =
                pqc::initial_record(&identity, MlDsa65Signer::from_seed(&pq_seed).public_key())?;
            let state = DurableProofState {
                version: PROOF_STATE_VERSION,
                generation: 0,
                proof_configuration_digest: hex::encode(config.security_digest()),
                node: config.node,
                n_mm: config.n_mm,
                n_parties: config.n_parties,
                threshold: config.threshold,
                trusted_defmi_receipt_public: config.trusted_defmi_receipt_public.map(hex::encode),
                identity_private: BASE64.encode(identity.to_bytes()),
                application_private: BASE64.encode(application_identity.to_bytes()),
                exchange_private: BASE64.encode(exchange_seed.as_slice()),
                pq_private: BASE64.encode(pq_seed.as_slice()),
                pq_key,
                pq_committee: None,
                pq_identity_cache: BTreeMap::new(),
                frost_session: None,
                frost_key_package: None,
                frost_public_package: None,
                frost_dkg_finalize_digest: None,
                frost_peer_manifest: None,
                frost_dkg_round1: None,
                frost_dkg_round2: None,
                frost_reserved: Vec::new(),
                frost_consumed: Vec::new(),
                frost_authorized: BTreeMap::new(),
                publication_consumed: Vec::new(),
                optimistic_proposals: BTreeMap::new(),
                quote_recovery: BTreeMap::new(),
                proof_reserved: Vec::new(),
                proof_completed: Vec::new(),
                completed_evidence: BTreeMap::new(),
                application_controls: BTreeMap::new(),
            };
            state_store.write(&state)?;
            state
        };
        let stored_defmi_public = state
            .trusted_defmi_receipt_public
            .as_deref()
            .map(|value| {
                hex::decode(value)
                    .map_err(|_| "stored DeFMI receipt key is malformed".to_string())?
                    .try_into()
                    .map_err(|_| "stored DeFMI receipt key is malformed".to_string())
            })
            .transpose()?;
        let stored_configuration_digest: [u8; 32] = hex::decode(&state.proof_configuration_digest)
            .map_err(|_| "stored proof-party security configuration is malformed")?
            .try_into()
            .map_err(|_| "stored proof-party security configuration is malformed")?;
        if state.node != config.node
            || state.n_mm != config.n_mm
            || state.n_parties != config.n_parties
            || state.threshold != config.threshold
            || stored_defmi_public != config.trusted_defmi_receipt_public
            || stored_configuration_digest != config.security_digest()
        {
            return Err(
                "proof-party state belongs to another node or security configuration".into(),
            );
        }
        let decode32 = |encoded: &str, name: &str| -> Result<[u8; 32], String> {
            BASE64
                .decode(encoded)
                .map_err(|_| format!("{name} is malformed"))?
                .try_into()
                .map_err(|_| format!("{name} is malformed"))
        };
        let decode_set = |values: &[String], name: &str| -> Result<BTreeSet<[u8; 32]>, String> {
            values
                .iter()
                .map(|value| {
                    hex::decode(value)
                        .map_err(|_| format!("{name} contains a malformed identifier"))?
                        .try_into()
                        .map_err(|_| format!("{name} contains a malformed identifier"))
                })
                .collect()
        };
        let frost_session = state
            .frost_session
            .as_deref()
            .map(|value| {
                hex::decode(value)
                    .map_err(|_| "stored FROST session is malformed".to_string())?
                    .try_into()
                    .map_err(|_| "stored FROST session is malformed".to_string())
            })
            .transpose()?;
        let frost_dkg_finalize_digest = state
            .frost_dkg_finalize_digest
            .as_deref()
            .map(|value| {
                hex::decode(value)
                    .map_err(|_| "stored FROST finalization digest is malformed".to_string())?
                    .try_into()
                    .map_err(|_| "stored FROST finalization digest is malformed".to_string())
            })
            .transpose()?;
        let pending_manifest = state
            .frost_peer_manifest
            .as_ref()
            .map(
                |manifest| -> Result<([u8; 32], Vec<FrostPeerEntry>), String> {
                    let session = hex::decode(&manifest.session)
                        .map_err(|_| "stored FROST pending session is malformed".to_string())?
                        .try_into()
                        .map_err(|_| "stored FROST pending session is malformed".to_string())?;
                    if manifest.entries.len() != config.n_parties {
                        return Err("stored FROST peer manifest is incomplete".into());
                    }
                    Ok((session, manifest.entries.clone()))
                },
            )
            .transpose()?;
        let pending_round1 = state
            .frost_dkg_round1
            .as_ref()
            .map(|pending| -> Result<PendingDkgRound1, String> {
                let secret = frost::keys::dkg::round1::SecretPackage::deserialize(
                    &BASE64
                        .decode(&pending.secret_package)
                        .map_err(|_| "stored FROST round-one secret is malformed".to_string())?,
                )
                .map_err(|_| "stored FROST round-one secret is malformed".to_string())?;
                let broadcast_package = BASE64
                    .decode(&pending.broadcast_package)
                    .map_err(|_| "stored FROST round-one broadcast is malformed".to_string())?;
                if broadcast_package.is_empty() || broadcast_package.len() > MAX_WIRE_BYTES {
                    return Err("stored FROST round-one broadcast exceeds its bound".into());
                }
                frost::keys::dkg::round1::Package::deserialize(&broadcast_package)
                    .map_err(|_| "stored FROST round-one broadcast is malformed".to_string())?;
                Ok(PendingDkgRound1 {
                    secret,
                    broadcast_package,
                })
            })
            .transpose()?;
        let pending_round2 = state
            .frost_dkg_round2
            .as_ref()
            .map(|pending| -> Result<_, String> {
                let session: [u8; 32] = hex::decode(&pending.session)
                    .map_err(|_| "stored FROST pending session is malformed".to_string())?
                    .try_into()
                    .map_err(|_| "stored FROST pending session is malformed".to_string())?;
                let secret = frost::keys::dkg::round2::SecretPackage::deserialize(
                    &BASE64
                        .decode(&pending.secret_package)
                        .map_err(|_| "stored FROST round-two secret is malformed".to_string())?,
                )
                .map_err(|_| "stored FROST round-two secret is malformed".to_string())?;
                let round1_package = BASE64
                    .decode(&pending.round1_package)
                    .map_err(|_| "stored FROST round-one broadcast is malformed".to_string())?;
                if round1_package.is_empty() || round1_package.len() > MAX_WIRE_BYTES {
                    return Err("stored FROST round-one broadcast exceeds its bound".into());
                }
                frost::keys::dkg::round1::Package::deserialize(&round1_package)
                    .map_err(|_| "stored FROST round-one broadcast is malformed".to_string())?;
                let broadcasts_digest = hex::decode(&pending.broadcasts_digest)
                    .map_err(|_| "stored FROST broadcasts digest is malformed".to_string())?
                    .try_into()
                    .map_err(|_| "stored FROST broadcasts digest is malformed".to_string())?;
                if pending.encrypted.len() + 1 != config.n_parties {
                    return Err("stored FROST encrypted package set is incomplete".to_string());
                }
                for entry in &pending.encrypted {
                    let encoded = BASE64
                        .decode(
                            entry
                                .get("envelope")
                                .and_then(Value::as_str)
                                .ok_or("stored FROST winner envelope is absent")?,
                        )
                        .map_err(|_| "stored FROST winner envelope is malformed")?;
                    WinnerEnvelope::decode(&encoded).map_err(|_| {
                        "stored FROST round two requires winner-envelope v3".to_string()
                    })?;
                }
                Ok((
                    session,
                    pending.entries.clone(),
                    PendingDkgRound2 {
                        secret,
                        round1_package,
                        broadcasts_digest,
                        encrypted: pending.encrypted.clone(),
                    },
                ))
            })
            .transpose()?;
        if pending_round1.is_some() && pending_round2.is_some() {
            return Err("stored FROST state contains two DKG rounds at once".into());
        }
        if pending_round1.is_some() || pending_round2.is_some() {
            let manifest = pending_manifest
                .as_ref()
                .ok_or_else(|| "stored FROST DKG state has no peer manifest".to_string())?;
            if pending_round2
                .as_ref()
                .is_some_and(|(session, entries, _)| {
                    session != &manifest.0 || entries != &manifest.1
                })
            {
                return Err("stored FROST DKG state disagrees with its peer manifest".into());
            }
        }
        let frost_authorized = state
            .frost_authorized
            .iter()
            .map(|(job, message)| {
                Ok((
                    hex::decode(job)
                        .map_err(|_| "stored FROST authorization job is malformed")?
                        .try_into()
                        .map_err(|_| "stored FROST authorization job is malformed")?,
                    hex::decode(message)
                        .map_err(|_| "stored FROST authorization digest is malformed")?
                        .try_into()
                        .map_err(|_| "stored FROST authorization digest is malformed")?,
                ))
            })
            .collect::<Result<BTreeMap<_, _>, String>>()?;
        let completed_evidence = state
            .completed_evidence
            .iter()
            .map(|(job, proof)| {
                let payment_digest: [u8; 64] = hex::decode(&proof.payment_digest)
                    .map_err(|_| "stored completed payment digest is malformed")?
                    .try_into()
                    .map_err(|_| "stored completed payment digest is malformed")?;
                let quote_digest: [u8; 32] = hex::decode(&proof.quote_digest)
                    .map_err(|_| "stored completed quote digest is malformed")?
                    .try_into()
                    .map_err(|_| "stored completed quote digest is malformed")?;
                let typed_message_digest = proof
                    .typed_message_digest
                    .as_deref()
                    .map(|value| {
                        hex::decode(value)
                            .map_err(|_| "stored typed message digest is malformed")?
                            .try_into()
                            .map_err(|_| "stored typed message digest is malformed")
                    })
                    .transpose()?;
                let winning_policy_digest = proof
                    .winning_policy_digest
                    .as_deref()
                    .map(|value| {
                        hex::decode(value)
                            .map_err(|_| "stored winning policy digest is malformed")?
                            .try_into()
                            .map_err(|_| "stored winning policy digest is malformed")
                    })
                    .transpose()?;
                let decode_optional_handle =
                    |value: &Option<String>, name: &str| -> Result<Option<[u8; 32]>, String> {
                        value
                            .as_deref()
                            .map(|encoded| {
                                let bytes: [u8; 32] = hex::decode(encoded)
                                    .map_err(|_| format!("stored {name} is malformed"))?
                                    .try_into()
                                    .map_err(|_| format!("stored {name} is malformed"))?;
                                CompressedRistretto(bytes)
                                    .decompress()
                                    .ok_or_else(|| format!("stored {name} is not canonical"))?;
                                Ok(bytes)
                            })
                            .transpose()
                    };
                Ok((
                    hex::decode(job)
                        .map_err(|_| "stored completed proof job is malformed")?
                        .try_into()
                        .map_err(|_| "stored completed proof job is malformed")?,
                    CompletedProof {
                        payment_digest,
                        quote_digest,
                        winning_policy_digest,
                        typed_message_digest,
                        maker_handle: decode_optional_handle(
                            &proof.maker_handle,
                            "completed Maker handle",
                        )?,
                        taker_handle: decode_optional_handle(
                            &proof.taker_handle,
                            "completed Taker handle",
                        )?,
                        maker_is_payer: proof.maker_is_payer,
                        securities_reserve: decode_optional_handle(
                            &proof.securities_reserve,
                            "completed securities reserve",
                        )?,
                        cash_reserve: decode_optional_handle(
                            &proof.cash_reserve,
                            "completed cash reserve",
                        )?,
                        opening_shares: proof.opening_shares.clone(),
                        application_action_digest: proof
                            .application_action_digest
                            .as_deref()
                            .map(|value| {
                                Self::hex32(
                                    Some(&Value::String(value.into())),
                                    "stored application action",
                                )
                            })
                            .transpose()?,
                    },
                ))
            })
            .collect::<Result<BTreeMap<_, _>, String>>()?;
        let quote_recovery = state
            .quote_recovery
            .iter()
            .map(|(job, recovery)| {
                let job = Self::hex32(
                    Some(&Value::String(job.clone())),
                    "stored quote recovery job",
                )?;
                let persistence_digest = Self::hex32(
                    Some(&Value::String(recovery.persistence_digest.clone())),
                    "stored quote recovery persistence digest",
                )?;
                let persistence_run_digest = Self::hex32(
                    Some(&Value::String(recovery.persistence_run_digest.clone())),
                    "stored quote recovery run digest",
                )?;
                if recovery.persistence_run < 0 {
                    return Err("stored quote recovery run index is invalid".into());
                }
                let expected_quote_digest = Self::hex32(
                    Some(&Value::String(recovery.expected_quote_digest.clone())),
                    "stored quote recovery quote digest",
                )?;
                let quote_bind_digest = Self::hex32(
                    Some(&Value::String(recovery.quote_bind_digest.clone())),
                    "stored quote recovery statement digest",
                )?;
                let quote_evaluation_digest = Self::hex32(
                    Some(&Value::String(recovery.quote_evaluation_digest.clone())),
                    "stored quote recovery evaluation digest",
                )?;
                let mut used = BTreeSet::new();
                for round_id in &recovery.used_round_ids {
                    let round_id = Self::hex32(
                        Some(&Value::String(round_id.clone())),
                        "stored quote round identifier",
                    )?;
                    if !used.insert(round_id) {
                        return Err("stored quote round identifiers are duplicated".into());
                    }
                }
                Ok((
                    job,
                    DurableQuoteRecovery {
                        persistence_digest: hex::encode(persistence_digest),
                        persistence_run: recovery.persistence_run,
                        persistence_run_digest: hex::encode(persistence_run_digest),
                        expected_quote_digest: hex::encode(expected_quote_digest),
                        optimistic_accepted: recovery.optimistic_accepted,
                        quote_bind_digest: hex::encode(quote_bind_digest),
                        quote_evaluation_digest: hex::encode(quote_evaluation_digest),
                        used_round_ids: used.into_iter().map(hex::encode).collect(),
                    },
                ))
            })
            .collect::<Result<BTreeMap<_, _>, String>>()?;
        let application_controls = state
            .application_controls
            .iter()
            .map(|(id, action)| {
                let id = Self::hex32(Some(&Value::String(id.clone())), "stored control id")?;
                let action = Self::hex32(
                    Some(&Value::String(action.clone())),
                    "stored control action",
                )?;
                if id == [0; 32] || action == [0; 32] {
                    return Err("stored control binding is empty".into());
                }
                Ok((id, action))
            })
            .collect::<Result<BTreeMap<_, _>, String>>()?;
        let frost_key = state
            .frost_key_package
            .as_deref()
            .map(|value| {
                frost::keys::KeyPackage::deserialize(
                    &BASE64
                        .decode(value)
                        .map_err(|_| "stored FROST key package is malformed".to_string())?,
                )
                .map_err(|_| "stored FROST key package is malformed".to_string())
            })
            .transpose()?;
        let frost_public = state
            .frost_public_package
            .as_deref()
            .map(|value| {
                frost::keys::PublicKeyPackage::deserialize(
                    &BASE64
                        .decode(value)
                        .map_err(|_| "stored FROST public package is malformed".to_string())?,
                )
                .map_err(|_| "stored FROST public package is malformed".to_string())
            })
            .transpose()?;
        if frost_key.is_some() != frost_public.is_some()
            || frost_key.is_some() != frost_session.is_some()
            || (frost_dkg_finalize_digest.is_some() && frost_key.is_none())
        {
            return Err("stored FROST state is incomplete".into());
        }
        let exchange_bytes = Zeroizing::new(
            BASE64
                .decode(&state.exchange_private)
                .map_err(|_| "stored hybrid exchange seed is malformed".to_string())?,
        );
        let exchange_seed = Zeroizing::new(
            <[u8; 96]>::try_from(exchange_bytes.as_slice())
                .map_err(|_| "stored hybrid exchange seed must be 96 bytes".to_string())?,
        );
        let pq_seed = Zeroizing::new(decode32(&state.pq_private, "stored PQ signing seed")?);
        let application_bytes = Zeroizing::new(
            BASE64
                .decode(&state.application_private)
                .map_err(|_| "stored application seeds are malformed".to_string())?,
        );
        let application_seeds = Zeroizing::new(
            <[u8; 64]>::try_from(application_bytes.as_slice()).map_err(|_| {
                "stored application identity requires independent 64-byte seeds".to_string()
            })?,
        );
        let mut party = Self {
            config,
            allowed_root,
            key: Pedersen::new(b"qomm:defmi:v1"),
            jobs: BTreeMap::new(),
            reserved: decode_set(&state.proof_reserved, "stored proof reservations")?,
            completed: decode_set(&state.proof_completed, "stored completed proofs")?,
            completed_evidence,
            application_controls,
            identity: SigningKey::from_bytes(&decode32(
                &state.identity_private,
                "stored FROST identity",
            )?),
            application_identity: crate::application_crypto::SigningKey::from_bytes(
                &application_seeds,
            ),
            exchange: WinnerPrivateKey::from_seed(&exchange_seed),
            exchange_seed,
            pq_signer: MlDsa65Signer::from_seed(&pq_seed),
            pq_seed,
            pq_key: state.pq_key,
            pq_committee: state.pq_committee,
            pq_identity_cache: state.pq_identity_cache,
            pending_peers: None,
            peers: None,
            dkg_round1: pending_round1,
            dkg_round2: pending_round2.map(|(_, _, pending)| pending),
            frost_key,
            frost_public,
            frost_session,
            frost_dkg_finalize_digest,
            frost_nonces: BTreeMap::new(),
            frost_reserved: decode_set(&state.frost_reserved, "stored FROST reservations")?,
            frost_consumed: decode_set(&state.frost_consumed, "stored FROST completions")?,
            frost_authorized,
            publication_consumed: decode_set(
                &state.publication_consumed,
                "stored publication completions",
            )?,
            optimistic_proposals: state.optimistic_proposals.clone(),
            quote_recovery,
            recovered_quote_jobs: BTreeSet::new(),
            state_store,
            state_generation: state.generation,
            state_healthy: true,
        };
        if let Some((session, entries)) = pending_manifest {
            if party.frost_key.is_some() {
                return Err("stored FROST state is both pending and finalized".into());
            }
            party.peers = Some(party.manifest(session, entries)?);
        } else if party.dkg_round1.is_some() || party.dkg_round2.is_some() {
            return Err("stored FROST DKG state has no authenticated peers".into());
        }
        if !party.reserved.is_disjoint(&party.completed)
            || !party.frost_reserved.is_disjoint(&party.frost_consumed)
            || party.completed_evidence.len() > MAX_COMPLETED_EVIDENCE
            || party.application_controls.len() > MAX_COMPLETED_EVIDENCE
            || party
                .completed_evidence
                .keys()
                .any(|job| !party.completed.contains(job))
            || party
                .frost_authorized
                .keys()
                .any(|job| party.frost_reserved.contains(job) || party.frost_consumed.contains(job))
        {
            return Err("proof-party state contains contradictory lifecycle sets".into());
        }
        party.validate_pq_state()?;
        Ok(party)
    }

    /// Stable public identity used by deployment acceptance.  Replacing the
    /// node-local proof state changes this value, while an ordinary process
    /// restart preserves it.
    pub fn instance_id(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"QOMM:PROOF-PARTY:INSTANCE:v3")
            .chain_update(self.application_identity.verifying_key().to_bytes())
            .chain_update(self.config.security_digest())
            .chain_update(self.identity.verifying_key().to_bytes())
            .finalize()
            .into()
    }

    /// Public fingerprint of the independently persisted application identity.
    pub fn application_verifying_key(&self) -> crate::application_crypto::VerifyingKey {
        self.application_identity.verifying_key()
    }

    /// Sign the exact legal-entity claim and node-local share batch admitted at
    /// the MP-SPDZ execution boundary.  The principal is authenticated by the
    /// node's transport in production; the public Docker network passes its
    /// pinned participant identifier explicitly because it has no TLS proxy.
    ///
    /// The Taker signs `claim_digest` before submitting the RFQ.  Every node
    /// recomputes the slot-bound ticket and principal digest, and binds its own
    /// distinct input batch.  The coordinator therefore cannot replace the
    /// Taker mandate or manufacture an order after observing the quote.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_admission_attestation(
        &self,
        slot: u64,
        sequence: u64,
        principal: &str,
        ticket_id: [u8; 32],
        claim_digest: [u8; 32],
        batch_digest: [u8; 32],
        order_digest: [u8; 32],
    ) -> Result<(NodeAdmissionAttestation, [u8; 32]), String> {
        if !self.state_healthy {
            return Err("proof-party durable state is unavailable; node is fail-closed".into());
        }
        let slot_u32 = u32::try_from(slot)
            .map_err(|_| "admission slot is outside the resident-node range".to_string())?;
        if principal_ticket_id(slot_u32, principal)? != ticket_id {
            return Err(
                "admission ticket does not match the authenticated principal and slot".into(),
            );
        }
        let attestation = NodeAdmissionAttestation {
            node: self.config.node,
            slot,
            sequence,
            principal_digest: admission_principal_digest(principal)?,
            ticket_id,
            claim_digest,
            batch_digest,
            order_digest,
            signature: crate::application_crypto::Signature::from_bytes(&[0_u8; 64]),
        }
        .sign(&self.application_identity)?;
        Ok((
            attestation,
            self.application_identity.verifying_key().to_bytes(),
        ))
    }

    /// Sign the Taker-masked public result emitted by this node's completed
    /// MP-SPDZ process. The caller supplies only public digests and outputs;
    /// no persistence share or unmasked quote crosses this boundary.
    pub fn sign_public_result_attestation(
        &self,
        attestation: NodePublicResultAttestation,
    ) -> Result<(NodePublicResultAttestation, [u8; 32]), String> {
        if !self.state_healthy {
            return Err("proof-party durable state is unavailable; node is fail-closed".into());
        }
        if attestation.node != self.config.node {
            return Err("public MPC result was routed to another resident node".into());
        }
        let signed = attestation.sign(&self.application_identity)?;
        Ok((signed, self.application_identity.verifying_key().to_bytes()))
    }

    /// Sign a provisional result supplied by the node's native MPC executor.
    /// No generic RPC exposes this method: the application must bind context
    /// and output to its actual executed job, as for public-result attestations.
    /// The claim is persisted before returning and cannot be changed after a
    /// restart. Collateral enrollment and finalization belong to the ledger.
    pub fn sign_optimistic_execution(
        &mut self,
        policy: &crate::optimistic::OptimisticPolicy,
        context: crate::optimistic::ExecutionContext,
        output_root: [u8; 32],
        valid_until: u64,
    ) -> Result<crate::optimistic::Proposal, String> {
        if !self.state_healthy {
            return Err("proof-party durable state is unavailable; node is fail-closed".into());
        }
        let job = hex::encode(
            Sha256::new()
                .chain_update(b"zkFMI:optimistic:node-job:v1")
                .chain_update(context.network)
                .chain_update(context.application)
                .chain_update(context.job)
                .finalize(),
        );
        if let Some(existing) = self.optimistic_proposals.get(&job) {
            if existing.policy != policy.digest()?
                || existing.context != context
                || existing.output_root != output_root
                || existing.valid_until != valid_until
            {
                return Err(
                    "node already signed another optimistic claim for this execution".into(),
                );
            }
            return Ok(existing.clone());
        }
        let proposal = crate::optimistic::Proposal::signed(
            policy,
            context,
            output_root,
            valid_until,
            &self.application_identity,
        )?;
        self.optimistic_proposals.insert(job, proposal.clone());
        self.persist()?;
        Ok(proposal)
    }

    pub fn sign_admitted_optimistic_execution(
        &mut self,
        admission: &crate::optimistic::NodeExecutionAdmission,
        output_root: [u8; 32],
    ) -> Result<crate::optimistic::Proposal, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        admission.verify(
            self.config
                .trusted_defmi_receipt_public
                .ok_or("node has no pinned DeFMI receipt authority")?,
            now,
        )?;
        self.sign_optimistic_execution(
            &admission.policy,
            admission.execution.context.clone(),
            output_root,
            admission.execution.valid_until,
        )
    }

    pub(super) fn admitted_optimistic_quote(
        &self,
        params: &Value,
    ) -> Result<
        (
            crate::optimistic::NodeExecutionAdmission,
            crate::quote_authorization::OptimisticQuote,
        ),
        String,
    > {
        let job_id = Self::job_id(params)?;
        let admission: crate::optimistic::NodeExecutionAdmission = serde_json::from_value(
            params
                .get("admission")
                .cloned()
                .ok_or("optimistic node admission is missing")?,
        )
        .map_err(|e| e.to_string())?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        admission.verify(
            self.config
                .trusted_defmi_receipt_public
                .ok_or("node has no pinned DeFMI receipt authority")?,
            now,
        )?;
        let job = self
            .jobs
            .get(&job_id)
            .ok_or("optimistic quote job is not loaded")?;
        if job.quote_relations.is_none() || admission.execution.context.job != job_id {
            return Err("optimistic quote has not bound the complete MPC statement".into());
        }
        let public = job
            .quote_public
            .as_ref()
            .ok_or("optimistic quote public input is absent")?;
        let statement = job
            .quote_statement
            .as_ref()
            .ok_or("optimistic quote statement is absent")?;
        let context: [u8; 32] = job
            .quote_context
            .as_deref()
            .ok_or("quote context is absent")?
            .try_into()
            .map_err(|_| "quote context is not 32 bytes")?;
        let input = crate::optimistic::quote_input_root(
            public,
            context,
            self.config.quote_eligibility_bits - 2,
            self.config.quote_span_bits,
        )?;
        if input != admission.execution.context.input_root {
            return Err("optimistic admission does not name this node's bound MPC input".into());
        }
        // The proposal is created by the signing handler; no unsigned evidence
        // constructed here can pass QuoteAuthorization::verify.
        let proposal = crate::optimistic::Proposal {
            policy: admission.execution.policy,
            context: admission.execution.context.clone(),
            output_root: crate::optimistic::quote_output_root(
                statement.winner_index,
                statement.winner_value,
            ),
            valid_until: admission.execution.valid_until,
            signature: Vec::new(),
        };
        let quote = crate::quote_authorization::OptimisticQuote {
            context,
            eligibility_bits: self.config.quote_eligibility_bits - 2,
            span_bits: self.config.quote_span_bits,
            public: public.clone(),
            winner_index: statement.winner_index,
            winner_value: statement.winner_value,
            policy: admission.policy.clone(),
            proposal,
        };
        Ok((admission, quote))
    }

    pub(super) fn durable_state(&self, generation: u64) -> Result<DurableProofState, String> {
        let encode_set =
            |values: &BTreeSet<[u8; 32]>| values.iter().map(hex::encode).collect::<Vec<_>>();
        Ok(DurableProofState {
            version: PROOF_STATE_VERSION,
            generation,
            proof_configuration_digest: hex::encode(self.config.security_digest()),
            node: self.config.node,
            n_mm: self.config.n_mm,
            n_parties: self.config.n_parties,
            threshold: self.config.threshold,
            trusted_defmi_receipt_public: self.config.trusted_defmi_receipt_public.map(hex::encode),
            identity_private: BASE64.encode(self.identity.to_bytes()),
            application_private: BASE64.encode(self.application_identity.to_bytes()),
            exchange_private: BASE64.encode(self.exchange_seed.as_slice()),
            pq_private: BASE64.encode(self.pq_seed.as_slice()),
            pq_key: self.pq_key.clone(),
            pq_committee: self.pq_committee.clone(),
            pq_identity_cache: self.pq_identity_cache.clone(),
            frost_session: self.frost_session.map(hex::encode),
            frost_key_package: self
                .frost_key
                .as_ref()
                .map(|key| {
                    key.serialize()
                        .map(|raw| BASE64.encode(raw))
                        .map_err(|_| "FROST key package serialization failed".to_string())
                })
                .transpose()?,
            frost_public_package: self
                .frost_public
                .as_ref()
                .map(|key| {
                    key.serialize()
                        .map(|raw| BASE64.encode(raw))
                        .map_err(|_| "FROST public package serialization failed".to_string())
                })
                .transpose()?,
            frost_dkg_finalize_digest: self.frost_dkg_finalize_digest.map(hex::encode),
            frost_peer_manifest: self.peers.as_ref().map(|peers| DurableFrostPeerManifest {
                session: hex::encode(peers.session),
                entries: peers.entries.clone(),
            }),
            frost_dkg_round1: self
                .dkg_round1
                .as_ref()
                .map(|pending| -> Result<DurableFrostDkgRound1, String> {
                    Ok(DurableFrostDkgRound1 {
                        secret_package: BASE64.encode(pending.secret.serialize().map_err(
                            |_| "FROST round-one secret serialization failed".to_string(),
                        )?),
                        broadcast_package: BASE64.encode(&pending.broadcast_package),
                    })
                })
                .transpose()?,
            frost_dkg_round2: self
                .dkg_round2
                .as_ref()
                .map(|pending| -> Result<DurableFrostDkgRound2, String> {
                    let peers = self.peers.as_ref().ok_or_else(|| {
                        "FROST round-two state has no authenticated peer manifest".to_string()
                    })?;
                    Ok(DurableFrostDkgRound2 {
                        session: hex::encode(peers.session),
                        entries: peers.entries.clone(),
                        round1_package: BASE64.encode(&pending.round1_package),
                        secret_package: BASE64.encode(pending.secret.serialize().map_err(
                            |_| "FROST round-two secret serialization failed".to_string(),
                        )?),
                        broadcasts_digest: hex::encode(pending.broadcasts_digest),
                        encrypted: pending.encrypted.clone(),
                    })
                })
                .transpose()?,
            frost_reserved: encode_set(&self.frost_reserved),
            frost_consumed: encode_set(&self.frost_consumed),
            frost_authorized: self
                .frost_authorized
                .iter()
                .map(|(job, message)| (hex::encode(job), hex::encode(message)))
                .collect(),
            publication_consumed: encode_set(&self.publication_consumed),
            optimistic_proposals: self.optimistic_proposals.clone(),
            quote_recovery: self
                .quote_recovery
                .iter()
                .map(|(job, recovery)| (hex::encode(job), recovery.clone()))
                .collect(),
            proof_reserved: encode_set(&self.reserved),
            proof_completed: encode_set(&self.completed),
            completed_evidence: self
                .completed_evidence
                .iter()
                .map(|(job, proof)| {
                    (
                        hex::encode(job),
                        DurableCompletedProof {
                            payment_digest: hex::encode(proof.payment_digest),
                            quote_digest: hex::encode(proof.quote_digest),
                            winning_policy_digest: proof.winning_policy_digest.map(hex::encode),
                            typed_message_digest: proof.typed_message_digest.map(hex::encode),
                            maker_handle: proof.maker_handle.map(hex::encode),
                            taker_handle: proof.taker_handle.map(hex::encode),
                            maker_is_payer: proof.maker_is_payer,
                            securities_reserve: proof.securities_reserve.map(hex::encode),
                            cash_reserve: proof.cash_reserve.map(hex::encode),
                            opening_shares: proof.opening_shares.clone(),
                            application_action_digest: proof
                                .application_action_digest
                                .map(hex::encode),
                        },
                    )
                })
                .collect(),
            application_controls: self
                .application_controls
                .iter()
                .map(|(id, action)| (hex::encode(id), hex::encode(action)))
                .collect(),
        })
    }

    pub(super) fn persist(&mut self) -> Result<(), String> {
        let generation = self
            .state_generation
            .checked_add(1)
            .ok_or_else(|| "proof-party state generation overflow".to_string())?;
        let state = self.durable_state(generation)?;
        if let Err(error) = self.state_store.write(&state) {
            self.state_healthy = false;
            return Err(format!(
                "proof-party durable state failed; node is fail-closed: {error}"
            ));
        }
        self.state_generation = generation;
        Ok(())
    }
}
