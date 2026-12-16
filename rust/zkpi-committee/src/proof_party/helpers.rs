use super::*;

impl ProofParty {
    pub(super) fn job_id(params: &Value) -> Result<[u8; 32], String> {
        let encoded = params
            .get("job_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "job_id must be a 32-byte hexadecimal digest".to_string())?;
        hex::decode(encoded)
            .map_err(|_| "job_id must be a 32-byte hexadecimal digest".to_string())?
            .try_into()
            .map_err(|_| "job_id must be a 32-byte hexadecimal digest".to_string())
    }

    pub(super) fn quote_bind_digest(params: &Value) -> Result<[u8; 32], String> {
        let bytes = serde_json::to_vec(params)
            .map_err(|_| "quote statement inputs cannot be encoded".to_string())?;
        Ok(Sha256::new()
            .chain_update(b"zkFMI:quote-recovery:statement:v1")
            .chain_update(bytes)
            .finalize()
            .into())
    }

    pub(super) fn authenticated_resume_digest(
        job_id: [u8; 32],
        accepted_digest: [u8; 32],
        supplied_digest: [u8; 32],
    ) -> Result<[u8; 32], String> {
        if supplied_digest == accepted_digest || supplied_digest == job_id {
            Ok(accepted_digest)
        } else {
            Err("proof job quote digest differs from its authenticated checkpoint".into())
        }
    }

    pub(super) fn quote_evaluation_digest(
        job_id: [u8; 32],
        evaluations: &QuoteNodeEvaluations,
    ) -> Result<[u8; 32], String> {
        let wire = encode_quote(&QuoteEnvelope {
            job_id,
            message: QuoteMessage::Evaluations(evaluations.clone()),
        })?;
        Ok(Sha256::new()
            .chain_update(b"zkFMI:quote-recovery:local-evaluations:v1")
            .chain_update(wire)
            .finalize()
            .into())
    }

    pub(super) fn persistence_run_digest(
        path: &Path,
        config: &ProofPartyConfig,
        run: isize,
    ) -> Result<[u8; 32], String> {
        if run < 0 {
            return Err("quote persistence run index is invalid".into());
        }
        let file = read_mpspdz(path, config.node as usize).map_err(|error| error.to_string())?;
        let stride = quote_proof_values_per_run(
            config.n_mm,
            config.amount_bits,
            config.price_bits,
            config.remainder_bits,
            config.quote_eligibility_bits,
            config.quote_span_bits,
        )
        .map_err(|error| error.to_string())?;
        if !file.shares.len().is_multiple_of(stride) {
            return Err("party persistence does not contain complete quote runs".into());
        }
        let start = usize::try_from(run)
            .map_err(|_| "quote run index is invalid")?
            .checked_mul(stride)
            .ok_or("quote run offset overflow")?;
        let end = start
            .checked_add(stride)
            .ok_or("quote run offset overflow")?;
        if end > file.shares.len() {
            return Err("sealed quote run disappeared from party persistence".into());
        }
        let mut digest = Sha256::new()
            .chain_update(b"zkFMI:quote-recovery:party-run:v1")
            .chain_update(config.node.to_be_bytes())
            .chain_update((run as u64).to_be_bytes())
            .chain_update((file.element_bytes as u64).to_be_bytes())
            .chain_update([u8::from(file.montgomery)])
            .chain_update(file.prime.to_bytes_be());
        for share in &file.shares[start..end] {
            digest.update(
                share
                    .to_bytes_le(file.element_bytes)
                    .map_err(|error| error.to_string())?,
            );
        }
        Ok(digest.finalize().into())
    }

    pub(super) fn job_mut(&mut self, id: &[u8; 32]) -> Result<&mut ProofJob, String> {
        self.jobs
            .get_mut(id)
            .ok_or_else(|| "proof job is not loaded on this node".to_string())
    }

    pub(super) fn safe_persistence(&self, relative: &str) -> Result<PathBuf, String> {
        let relative = Path::new(relative);
        if relative.as_os_str().is_empty()
            || relative.is_absolute()
            || relative
                .components()
                .any(|component| !matches!(component, Component::Normal(_) | Component::CurDir))
        {
            return Err("persistence path must be a safe relative path".into());
        }
        let path = fs::canonicalize(self.allowed_root.join(relative))
            .map_err(|error| format!("node-local persistence is unavailable: {error}"))?;
        if !path.starts_with(&self.allowed_root)
            || path.file_name().and_then(|name| name.to_str())
                != Some(&format!("Transactions-P{}.data", self.config.node))
        {
            return Err("proof party may open only its own MP-SPDZ persistence file".into());
        }
        let metadata = path.metadata().map_err(|error| error.to_string())?;
        if !metadata.is_file() || metadata.len() == 0 || metadata.permissions().mode() & 0o077 != 0
        {
            return Err("node-local persistence must be a non-empty private file".into());
        }
        Ok(path)
    }

    pub(super) fn publication_evidence(
        &self,
        relative: &str,
    ) -> Result<NodePublicationEvidence, String> {
        let relative = Path::new(relative);
        if relative.as_os_str().is_empty()
            || relative.is_absolute()
            || relative
                .components()
                .any(|component| !matches!(component, Component::Normal(_) | Component::CurDir))
        {
            return Err("publication evidence path must be a safe relative path".into());
        }
        let path = fs::canonicalize(self.allowed_root.join(relative))
            .map_err(|error| format!("node-local publication evidence is unavailable: {error}"))?;
        if !path.starts_with(&self.allowed_root)
            || path.file_name().and_then(|name| name.to_str())
                != Some(&format!("dp-publication-P{}.json", self.config.node))
        {
            return Err("proof party may open only its own DP publication evidence".into());
        }
        let metadata = path.metadata().map_err(|error| error.to_string())?;
        if !metadata.is_file()
            || metadata.len() == 0
            || metadata.len() > 64 * 1024
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err("node-local publication evidence must be a bounded private file".into());
        }
        let raw = fs::read(&path).map_err(|error| error.to_string())?;
        serde_json::from_slice(&raw)
            .map_err(|_| "node-local publication evidence is malformed".into())
    }

    pub(super) fn decode_wires(params: &Value, name: &str) -> Result<Vec<Vec<u8>>, String> {
        let wires = params
            .get(name)
            .and_then(Value::as_array)
            .ok_or_else(|| format!("{name} must be a bounded public-wire array"))?;
        if wires.is_empty() || wires.len() > MAX_WIRES {
            return Err(format!("{name} is outside the public-wire bound"));
        }
        wires
            .iter()
            .map(|wire| {
                let raw = BASE64
                    .decode(
                        wire.as_str()
                            .ok_or_else(|| format!("{name} contains a non-string wire"))?,
                    )
                    .map_err(|_| format!("{name} contains invalid base64"))?;
                if raw.is_empty() || raw.len() > MAX_WIRE_BYTES {
                    return Err(format!("{name} contains an oversized wire"));
                }
                Ok(raw)
            })
            .collect()
    }

    pub(super) fn one_wire(params: &Value, name: &str) -> Result<Vec<u8>, String> {
        let raw = BASE64
            .decode(
                params
                    .get(name)
                    .and_then(Value::as_str)
                    .ok_or_else(|| format!("{name} must be a public-wire string"))?,
            )
            .map_err(|_| format!("{name} contains invalid base64"))?;
        if raw.is_empty() || raw.len() > MAX_WIRE_BYTES {
            return Err(format!("{name} is outside the public-wire bound"));
        }
        Ok(raw)
    }

    pub(super) fn encoded_zkpi(job_id: [u8; 32], message: ZkpiMessage) -> Result<Value, String> {
        Ok(Value::String(BASE64.encode(
            encode_zkpi(&ZkpiEnvelope { job_id, message }).map_err(|error| error.to_string())?,
        )))
    }

    pub(super) fn encoded_dvp(job_id: [u8; 32], message: DvpMessage) -> Result<Value, String> {
        Ok(Value::String(BASE64.encode(
            encode_dvp(&DvpEnvelope { job_id, message }).map_err(|error| error.to_string())?,
        )))
    }

    pub(super) fn encoded_limit(job_id: [u8; 32], message: LimitMessage) -> Result<Value, String> {
        Ok(Value::String(
            BASE64.encode(encode_limit(&LimitEnvelope { job_id, message })?),
        ))
    }

    pub(super) fn encoded_quote(job_id: [u8; 32], message: QuoteMessage) -> Result<Value, String> {
        Ok(Value::String(
            BASE64.encode(encode_quote(&QuoteEnvelope { job_id, message })?),
        ))
    }

    pub(super) fn hex32(value: Option<&Value>, name: &str) -> Result<[u8; 32], String> {
        hex::decode(
            value
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{name} must be a 32-byte hexadecimal value"))?,
        )
        .map_err(|_| format!("{name} must be a 32-byte hexadecimal value"))?
        .try_into()
        .map_err(|_| format!("{name} must be a 32-byte hexadecimal value"))
    }

    pub(super) fn point(value: Option<&Value>, name: &str) -> Result<RistrettoPoint, String> {
        CompressedRistretto(Self::hex32(value, name)?)
            .decompress()
            .ok_or_else(|| format!("{name} must be a canonical Ristretto point"))
    }

    pub(super) fn quote_public(
        params: &Value,
    ) -> Result<(QuotePublic, usize, u64, Vec<u8>), String> {
        let body = params
            .get("public")
            .and_then(Value::as_object)
            .ok_or_else(|| "quote public statement must be an object".to_string())?;
        let signed = |name: &str| -> Result<i64, String> {
            body.get(name)
                .and_then(Value::as_i64)
                .ok_or_else(|| format!("quote {name} must be a signed 64-bit integer"))
        };
        let unsigned = |name: &str| -> Result<u64, String> {
            body.get(name)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("quote {name} must be an unsigned 64-bit integer"))
        };
        let registry = body
            .get("registry")
            .and_then(Value::as_array)
            .filter(|entries| !entries.is_empty() && entries.len() <= 4096)
            .ok_or_else(|| "quote registry is empty or exceeds 4096 Makers".to_string())?
            .iter()
            .map(|entry| {
                let entry = entry
                    .as_object()
                    .ok_or_else(|| "quote registry entry must be an object".to_string())?;
                let maker_asset = entry
                    .get("maker_asset")
                    .and_then(Value::as_u64)
                    .and_then(|value| u32::try_from(value).ok())
                    .ok_or_else(|| "quote Maker asset is outside u32".to_string())?;
                Ok(RegisteredPolicy {
                    maker_asset,
                    ask_level: Self::point(entry.get("ask_level"), "registered ask level")?,
                    spread: Self::point(entry.get("spread"), "registered spread")?,
                    slope: Self::point(entry.get("slope"), "registered slope")?,
                    invcoef: Self::point(entry.get("invcoef"), "registered inventory coefficient")?,
                    inv: Self::point(entry.get("inv"), "registered inventory")?,
                    maxqty: Self::point(entry.get("maxqty"), "registered maximum quantity")?,
                    expiry: Self::point(entry.get("expiry"), "registered expiry")?,
                    active: Self::point(entry.get("active"), "registered active flag")?,
                    use_ref: Self::point(entry.get("use_ref"), "registered reference flag")?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let direction = unsigned("direction").and_then(|value| {
            u8::try_from(value).map_err(|_| "quote direction exceeds u8".into())
        })?;
        let asset = unsigned("asset")
            .and_then(|value| u32::try_from(value).map_err(|_| "quote asset exceeds u32".into()))?;
        let public = QuotePublic {
            qty_commitment: Self::point(body.get("qty_commitment"), "quote quantity commitment")?,
            now: signed("now")?,
            sentinel: signed("sentinel")?,
            n_slots: signed("n_slots")?,
            direction,
            asset,
            reference_price: signed("reference_price")?,
            registry_digest: Self::hex32(body.get("registry_digest"), "quote registry digest")?,
            registry,
            market_digest: Self::hex32(body.get("market_digest"), "quote market digest")?,
            slot: unsigned("slot")?,
        };
        let winner_index = unsigned("winner_index").and_then(|value| {
            usize::try_from(value).map_err(|_| "winner index is invalid".into())
        })?;
        let winner_value = unsigned("winner_value")?;
        let context = Self::one_wire(params, "quote_context")?;
        if context.len() > 4096 {
            return Err("quote context exceeds 4096 bytes".into());
        }
        Ok((public, winner_index, winner_value, context))
    }

    pub(super) fn signing_job(message: &[u8]) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"QOMM:FROST:SIGNING-JOB:v1")
            .chain_update(message)
            .finalize()
            .into()
    }

    pub(super) fn authorize_frost(
        &mut self,
        signing_job: [u8; 32],
        message: &[u8],
    ) -> Result<(), String> {
        if signing_job != Self::signing_job(message)
            || self.frost_reserved.contains(&signing_job)
            || self.frost_consumed.contains(&signing_job)
            || self.frost_nonces.contains_key(&signing_job)
        {
            return Err("FROST authorization names an invalid or used signing job".into());
        }
        let digest: [u8; 32] = Sha256::digest(message).into();
        if self
            .frost_authorized
            .insert(signing_job, digest)
            .is_some_and(|prior| prior != digest)
        {
            return Err("FROST signing authorization was changed".into());
        }
        self.persist()
    }

    /// Local extension point; `handle`/`dispatch` cannot select a verifier or
    /// call this method. Failed verification never authorizes a FROST nonce.
    pub fn authorize_application_statement<V: ApplicationStatementVerifier>(
        &mut self,
        job_id: [u8; 32],
        verifier: &V,
    ) -> Result<[u8; 32], String> {
        if !self.state_healthy || !self.completed.contains(&job_id) {
            return Err("application signing requires a healthy completed local proof".into());
        }
        let proof = self
            .completed_evidence
            .get(&job_id)
            .ok_or_else(|| "application signing lacks local completed evidence".to_string())?;
        if proof.opening_shares.len() != 4 || self.frost_key.is_none() {
            return Err(
                "application signing requires the node's four encrypted openings and key".into(),
            );
        }
        let public = self
            .frost_public
            .as_ref()
            .ok_or_else(|| "application signing committee is not initialized".to_string())?;
        let missing =
            || "application signing lacks locally bound payment endpoints or reserves".to_string();
        let authorized = verifier.verify(CompletedApplicationProof {
            job_id,
            payment_digest: proof.payment_digest,
            quote_digest: proof.quote_digest,
            maker_handle: proof.maker_handle.ok_or_else(missing)?,
            taker_handle: proof.taker_handle.ok_or_else(missing)?,
            maker_is_payer: proof.maker_is_payer.ok_or_else(missing)?,
            securities_reserve: proof.securities_reserve.ok_or_else(missing)?,
            cash_reserve: proof.cash_reserve.ok_or_else(missing)?,
            opening_shares: &proof.opening_shares,
            committee_public: public,
        })?;
        if authorized.message == [0; 32]
            || authorized.action_digest == [0; 32]
            || proof
                .application_action_digest
                .is_some_and(|prior| prior != authorized.action_digest)
        {
            return Err("application proof cannot authorize an empty or different action".into());
        }
        let signing_job = Self::signing_job(&authorized.message);
        // Check replay before changing even the in-memory action binding.
        if self.frost_reserved.contains(&signing_job)
            || self.frost_consumed.contains(&signing_job)
            || self.frost_nonces.contains_key(&signing_job)
        {
            return Err("application signing job is already reserved or consumed".into());
        }
        self.completed_evidence
            .get_mut(&job_id)
            .ok_or_else(|| "application proof evidence disappeared".to_string())?
            .application_action_digest = Some(authorized.action_digest);
        // Persists the action and message together, before nonce generation.
        self.authorize_frost(signing_job, &authorized.message)?;
        Ok(authorized.message)
    }

    /// The typed application guard, not the generic proof transport, supplies
    /// the verifier. No fake completed payment proof or health signature is
    /// used for a control operation. The existing one-use nonce journal applies.
    pub fn authorize_application_control<V: ApplicationControlVerifier>(
        &mut self,
        verifier: &V,
    ) -> Result<[u8; 32], String> {
        if !self.state_healthy || self.frost_key.is_none() {
            return Err("control signing requires a healthy initialized committee".into());
        }
        let authorized = verifier.verify(
            self.frost_public
                .as_ref()
                .ok_or("control signing committee is not initialized")?,
        )?;
        if authorized.control_id == [0; 32]
            || authorized.message == [0; 32]
            || authorized.action_digest == [0; 32]
            || self
                .application_controls
                .get(&authorized.control_id)
                .is_some_and(|prior| *prior != authorized.action_digest)
            || (!self
                .application_controls
                .contains_key(&authorized.control_id)
                && self.application_controls.len() >= MAX_COMPLETED_EVIDENCE)
        {
            return Err(
                "control signing cannot authorize an empty, different or unbounded action".into(),
            );
        }
        let job = Self::signing_job(&authorized.message);
        if self.frost_reserved.contains(&job)
            || self.frost_consumed.contains(&job)
            || self.frost_nonces.contains_key(&job)
        {
            return Err("control signing job is already reserved or consumed".into());
        }
        self.application_controls
            .insert(authorized.control_id, authorized.action_digest);
        // The action and message become durable together before nonce release.
        self.authorize_frost(job, &authorized.message)?;
        Ok(authorized.message)
    }

    /// v3 identity body: domain ‖ session ‖ party ‖ Ed25519 identity ‖ KEM
    /// suite ‖ exchange public ‖ serde(pq_key) ‖ len(u16 BE) ‖ publication
    /// public.  Both self-signatures cover exactly these bytes.
    pub(super) fn identity_body(
        session: &[u8; 32],
        party: u16,
        identity: &[u8; 32],
        exchange: &[u8],
        pq_key: &KeyRecord,
        publication: &[u8],
    ) -> Vec<u8> {
        [
            FROST_IDENTITY_DOMAIN,
            session,
            &party.to_be_bytes(),
            identity,
            &KEM_SUITE.encode(),
            exchange,
            &serde_json::to_vec(pq_key).expect("public key record serializes"),
            &(publication.len() as u16).to_be_bytes(),
            publication,
        ]
        .concat()
    }

    pub(super) fn active_frost_session(&self) -> Option<[u8; 32]> {
        self.frost_session
            .or_else(|| self.peers.as_ref().map(|peers| peers.session))
            .or_else(|| self.pending_peers.as_ref().map(|peers| peers.session))
    }

    pub(super) fn peer_confirmation(&self, peers: &PendingPeers) -> Result<Value, String> {
        let confirmation = self
            .identity
            .sign(&[FROST_CONFIRM_DOMAIN, &peers.session, &peers.digest].concat());
        let pq_confirmation = self
            .pq_signer
            .sign(
                KeyPurpose::Transport,
                &[FROST_CONFIRM_DOMAIN, &peers.session, &peers.digest].concat(),
            )
            .map_err(|error| error.to_string())?;
        Ok(json!({
            "party": self.config.node + 1,
            "manifest_digest": hex::encode(peers.digest),
            "confirmation": hex::encode(confirmation.to_bytes()),
            "pq_confirmation": BASE64.encode(pq_confirmation),
        }))
    }

    pub(super) fn verify_peer_confirmations(
        peers: &PendingPeers,
        params: &Value,
    ) -> Result<(), String> {
        let confirmations = params
            .get("confirmations")
            .and_then(Value::as_array)
            .ok_or_else(|| "FROST peer confirmations must be an array".to_string())?;
        if confirmations.len() != peers.entries.len() {
            return Err("FROST peer confirmation set is incomplete".into());
        }
        let body = [FROST_CONFIRM_DOMAIN, &peers.session, &peers.digest].concat();
        let mut seen = BTreeSet::new();
        for confirmation in confirmations {
            let party = confirmation
                .get("party")
                .and_then(Value::as_u64)
                .and_then(|party| u16::try_from(party).ok())
                .ok_or_else(|| "FROST confirmation party is invalid".to_string())?;
            if !seen.insert(party) {
                return Err("FROST confirmation party is duplicated".into());
            }
            let raw: [u8; 64] = hex::decode(
                confirmation
                    .get("confirmation")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "FROST peer confirmation is absent".to_string())?,
            )
            .map_err(|_| "FROST peer confirmation is malformed")?
            .try_into()
            .map_err(|_| "FROST peer confirmation is malformed")?;
            peers
                .peers
                .get(&party)
                .ok_or_else(|| "FROST confirmation names an unknown peer".to_string())?
                .identity
                .verify(&body, &Signature::from_bytes(&raw))
                .map_err(|_| "FROST manifest lacks an authentic peer confirmation")?;
            let pq_confirmation = BASE64
                .decode(
                    confirmation
                        .get("pq_confirmation")
                        .and_then(Value::as_str)
                        .ok_or("PQ peer confirmation is absent")?,
                )
                .map_err(|_| "PQ peer confirmation is malformed")?;
            MlDsa65Verifier
                .verify(
                    KeyPurpose::Transport,
                    &peers
                        .peers
                        .get(&party)
                        .ok_or("PQ peer is absent")?
                        .pq_key
                        .public_key,
                    &body,
                    &pq_confirmation,
                )
                .map_err(|_| "PQ peer confirmation is invalid")?;
        }
        Ok(())
    }

    pub(super) fn manifest(
        &self,
        session: [u8; 32],
        mut entries: Vec<FrostPeerEntry>,
    ) -> Result<PendingPeers, String> {
        entries.sort_by_key(|entry| entry.party);
        if entries.len() != self.config.n_parties || entries.len() > 64 {
            return Err("FROST peer manifest is outside its participant bound".into());
        }
        let mut peers = BTreeMap::new();
        let mut body = Vec::new();
        body.extend_from_slice(FROST_MANIFEST_DOMAIN);
        body.extend_from_slice(&session);
        body.extend_from_slice(&(entries.len() as u16).to_be_bytes());
        for (index, entry) in entries.iter().enumerate() {
            if entry.party as usize != index + 1 {
                return Err("FROST peer manifest parties must be contiguous and one-based".into());
            }
            // Both self-signatures cover the v3 identity body, which binds the
            // publication key; an absent or mis-sized key fails here.
            let verified = verify_peer_identity(entry, &session)?;
            entry
                .pq_key
                .valid_at(pqc::now()?)
                .map_err(|error| error.to_string())?;
            body.extend_from_slice(
                &serde_json::to_vec(&entry.pq_key).map_err(|error| error.to_string())?,
            );
            body.extend_from_slice(&verified.pq_signature);
            body.extend_from_slice(&entry.party.to_be_bytes());
            body.extend_from_slice(&verified.identity_raw);
            body.extend_from_slice(&entry.exchange_suite.encode());
            body.extend_from_slice(&verified.exchange_raw);
            body.extend_from_slice(&(verified.publication_public.len() as u16).to_be_bytes());
            body.extend_from_slice(&verified.publication_public);
            body.extend_from_slice(&verified.signature);
            peers.insert(
                entry.party,
                FrostPeer {
                    identity: verified.identity,
                    exchange: verified.exchange,
                    pq_key: entry.pq_key.clone(),
                },
            );
        }
        let own_party = self.config.node + 1;
        let own = entries
            .get(self.config.node as usize)
            .ok_or_else(|| "FROST manifest omits this node".to_string())?;
        if own.party != own_party
            || own.identity_public != hex::encode(self.identity.verifying_key().to_bytes())
            || own.publication_public != hex::encode(self.application_identity.hybrid_public_key())
            || own.exchange_public != hex::encode(self.exchange.public_key()?.raw_public_key()?)
            || own.pq_key != self.pq_key
        {
            return Err(
                "FROST manifest substituted this node's identity, publication or exchange key"
                    .into(),
            );
        }
        Ok(PendingPeers {
            session,
            digest: Sha256::digest(body).into(),
            entries,
            peers,
        })
    }

    pub(super) fn exchange_aad(session: &[u8; 32], sender: u16, recipient: u16) -> Vec<u8> {
        [
            FROST_EXCHANGE_DOMAIN,
            session,
            &sender.to_be_bytes(),
            &recipient.to_be_bytes(),
        ]
        .concat()
    }

    pub(super) fn frost_broadcasts(
        &self,
        params: &Value,
        peers: &PendingPeers,
    ) -> Result<BTreeMap<frost::Identifier, frost::keys::dkg::round1::Package>, String> {
        let values = params
            .get("broadcasts")
            .and_then(Value::as_array)
            .ok_or_else(|| "FROST DKG broadcasts must be an array".to_string())?;
        if values.len() != peers.entries.len() {
            return Err("FROST DKG broadcast set is incomplete".into());
        }
        let mut result = BTreeMap::new();
        for value in values {
            let party = value
                .get("party")
                .and_then(Value::as_u64)
                .and_then(|party| u16::try_from(party).ok())
                .ok_or_else(|| "FROST DKG broadcast party is invalid".to_string())?;
            if !peers.peers.contains_key(&party) {
                return Err("FROST DKG broadcast names an unknown party".into());
            }
            let raw = BASE64
                .decode(
                    value
                        .get("package")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "FROST DKG broadcast package is absent".to_string())?,
                )
                .map_err(|_| "FROST DKG broadcast is not base64")?;
            if raw.is_empty() || raw.len() > MAX_WIRE_BYTES {
                return Err("FROST DKG broadcast exceeds its bound".into());
            }
            let identifier = frost::Identifier::try_from(party)
                .map_err(|_| "FROST DKG identifier is invalid")?;
            if result
                .insert(
                    identifier,
                    frost::keys::dkg::round1::Package::deserialize(&raw)
                        .map_err(|_| "FROST DKG broadcast cannot be decoded")?,
                )
                .is_some()
            {
                return Err("FROST DKG broadcast party is duplicated".into());
            }
        }
        Ok(result)
    }
}
