use super::*;

impl ProofParty {
    pub(super) fn dispatch_frost(&mut self, method: &str, params: &Value) -> Result<Value, String> {
        match method {
            "frost_status" => {
                let public_package = self
                    .frost_public
                    .as_ref()
                    .map(|public| {
                        public
                            .serialize()
                            .map(|raw| BASE64.encode(raw))
                            .map_err(|_| "FROST public package serialization failed".to_string())
                    })
                    .transpose()?;
                Ok(json!({
                    "party": self.config.node + 1,
                    "ready": public_package.is_some(),
                    "session": self.active_frost_session().map(hex::encode),
                    "stage": if self.frost_key.is_some() {
                        "ready"
                    } else if self.dkg_round2.is_some() {
                        "round2"
                    } else if self.dkg_round1.is_some() {
                        "round1"
                    } else if self.peers.is_some() {
                        "peers-confirmed"
                    } else if self.pending_peers.is_some() {
                        "peers-proposed"
                    } else {
                        "fresh"
                    },
                    "public_package": public_package,
                    "pq_committee": self.pq_committee,
                    "state_generation": self.state_generation,
                }))
            }
            "frost_identity" => {
                let session = Self::hex32(params.get("session"), "FROST session")?;
                if self
                    .active_frost_session()
                    .is_some_and(|active| active != session)
                {
                    return Err("FROST node is already bound to another DKG session".into());
                }
                let party = self.config.node + 1;
                let identity_public = self.identity.verifying_key().to_bytes();
                let exchange_public = self.exchange.public_key()?.raw_public_key()?;
                let publication_public = self.application_identity.hybrid_public_key();
                let body = Self::identity_body(
                    &session,
                    party,
                    &identity_public,
                    &exchange_public,
                    &self.pq_key,
                    &publication_public,
                );
                let signature = self.identity.sign(&body);
                let pq_signature = self.pq_identity_signature(&body)?;
                Ok(json!({
                    "party": party,
                    "identity_public": hex::encode(identity_public),
                    "publication_public": hex::encode(publication_public),
                    "exchange_suite": KEM_SUITE,
                    "exchange_public": hex::encode(exchange_public),
                    "self_signature": hex::encode(signature.to_bytes()),
                    "pq_key": self.pq_key,
                    "pq_self_signature": BASE64.encode(pq_signature),
                }))
            }
            "frost_configure_peers" => {
                let session = Self::hex32(params.get("session"), "FROST session")?;
                let entries: Vec<FrostPeerEntry> = serde_json::from_value(
                    params
                        .get("entries")
                        .cloned()
                        .ok_or_else(|| "FROST peer entries are absent".to_string())?,
                )
                .map_err(|_| "FROST peer entries are malformed")?;
                let pending = self.manifest(session, entries)?;
                if self.frost_key.is_some() {
                    return Err("FROST group is already finalized on this node".into());
                }
                if let Some(existing) = self.peers.as_ref().or(self.pending_peers.as_ref()) {
                    if existing.session != pending.session || existing.digest != pending.digest {
                        return Err("FROST peer manifest was already configured differently".into());
                    }
                    return self.peer_confirmation(existing);
                }
                let result = self.peer_confirmation(&pending)?;
                self.pending_peers = Some(pending);
                Ok(result)
            }
            "frost_confirm_peers" => {
                if let Some(peers) = self.peers.as_ref() {
                    Self::verify_peer_confirmations(peers, params)?;
                    return Ok(json!({"confirmed": true}));
                }
                let pending = self
                    .pending_peers
                    .as_ref()
                    .ok_or_else(|| "FROST peer manifest is not pending".to_string())?;
                Self::verify_peer_confirmations(pending, params)?;
                let pending = self
                    .pending_peers
                    .take()
                    .expect("confirmed peer manifest remains pending");
                self.peers = Some(pending);
                self.persist()?;
                Ok(json!({"confirmed": true}))
            }
            "frost_dkg_round1" => {
                if self.frost_key.is_some() {
                    return Err("FROST group is already finalized on this node".into());
                }
                if let Some(pending) = self.dkg_round2.as_ref() {
                    return Ok(json!({
                        "party": self.config.node + 1,
                        "package": BASE64.encode(&pending.round1_package),
                    }));
                }
                if let Some(pending) = self.dkg_round1.as_ref() {
                    return Ok(json!({
                        "party": self.config.node + 1,
                        "package": BASE64.encode(&pending.broadcast_package),
                    }));
                }
                let participants = self
                    .peers
                    .as_ref()
                    .ok_or_else(|| "FROST peer manifest is not confirmed".to_string())?
                    .entries
                    .len();
                let identifier = frost::Identifier::try_from(self.config.node + 1)
                    .map_err(|_| "FROST node identifier is invalid")?;
                let (secret, package) = frost::keys::dkg::part1(
                    identifier,
                    u16::try_from(participants)
                        .map_err(|_| "FROST participant count is invalid")?,
                    u16::try_from(self.config.threshold + 1)
                        .map_err(|_| "FROST signing threshold is invalid")?,
                    OsRng,
                )
                .map_err(|_| "FROST DKG round one failed")?;
                let broadcast_package = package
                    .serialize()
                    .map_err(|_| "FROST DKG round-one serialization failed")?;
                self.dkg_round1 = Some(PendingDkgRound1 {
                    secret,
                    broadcast_package: broadcast_package.clone(),
                });
                self.persist()?;
                Ok(json!({
                    "party": self.config.node + 1,
                    "package": BASE64.encode(broadcast_package),
                }))
            }
            "frost_dkg_round2" => {
                let broadcasts_digest: [u8; 32] = Sha256::new()
                    .chain_update(b"QOMM:FROST:DKG-BROADCASTS:v1")
                    .chain_update(
                        serde_json::to_vec(
                            params
                                .get("broadcasts")
                                .ok_or_else(|| "FROST DKG broadcasts are absent".to_string())?,
                        )
                        .map_err(|error| error.to_string())?,
                    )
                    .finalize()
                    .into();
                if let Some(pending) = self.dkg_round2.as_ref() {
                    if pending.broadcasts_digest != broadcasts_digest {
                        return Err(
                            "FROST DKG round two was already persisted for another transcript"
                                .into(),
                        );
                    }
                    return Ok(json!({"encrypted": pending.encrypted.clone()}));
                }
                let peers = self
                    .peers
                    .as_ref()
                    .ok_or_else(|| "FROST peer manifest is not confirmed".to_string())?;
                let session = peers.session;
                let broadcasts = self.frost_broadcasts(params, peers)?;
                let own = frost::Identifier::try_from(self.config.node + 1)
                    .map_err(|_| "FROST node identifier is invalid")?;
                let others = broadcasts
                    .iter()
                    .filter(|(identifier, _)| **identifier != own)
                    .map(|(identifier, package)| (*identifier, package.clone()))
                    .collect::<BTreeMap<_, _>>();
                let round1 = self
                    .dkg_round1
                    .as_ref()
                    .ok_or_else(|| "FROST DKG round-one secret is absent".to_string())?;
                let own_broadcast = broadcasts
                    .get(&own)
                    .ok_or_else(|| "FROST DKG broadcasts omit this node".to_string())?
                    .serialize()
                    .map_err(|_| "FROST DKG round-one serialization failed")?;
                if own_broadcast != round1.broadcast_package {
                    return Err("FROST DKG broadcasts substituted this node's round one".into());
                }
                let secret = frost::keys::dkg::round1::SecretPackage::deserialize(
                    &round1
                        .secret
                        .serialize()
                        .map_err(|_| "FROST DKG round-one serialization failed")?,
                )
                .map_err(|_| "FROST DKG round-one secret cannot be restored")?;
                let (secret, directed) = frost::keys::dkg::part2(secret, &others)
                    .map_err(|_| "FROST DKG round two failed")?;
                let sender = self.config.node + 1;
                let mut encrypted = Vec::new();
                for recipient in 1..=u16::try_from(peers.entries.len())
                    .map_err(|_| "FROST participant count is invalid")?
                {
                    if recipient == sender {
                        continue;
                    }
                    let identifier = frost::Identifier::try_from(recipient)
                        .map_err(|_| "FROST recipient identifier is invalid")?;
                    let package = directed
                        .get(&identifier)
                        .ok_or_else(|| "FROST DKG omitted a directed package".to_string())?
                        .serialize()
                        .map_err(|_| "FROST directed package serialization failed")?;
                    let peer = &peers
                        .peers
                        .get(&recipient)
                        .ok_or_else(|| "FROST directed package names an unknown peer".to_string())?
                        .exchange;
                    let envelope = seal_for_winner(
                        &recipient.to_string(),
                        peer,
                        &package,
                        &Self::exchange_aad(&session, sender, recipient),
                        peers.digest,
                        &self.identity,
                        &self.pq_signer,
                    )?;
                    encrypted.push(json!({
                        "sender": sender,
                        "recipient": recipient,
                        "envelope": BASE64.encode(envelope.encode()?),
                    }));
                }
                self.dkg_round1 = None;
                self.dkg_round2 = Some(PendingDkgRound2 {
                    secret,
                    round1_package: own_broadcast,
                    broadcasts_digest,
                    encrypted: encrypted.clone(),
                });
                self.persist()?;
                Ok(json!({"encrypted": encrypted}))
            }
            "frost_dkg_finalize" => {
                let finalize_digest: [u8; 32] = Sha256::new()
                    .chain_update(b"QOMM:FROST:DKG-FINALIZE:v1")
                    .chain_update(self.config.node.to_be_bytes())
                    .chain_update(serde_json::to_vec(params).map_err(|error| error.to_string())?)
                    .finalize()
                    .into();
                if let Some(public) = self.frost_public.as_ref() {
                    if self.frost_dkg_finalize_digest != Some(finalize_digest) {
                        return Err(
                            "FROST DKG was already finalized with another transcript".into()
                        );
                    }
                    let encoded = public
                        .serialize()
                        .map_err(|_| "FROST public key serialization failed")?;
                    return Ok(json!({"public_package": BASE64.encode(encoded)}));
                }
                let peers = self
                    .peers
                    .as_ref()
                    .ok_or_else(|| "FROST peer manifest is not confirmed".to_string())?;
                let session = peers.session;
                let broadcasts = self.frost_broadcasts(params, peers)?;
                let pending = self
                    .dkg_round2
                    .as_ref()
                    .ok_or_else(|| "FROST DKG round-two secret is absent".to_string())?;
                let broadcasts_digest: [u8; 32] = Sha256::new()
                    .chain_update(b"QOMM:FROST:DKG-BROADCASTS:v1")
                    .chain_update(
                        serde_json::to_vec(
                            params
                                .get("broadcasts")
                                .ok_or_else(|| "FROST DKG broadcasts are absent".to_string())?,
                        )
                        .map_err(|error| error.to_string())?,
                    )
                    .finalize()
                    .into();
                if broadcasts_digest != pending.broadcasts_digest {
                    return Err("FROST finalization changed the round-two broadcasts".into());
                }
                let own_party = self.config.node + 1;
                let own = frost::Identifier::try_from(own_party)
                    .map_err(|_| "FROST node identifier is invalid")?;
                let others = broadcasts
                    .iter()
                    .filter(|(identifier, _)| **identifier != own)
                    .map(|(identifier, package)| (*identifier, package.clone()))
                    .collect::<BTreeMap<_, _>>();
                let incoming = params
                    .get("incoming")
                    .and_then(Value::as_array)
                    .ok_or_else(|| "FROST directed packages must be an array".to_string())?;
                if incoming.len() + 1 != peers.entries.len() {
                    return Err("FROST directed package set is incomplete".into());
                }
                let mut received = BTreeMap::new();
                for envelope in incoming {
                    let sender = envelope
                        .get("sender")
                        .and_then(Value::as_u64)
                        .and_then(|party| u16::try_from(party).ok())
                        .ok_or_else(|| "FROST directed sender is invalid".to_string())?;
                    let recipient = envelope
                        .get("recipient")
                        .and_then(Value::as_u64)
                        .and_then(|party| u16::try_from(party).ok())
                        .ok_or_else(|| "FROST directed recipient is invalid".to_string())?;
                    if sender == own_party || recipient != own_party {
                        return Err("FROST directed package has the wrong endpoints".into());
                    }
                    let encoded = BASE64
                        .decode(
                            envelope
                                .get("envelope")
                                .and_then(Value::as_str)
                                .ok_or_else(|| {
                                    "FROST hybrid directed envelope is absent".to_string()
                                })?,
                        )
                        .map_err(|_| "FROST directed envelope is malformed")?;
                    let envelope = WinnerEnvelope::decode(&encoded)?;
                    let peer = peers
                        .peers
                        .get(&sender)
                        .ok_or_else(|| "FROST directed sender is unknown".to_string())?;
                    // KEM encryption alone does not authenticate a sender.
                    // Require both roster-pinned sender signatures over the
                    // exact same envelope before opening the directed share.
                    let clear = Zeroizing::new(
                        open_if_winner(
                            &envelope,
                            &recipient.to_string(),
                            std::slice::from_ref(&self.exchange),
                            &Self::exchange_aad(&session, sender, recipient),
                            peers.digest,
                            WinnerSenderAuth {
                                ed25519: &peer.identity,
                                pq_key: &peer.pq_key,
                                valid_at: pqc::now()?,
                            },
                        )?
                        .ok_or_else(|| {
                            "FROST directed package authentication failed".to_string()
                        })?,
                    );
                    let identifier = frost::Identifier::try_from(sender)
                        .map_err(|_| "FROST directed sender identifier is invalid")?;
                    if received
                        .insert(
                            identifier,
                            frost::keys::dkg::round2::Package::deserialize(&clear)
                                .map_err(|_| "FROST directed package cannot be decoded")?,
                        )
                        .is_some()
                    {
                        return Err("FROST directed sender is duplicated".into());
                    }
                }
                let (key_package, public) =
                    frost::keys::dkg::part3(&pending.secret, &others, &received)
                        .map_err(|_| "FROST DKG final verification failed")?;
                let encoded = public
                    .serialize()
                    .map_err(|_| "FROST public key serialization failed")?;
                let pq_committee = self.make_pq_committee(peers, &encoded)?;
                self.pq_committee = Some(pq_committee);
                self.frost_key = Some(key_package);
                self.frost_public = Some(public);
                self.frost_session = Some(session);
                self.frost_dkg_finalize_digest = Some(finalize_digest);
                self.dkg_round2 = None;
                self.dkg_round1 = None;
                self.peers = None;
                self.pending_peers = None;
                self.persist()?;
                Ok(json!({"public_package": BASE64.encode(encoded)}))
            }
            "frost_commit" => {
                let job_id = Self::job_id(params)?;
                if self.frost_consumed.contains(&job_id)
                    || self.frost_reserved.contains(&job_id)
                    || self.frost_nonces.contains_key(&job_id)
                {
                    return Err("FROST signing job identifier was already used".into());
                }
                let message = Self::one_wire(params, "message")?;
                let message_digest: [u8; 32] = Sha256::digest(&message).into();
                if self.frost_authorized.get(&job_id) != Some(&message_digest)
                    || job_id != Self::signing_job(&message)
                {
                    return Err(
                        "FROST node will sign only a locally authorized proof output".into(),
                    );
                }
                let key = self
                    .frost_key
                    .as_ref()
                    .ok_or_else(|| "FROST DKG is not complete".to_string())?;
                let (nonces, commitments) = frost::round1::commit(key.signing_share(), &mut OsRng);
                self.frost_nonces.insert(
                    job_id,
                    FrostNonceState {
                        message_digest,
                        nonces,
                    },
                );
                self.frost_authorized.remove(&job_id);
                self.frost_reserved.insert(job_id);
                self.persist()?;
                Ok(json!({
                    "party": self.config.node + 1,
                    "commitments": BASE64.encode(commitments.serialize().map_err(|_| "FROST commitment serialization failed")?),
                }))
            }
            "frost_sign" => {
                let job_id = Self::job_id(params)?;
                let message = Self::one_wire(params, "message")?;
                let commitments = params
                    .get("commitments")
                    .and_then(Value::as_array)
                    .ok_or_else(|| "FROST commitments must be an array".to_string())?;
                if commitments.len() < self.config.threshold + 1 || commitments.len() > 64 {
                    return Err("FROST commitment quorum is outside its bound".into());
                }
                let mut decoded = BTreeMap::new();
                for commitment in commitments {
                    let party = commitment
                        .get("party")
                        .and_then(Value::as_u64)
                        .and_then(|party| u16::try_from(party).ok())
                        .ok_or_else(|| "FROST commitment party is invalid".to_string())?;
                    let raw = BASE64
                        .decode(
                            commitment
                                .get("commitments")
                                .and_then(Value::as_str)
                                .ok_or_else(|| "FROST commitment is absent".to_string())?,
                        )
                        .map_err(|_| "FROST commitment is malformed")?;
                    let identifier = frost::Identifier::try_from(party)
                        .map_err(|_| "FROST commitment identifier is invalid")?;
                    if decoded
                        .insert(
                            identifier,
                            frost::round1::SigningCommitments::deserialize(&raw)
                                .map_err(|_| "FROST commitment cannot be decoded")?,
                        )
                        .is_some()
                    {
                        return Err("FROST commitment party is duplicated".into());
                    }
                }
                let own = frost::Identifier::try_from(self.config.node + 1)
                    .map_err(|_| "FROST node identifier is invalid")?;
                if !decoded.contains_key(&own) {
                    return Err("FROST signing package omits this node".into());
                }
                let state = self
                    .frost_nonces
                    .remove(&job_id)
                    .ok_or_else(|| "FROST nonce is absent or already consumed".to_string())?;
                self.frost_reserved.remove(&job_id);
                self.frost_consumed.insert(job_id);
                // Burn the signing job before a share leaves the node. A crash
                // after this write can lose the response, but cannot make the
                // same job signable again.
                self.persist()?;
                let message_digest: [u8; 32] = Sha256::digest(&message).into();
                if state.message_digest != message_digest {
                    return Err("FROST signing message changed after nonce commitment".into());
                }
                let package = frost::SigningPackage::new(decoded, &message);
                let share = frost::round2::sign(
                    &package,
                    &state.nonces,
                    self.frost_key
                        .as_ref()
                        .ok_or_else(|| "FROST DKG is not complete".to_string())?,
                )
                .map_err(|_| "FROST node refused its signing round")?;
                let committee = self.pq_committee.as_ref().ok_or("PQ committee is absent")?;
                let pq_approval = committee
                    .sign_member(self.config.node + 1, &self.pq_signer, &message, pqc::now()?)
                    .map_err(|error| error.to_string())?;
                Ok(json!({
                    "party": self.config.node + 1,
                    "share": BASE64.encode(share.serialize()),
                    "pq_approval": pq_approval,
                    "pq_committee": hex::encode(committee.digest().map_err(|error| error.to_string())?),
                }))
            }
            _ => Err("unknown proof-party operation".into()),
        }
    }
}
