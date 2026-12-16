use super::*;

pub(super) enum ReserveMandate {
    Maker(MakerPolicyMandate),
    Taker(TakerExecutionMandate),
}

impl ReserveMandate {
    pub(super) fn from_params(params: &Value) -> Result<Self, String> {
        let unsigned = ProofParty::one_wire(params, "mandate_unsigned")?;
        let signature = hex::decode(
            params
                .get("mandate_signature")
                .and_then(Value::as_str)
                .ok_or_else(|| "mandate_signature must be a hybrid envelope".to_string())?,
        )
        .map_err(|_| "mandate_signature is not hexadecimal".to_string())?;
        crate::application_crypto::Signature::try_from(signature.as_slice())
            .map_err(|error| error.to_string())?;
        match params.get("role").and_then(Value::as_str) {
            Some("maker") => Ok(Self::Maker(MakerPolicyMandate::from_signed_bytes(
                &unsigned, signature,
            )?)),
            Some("taker") => Ok(Self::Taker(TakerExecutionMandate::from_signed_bytes(
                &unsigned, signature,
            )?)),
            _ => Err("reserve signing role must be maker or taker".into()),
        }
    }

    pub(super) fn verify_payment(
        &self,
        amount_commitment: &RistrettoPoint,
        payer_handle: &RistrettoPoint,
        deadline: u64,
        now: u64,
    ) -> Result<(), String> {
        match self {
            Self::Maker(mandate) => {
                mandate.verify_signature_at(now)?;
                if mandate.maximum_amount_commitment != amount_commitment.compress().to_bytes()
                    || mandate.maker_handle != payer_handle.compress().to_bytes()
                    || deadline > mandate.valid_until
                {
                    return Err("reserve payment differs from the signed Maker mandate".into());
                }
            }
            Self::Taker(mandate) => {
                mandate.verify_signature_at(now)?;
                if mandate.maximum_amount_commitment != amount_commitment.compress().to_bytes()
                    || mandate.taker_handle != payer_handle.compress().to_bytes()
                    || deadline > mandate.deadline
                {
                    return Err("reserve payment differs from the signed Taker mandate".into());
                }
            }
        }
        Ok(())
    }

    pub(super) fn verify_context(
        &self,
        payment: &zkpi::Instruction,
        context: &typed::ExecutionContext,
        now: u64,
    ) -> Result<(), String> {
        self.verify_payment(
            &payment.amount_commitment,
            &payment.payer_handle,
            payment.deadline,
            now,
        )?;
        match self {
            Self::Maker(mandate) => {
                if context.scope != typed::AuthorizationScope::Maker
                    || context.direction as u8 != mandate.direction as u8
                    || context.venue_id != mandate.venue_id
                    || context.defmi_id != mandate.defmi_id
                    || context.maker_handle.compress().to_bytes() != mandate.maker_handle
                    || context.maker_reservation_id != mandate.reserve_id
                    || context.maker_policy_digest != mandate.policy_digest
                    || context.maker_mandate_digest != mandate.digest()?
                    || context.rfq_nullifier != [0; 32]
                {
                    return Err("typed reserve differs from the signed Maker mandate".into());
                }
            }
            Self::Taker(mandate) => {
                if context.scope != typed::AuthorizationScope::Taker
                    || context.direction as u8 != mandate.direction as u8
                    || context.venue_id != mandate.venue_id
                    || context.defmi_id != mandate.defmi_id
                    || context.taker_handle.compress().to_bytes() != mandate.taker_handle
                    || context.taker_reservation_id != mandate.reserve_id
                    || context.taker_mandate_digest != mandate.digest()?
                    || context.rfq_nullifier != mandate.rfq_nullifier
                {
                    return Err("typed reserve differs from the signed Taker mandate".into());
                }
            }
        }
        Ok(())
    }
}

/// Operator-enrolled recipient key. It never comes from the claim request.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipientOpeningKey {
    pub view: [u8; 32],
    pub public: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct ProofPartyConfig {
    pub recipient_opening_keys: Vec<RecipientOpeningKey>,
    pub node: u16,
    pub allowed_root: PathBuf,
    /// Encrypted node-local state. Production deployments put this on the
    /// node's own durable volume; it must never be shared with the coordinator.
    pub state_file: PathBuf,
    /// Loaded from a node-local secret file or HSM-unwrapped secret by the
    /// process entry point. It is never represented in the JSON protocol.
    pub state_passphrase: Vec<u8>,
    pub n_mm: usize,
    /// Fixed proof/MPC committee population.  A proof node refuses a selected
    /// Maker-handle transcript that omits any configured participant.
    pub n_parties: usize,
    pub threshold: usize,
    pub amount_bits: usize,
    pub price_bits: usize,
    pub remainder_bits: usize,
    pub complete_quote_proof: bool,
    pub quote_eligibility_bits: usize,
    pub quote_span_bits: usize,
    /// Pinned DeFMI receipt key. Without it a node can prove a quote, but it
    /// cannot authorise a typed settlement against untrusted reservation IDs.
    pub trusted_defmi_receipt_public: Option<[u8; 32]>,
    /// Acceptance-only health signatures are domain-separated 32-byte probes.
    /// Production endpoints keep this false; zkPI signatures always require a
    /// successfully verified proof job.
    pub allow_health_signing: bool,
}

impl ProofPartyConfig {
    pub(super) fn validate(&self) -> Result<(), String> {
        let mut recipients = std::collections::BTreeSet::new();
        for recipient in &self.recipient_opening_keys {
            if recipient.public.len() != zkfmi_crypto::sealed::RECIPIENT_PUBLIC_BYTES
                || recipient.view == [0; 32]
                || !recipients.insert(recipient.view)
            {
                return Err(
                    "recipient opening directory is malformed or repeats an identity".into(),
                );
            }
        }
        if self.node >= 64
            || self.n_mm == 0
            || self.n_mm > 4096
            || !(2..=64).contains(&self.n_parties)
            || self.node as usize >= self.n_parties
            || self.threshold == 0
            || self.threshold >= self.n_parties
            || !(1..=64).contains(&self.amount_bits)
            || !(1..=64).contains(&self.price_bits)
            || !(1..=64).contains(&self.remainder_bits)
            || !(1..=64).contains(&self.quote_eligibility_bits)
            || !(1..=64).contains(&self.quote_span_bits)
            || self.state_passphrase.len() < 16
        {
            return Err("proof-party configuration is outside its fixed bounds".into());
        }
        if self.complete_quote_proof && self.quote_eligibility_bits < 3 {
            return Err(
                "complete quote proofs need at least three eligibility witness bits".into(),
            );
        }
        // The trusted receipt key is the 32-byte fingerprint of the DeFMI
        // authority's hybrid application key, not an Ed25519 point; checking
        // it as a point refused about half of all valid fingerprints.
        if self
            .trusted_defmi_receipt_public
            .as_ref()
            .is_some_and(|key| crate::application_crypto::VerifyingKey::from_bytes(key).is_err())
        {
            return Err("proof-party DeFMI receipt key is malformed".into());
        }
        Ok(())
    }

    pub(super) fn security_digest(&self) -> [u8; 32] {
        let mut digest = Sha256::new()
            .chain_update(b"QOMM:PROOF-PARTY:SECURITY-CONFIG:v2")
            .chain_update(self.node.to_be_bytes())
            .chain_update((self.n_mm as u64).to_be_bytes())
            .chain_update((self.n_parties as u64).to_be_bytes())
            .chain_update((self.threshold as u64).to_be_bytes())
            .chain_update((self.amount_bits as u64).to_be_bytes())
            .chain_update((self.price_bits as u64).to_be_bytes())
            .chain_update((self.remainder_bits as u64).to_be_bytes())
            .chain_update([u8::from(self.complete_quote_proof)])
            .chain_update((self.quote_eligibility_bits as u64).to_be_bytes())
            .chain_update((self.quote_span_bits as u64).to_be_bytes())
            .chain_update([u8::from(self.allow_health_signing)]);
        match self.trusted_defmi_receipt_public {
            Some(public) => {
                digest = digest.chain_update([1]).chain_update(public);
            }
            None => {
                digest = digest.chain_update([0]);
            }
        }
        digest.update((self.recipient_opening_keys.len() as u64).to_be_bytes());
        for recipient in &self.recipient_opening_keys {
            digest.update(recipient.view);
            digest.update(&recipient.public);
        }
        digest.finalize().into()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct DurableProofState {
    pub(super) version: u8,
    pub(super) generation: u64,
    /// Binds every security-relevant proof setting to the encrypted key state.
    /// Reusing a FROST share after silently changing circuit widths or proof
    /// mode is rejected at startup.
    #[serde(default)]
    pub(super) proof_configuration_digest: String,
    pub(super) node: u16,
    pub(super) n_mm: usize,
    #[serde(default = "default_proof_parties")]
    pub(super) n_parties: usize,
    pub(super) threshold: usize,
    #[serde(default)]
    pub(super) trusted_defmi_receipt_public: Option<String>,
    pub(super) identity_private: String,
    pub(super) application_private: String,
    pub(super) exchange_private: String,
    pub(super) pq_private: String,
    pub(super) pq_key: KeyRecord,
    pub(super) pq_committee: Option<QuorumPolicy>,
    pub(super) pq_identity_cache: BTreeMap<String, String>,
    pub(super) frost_session: Option<String>,
    pub(super) frost_key_package: Option<String>,
    pub(super) frost_public_package: Option<String>,
    /// Digest of the exact final DKG transcript accepted by this node.  It
    /// makes a lost finalization response safely retryable after a partial
    /// seven-node commit.
    #[serde(default)]
    pub(super) frost_dkg_finalize_digest: Option<String>,
    /// Confirmed, signed DKG membership is persisted before round one.  This
    /// makes a coordinator/node restart in any pre-finalization phase
    /// resumable with the same session and participant set.
    #[serde(default)]
    pub(super) frost_peer_manifest: Option<DurableFrostPeerManifest>,
    #[serde(default)]
    pub(super) frost_dkg_round1: Option<DurableFrostDkgRound1>,
    /// Encrypted inside the proof-state envelope.  Persisting round two lets
    /// a node finish the exact journaled DKG transcript after a process or
    /// coordinator failure without exporting its temporary secret.
    #[serde(default)]
    pub(super) frost_dkg_round2: Option<DurableFrostDkgRound2>,
    /// Reserved before a commitment leaves the node. A crash burns the job
    /// instead of allowing another signing attempt with a new nonce.
    pub(super) frost_reserved: Vec<String>,
    pub(super) frost_consumed: Vec<String>,
    #[serde(default)]
    pub(super) frost_authorized: BTreeMap<String, String>,
    /// DP publication operation IDs signed from node-local MPC evidence.
    #[serde(default)]
    pub(super) publication_consumed: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) optimistic_proposals: BTreeMap<String, crate::optimistic::Proposal>,
    /// Recovery binding for a complete quote prepared from sealed node-local MPC input.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) quote_recovery: BTreeMap<String, DurableQuoteRecovery>,
    /// Reserved before proof evaluations leave the node. An interrupted proof
    /// must use a new identifier rather than replaying the same transcript.
    pub(super) proof_reserved: Vec<String>,
    pub(super) proof_completed: Vec<String>,
    #[serde(default)]
    pub(super) completed_evidence: BTreeMap<String, DurableCompletedProof>,
    /// Required in v3. Ordered non-payment operations must retain their action
    /// binding independently of DvP proofs and across a restart.
    pub(super) application_controls: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct DurableQuoteRecovery {
    pub(super) persistence_digest: String,
    pub(super) persistence_run: isize,
    pub(super) persistence_run_digest: String,
    pub(super) expected_quote_digest: String,
    /// Set only after the node authenticates the admission, output and signed proposal.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) optimistic_accepted: bool,
    pub(super) quote_bind_digest: String,
    pub(super) quote_evaluation_digest: String,
    /// Burned before any round-one commitment is returned.
    pub(super) used_round_ids: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct DurableFrostDkgRound2 {
    pub(super) session: String,
    pub(super) entries: Vec<FrostPeerEntry>,
    pub(super) round1_package: String,
    pub(super) secret_package: String,
    pub(super) broadcasts_digest: String,
    pub(super) encrypted: Vec<Value>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct DurableFrostPeerManifest {
    pub(super) session: String,
    pub(super) entries: Vec<FrostPeerEntry>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct DurableFrostDkgRound1 {
    pub(super) secret_package: String,
    pub(super) broadcast_package: String,
}

pub(super) fn default_proof_parties() -> usize {
    7
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct DurableCompletedProof {
    pub(super) payment_digest: String,
    pub(super) quote_digest: String,
    #[serde(default)]
    pub(super) winning_policy_digest: Option<String>,
    pub(super) typed_message_digest: Option<String>,
    /// Added after v1 deployment.  Old records remain readable, but are not
    /// eligible for typed settlement because they cannot prove which opaque
    /// account handles the MPC winner selected.
    #[serde(default)]
    pub(super) maker_handle: Option<String>,
    #[serde(default)]
    pub(super) taker_handle: Option<String>,
    #[serde(default)]
    pub(super) maker_is_payer: Option<bool>,
    #[serde(default)]
    pub(super) securities_reserve: Option<String>,
    #[serde(default)]
    pub(super) cash_reserve: Option<String>,
    #[serde(default)]
    pub(super) opening_shares: BTreeMap<String, Value>,
    #[serde(default)]
    pub(super) application_action_digest: Option<String>,
}

#[derive(Clone)]
pub(super) struct CompletedProof {
    pub(super) payment_digest: [u8; 64],
    pub(super) quote_digest: [u8; 32],
    pub(super) winning_policy_digest: Option<[u8; 32]>,
    pub(super) typed_message_digest: Option<[u8; 32]>,
    pub(super) maker_handle: Option<[u8; 32]>,
    pub(super) taker_handle: Option<[u8; 32]>,
    pub(super) maker_is_payer: Option<bool>,
    pub(super) securities_reserve: Option<[u8; 32]>,
    pub(super) cash_reserve: Option<[u8; 32]>,
    pub(super) opening_shares: BTreeMap<String, Value>,
    pub(super) application_action_digest: Option<[u8; 32]>,
}

/// Public-only evidence retained by this particular proof node. No secret
/// share or opening is exported. Applications use this in an in-process
/// verifier, never accept it from an RPC caller as a `verified` assertion.
pub struct CompletedApplicationProof<'a> {
    pub job_id: [u8; 32],
    pub payment_digest: [u8; 64],
    pub quote_digest: [u8; 32],
    pub maker_handle: [u8; 32],
    pub taker_handle: [u8; 32],
    pub maker_is_payer: bool,
    pub securities_reserve: [u8; 32],
    pub cash_reserve: [u8; 32],
    pub opening_shares: &'a BTreeMap<String, Value>,
    pub committee_public: &'a frost::keys::PublicKeyPackage,
}

/// Deliberately has no generic RPC dispatch. An application listener must
/// install its own typed verifier, including executed-job/policy, reservation
/// authority, complete public proofs, and exact encrypted-opening bindings.
/// The transport retains one-use FROST nonces and durable action binding.
pub trait ApplicationStatementVerifier {
    fn verify(
        &self,
        evidence: CompletedApplicationProof<'_>,
    ) -> Result<ApplicationStatementAuthorization, String>;
}

pub struct ApplicationStatementAuthorization {
    pub message: [u8; 32],
    /// Bind all immutable action bytes. An application may exclude a stale
    /// canonical parent here to re-certify after unrelated ledger activity,
    /// but must not exclude the operation, reserve heads, proofs or outputs.
    pub action_digest: [u8; 32],
}

/// In-process extension for an application's ordered control operations, such
/// as cancellation of a reservation. It is deliberately NOT an RPC method or
/// an alternative way to certify a payment. The installed application verifier
/// must check its node-owned ordering/state evidence, owner authorization,
/// canonical reservation head and exact operation before returning authority.
pub trait ApplicationControlVerifier {
    fn verify(
        &self,
        committee_public: &frost::keys::PublicKeyPackage,
    ) -> Result<ApplicationControlAuthorization, String>;
}

pub struct ApplicationControlAuthorization {
    /// Domain-separated identity of the immutable ordered control operation.
    pub control_id: [u8; 32],
    pub message: [u8; 32],
    /// Must bind the operation, reservation and head. Only a stale canonical
    /// parent may be excluded to permit recertification of that same action.
    pub action_digest: [u8; 32],
}

pub(super) struct ProofStateStore {
    pub(super) path: PathBuf,
    pub(super) passphrase: Vec<u8>,
}

impl ProofStateStore {
    pub(super) fn resolve(
        root: &Path,
        configured: &Path,
        passphrase: &[u8],
    ) -> Result<Self, String> {
        let file_name = configured
            .file_name()
            .ok_or_else(|| "proof-party state path has no file name".to_string())?;
        let parent = if configured.is_absolute() {
            configured
                .parent()
                .ok_or_else(|| "proof-party state path has no parent".to_string())?
                .to_path_buf()
        } else {
            if configured.as_os_str().is_empty()
                || configured
                    .components()
                    .any(|component| !matches!(component, Component::Normal(_)))
            {
                return Err(
                    "proof-party state path must be a normalized file below its root".into(),
                );
            }
            root.join(configured)
                .parent()
                .ok_or_else(|| "proof-party state path has no parent".to_string())?
                .to_path_buf()
        };
        let parent = fs::canonicalize(parent).map_err(|error| error.to_string())?;
        let parent_metadata = parent.metadata().map_err(|error| error.to_string())?;
        // SAFETY: geteuid has no preconditions and reveals no secret.
        let effective_uid = unsafe { libc::geteuid() };
        if !parent.starts_with(root)
            || !parent_metadata.is_dir()
            || parent_metadata.permissions().mode() & 0o077 != 0
            || parent_metadata.uid() != effective_uid
        {
            return Err(
                "proof-party state parent must be a private directory below its node-local root"
                    .into(),
            );
        }
        let path = parent.join(file_name);
        if fs::symlink_metadata(&path)
            .ok()
            .is_some_and(|metadata| metadata.file_type().is_symlink())
        {
            return Err("proof-party state path must not be a symbolic link".into());
        }
        Ok(Self {
            path,
            passphrase: passphrase.to_vec(),
        })
    }

    pub(super) fn read(&self) -> Result<DurableProofState, String> {
        let _lock = FileLock::acquire(&self.path)?;
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&self.path)
            .map_err(|error| error.to_string())?;
        let metadata = file.metadata().map_err(|error| error.to_string())?;
        // SAFETY: geteuid has no preconditions and reveals no secret.
        let effective_uid = unsafe { libc::geteuid() };
        if !metadata.is_file()
            || metadata.permissions().mode() & 0o077 != 0
            || metadata.uid() != effective_uid
        {
            return Err(
                "proof-party state must be an owner-only regular file owned by the service user"
                    .into(),
            );
        }
        let mut raw = Vec::new();
        Read::by_ref(&mut file)
            .take((MAX_PROOF_STATE_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|error| error.to_string())?;
        if raw.len() > MAX_PROOF_STATE_BYTES {
            return Err("proof-party state exceeds its fixed bound".into());
        }
        let minimum =
            PROOF_STATE_MAGIC.len() + PROOF_STATE_SALT_BYTES + PROOF_STATE_NONCE_BYTES + 16;
        if raw.len() < minimum || raw.get(..PROOF_STATE_MAGIC.len()) != Some(PROOF_STATE_MAGIC) {
            return Err("not an encrypted QOMM proof-party state".into());
        }
        let mut at = PROOF_STATE_MAGIC.len();
        let salt = &raw[at..at + PROOF_STATE_SALT_BYTES];
        at += PROOF_STATE_SALT_BYTES;
        let nonce: &[u8; PROOF_STATE_NONCE_BYTES] = raw[at..at + PROOF_STATE_NONCE_BYTES]
            .try_into()
            .expect("fixed proof-state nonce");
        at += PROOF_STATE_NONCE_BYTES;
        let clear = decrypt_authenticated(
            &derive_secret_key(&self.passphrase, salt)?,
            nonce,
            PROOF_STATE_AAD,
            &raw[at..],
        )?;
        let value: Value = serde_json::from_slice(&clear)
            .map_err(|_| "proof-party state authentication failed".to_string())?;
        if value.get("version").and_then(Value::as_u64) != Some(u64::from(PROOF_STATE_VERSION)) {
            return Err(
                "proof state requires explicit schema migration; legacy state was preserved".into(),
            );
        }
        let state: DurableProofState = serde_json::from_value(value)
            .map_err(|_| "proof-party state schema is invalid".to_string())?;
        if state.version != PROOF_STATE_VERSION {
            return Err(
                "unsupported proof-party state version; securely reprovision this non-production node"
                    .into(),
            );
        }
        Ok(state)
    }

    pub(super) fn write(&self, state: &DurableProofState) -> Result<(), String> {
        let _lock = FileLock::acquire(&self.path)?;
        let mut salt = [0_u8; PROOF_STATE_SALT_BYTES];
        let mut nonce = [0_u8; PROOF_STATE_NONCE_BYTES];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);
        let clear = serde_json::to_vec(state).map_err(|error| error.to_string())?;
        let overhead =
            PROOF_STATE_MAGIC.len() + PROOF_STATE_SALT_BYTES + PROOF_STATE_NONCE_BYTES + 16;
        if clear.len().saturating_add(overhead) > MAX_PROOF_STATE_BYTES {
            return Err("proof-party state exceeds its fixed bound".into());
        }
        let ciphertext = encrypt_authenticated(
            &derive_secret_key(&self.passphrase, &salt)?,
            &nonce,
            PROOF_STATE_AAD,
            &clear,
        )?;
        let mut payload = Vec::with_capacity(
            PROOF_STATE_MAGIC.len()
                + PROOF_STATE_SALT_BYTES
                + PROOF_STATE_NONCE_BYTES
                + ciphertext.len(),
        );
        payload.extend_from_slice(PROOF_STATE_MAGIC);
        payload.extend_from_slice(&salt);
        payload.extend_from_slice(&nonce);
        payload.extend_from_slice(&ciphertext);
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        let temp = parent.join(format!(".qomm-proof-state-{}.tmp", rand::random::<u64>()));
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp)
                .map_err(|error| error.to_string())?;
            file.write_all(&payload)
                .and_then(|_| file.sync_all())
                .map_err(|error| error.to_string())?;
            fs::rename(&temp, &self.path).map_err(|error| error.to_string())?;
            fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600))
                .map_err(|error| error.to_string())?;
            File::open(parent)
                .and_then(|directory| directory.sync_all())
                .map_err(|error| error.to_string())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result
    }
}

pub(super) struct ProofJob {
    pub(super) expected_quote_digest: [u8; 32],
    pub(super) persistence_digest: [u8; 32],
    pub(super) persistence_run_digest: [u8; 32],
    pub(super) authorized_payment_digest: Option<[u8; 64]>,
    pub(super) authorized_taker_handle: Option<RistrettoPoint>,
    pub(super) maker_is_payer: Option<bool>,
    pub(super) maker_handle_share: Scalar,
    pub(super) selected_maker_handle: Option<RistrettoPoint>,
    pub(super) quote: Option<MpcQuoteNode>,
    pub(super) quote_bound: Option<QuoteNodeContribution>,
    pub(super) quote_statement: Option<QuoteNodeStatement>,
    pub(super) quote_relations: Option<QuoteRelationStatements>,
    pub(super) quote_public: Option<QuotePublic>,
    pub(super) winning_policy_digest: Option<[u8; 32]>,
    pub(super) quote_context: Option<Vec<u8>>,
    pub(super) quote_round1: Option<QuoteRound1Secrets>,
    pub(super) quote_round_attempt: Option<[u8; 32]>,
    pub(super) quote_evaluations: Option<QuoteNodeEvaluations>,
    pub(super) persistence_run: isize,
    pub(super) quote_verified: bool,
    pub(super) optimistic_quote: Option<[u8; 32]>,
    pub(super) zkpi: Option<MpcZkpiNode>,
    pub(super) zkpi_bound: Option<BoundMpcZkpiNode>,
    pub(super) zkpi_statements: Option<ZkpiStatements>,
    pub(super) zkpi_round1: Option<ZkpiRound1Secrets>,
    pub(super) limit: Option<MpcLimitNode>,
    pub(super) limit_bound: Option<BoundMpcLimitNode>,
    pub(super) limit_round1: Option<zkpi_proofs::threshold_range::RangeRound1Secret>,
    pub(super) pool_remainder: Option<MpcLimitNode>,
    pub(super) pool_remainder_bound: Option<BoundMpcLimitNode>,
    pub(super) pool_remainder_round1: Option<zkpi_proofs::threshold_range::RangeRound1Secret>,
    pub(super) pool_remainder_commitment: Option<RistrettoPoint>,
    pub(super) pool_remainder_response_issued: bool,
    pub(super) dvp: Option<MpcDvpNode>,
    pub(super) dvp_bound: Option<BoundMpcDvpNode>,
    pub(super) dvp_round1: Option<DvpRound1Secrets>,
    pub(super) quantity_commitment: Option<RistrettoPoint>,
    pub(super) cash_commitment: Option<RistrettoPoint>,
    pub(super) securities_remainder: Option<RistrettoPoint>,
    pub(super) cash_remainder: Option<RistrettoPoint>,
    pub(super) securities_reserve: Option<RistrettoPoint>,
    pub(super) cash_reserve: Option<RistrettoPoint>,
    /// Set only after this node has consumed its one-use DvP nonce and issued
    /// the public response. A standing-pool allocation cannot be authorized
    /// from evaluations alone.
    pub(super) dvp_response_issued: bool,
    pub(super) opening_shares: BTreeMap<String, Value>,
}

/// One node's self-signed FROST identity as emitted by `frost_identity` and
/// consumed by `frost_configure_peers`.  Both self-signatures (Ed25519 and
/// ML-DSA-65) cover the v3 identity body, which binds the hybrid publication
/// key alongside the exchange and PQ settlement keys.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FrostPeerEntry {
    pub party: u16,
    pub identity_public: String,
    /// Hex of the 1984-byte hybrid publication/application public key.
    pub publication_public: String,
    pub exchange_suite: Suite,
    pub exchange_public: String,
    pub self_signature: String,
    pub pq_key: KeyRecord,
    pub pq_self_signature: String,
}

/// Decoded contents of a [`FrostPeerEntry`] whose Ed25519 and ML-DSA-65
/// self-signatures verified over the v3 identity body for one session.
#[derive(Debug)]
pub struct VerifiedPeerIdentity {
    pub identity: VerifyingKey,
    pub exchange: WinnerPublicKey,
    pub identity_raw: [u8; 32],
    pub exchange_raw: Vec<u8>,
    pub publication_public: Vec<u8>,
    pub signature: [u8; 64],
    pub pq_signature: Vec<u8>,
}

/// Verifies one peer's self-signed FROST identity for `session`: both the
/// Ed25519 and the ML-DSA-65 self-signature must cover the v3 identity body,
/// which includes the node's hybrid publication key.  Structural checks
/// (canonical identity key, hybrid KEM suite, settlement PQ key, 1984-byte
/// publication key) fail before any signature is examined.  Temporal validity
/// of the PQ key record is the caller's concern.
pub fn verify_peer_identity(
    entry: &FrostPeerEntry,
    session: &[u8; 32],
) -> Result<VerifiedPeerIdentity, String> {
    let identity_raw: [u8; 32] = hex::decode(&entry.identity_public)
        .map_err(|_| "FROST identity key is malformed")?
        .try_into()
        .map_err(|_| "FROST identity key is malformed")?;
    if entry.exchange_suite != KEM_SUITE {
        return Err("FROST peers require hybrid KEM keys".into());
    }
    let exchange_raw =
        hex::decode(&entry.exchange_public).map_err(|_| "FROST exchange key is malformed")?;
    let exchange = WinnerPublicKey::from_raw(&exchange_raw)?;
    let publication_public =
        hex::decode(&entry.publication_public).map_err(|_| "FROST publication key is malformed")?;
    if publication_public.len() != FROST_PUBLICATION_PUBLIC_BYTES {
        return Err("FROST publication key must be a 1984-byte hybrid public key".into());
    }
    let signature: [u8; 64] = hex::decode(&entry.self_signature)
        .map_err(|_| "FROST peer self-signature is malformed")?
        .try_into()
        .map_err(|_| "FROST peer self-signature is malformed")?;
    let identity = VerifyingKey::from_bytes(&identity_raw)
        .map_err(|_| "FROST identity key is not canonical")?;
    if entry.pq_key.suite != zkfmi_crypto::quorum::SUITE
        || entry.pq_key.purpose != KeyPurpose::SettlementInstruction
    {
        return Err("FROST peer lacks a settlement PQ key".into());
    }
    let pq_signature = BASE64
        .decode(&entry.pq_self_signature)
        .map_err(|_| "PQ peer self-signature is malformed")?;
    let body = ProofParty::identity_body(
        session,
        entry.party,
        &identity_raw,
        &exchange_raw,
        &entry.pq_key,
        &publication_public,
    );
    identity
        .verify(&body, &Signature::from_bytes(&signature))
        .map_err(|_| "FROST exchange and publication keys lack their node identity signature")?;
    MlDsa65Verifier
        .verify(
            KeyPurpose::Transport,
            &entry.pq_key.public_key,
            &body,
            &pq_signature,
        )
        .map_err(|_| "PQ peer self-signature is invalid")?;
    Ok(VerifiedPeerIdentity {
        identity,
        exchange,
        identity_raw,
        exchange_raw,
        publication_public,
        signature,
        pq_signature,
    })
}

pub(super) struct FrostPeer {
    pub(super) identity: VerifyingKey,
    pub(super) exchange: WinnerPublicKey,
    pub(super) pq_key: KeyRecord,
}

pub(super) struct PendingPeers {
    pub(super) session: [u8; 32],
    pub(super) digest: [u8; 32],
    pub(super) entries: Vec<FrostPeerEntry>,
    pub(super) peers: BTreeMap<u16, FrostPeer>,
}

pub(super) struct PendingDkgRound2 {
    pub(super) secret: frost::keys::dkg::round2::SecretPackage,
    pub(super) round1_package: Vec<u8>,
    pub(super) broadcasts_digest: [u8; 32],
    pub(super) encrypted: Vec<Value>,
}

pub(super) struct PendingDkgRound1 {
    pub(super) secret: frost::keys::dkg::round1::SecretPackage,
    pub(super) broadcast_package: Vec<u8>,
}

pub(super) struct FrostNonceState {
    pub(super) message_digest: [u8; 32],
    pub(super) nonces: frost::round1::SigningNonces,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProofRequest {
    pub id: u64,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProofResponse {
    pub id: u64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}
