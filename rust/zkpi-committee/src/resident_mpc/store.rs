use super::*;

pub struct EncryptedMpcStateStore {
    pub path: PathBuf,
    pub(super) passphrase: Vec<u8>,
}

impl fmt::Debug for EncryptedMpcStateStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EncryptedMpcStateStore")
            .field("path", &self.path)
            .field("passphrase", &"[redacted]")
            .finish()
    }
}

impl EncryptedMpcStateStore {
    pub fn new(path: impl Into<PathBuf>, passphrase: &[u8]) -> Result<Self, String> {
        if passphrase.len() < 12 {
            return Err("MPC-state passphrase must contain at least 12 bytes".into());
        }
        Ok(Self {
            path: path.into(),
            passphrase: passphrase.to_vec(),
        })
    }

    pub fn initialize(&self, state: &MpcSecretState) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        let _lock = FileLock::acquire(&self.path)?;
        if self.path.exists() {
            return Err(format!("{} already exists", self.path.display()));
        }
        self.write_unlocked(state)
    }

    pub fn load(&self) -> Result<MpcSecretState, String> {
        let _lock = FileLock::acquire(&self.path)?;
        self.load_unlocked()
    }

    /// Whether a state file exists at all.  A node without one has never been
    /// seeded; it must refuse to execute rather than invent Maker inputs.
    pub fn exists(&self) -> bool {
        self.path.is_file()
    }

    fn load_unlocked(&self) -> Result<MpcSecretState, String> {
        let metadata = self.path.metadata().map_err(|error| error.to_string())?;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "refusing MPC secret state with mode {mode:o}; expected 600"
            ));
        }
        let raw = fs::read(&self.path).map_err(|error| error.to_string())?;
        let minimum = STATE_MAGIC.len() + SALT_BYTES + NONCE_BYTES + 16;
        if raw.len() < minimum || raw.get(..STATE_MAGIC.len()) != Some(STATE_MAGIC) {
            return Err("not a QOMM encrypted MPC state".into());
        }
        let salt = &raw[STATE_MAGIC.len()..STATE_MAGIC.len() + SALT_BYTES];
        let nonce_start = STATE_MAGIC.len() + SALT_BYTES;
        let nonce: &[u8; NONCE_BYTES] = raw[nonce_start..nonce_start + NONCE_BYTES]
            .try_into()
            .expect("fixed nonce");
        let mut clear = decrypt_authenticated(
            &derive_secret_key(&self.passphrase, salt)?,
            nonce,
            STATE_AAD,
            &raw[nonce_start + NONCE_BYTES..],
        )?;
        let decoded = serde_json::from_slice(&clear)
            .map_err(|_| "MPC-state authentication succeeded but its payload is malformed".into());
        clear.fill(0);
        decoded
    }

    /// Atomically replace one node's secret-share state after an accepted
    /// DeFMI transition. The expected generation is a compare-and-swap guard:
    /// two RFQs proved against the same parent state cannot both advance it.
    pub fn compare_and_swap(
        &self,
        expected_generation: u64,
        next: &MpcSecretState,
    ) -> Result<(), String> {
        let _lock = FileLock::acquire(&self.path)?;
        let current = self.load_unlocked()?;
        if current.generation != expected_generation {
            return Err("MPC secret-state generation changed before commit".into());
        }
        if next.generation
            != expected_generation
                .checked_add(1)
                .ok_or_else(|| "MPC secret-state generation overflowed before commit".to_string())?
            || next.version != current.version
            || next.node != current.node
            || next.source_sha256 != current.source_sha256
            || next.dvp_input_shares.len() != current.dvp_input_shares.len()
            || next.policy_input_shares != current.policy_input_shares
            || next.quote_policy_blinding_input_shares != current.quote_policy_blinding_input_shares
        {
            return Err("MPC secret-state update changed its circuit, identity, or policy".into());
        }
        self.write_unlocked(next)
    }

    fn write_unlocked(&self, state: &MpcSecretState) -> Result<(), String> {
        let mut salt = [0_u8; SALT_BYTES];
        let mut nonce = [0_u8; NONCE_BYTES];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);
        let clear = serde_json::to_vec(state).map_err(|error| error.to_string())?;
        let encrypted = encrypt_authenticated(
            &derive_secret_key(&self.passphrase, &salt)?,
            &nonce,
            STATE_AAD,
            &clear,
        )?;
        let mut raw =
            Vec::with_capacity(STATE_MAGIC.len() + SALT_BYTES + NONCE_BYTES + encrypted.len());
        raw.extend_from_slice(STATE_MAGIC);
        raw.extend_from_slice(&salt);
        raw.extend_from_slice(&nonce);
        raw.extend_from_slice(&encrypted);
        atomic_private_write(&self.path, &raw)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct StandingPoolStateReceipt {
    pub node: u16,
    pub maker: usize,
    pub direction: u8,
    pub before_generation: u64,
    pub after_generation: u64,
    #[serde(with = "hex32")]
    pub proof_job_id: [u8; 32],
    #[serde(with = "hex32")]
    pub allocation_statement: [u8; 32],
    #[serde(with = "hex32")]
    pub persistence_digest: [u8; 32],
    #[serde(with = "hex32")]
    pub receipt_digest: [u8; 32],
}

impl StandingPoolStateReceipt {
    fn unsigned_digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"QOMM:MPC:STANDING-POOL-STATE-RECEIPT:v1");
        hash.update(self.node.to_be_bytes());
        hash.update((self.maker as u64).to_be_bytes());
        hash.update([self.direction]);
        hash.update(self.before_generation.to_be_bytes());
        hash.update(self.after_generation.to_be_bytes());
        hash.update(self.proof_job_id);
        hash.update(self.allocation_statement);
        hash.update(self.persistence_digest);
        hash.finalize().into()
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.direction > 1
            || self.before_generation == 0
            || self.after_generation != self.before_generation.saturating_add(1)
            || self.proof_job_id == [0; 32]
            || self.allocation_statement == [0; 32]
            || self.persistence_digest == [0; 32]
            || self.receipt_digest != self.unsigned_digest()
        {
            return Err("standing-pool MPC state receipt is incomplete".into());
        }
        Ok(())
    }
}

/// Commit the selected Maker parent-pool remainder into one node's encrypted
/// long-lived MPC state. `direction=0` updates the securities pool used when
/// the Taker buys; `direction=1` updates the cash pool used when the Taker
/// sells. The clear remainder is never reconstructed here or returned.
///
/// This is the WAN-runner entry point: the resident circuit reconstructs its
/// inputs with Lagrange coefficients, so raw Shamir evaluations are stored and
/// the pool binding is tracked by the deployment manifest instead.
#[allow(clippy::too_many_arguments)]
pub fn commit_standing_pool_remainder(
    config: &ResidentMpcConfig,
    persistence_path: &Path,
    maker: usize,
    direction: u8,
    expected_generation: u64,
    proof_job_id: [u8; 32],
    allocation_statement: [u8; 32],
    amount_bits: usize,
    price_bits: usize,
    remainder_bits: usize,
    eligibility_bits: usize,
    span_bits: usize,
) -> Result<StandingPoolStateReceipt, String> {
    let mut passphrase = read_private_secret(&config.passphrase_file)?;
    let store = EncryptedMpcStateStore::new(&config.state_store, &passphrase)?;
    passphrase.fill(0);
    commit_standing_pool_remainder_with_store(StandingPoolCommitRequest {
        store: &store,
        node: config.node,
        n_parties: config.n_parties,
        n_mm: config.n_mm,
        source_sha256: &config.source_sha256,
        sharing: InputSharing::Shamir,
        persistence_path,
        maker,
        direction,
        expected_generation,
        proof_job_id,
        allocation_statement,
        binding: None,
        amount_bits,
        price_bits,
        remainder_bits,
        eligibility_bits,
        span_bits,
    })
}

/// One node-local standing-pool commit.  Every field is public or node-local;
/// the only secret material involved is the node's own persistence file and
/// its own encrypted state.
pub struct StandingPoolCommitRequest<'a> {
    pub store: &'a EncryptedMpcStateStore,
    pub node: u16,
    pub n_parties: u16,
    pub n_mm: usize,
    pub source_sha256: &'a str,
    pub sharing: InputSharing,
    pub persistence_path: &'a Path,
    pub maker: usize,
    pub direction: u8,
    /// Compare-and-swap guard: the state generation the accepted execution
    /// was proved against.
    pub expected_generation: u64,
    pub proof_job_id: [u8; 32],
    /// Canonical DeFMI identifier of the accepted allocation.  The Docker demo
    /// passes the remainder note id, which binds the proof job and the new pool
    /// commitment and is readable from canonical DeFMI after any outage.
    pub allocation_statement: [u8; 32],
    /// Pool the committed remainder now mirrors.  `None` leaves the slot's
    /// binding untouched for deployments that track pools elsewhere.
    pub binding: Option<StandingPoolBinding>,
    pub amount_bits: usize,
    pub price_bits: usize,
    pub remainder_bits: usize,
    pub eligibility_bits: usize,
    pub span_bits: usize,
}

pub fn commit_standing_pool_remainder_with_store(
    request: StandingPoolCommitRequest<'_>,
) -> Result<StandingPoolStateReceipt, String> {
    let StandingPoolCommitRequest {
        store,
        node,
        n_parties,
        n_mm,
        source_sha256,
        sharing,
        persistence_path,
        maker,
        direction,
        expected_generation,
        proof_job_id,
        allocation_statement,
        binding,
        amount_bits,
        price_bits,
        remainder_bits,
        eligibility_bits,
        span_bits,
    } = request;
    if maker >= n_mm
        || direction > 1
        || expected_generation == 0
        || proof_job_id == [0; 32]
        || allocation_statement == [0; 32]
        || binding.as_ref().is_some_and(|binding| {
            binding.maker != maker || binding.direction != direction || binding.pool_id == [0; 32]
        })
    {
        return Err("standing-pool MPC state commit is outside its bound".into());
    }
    protected_persistence(persistence_path)?;
    let persistence_digest: [u8; 32] =
        Sha256::digest(fs::read(persistence_path).map_err(|error| error.to_string())?).into();
    let handoff = read_local_dvp_handoff_from_quote(
        persistence_path,
        usize::from(node),
        n_mm,
        amount_bits,
        price_bits,
        remainder_bits,
        eligibility_bits,
        span_bits,
        -1,
    )
    .map_err(|error| error.to_string())?;
    if handoff.party != usize::from(node) {
        return Err("standing-pool handoff belongs to another MPC node".into());
    }
    let mut next = store.load()?;
    next.verify(node, source_sha256, n_mm)?;
    if next.generation != expected_generation {
        return Err("standing-pool commit was proved from a stale MPC generation".into());
    }
    let offset = MpcSecretState::standing_share_offset(maker, direction)?;
    let amount = resident_share_from_evaluation(
        node,
        n_parties,
        sharing,
        &handoff.maker_pool_remainder.value_share,
    )?;
    let blinding = resident_share_from_evaluation(
        node,
        n_parties,
        sharing,
        &handoff.maker_pool_remainder.blinding_share,
    )?;
    *next
        .dvp_input_shares
        .get_mut(offset)
        .ok_or_else(|| "standing-pool amount share is outside node state".to_string())? = amount;
    *next
        .dvp_input_shares
        .get_mut(offset + 1)
        .ok_or_else(|| "standing-pool blinding share is outside node state".to_string())? =
        blinding;
    if let Some(binding) = binding {
        next.set_standing_pool_binding(binding);
    }
    next.generation = expected_generation
        .checked_add(1)
        .ok_or_else(|| "standing-pool MPC generation overflowed".to_string())?;
    store.compare_and_swap(expected_generation, &next)?;
    let mut receipt = StandingPoolStateReceipt {
        node,
        maker,
        direction,
        before_generation: expected_generation,
        after_generation: next.generation,
        proof_job_id,
        allocation_statement,
        persistence_digest,
        receipt_digest: [0; 32],
    };
    receipt.receipt_digest = receipt.unsigned_digest();
    receipt.verify()?;
    Ok(receipt)
}

/// Point one Maker rail of the resident state at a freshly registered DeFMI
/// pool whose opening the registering party dealt.  This is the only path
/// that replaces a slot with coordinator-supplied shares, and it is limited to
/// pools at sequence zero: a pool that has already been allocated from can
/// only be reached through [`commit_standing_pool_remainder_with_store`].
#[allow(clippy::too_many_arguments)]
pub fn rebind_standing_pool(
    store: &EncryptedMpcStateStore,
    node: u16,
    n_mm: usize,
    source_sha256: &str,
    expected_generation: u64,
    binding: StandingPoolBinding,
    amount_share: &str,
    blinding_share: &str,
) -> Result<MpcSecretState, String> {
    if binding.maker >= n_mm
        || binding.direction > 1
        || binding.pool_id == [0; 32]
        || binding.pool_sequence != 0
        || expected_generation == 0
        || !is_decimal(amount_share)
        || !is_decimal(blinding_share)
    {
        return Err("standing-pool rebind is outside its bound".into());
    }
    let mut next = store.load()?;
    next.verify(node, source_sha256, n_mm)?;
    if next.generation != expected_generation {
        return Err("standing-pool rebind was prepared from a stale MPC generation".into());
    }
    let offset = MpcSecretState::standing_share_offset(binding.maker, binding.direction)?;
    *next
        .dvp_input_shares
        .get_mut(offset)
        .ok_or_else(|| "standing-pool amount share is outside node state".to_string())? =
        amount_share.to_string();
    *next
        .dvp_input_shares
        .get_mut(offset + 1)
        .ok_or_else(|| "standing-pool blinding share is outside node state".to_string())? =
        blinding_share.to_string();
    next.set_standing_pool_binding(binding);
    next.generation = expected_generation
        .checked_add(1)
        .ok_or_else(|| "standing-pool MPC generation overflowed".to_string())?;
    store.compare_and_swap(expected_generation, &next)?;
    Ok(next)
}
