use super::*;

impl CorporateOutbox {
    pub fn new(
        path: impl Into<PathBuf>,
        passphrase: &[u8],
        max_entries: usize,
        max_request_bytes: usize,
    ) -> Result<Self, String> {
        if passphrase.len() < 12 {
            return Err("corporate outbox passphrase must contain at least 12 bytes".into());
        }
        if max_entries == 0 || max_request_bytes == 0 {
            return Err("corporate outbox limits must be greater than zero".into());
        }
        Ok(Self {
            path: path.into(),
            passphrase: passphrase.to_vec(),
            max_entries,
            max_request_bytes,
        })
    }

    pub fn initialize(&self) -> Result<(), String> {
        ensure_private_parent(&self.path)?;
        let _lock = FileLock::acquire(&self.path)?;
        if self.path.exists() {
            return Err(format!("{} already exists", self.path.display()));
        }
        self.write_unlocked(&OutboxData::default())
    }

    pub fn initialize_if_missing(&self) -> Result<(), String> {
        ensure_private_parent(&self.path)?;
        let _lock = FileLock::acquire(&self.path)?;
        if self.path.exists() {
            self.read_unlocked().map(|_| ())
        } else {
            self.write_unlocked(&OutboxData::default())
        }
    }

    pub fn enqueue(
        &self,
        request_id: &str,
        signed_request: &[u8],
        accepted_at: u64,
        expires_at: u64,
    ) -> Result<EnqueueOutcome, String> {
        validate_identifier("request id", request_id, MAX_REQUEST_ID_BYTES)?;
        if signed_request.is_empty() || signed_request.len() > self.max_request_bytes {
            return Err("signed request length is outside the configured outbox limit".into());
        }
        if expires_at <= accepted_at {
            return Err("request expiry must be later than its acceptance time".into());
        }
        let digest: [u8; 32] = Sha256::digest(signed_request).into();
        self.update(|data| {
            if let Some(existing) = data.entries.get(request_id) {
                if existing.request_digest == digest
                    && existing.signed_request == signed_request
                    && existing.accepted_at == accepted_at
                    && existing.expires_at == expires_at
                {
                    return Ok(EnqueueOutcome::AlreadyPresent {
                        sequence: existing.sequence,
                    });
                }
                return Err("request id was reused with different signed bytes".into());
            }
            if data.entries.len() >= self.max_entries {
                return Err("corporate outbox capacity is exhausted".into());
            }
            let sequence = data.next_sequence;
            data.next_sequence = data
                .next_sequence
                .checked_add(1)
                .ok_or_else(|| "corporate outbox sequence exhausted".to_string())?;
            data.entries.insert(
                request_id.to_string(),
                OutboxEntry {
                    request_id: request_id.to_string(),
                    sequence,
                    accepted_at,
                    expires_at,
                    request_digest: digest,
                    signed_request: signed_request.to_vec(),
                    state: OutboxState::Queued,
                },
            );
            Ok(EnqueueOutcome::Enqueued { sequence })
        })
    }

    /// Service-boundary variant of [`Self::enqueue`].  The corporate module,
    /// rather than an external caller, chooses `first_seen_at`.  Repeating the
    /// same signed bytes therefore returns the original sequence and acceptance
    /// time instead of turning a harmless network retry into an ID conflict.
    pub fn enqueue_first_seen(
        &self,
        request_id: &str,
        signed_request: &[u8],
        first_seen_at: u64,
        expires_at: u64,
    ) -> Result<EnqueueOutcome, String> {
        validate_identifier("request id", request_id, MAX_REQUEST_ID_BYTES)?;
        if signed_request.is_empty() || signed_request.len() > self.max_request_bytes {
            return Err("signed request length is outside the configured outbox limit".into());
        }
        if expires_at <= first_seen_at {
            return Err("request expiry must be later than its acceptance time".into());
        }
        let digest: [u8; 32] = Sha256::digest(signed_request).into();
        self.update(|data| {
            if let Some(existing) = data.entries.get(request_id) {
                if existing.request_digest == digest
                    && existing.signed_request == signed_request
                    && existing.expires_at == expires_at
                {
                    return Ok(EnqueueOutcome::AlreadyPresent {
                        sequence: existing.sequence,
                    });
                }
                return Err("request id was reused with different signed bytes".into());
            }
            if data.entries.len() >= self.max_entries {
                return Err("corporate outbox capacity is exhausted".into());
            }
            let sequence = data.next_sequence;
            data.next_sequence = data
                .next_sequence
                .checked_add(1)
                .ok_or_else(|| "corporate outbox sequence exhausted".to_string())?;
            data.entries.insert(
                request_id.to_string(),
                OutboxEntry {
                    request_id: request_id.to_string(),
                    sequence,
                    accepted_at: first_seen_at,
                    expires_at,
                    request_digest: digest,
                    signed_request: signed_request.to_vec(),
                    state: OutboxState::Queued,
                },
            );
            Ok(EnqueueOutcome::Enqueued { sequence })
        })
    }

    /// Claims the oldest request. A request whose send outcome is uncertain is
    /// retried with identical bytes using bounded exponential backoff whose
    /// initial delay is `retry_after_seconds`.
    pub fn claim_next(
        &self,
        now: u64,
        quorum_healthy: bool,
        retry_after_seconds: u64,
    ) -> Result<Option<QueueAction>, String> {
        self.update(|data| claim_oldest(data, now, retry_after_seconds, quorum_healthy))
    }

    /// Advances a fixed-rate cover schedule. An empty queue still returns a
    /// dummy slot, so a network observer need not learn whether a request exists.
    pub fn claim_cover_slot(
        &self,
        now: u64,
        quorum_healthy: bool,
        retry_after_seconds: u64,
        interval_seconds: u64,
    ) -> Result<Option<CoverSlot>, String> {
        if interval_seconds == 0 {
            return Err("cover interval must be greater than zero".into());
        }
        self.update(|data| {
            let due_at = data.next_cover_due_at.unwrap_or(now);
            if now < due_at {
                return Ok(None);
            }
            let slot = data.next_cover_slot;
            data.next_cover_slot = data
                .next_cover_slot
                .checked_add(1)
                .ok_or_else(|| "cover slot sequence exhausted".to_string())?;
            data.next_cover_due_at = Some(
                due_at
                    .checked_add(interval_seconds)
                    .ok_or_else(|| "cover schedule exhausted".to_string())?,
            );
            let action = if quorum_healthy {
                match claim_oldest(data, now, retry_after_seconds, true)? {
                    Some(QueueAction::Dispatch(request)) => CoverAction::Real(request),
                    Some(QueueAction::Expire {
                        request_id,
                        request_digest,
                    }) => CoverAction::Expire {
                        request_id,
                        request_digest,
                    },
                    None => CoverAction::Dummy,
                }
            } else {
                match claim_oldest(data, now, retry_after_seconds, false)? {
                    Some(QueueAction::Expire {
                        request_id,
                        request_digest,
                    }) => CoverAction::Expire {
                        request_id,
                        request_digest,
                    },
                    Some(QueueAction::Dispatch(_)) => {
                        return Err("an unhealthy MPC quorum cannot receive a request".into())
                    }
                    None => CoverAction::Dummy,
                }
            };
            Ok(Some(CoverSlot {
                slot,
                due_at,
                action,
            }))
        })
    }

    pub fn record_mpc_admission(
        &self,
        request_id: &str,
        request_digest: [u8; 32],
        admitted_at: u64,
        receipt: MpcAdmissionReceipt,
    ) -> Result<(), String> {
        validate_identifier("committee id", &receipt.committee_id, MAX_RECEIPT_ID_BYTES)?;
        validate_identifier("MPC job id", &receipt.job_id, MAX_RECEIPT_ID_BYTES)?;
        if receipt.admitted_request_digest != request_digest {
            return Err("MPC admission receipt is bound to a different request".into());
        }
        self.update(|data| {
            let entry = matching_entry(data, request_id, request_digest)?;
            match &entry.state {
                OutboxState::Dispatching { attempt, .. } => {
                    entry.state = OutboxState::MpcAdmitted {
                        attempt: *attempt,
                        admitted_at,
                        receipt,
                    };
                    Ok(())
                }
                OutboxState::MpcAdmitted {
                    receipt: existing, ..
                } if existing == &receipt => Ok(()),
                OutboxState::Settled { .. } => Ok(()),
                _ => Err("request is not awaiting an MPC admission receipt".into()),
            }
        })
    }

    /// Records a receipt observed from the canonical DeFMI ledger. This may
    /// close a dispatch with an uncertain network response.
    pub fn record_settlement(
        &self,
        request_id: &str,
        request_digest: [u8; 32],
        receipt: CanonicalReceipt,
    ) -> Result<(), String> {
        validate_canonical_receipt(&receipt, request_digest)?;
        self.update(|data| {
            let entry = matching_entry(data, request_id, request_digest)?;
            match &entry.state {
                OutboxState::Settled { receipt: existing }
                    if same_canonical_transition(existing, &receipt) =>
                {
                    Ok(())
                }
                OutboxState::Dispatching { .. } | OutboxState::MpcAdmitted { .. } => {
                    entry.state = OutboxState::Settled { receipt };
                    Ok(())
                }
                _ => Err("canonical settlement is incompatible with the request state".into()),
            }
        })
    }

    pub fn mark_release_pending(
        &self,
        request_id: &str,
        request_digest: [u8; 32],
        requested_at: u64,
    ) -> Result<(), String> {
        self.update(|data| {
            let entry = matching_entry(data, request_id, request_digest)?;
            match entry.state {
                OutboxState::Expired { .. } | OutboxState::ManualReview { .. } => {
                    entry.state = OutboxState::ReleasePending { requested_at };
                    Ok(())
                }
                OutboxState::ReleasePending { .. } | OutboxState::Released { .. } => Ok(()),
                _ => Err("only an expired or reviewed request may release its reserve".into()),
            }
        })
    }

    pub fn record_release(
        &self,
        request_id: &str,
        request_digest: [u8; 32],
        receipt: CanonicalReceipt,
    ) -> Result<(), String> {
        validate_canonical_receipt(&receipt, request_digest)?;
        self.update(|data| {
            let entry = matching_entry(data, request_id, request_digest)?;
            match &entry.state {
                OutboxState::Released { receipt: existing }
                    if same_canonical_transition(existing, &receipt) =>
                {
                    Ok(())
                }
                OutboxState::Queued
                | OutboxState::Dispatching { .. }
                | OutboxState::MpcAdmitted { .. }
                | OutboxState::Expired { .. }
                | OutboxState::ReleasePending { .. }
                | OutboxState::ManualReview { .. } => {
                    entry.state = OutboxState::Released { receipt };
                    Ok(())
                }
                _ => Err("request is not awaiting a canonical reserve-release receipt".into()),
            }
        })
    }

    /// Finalize a request that failed before any canonical reservation was
    /// created. The participant service, not the coordinator, is responsible
    /// for checking DeFMI non-existence before invoking this transition.
    pub fn record_pre_reserve_abort(
        &self,
        request_id: &str,
        request_digest: [u8; 32],
        finalized_at: u64,
    ) -> Result<(), String> {
        self.update(|data| {
            let entry = matching_entry(data, request_id, request_digest)?;
            match entry.state {
                OutboxState::Queued
                | OutboxState::Dispatching { .. }
                | OutboxState::Expired { .. }
                | OutboxState::ReleasePending { .. }
                | OutboxState::ManualReview { .. } => {
                    entry.state = OutboxState::AbortedBeforeReserve { finalized_at };
                    Ok(())
                }
                OutboxState::AbortedBeforeReserve {
                    finalized_at: existing,
                } if existing == finalized_at => Ok(()),
                OutboxState::AbortedBeforeReserve { .. } => Ok(()),
                _ => Err(
                    "only a request that has not reached MPC admission may abort before reserve"
                        .into(),
                ),
            }
        })
    }

    /// Read the exact durable request only for an authenticated in-process
    /// reconciliation worker.  Public snapshots intentionally expose only the
    /// digest; callers must never put these bytes in logs or metrics.
    pub fn signed_request(
        &self,
        request_id: &str,
        request_digest: [u8; 32],
    ) -> Result<Vec<u8>, String> {
        self.read(|data| {
            let entry = data
                .entries
                .get(request_id)
                .ok_or_else(|| "corporate outbox request was not found".to_string())?;
            if entry.request_digest != request_digest {
                return Err("corporate outbox request digest does not match".into());
            }
            Ok(entry.signed_request.clone())
        })
    }

    pub fn mark_manual_review(
        &self,
        request_id: &str,
        request_digest: [u8; 32],
        marked_at: u64,
        reason: &str,
    ) -> Result<(), String> {
        if reason.is_empty() || reason.len() > MAX_REASON_BYTES {
            return Err("manual-review reason length is invalid".into());
        }
        self.update(|data| {
            let entry = matching_entry(data, request_id, request_digest)?;
            if matches!(
                entry.state,
                OutboxState::Settled { .. }
                    | OutboxState::Released { .. }
                    | OutboxState::AbortedBeforeReserve { .. }
            ) {
                return Err("a finalized request cannot be moved to manual review".into());
            }
            entry.state = OutboxState::ManualReview {
                marked_at,
                reason: reason.to_string(),
            };
            Ok(())
        })
    }

    /// Deletes only entries already backed by a canonical ledger receipt.
    pub fn prune_finalized(&self, finalized_before: u64) -> Result<usize, String> {
        self.update(|data| {
            let before = data.entries.len();
            data.entries.retain(|_, entry| {
                let finalized_at = match &entry.state {
                    OutboxState::Settled { receipt } | OutboxState::Released { receipt } => {
                        Some(receipt.finalized_at)
                    }
                    OutboxState::AbortedBeforeReserve { finalized_at } => Some(*finalized_at),
                    _ => None,
                };
                !finalized_at.is_some_and(|at| at < finalized_before)
            });
            Ok(before - data.entries.len())
        })
    }

    pub fn summaries(&self) -> Result<Vec<OutboxEntrySummary>, String> {
        self.read(|data| {
            let mut summaries = data
                .entries
                .values()
                .map(|entry| OutboxEntrySummary {
                    request_id: entry.request_id.clone(),
                    sequence: entry.sequence,
                    accepted_at: entry.accepted_at,
                    expires_at: entry.expires_at,
                    request_digest: entry.request_digest,
                    state: entry.state.clone(),
                })
                .collect::<Vec<_>>();
            summaries.sort_by_key(|entry| entry.sequence);
            Ok(summaries)
        })
    }

    pub fn metrics(&self, now: u64) -> Result<OutboxMetrics, String> {
        self.read(|data| {
            let mut metrics = OutboxMetrics::default();
            let mut oldest = None::<u64>;
            for entry in data.entries.values() {
                match entry.state {
                    OutboxState::Queued => metrics.queued += 1,
                    OutboxState::Dispatching { .. } => metrics.dispatching += 1,
                    OutboxState::MpcAdmitted { .. } => metrics.mpc_admitted += 1,
                    OutboxState::Settled { .. } => metrics.settled += 1,
                    OutboxState::Expired { .. } => metrics.expired += 1,
                    OutboxState::ReleasePending { .. } => metrics.release_pending += 1,
                    OutboxState::Released { .. } => metrics.released += 1,
                    OutboxState::AbortedBeforeReserve { .. } => metrics.aborted_before_reserve += 1,
                    OutboxState::ManualReview { .. } => metrics.manual_review += 1,
                }
                if !matches!(
                    entry.state,
                    OutboxState::Settled { .. }
                        | OutboxState::Released { .. }
                        | OutboxState::AbortedBeforeReserve { .. }
                ) {
                    oldest = Some(
                        oldest.map_or(entry.accepted_at, |value| value.min(entry.accepted_at)),
                    );
                }
            }
            metrics.oldest_unfinalized_age_seconds = oldest.map(|at| now.saturating_sub(at));
            Ok(metrics)
        })
    }

    fn read<T>(
        &self,
        operation: impl FnOnce(&OutboxData) -> Result<T, String>,
    ) -> Result<T, String> {
        let _lock = FileLock::acquire(&self.path)?;
        let data = self.read_unlocked()?;
        operation(&data)
    }

    fn update<T>(
        &self,
        operation: impl FnOnce(&mut OutboxData) -> Result<T, String>,
    ) -> Result<T, String> {
        let _lock = FileLock::acquire(&self.path)?;
        let mut data = self.read_unlocked()?;
        let result = operation(&mut data)?;
        data.generation = data
            .generation
            .checked_add(1)
            .ok_or_else(|| "corporate outbox generation exhausted".to_string())?;
        self.validate_data(&data)?;
        self.write_unlocked(&data)?;
        Ok(result)
    }

    fn read_unlocked(&self) -> Result<OutboxData, String> {
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&self.path)
            .map_err(|error| error.to_string())?;
        validate_private_file(&file, &self.path)?;
        let length = file.metadata().map_err(|error| error.to_string())?.len();
        if length > MAX_FILE_BYTES {
            return Err("corporate outbox file exceeds the safety limit".into());
        }
        let mut raw = Vec::with_capacity(length as usize);
        file.read_to_end(&mut raw)
            .map_err(|error| error.to_string())?;
        if raw.len() < MAGIC.len() + SALT_BYTES + NONCE_BYTES + 16 || &raw[..MAGIC.len()] != MAGIC {
            return Err("corporate outbox header is invalid".into());
        }
        let salt_start = MAGIC.len();
        let nonce_start = salt_start + SALT_BYTES;
        let ciphertext_start = nonce_start + NONCE_BYTES;
        let key = derive_secret_key(&self.passphrase, &raw[salt_start..nonce_start])?;
        let nonce: [u8; NONCE_BYTES] = raw[nonce_start..ciphertext_start]
            .try_into()
            .map_err(|_| "corporate outbox nonce is invalid".to_string())?;
        let clear = decrypt_authenticated(&key, &nonce, AAD, &raw[ciphertext_start..])
            .map_err(|_| "corporate outbox authentication failed".to_string())?;
        let data: OutboxData = serde_json::from_slice(&clear)
            .map_err(|_| "corporate outbox payload is invalid".to_string())?;
        self.validate_data(&data)?;
        Ok(data)
    }

    fn write_unlocked(&self, data: &OutboxData) -> Result<(), String> {
        self.validate_data(data)?;
        let clear = serde_json::to_vec(data).map_err(|error| error.to_string())?;
        let mut salt = [0_u8; SALT_BYTES];
        let mut nonce = [0_u8; NONCE_BYTES];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);
        let key = derive_secret_key(&self.passphrase, &salt)?;
        let ciphertext = encrypt_authenticated(&key, &nonce, AAD, &clear)?;
        let mut raw = Vec::with_capacity(MAGIC.len() + salt.len() + nonce.len() + ciphertext.len());
        raw.extend_from_slice(MAGIC);
        raw.extend_from_slice(&salt);
        raw.extend_from_slice(&nonce);
        raw.extend_from_slice(&ciphertext);
        if raw.len() as u64 > MAX_FILE_BYTES {
            return Err("corporate outbox file exceeds the safety limit".into());
        }
        atomic_private_write(&self.path, &raw)
    }

    fn validate_data(&self, data: &OutboxData) -> Result<(), String> {
        if data.version != 1 {
            return Err("unsupported corporate outbox version".into());
        }
        if data.entries.len() > self.max_entries {
            return Err("corporate outbox contains too many entries".into());
        }
        let mut sequences = data
            .entries
            .values()
            .map(|entry| entry.sequence)
            .collect::<Vec<_>>();
        sequences.sort_unstable();
        sequences.dedup();
        if sequences.len() != data.entries.len() {
            return Err("corporate outbox contains duplicate sequence numbers".into());
        }
        for (key, entry) in &data.entries {
            validate_identifier("request id", key, MAX_REQUEST_ID_BYTES)?;
            if key != &entry.request_id {
                return Err("corporate outbox request index is inconsistent".into());
            }
            if entry.signed_request.is_empty()
                || entry.signed_request.len() > self.max_request_bytes
            {
                return Err("corporate outbox request exceeds its configured limit".into());
            }
            if entry.expires_at <= entry.accepted_at {
                return Err("corporate outbox contains an invalid expiry".into());
            }
            let digest: [u8; 32] = Sha256::digest(&entry.signed_request).into();
            if digest != entry.request_digest {
                return Err("corporate outbox request digest mismatch".into());
            }
        }
        Ok(())
    }
}
