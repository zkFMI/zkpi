use super::*;

pub(super) fn claim_oldest(
    data: &mut OutboxData,
    now: u64,
    retry_after_seconds: u64,
    quorum_healthy: bool,
) -> Result<Option<QueueAction>, String> {
    // Expiry is a two-system transition: the owner-side queue first prevents
    // any further MPC dispatch, then DeFMI releases (or proves the absence of)
    // the canonical reserve.  A crash or rejected release between those two
    // writes must not make the local `Expired` marker terminal.  Keep emitting
    // the exact durable request until reconciliation records Released or
    // AbortedBeforeReserve.  `ReleasePending` is treated the same way because
    // a lost DeFMI response is resolved idempotently from canonical state.
    let pending_release = data
        .entries
        .values()
        .filter(|entry| {
            matches!(
                entry.state,
                OutboxState::Expired { .. } | OutboxState::ReleasePending { .. }
            )
        })
        .min_by_key(|entry| entry.sequence);
    if let Some(entry) = pending_release {
        return Ok(Some(QueueAction::Expire {
            request_id: entry.request_id.clone(),
            request_digest: entry.request_digest,
        }));
    }

    // Expiry is processed even for an item isolated for manual review. This
    // keeps a failed request from being redispatched forever while still
    // guaranteeing that its canonical DeFMI reserve is eventually released.
    let expired = data
        .entries
        .values()
        .filter(|entry| {
            now >= entry.expires_at
                && matches!(
                    entry.state,
                    OutboxState::Queued
                        | OutboxState::Dispatching { .. }
                        | OutboxState::ManualReview { .. }
                )
        })
        .min_by_key(|entry| entry.sequence)
        .map(|entry| entry.request_id.clone());
    if let Some(request_id) = expired {
        let entry = data
            .entries
            .get_mut(&request_id)
            .ok_or_else(|| "corporate outbox index changed unexpectedly".to_string())?;
        entry.state = OutboxState::Expired { expired_at: now };
        return Ok(Some(QueueAction::Expire {
            request_id: entry.request_id.clone(),
            request_digest: entry.request_digest,
        }));
    }
    if !quorum_healthy {
        return Ok(None);
    }
    loop {
        let oldest = data
            .entries
            .values()
            .filter(|entry| {
                matches!(
                    entry.state,
                    OutboxState::Queued | OutboxState::Dispatching { .. }
                )
            })
            .min_by_key(|entry| entry.sequence)
            .map(|entry| entry.request_id.clone());
        let Some(request_id) = oldest else {
            return Ok(None);
        };
        let entry = data
            .entries
            .get_mut(&request_id)
            .ok_or_else(|| "corporate outbox index changed unexpectedly".to_string())?;
        let next_attempt = match entry.state {
            OutboxState::Queued => 1,
            OutboxState::Dispatching {
                attempt,
                started_at,
            } => {
                if attempt >= MAX_AUTOMATIC_DISPATCH_ATTEMPTS {
                    entry.state = OutboxState::ManualReview {
                        marked_at: now,
                        reason: "automatic MPC dispatch retry limit reached".into(),
                    };
                    continue;
                }
                let exponent = attempt.saturating_sub(1).min(7);
                let retry_delay = retry_after_seconds
                    .saturating_mul(1_u64 << exponent)
                    .min(300);
                if now < started_at.saturating_add(retry_delay) {
                    return Ok(None);
                }
                attempt
                    .checked_add(1)
                    .ok_or_else(|| "corporate outbox retry counter exhausted".to_string())?
            }
            _ => return Err("corporate outbox selected a non-dispatchable request".into()),
        };
        entry.state = OutboxState::Dispatching {
            attempt: next_attempt,
            started_at: now,
        };
        return Ok(Some(QueueAction::Dispatch(ClaimedRequest {
            request_id: entry.request_id.clone(),
            sequence: entry.sequence,
            accepted_at: entry.accepted_at,
            expires_at: entry.expires_at,
            request_digest: entry.request_digest,
            signed_request: entry.signed_request.clone(),
            attempt: next_attempt,
        })));
    }
}

pub(super) fn matching_entry<'a>(
    data: &'a mut OutboxData,
    request_id: &str,
    request_digest: [u8; 32],
) -> Result<&'a mut OutboxEntry, String> {
    let entry = data
        .entries
        .get_mut(request_id)
        .ok_or_else(|| "corporate outbox request was not found".to_string())?;
    if entry.request_digest != request_digest {
        return Err("corporate outbox request digest does not match".into());
    }
    Ok(entry)
}

pub(super) fn validate_canonical_receipt(
    receipt: &CanonicalReceipt,
    request_digest: [u8; 32],
) -> Result<(), String> {
    validate_identifier(
        "DeFMI network id",
        &receipt.defmi_network_id,
        MAX_RECEIPT_ID_BYTES,
    )?;
    validate_identifier(
        "transaction id",
        &receipt.transaction_id,
        MAX_RECEIPT_ID_BYTES,
    )?;
    if receipt.request_digest != request_digest {
        return Err("canonical receipt is bound to a different request".into());
    }
    Ok(())
}

/// Network retries may observe the same final Avalanche transition at a later
/// wall-clock time. `finalized_at` records the first local observation and is
/// therefore deliberately excluded from the canonical identity comparison.
pub(super) fn same_canonical_transition(left: &CanonicalReceipt, right: &CanonicalReceipt) -> bool {
    left.defmi_network_id == right.defmi_network_id
        && left.transaction_id == right.transaction_id
        && left.ledger_height == right.ledger_height
        && left.request_digest == right.request_digest
}

pub(super) fn validate_identifier(label: &str, value: &str, maximum: usize) -> Result<(), String> {
    if value.is_empty()
        || value.len() > maximum
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':' | b'.'))
    {
        return Err(format!("{label} is invalid"));
    }
    Ok(())
}

pub(super) fn ensure_private_parent(path: &Path) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "corporate outbox path must have a parent directory".to_string())?;
    fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    let metadata = parent.metadata().map_err(|error| error.to_string())?;
    // SAFETY: geteuid has no preconditions and reveals no secret.
    let effective_uid = unsafe { libc::geteuid() };
    if !metadata.is_dir() || metadata.uid() != effective_uid {
        return Err("corporate outbox directory must be owned by the service user".into());
    }
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
        .map_err(|error| error.to_string())?;
    Ok(())
}

pub(super) fn validate_private_file(file: &File, path: &Path) -> Result<(), String> {
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    // SAFETY: geteuid has no preconditions and reveals no secret.
    let effective_uid = unsafe { libc::geteuid() };
    if !metadata.is_file() || metadata.uid() != effective_uid {
        return Err(format!(
            "{} must be a regular file owned by the service user",
            path.display()
        ));
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(format!("{} permissions must be owner-only", path.display()));
    }
    Ok(())
}

pub(super) fn atomic_private_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "corporate outbox path must have a parent directory".to_string())?;
    let mut suffix = [0_u8; 8];
    OsRng.fill_bytes(&mut suffix);
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "corporate outbox file name is invalid".to_string())?;
    let temp = parent.join(format!(
        ".{file_name}.{:016x}.tmp",
        u64::from_le_bytes(suffix)
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temp)
            .map_err(|error| error.to_string())?;
        file.write_all(bytes).map_err(|error| error.to_string())?;
        file.sync_all().map_err(|error| error.to_string())?;
        fs::rename(&temp, path).map_err(|error| error.to_string())?;
        let directory = File::open(parent).map_err(|error| error.to_string())?;
        // SAFETY: fsync receives a live directory descriptor.
        if unsafe { libc::fsync(directory.as_raw_fd()) } != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}
