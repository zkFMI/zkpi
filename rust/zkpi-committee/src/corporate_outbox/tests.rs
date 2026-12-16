use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

fn temporary_path(label: &str) -> PathBuf {
    let mut random = [0_u8; 8];
    OsRng.fill_bytes(&mut random);
    std::env::temp_dir().join(format!(
        "qomm-corporate-outbox-{label}-{}-{:016x}/outbox.enc",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        u64::from_le_bytes(random)
    ))
}

fn outbox(path: &Path) -> CorporateOutbox {
    CorporateOutbox::new(path, b"correct horse battery staple", 16, 4096).unwrap()
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn canonical(request: &[u8], transaction_id: &str, finalized_at: u64) -> CanonicalReceipt {
    CanonicalReceipt {
        defmi_network_id: "defmi-jp-1".into(),
        transaction_id: transaction_id.into(),
        ledger_height: 42,
        request_digest: digest(request),
        finalized_at,
    }
}

#[test]
fn restart_preserves_exact_bytes_order_and_uncertain_retry() {
    let path = temporary_path("restart");
    let store = outbox(&path);
    store.initialize().unwrap();
    assert_eq!(
        store.enqueue("request-1", b"signed-one", 10, 100).unwrap(),
        EnqueueOutcome::Enqueued { sequence: 0 }
    );
    store.enqueue("request-2", b"signed-two", 11, 100).unwrap();
    assert_eq!(store.claim_next(20, false, 5).unwrap(), None);
    let first = match store.claim_next(20, true, 5).unwrap().unwrap() {
        QueueAction::Dispatch(request) => request,
        QueueAction::Expire { .. } => panic!("request unexpectedly expired"),
    };
    assert_eq!(first.signed_request, b"signed-one");
    assert_eq!(first.attempt, 1);
    assert_eq!(store.claim_next(24, true, 5).unwrap(), None);

    let reopened = outbox(&path);
    let retry = match reopened.claim_next(25, true, 5).unwrap().unwrap() {
        QueueAction::Dispatch(request) => request,
        QueueAction::Expire { .. } => panic!("request unexpectedly expired"),
    };
    assert_eq!(retry.signed_request, first.signed_request);
    assert_eq!(retry.request_digest, first.request_digest);
    assert_eq!(retry.attempt, 2);

    reopened
        .record_mpc_admission(
            "request-1",
            digest(b"signed-one"),
            26,
            MpcAdmissionReceipt {
                committee_id: "committee-7".into(),
                job_id: "job-1".into(),
                admitted_request_digest: digest(b"signed-one"),
            },
        )
        .unwrap();
    let second = match reopened.claim_next(27, true, 5).unwrap().unwrap() {
        QueueAction::Dispatch(request) => request,
        QueueAction::Expire { .. } => panic!("request unexpectedly expired"),
    };
    assert_eq!(second.request_id, "request-2");
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn uncertain_delivery_uses_bounded_exponential_backoff() {
    let path = temporary_path("retry-backoff");
    let store = outbox(&path);
    store.initialize().unwrap();
    store
        .enqueue("request-1", b"signed-one", 10, 10_000)
        .unwrap();

    let first = store.claim_next(20, true, 5).unwrap().unwrap();
    assert!(matches!(first, QueueAction::Dispatch(_)));
    let second = store.claim_next(25, true, 5).unwrap().unwrap();
    assert!(matches!(second, QueueAction::Dispatch(_)));
    assert_eq!(store.claim_next(34, true, 5).unwrap(), None);
    let third = store.claim_next(35, true, 5).unwrap().unwrap();
    assert!(matches!(third, QueueAction::Dispatch(_)));

    // After enough failures the delay is capped at five minutes.
    let mut now = 35;
    for expected_attempt in 4..=9 {
        let delay = 5_u64
            .saturating_mul(1_u64 << (expected_attempt - 2).min(7))
            .min(300);
        assert_eq!(store.claim_next(now + delay - 1, true, 5).unwrap(), None);
        now += delay;
        let action = store.claim_next(now, true, 5).unwrap().unwrap();
        match action {
            QueueAction::Dispatch(request) => assert_eq!(request.attempt, expected_attempt),
            QueueAction::Expire { .. } => panic!("request unexpectedly expired"),
        }
    }
    assert_eq!(store.claim_next(now + 299, true, 5).unwrap(), None);
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn retry_exhaustion_isolates_one_request_but_still_processes_its_expiry() {
    let path = temporary_path("retry-manual-review");
    let store = outbox(&path);
    store.initialize().unwrap();
    store
        .enqueue("request-1", b"signed-one", 10, 10_000)
        .unwrap();
    let mut now = 20;
    for expected_attempt in 1..=MAX_AUTOMATIC_DISPATCH_ATTEMPTS {
        let action = store.claim_next(now, true, 0).unwrap().unwrap();
        match action {
            QueueAction::Dispatch(request) => assert_eq!(request.attempt, expected_attempt),
            QueueAction::Expire { .. } => panic!("request unexpectedly expired"),
        }
        now += 1;
    }
    assert_eq!(store.claim_next(now, true, 0).unwrap(), None);
    assert_eq!(store.metrics(now).unwrap().manual_review, 1);
    assert!(matches!(
        store.claim_next(10_000, false, 0).unwrap(),
        Some(QueueAction::Expire { .. })
    ));
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn idempotency_conflict_tamper_and_wrong_key_fail_closed() {
    let path = temporary_path("tamper");
    let store = outbox(&path);
    store.initialize().unwrap();
    store.enqueue("request-1", b"signed-one", 10, 100).unwrap();
    assert_eq!(
        store.enqueue("request-1", b"signed-one", 10, 100).unwrap(),
        EnqueueOutcome::AlreadyPresent { sequence: 0 }
    );
    assert!(store.enqueue("request-1", b"changed", 10, 100).is_err());
    let wrong = CorporateOutbox::new(&path, b"different valid secret", 16, 4096).unwrap();
    assert!(wrong.summaries().is_err());

    let mut raw = fs::read(&path).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 0x01;
    fs::write(&path, raw).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(store.summaries().is_err());
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn service_timestamped_retry_keeps_the_original_acceptance_time() {
    let path = temporary_path("first-seen");
    let store = outbox(&path);
    store.initialize().unwrap();
    assert_eq!(
        store
            .enqueue_first_seen("request-1", b"signed-one", 100, 200)
            .unwrap(),
        EnqueueOutcome::Enqueued { sequence: 0 }
    );
    assert_eq!(
        store
            .enqueue_first_seen("request-1", b"signed-one", 150, 200)
            .unwrap(),
        EnqueueOutcome::AlreadyPresent { sequence: 0 }
    );
    let summary = store.summaries().unwrap().remove(0);
    assert_eq!(summary.accepted_at, 100);
    assert!(store
        .enqueue_first_seen("request-1", b"signed-one", 150, 201)
        .is_err());
}

#[test]
fn expiry_requires_canonical_release_before_pruning() {
    let path = temporary_path("expiry");
    let store = outbox(&path);
    store.initialize().unwrap();
    store.enqueue("request-1", b"signed-one", 10, 20).unwrap();
    assert!(matches!(
        store.claim_next(20, true, 5).unwrap(),
        Some(QueueAction::Expire { .. })
    ));
    assert_eq!(store.prune_finalized(100).unwrap(), 0);
    store
        .mark_release_pending("request-1", digest(b"signed-one"), 21)
        .unwrap();
    store
        .record_release(
            "request-1",
            digest(b"signed-one"),
            canonical(b"signed-one", "release-tx-1", 22),
        )
        .unwrap();
    assert_eq!(store.prune_finalized(23).unwrap(), 1);
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn pre_reserve_abort_is_terminal_without_a_synthetic_ledger_receipt() {
    let path = temporary_path("pre-reserve-abort");
    let store = outbox(&path);
    store.initialize().unwrap();
    store.enqueue("request-1", b"signed-one", 10, 100).unwrap();
    assert!(matches!(
        store.claim_next(11, true, 5).unwrap(),
        Some(QueueAction::Dispatch(_))
    ));
    store
        .record_pre_reserve_abort("request-1", digest(b"signed-one"), 12)
        .unwrap();
    assert_eq!(store.metrics(13).unwrap().aborted_before_reserve, 1);
    assert_eq!(
        store.metrics(13).unwrap().oldest_unfinalized_age_seconds,
        None
    );
    assert_eq!(store.claim_next(20, true, 5).unwrap(), None);
    assert_eq!(store.prune_finalized(13).unwrap(), 1);
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn reviewed_request_can_abort_after_the_participant_proves_no_reserve_exists() {
    let path = temporary_path("reviewed-pre-reserve-abort");
    let store = outbox(&path);
    store.initialize().unwrap();
    store.enqueue("request-1", b"signed-one", 10, 100).unwrap();
    store
        .mark_manual_review(
            "request-1",
            digest(b"signed-one"),
            11,
            "automatic MPC dispatch retry limit reached",
        )
        .unwrap();

    store
        .record_pre_reserve_abort("request-1", digest(b"signed-one"), 12)
        .unwrap();

    let metrics = store.metrics(13).unwrap();
    assert_eq!(metrics.manual_review, 0);
    assert_eq!(metrics.aborted_before_reserve, 1);
    assert_eq!(metrics.oldest_unfinalized_age_seconds, None);
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn expired_unreserved_request_can_be_finalized_without_a_ledger_receipt() {
    let path = temporary_path("expired-pre-reserve-abort");
    let store = outbox(&path);
    store.initialize().unwrap();
    store.enqueue("request-1", b"signed-one", 10, 20).unwrap();
    assert!(matches!(
        store.claim_next(20, false, 5).unwrap(),
        Some(QueueAction::Expire { .. })
    ));
    store
        .record_pre_reserve_abort("request-1", digest(b"signed-one"), 21)
        .unwrap();
    let metrics = store.metrics(22).unwrap();
    assert_eq!(metrics.expired, 0);
    assert_eq!(metrics.aborted_before_reserve, 1);
    assert_eq!(metrics.oldest_unfinalized_age_seconds, None);
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn pending_release_can_finish_when_canonical_reconciliation_proves_no_reserve() {
    let path = temporary_path("pending-release-pre-reserve-abort");
    let store = outbox(&path);
    store.initialize().unwrap();
    store.enqueue("request-1", b"signed-one", 10, 20).unwrap();
    assert!(matches!(
        store.claim_next(20, false, 5).unwrap(),
        Some(QueueAction::Expire { .. })
    ));
    store
        .mark_release_pending("request-1", digest(b"signed-one"), 20)
        .unwrap();
    // Pending means the result was unknown, not that a reserve existed.
    // Only the authenticated corporate reconciler calls this after reads.
    store
        .record_pre_reserve_abort("request-1", digest(b"signed-one"), 21)
        .unwrap();
    store
        .record_pre_reserve_abort("request-1", digest(b"signed-one"), 22)
        .unwrap();
    let metrics = store.metrics(23).unwrap();
    assert_eq!(metrics.release_pending, 0);
    assert_eq!(metrics.aborted_before_reserve, 1);
    assert_eq!(store.claim_next(24, true, 5).unwrap(), None);
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn expiry_is_processed_even_while_the_mpc_quorum_is_down() {
    let path = temporary_path("expiry-no-quorum");
    let store = outbox(&path);
    store.initialize().unwrap();
    store.enqueue("request-1", b"signed-one", 10, 20).unwrap();
    assert!(matches!(
        store.claim_next(20, false, 5).unwrap(),
        Some(QueueAction::Expire { .. })
    ));
    assert_eq!(store.metrics(21).unwrap().expired, 1);
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn expired_release_is_retried_until_a_canonical_terminal_state_is_recorded() {
    let path = temporary_path("expiry-release-retry");
    let store = outbox(&path);
    store.initialize().unwrap();
    store.enqueue("request-1", b"signed-one", 10, 20).unwrap();

    assert!(matches!(
        store.claim_next(20, false, 5).unwrap(),
        Some(QueueAction::Expire { .. })
    ));
    assert!(matches!(
        store.claim_next(21, false, 5).unwrap(),
        Some(QueueAction::Expire { .. })
    ));
    store
        .mark_release_pending("request-1", digest(b"signed-one"), 22)
        .unwrap();
    assert!(matches!(
        store.claim_next(23, false, 5).unwrap(),
        Some(QueueAction::Expire { .. })
    ));

    store
        .record_release(
            "request-1",
            digest(b"signed-one"),
            canonical(b"signed-one", "release-tx-1", 24),
        )
        .unwrap();
    assert_eq!(store.claim_next(25, false, 5).unwrap(), None);
    assert_eq!(store.metrics(25).unwrap().released, 1);
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn fixed_cover_schedule_emits_dummy_and_real_slots() {
    let path = temporary_path("cover");
    let store = outbox(&path);
    store.initialize().unwrap();
    let first = store.claim_cover_slot(100, true, 5, 10).unwrap().unwrap();
    assert_eq!(first.slot, 0);
    assert_eq!(first.action, CoverAction::Dummy);
    assert!(store.claim_cover_slot(109, true, 5, 10).unwrap().is_none());
    store.enqueue("request-1", b"signed-one", 101, 200).unwrap();
    let second = store.claim_cover_slot(110, true, 5, 10).unwrap().unwrap();
    assert_eq!(second.slot, 1);
    assert!(matches!(second.action, CoverAction::Real(_)));
    let third = store.claim_cover_slot(120, false, 5, 10).unwrap().unwrap();
    assert_eq!(third.action, CoverAction::Dummy);
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn canonical_settlement_is_the_only_execution_finalizer() {
    let path = temporary_path("settlement");
    let store = outbox(&path);
    store.initialize().unwrap();
    store.enqueue("request-1", b"signed-one", 10, 100).unwrap();
    store.claim_next(11, true, 5).unwrap();
    assert_eq!(store.prune_finalized(1_000).unwrap(), 0);
    let receipt = canonical(b"signed-one", "settlement-tx-1", 12);
    store
        .record_settlement("request-1", digest(b"signed-one"), receipt.clone())
        .unwrap();
    let mut retry_receipt = receipt.clone();
    retry_receipt.finalized_at = 99;
    store
        .record_settlement("request-1", digest(b"signed-one"), retry_receipt)
        .unwrap();
    assert_eq!(store.prune_finalized(13).unwrap(), 1);
    let _ = fs::remove_dir_all(path.parent().unwrap());
}
