use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};
use zkpi_committee::external_signer::{
    CommandEd25519Signer, CommandHybridSigner, Ed25519MessageSigner, ExternalSignRequest,
    HybridExternalSignRequest, HybridExternalSignResponse, HybridMessageSigner,
    InProcessHybridSigner, MAX_EXTERNAL_SIGN_MESSAGE, MAX_EXTERNAL_SIGN_REQUEST,
    MAX_EXTERNAL_SIGN_RESPONSE,
};

fn key(label: &str) -> SigningKey {
    SigningKey::from_bytes(&Sha256::digest(label.as_bytes()).into())
}

#[test]
fn maximum_message_serializes_within_the_helper_request_bound() {
    let request = ExternalSignRequest::new("key-1", &vec![7; MAX_EXTERNAL_SIGN_MESSAGE]).unwrap();
    let encoded = serde_json::to_vec(&request).unwrap();
    assert!(encoded.len() as u64 <= MAX_EXTERNAL_SIGN_REQUEST);
}

#[test]
fn timeout_also_covers_a_signer_that_never_reads_stdin() {
    let directory = tempfile::tempdir().unwrap();
    let executable = directory.path().join("blocked-signer");
    fs::write(&executable, b"#!/bin/sh\nexec sleep 5\n").unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    let signer = CommandEd25519Signer::new(
        executable,
        Vec::new(),
        "key-1",
        key("blocked-signer-key").verifying_key(),
        Duration::from_millis(25),
    )
    .unwrap();
    let started = Instant::now();
    let error = signer
        .sign_message(&vec![7; MAX_EXTERNAL_SIGN_MESSAGE])
        .unwrap_err();
    assert!(error.contains("timed out"), "unexpected error: {error}");
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn hybrid_command_signer_verifies_both_components_and_rejects_tampering() {
    use zkfmi_crypto::{
        backend::{Ed25519Signer, MlDsa65Signer},
        hybrid::signature::{HybridSigner, HybridVerifier},
        key::{KeyId, KeyPurpose, KeyRecord, ParticipantId},
        suite::{Suite, SuiteId},
        traits::Signer as _,
    };

    let classical = Ed25519Signer::from_seed(&[0x11; 32]);
    let pq = MlDsa65Signer::from_seed(&[0x22; 32]);
    let hybrid = HybridSigner::new(classical, pq);
    let pk = hybrid.public_key();
    let purpose = KeyPurpose::SettlementInstruction;
    let key_id = "hsm-hybrid-slot-01";

    let in_process = InProcessHybridSigner::new(key_id, purpose, hybrid).unwrap();
    let message = b"DEFMI:HYBRID-EXTERNAL-SIGNER:TEST-MESSAGE";
    let valid_sig = in_process.sign_hybrid_message(message).unwrap();

    // Request and response bounds check at max sizes
    let max_req = HybridExternalSignRequest::new(
        &"k".repeat(256),
        purpose,
        &vec![0x5a; MAX_EXTERNAL_SIGN_MESSAGE],
    )
    .unwrap();
    assert!(serde_json::to_vec(&max_req).unwrap().len() as u64 <= MAX_EXTERNAL_SIGN_REQUEST);
    let max_resp = HybridExternalSignResponse::new(&"k".repeat(256), purpose, &valid_sig).unwrap();
    assert!(serde_json::to_vec(&max_resp).unwrap().len() as u64 <= MAX_EXTERNAL_SIGN_RESPONSE);

    let record = KeyRecord {
        participant_id: ParticipantId::new("participant-alpha").unwrap(),
        key_id: KeyId::new(key_id).unwrap(),
        suite: Suite::new(SuiteId::Ed25519MlDsa65),
        key_version: 1,
        purpose,
        public_key: pk.clone(),
        not_before: 1_000,
        not_after: 2_000,
        revoked_at: None,
        rotation_proof: None,
        dekyx_binding: None,
    };

    let dir = tempfile::tempdir().unwrap();

    // 1. Valid helper executable that reads stdin JSON, verifies the v3 request
    //    (version, key_id, purpose, base64 message) matches expected wire format,
    //    and returns the valid Ed25519 + ML-DSA-65 signature response.
    let expected_req_json =
        serde_json::to_string(&HybridExternalSignRequest::new(key_id, purpose, message).unwrap())
            .unwrap();
    let expected_req_file = dir.path().join("expected_req.json");
    fs::write(&expected_req_file, &expected_req_json).unwrap();
    let valid_resp_json = serde_json::to_string(
        &HybridExternalSignResponse::new(key_id, purpose, &valid_sig).unwrap(),
    )
    .unwrap();
    let valid_resp_file = dir.path().join("valid_resp.json");
    fs::write(&valid_resp_file, valid_resp_json).unwrap();
    let valid_helper = dir.path().join("hybrid-signer-ok");
    fs::write(
        &valid_helper,
        format!(
            "#!/bin/sh\nreq=\"$(/bin/cat)\"\nexp=\"$(/bin/cat '{}')\"\n[ \"$req\" = \"$exp\" ] || exit 42\n/bin/cat '{}'\n",
            expected_req_file.display(),
            valid_resp_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&valid_helper, fs::Permissions::from_mode(0o700)).unwrap();

    let signer = CommandHybridSigner::from_key_record(
        valid_helper,
        Vec::new(),
        &record,
        Duration::from_secs(2),
    )
    .unwrap();
    let returned = signer.sign_hybrid_message(message).unwrap();
    HybridVerifier
        .verify_hybrid(purpose, signer.hybrid_public_key(), message, &returned)
        .unwrap();
    // Sending a different message causes the helper to reject the mismatched v3 request!
    assert!(signer
        .sign_hybrid_message(b"DEFMI:HYBRID-EXTERNAL-SIGNER:OTHER-MESSAGE")
        .is_err());

    // 2. Tampering PQ component alone must be rejected fail-closed (no classical downgrade)
    let mut tampered_pq = valid_sig.clone();
    tampered_pq.pq[0] ^= 0x01;
    let bad_pq_file = dir.path().join("bad_pq.json");
    fs::write(
        &bad_pq_file,
        serde_json::to_string(
            &HybridExternalSignResponse::new(key_id, purpose, &tampered_pq).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let bad_pq_helper = dir.path().join("hybrid-signer-bad-pq");
    fs::write(
        &bad_pq_helper,
        format!(
            "#!/bin/sh\n/bin/cat >/dev/null\n/bin/cat '{}'\n",
            bad_pq_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&bad_pq_helper, fs::Permissions::from_mode(0o700)).unwrap();

    let bad_pq_signer = CommandHybridSigner::from_key_record(
        bad_pq_helper,
        Vec::new(),
        &record,
        Duration::from_secs(2),
    )
    .unwrap();
    assert!(bad_pq_signer.sign_hybrid_message(message).is_err());

    // 3. Tampering classical component alone must also be rejected
    let mut tampered_classical = valid_sig.clone();
    tampered_classical.classical[0] ^= 0x01;
    let bad_cl_file = dir.path().join("bad_cl.json");
    fs::write(
        &bad_cl_file,
        serde_json::to_string(
            &HybridExternalSignResponse::new(key_id, purpose, &tampered_classical).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let bad_cl_helper = dir.path().join("hybrid-signer-bad-cl");
    fs::write(
        &bad_cl_helper,
        format!(
            "#!/bin/sh\n/bin/cat >/dev/null\n/bin/cat '{}'\n",
            bad_cl_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&bad_cl_helper, fs::Permissions::from_mode(0o700)).unwrap();

    let bad_cl_signer = CommandHybridSigner::from_key_record(
        bad_cl_helper,
        Vec::new(),
        &record,
        Duration::from_secs(2),
    )
    .unwrap();
    assert!(bad_cl_signer.sign_hybrid_message(message).is_err());

    // 4. Non-hybrid KeyRecord rejected at construction
    let mut ed_only = record.clone();
    ed_only.suite = Suite::new(SuiteId::Ed25519);
    ed_only.public_key = pk[..32].to_vec();
    assert!(CommandHybridSigner::from_key_record(
        dir.path().join("hybrid-signer-ok"),
        Vec::new(),
        &ed_only,
        Duration::from_secs(2),
    )
    .is_err());
}
