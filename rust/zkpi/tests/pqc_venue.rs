use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;
use frost_ristretto255 as frost;
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use zkfmi_crypto::{
    backend::MlDsa65Signer,
    key::{KeyId, KeyPurpose, KeyRecord, ParticipantId},
    mode::{DeploymentCryptoPolicy, PqcMode},
    pqc_proof::AmountOpening,
    quorum::{QuorumApproval, QuorumMember, QuorumPolicy, SUITE as QUORUM_SUITE},
    suite::Version,
    traits::Signer,
};
use zkfmi_zk::pedersen::Pedersen;
use zkpi::{wire, Bounds, PartialInstruction, Venue};

struct TestCommittee {
    public: frost::keys::PublicKeyPackage,
    keys: BTreeMap<frost::Identifier, frost::keys::KeyPackage>,
    pq_policy: QuorumPolicy,
    pq_signers: Vec<(u16, MlDsa65Signer)>,
}

fn build_committee() -> TestCommittee {
    let (shares, public) =
        frost::keys::generate_with_dealer(3, 2, frost::keys::IdentifierList::Default, OsRng)
            .unwrap();
    let keys: BTreeMap<_, _> = shares
        .into_iter()
        .map(|(id, share)| (id, frost::keys::KeyPackage::try_from(share).unwrap()))
        .collect();
    let binding: [u8; 32] = Sha256::digest(public.serialize().unwrap()).into();
    let mut pq_signers = Vec::new();
    let mut members = Vec::new();
    for node in 1u16..=3 {
        let signer = MlDsa65Signer::generate().unwrap();
        members.push(QuorumMember {
            node,
            key: KeyRecord {
                participant_id: ParticipantId::new(format!("node-{node}")).unwrap(),
                key_id: KeyId::new(format!("pq-settlement-{node}")).unwrap(),
                key_version: 1,
                suite: QUORUM_SUITE,
                purpose: KeyPurpose::SettlementInstruction,
                public_key: signer.public_key(),
                not_before: 0,
                not_after: u64::MAX,
                revoked_at: None,
                rotation_proof: None,
                dekyx_binding: None,
            },
        });
        pq_signers.push((node, signer));
    }
    let policy = QuorumPolicy {
        version: Version::V1,
        epoch: 1,
        threshold: 2,
        purpose: KeyPurpose::SettlementInstruction,
        context: b"zkpi-pqc-venue-test".to_vec(),
        classical_binding: binding,
        members,
    };
    TestCommittee {
        public,
        keys,
        pq_policy: policy,
        pq_signers,
    }
}

fn frost_sign(
    keys: &BTreeMap<frost::Identifier, frost::keys::KeyPackage>,
    public: &frost::keys::PublicKeyPackage,
    message: &[u8],
) -> frost::Signature {
    let mut nonces = BTreeMap::new();
    let mut commitments = BTreeMap::new();
    for (id, pkg) in keys.iter().take(2) {
        let (nonce, comm) = frost::round1::commit(pkg.signing_share(), &mut OsRng);
        nonces.insert(*id, nonce);
        commitments.insert(*id, comm);
    }
    let signing_package = frost::SigningPackage::new(commitments, message);
    let mut sig_shares = BTreeMap::new();
    for (id, nonce) in &nonces {
        sig_shares.insert(
            *id,
            frost::round2::sign(&signing_package, nonce, &keys[id]).unwrap(),
        );
    }
    frost::aggregate(&signing_package, &sig_shares, public).unwrap()
}

fn pq_sign(
    pq_policy: &QuorumPolicy,
    signers: &[(u16, MlDsa65Signer)],
    message: &[u8],
    now: u64,
) -> QuorumApproval {
    let signatures = signers
        .iter()
        .take(2)
        .map(|(node, signer)| pq_policy.sign_member(*node, signer, message, now).unwrap())
        .collect();
    QuorumApproval {
        version: Version::V1,
        suite: QUORUM_SUITE,
        epoch: pq_policy.epoch,
        committee: pq_policy.digest().unwrap(),
        signatures,
    }
}

#[test]
fn pqc_on_venue_verifies_voleith_instruction_and_rejects_classical_or_unapproved() {
    let TestCommittee {
        public,
        keys,
        pq_policy,
        pq_signers,
    } = build_committee();
    let deploy_policy = DeploymentCryptoPolicy {
        version: Version::V1,
        deployment_id: "zkpi-pqc-on-e2e".to_owned(),
        mode: PqcMode::On,
    };
    let bounds = Bounds {
        amount_bits: 16,
        price_bits: 16,
        max_horizon: 86_400,
    };
    let pedersen = Pedersen::new(b"zkpi:pqc-test");

    // PqcMode::On without an enrolled PQ committee must fail closed.
    assert!(Venue::new(pedersen.clone(), &bounds, public.clone())
        .require_deployment_policy(deploy_policy.clone())
        .is_err());

    let mut venue = Venue::new(pedersen, &bounds, public.clone())
        .require_pq_committee(pq_policy.clone())
        .unwrap()
        .require_deployment_policy(deploy_policy.clone())
        .unwrap();

    let amount_opening = AmountOpening::generate(1_250).unwrap();
    let price_opening = AmountOpening::generate(4_500).unwrap();
    let payer = RISTRETTO_BASEPOINT_POINT * Scalar::from(7u64);
    let payee = RISTRETTO_BASEPOINT_POINT * Scalar::from(11u64);

    let draft = PartialInstruction::from_pqc_ranges(
        &bounds,
        deploy_policy.clone(),
        [0xA1; 32],
        &amount_opening,
        [0xB2; 32],
        &price_opening,
        RISTRETTO_BASEPOINT_POINT * Scalar::from(3u64),
        payer,
        payee,
        1_000,
        [0x55; 32],
        [0x99; 32],
    )
    .unwrap();
    let digest = draft.digest_for(&venue.domain);
    let classical_sig = frost_sign(&keys, &public, &digest);
    let pq_approval = pq_sign(&pq_policy, &pq_signers, &digest, 500);
    let instruction = draft.sealed_hybrid(classical_sig, pq_approval);

    // Wire round-trip preserves PQC version 4 inside hybrid version 3.
    let encoded = wire::encode(&instruction);
    let decoded = wire::decode(&encoded).unwrap();
    assert!(decoded.ranges.is_post_quantum());

    // Substituting an unrelated Ristretto amount commitment must be refused even if signed.
    let mut split_brain = decoded.clone();
    split_brain.nonce = [0x57; 32];
    split_brain.amount_commitment = RISTRETTO_BASEPOINT_POINT * Scalar::from(999u64);
    let sb_digest = split_brain.digest_for(&venue.domain);
    split_brain.signature = frost_sign(&keys, &public, &sb_digest);
    split_brain.pq_approval = Some(pq_sign(&pq_policy, &pq_signers, &sb_digest, 500));
    assert!(venue.verify(&split_brain, 500).is_err());

    // Settle succeeds once and rejects replay, including across venue restart via durable FileNullifierStore.
    let journal_path = std::env::temp_dir().join(format!(
        "zkpi-pqc-nullifiers-{}.bin",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&journal_path);
    let store = zkpi::FileNullifierStore::open(&journal_path);
    venue
        .settle_with_persist(&decoded, 500, |nullifier| store.check_and_append(nullifier))
        .unwrap();
    // Atomic duplicate check rejects concurrent/direct replay against the same store.
    assert!(store.check_and_append(decoded.nullifier()).is_err());
    assert!(venue.settle(&decoded, 500).is_err());

    let mut restarted = Venue::new(Pedersen::new(b"zkpi:pqc-test"), &bounds, public.clone())
        .require_pq_committee(pq_policy.clone())
        .unwrap()
        .require_deployment_policy(deploy_policy)
        .unwrap();
    restarted.restore_spent_nullifiers(store.load().unwrap());
    assert!(restarted.settle(&decoded, 500).is_err());
    let _ = std::fs::remove_file(&journal_path);

    // Classical-only (missing PQ approval) is rejected under PqcMode::On.
    let mut no_pq = decoded;
    no_pq.nonce = [0x56; 32];
    no_pq.pq_approval = None;
    assert!(venue.verify(&no_pq, 500).is_err());
}
