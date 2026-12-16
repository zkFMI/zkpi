use super::*;

#[test]
fn per_rfq_taker_reserves_precede_standing_maker_reserves() {
    let request = (0_u64..REQUEST_VALUES as u64)
        .map(FieldElement::from_u64)
        .collect::<Vec<_>>();
    let state = MpcSecretState {
        version: 1,
        node: 0,
        generation: 1,
        source_sha256: "00".repeat(32),
        dvp_input_shares: (100..105).map(|value| value.to_string()).collect(),
        policy_input_shares: (200..210).map(|value| value.to_string()).collect(),
        quote_policy_blinding_input_shares: Vec::new(),
        standing_pool_bindings: Vec::new(),
    };
    let assembled = assemble_party_input(&request, &state, 1).unwrap();
    let expected = [
        0, 1, 2, 3, 4, 5, // request prefix
        10, 11, 12, 13, // per-RFQ Taker reserve rails
        100, 101, 102, 103, 104, // standing Maker reserve rails and handle
        6, 7, 8, 9, // Taker limit and commitment fields
        200, 201, 202, 203, 204, 205, 206, 207, 208, 209, // Maker policy
    ]
    .map(|value| value.to_string())
    .to_vec();
    assert_eq!(assembled, expected);
}

#[test]
fn secret_state_compare_and_swap_rejects_a_second_same_generation_rfq() {
    let root = tempfile::tempdir().unwrap();
    let store =
        EncryptedMpcStateStore::new(root.path().join("state.qms"), b"test-passphrase").unwrap();
    let initial = MpcSecretState {
        version: 1,
        node: 0,
        generation: 7,
        source_sha256: "11".repeat(32),
        dvp_input_shares: (100..105).map(|value| value.to_string()).collect(),
        policy_input_shares: (200..210).map(|value| value.to_string()).collect(),
        quote_policy_blinding_input_shares: (300..309).map(|value| value.to_string()).collect(),
        standing_pool_bindings: Vec::new(),
    };
    store.initialize(&initial).unwrap();
    let mut winner = initial.clone();
    winner.generation = 8;
    winner.dvp_input_shares[0] = "91".into();
    winner.dvp_input_shares[1] = "92".into();
    store.compare_and_swap(7, &winner).unwrap();
    assert_eq!(store.load().unwrap(), winner);

    let mut stale = initial.clone();
    stale.generation = 8;
    stale.dvp_input_shares[0] = "81".into();
    assert_eq!(
        store.compare_and_swap(7, &stale),
        Err("MPC secret-state generation changed before commit".into())
    );
    assert_eq!(store.load().unwrap(), winner);
}

#[test]
fn additive_resident_shares_reconstruct_a_shamir_dealt_secret() {
    // Degree-two polynomial through the secret, evaluated at the MP-SPDZ
    // party points 1..=7.  The additive form must sum to the secret and the
    // Shamir form must combine to it through the coefficient table.
    let secret = Scalar::from(4_900_u64);
    let (a1, a2) = (Scalar::from(31_u64), Scalar::from(77_u64));
    let evaluations = (1..=7_u64)
        .map(|x| {
            let x = Scalar::from(x);
            secret + a1 * x + a2 * x * x
        })
        .collect::<Vec<_>>();
    let mut additive_sum = Scalar::ZERO;
    let mut shamir_sum = Scalar::ZERO;
    for (node, evaluation) in evaluations.iter().enumerate() {
        let element = DecimalFieldElement::from_bytes_le(&evaluation.to_bytes());
        let additive =
            resident_share_from_evaluation(node as u16, 7, InputSharing::Additive, &element)
                .unwrap();
        let shamir =
            resident_share_from_evaluation(node as u16, 7, InputSharing::Shamir, &element).unwrap();
        assert!(is_decimal(&additive) && is_decimal(&shamir));
        additive_sum += decimal_to_scalar(&additive).unwrap();
        shamir_sum += node_lagrange_coefficient(node as u16, 7).unwrap()
            * decimal_to_scalar(&shamir).unwrap();
    }
    assert_eq!(additive_sum, secret);
    assert_eq!(shamir_sum, secret);
    assert_eq!(decimal_to_scalar("-1").unwrap(), -Scalar::ONE);
    assert_eq!(scalar_to_decimal(&Scalar::from(10_u64)), "10");
}

#[test]
fn partial_commitments_combine_to_the_reconstructed_opening() {
    let key = Pedersen::new(b"qomm:defmi:v1");
    let value = Scalar::from(4_900_u64);
    let blinding = Scalar::from(123_456_789_u64);
    let mut value_shares = (0..6)
        .map(|i| Scalar::from(1_000 + i as u64))
        .collect::<Vec<_>>();
    let mut blinding_shares = (0..6)
        .map(|i| Scalar::from(2_000 + i as u64))
        .collect::<Vec<_>>();
    value_shares.push(value - value_shares.iter().sum::<Scalar>());
    blinding_shares.push(blinding - blinding_shares.iter().sum::<Scalar>());
    let partials = value_shares
        .iter()
        .zip(&blinding_shares)
        .enumerate()
        .map(|(node, (v, r))| {
            let mut shares = vec!["0".to_string(); 10];
            shares[5] = scalar_to_decimal(v);
            shares[6] = scalar_to_decimal(r);
            let state = MpcSecretState {
                version: 1,
                node: node as u16,
                generation: 1,
                source_sha256: "22".repeat(32),
                dvp_input_shares: shares,
                policy_input_shares: Vec::new(),
                quote_policy_blinding_input_shares: Vec::new(),
                standing_pool_bindings: vec![StandingPoolBinding {
                    maker: 1,
                    direction: 0,
                    pool_id: [9; 32],
                    pool_sequence: 3,
                }],
            };
            state.verify(node as u16, &"22".repeat(32), 2).unwrap();
            state.standing_pool_partial_commitment(1, 0).unwrap()
        })
        .collect::<Vec<_>>();
    let combined = combine_partial_commitments(&partials, InputSharing::Additive, 7).unwrap();
    assert_eq!(
        combined,
        key.commit(&value, &blinding).compress().to_bytes()
    );
    assert!(combine_partial_commitments(&partials[..6], InputSharing::Additive, 7).is_err());
}

#[test]
fn splice_replaces_only_the_standing_maker_segment() {
    let n_mm = 2;
    let mut inputs = (0..40).map(|value| value.to_string()).collect::<Vec<_>>();
    let state = MpcSecretState {
        version: 1,
        node: 3,
        generation: 4,
        source_sha256: "33".repeat(32),
        dvp_input_shares: (500..510).map(|value| value.to_string()).collect(),
        policy_input_shares: Vec::new(),
        quote_policy_blinding_input_shares: Vec::new(),
        standing_pool_bindings: Vec::new(),
    };
    splice_standing_maker_shares(&mut inputs, &state, n_mm).unwrap();
    for (index, value) in inputs.iter().enumerate() {
        let expected = if (STANDING_SHARES_OFFSET..STANDING_SHARES_OFFSET + 10).contains(&index) {
            (500 + index - STANDING_SHARES_OFFSET).to_string()
        } else {
            index.to_string()
        };
        assert_eq!(*value, expected, "index {index}");
    }
    assert!(splice_standing_maker_shares(&mut inputs[..12], &state, n_mm).is_err());
}

#[test]
fn rebind_is_limited_to_fresh_pools_and_advances_the_generation() {
    let root = tempfile::tempdir().unwrap();
    let store =
        EncryptedMpcStateStore::new(root.path().join("state.qms"), b"test-passphrase").unwrap();
    assert!(!store.exists());
    let source = "44".repeat(32);
    store
        .initialize(&MpcSecretState {
            version: 1,
            node: 2,
            generation: 1,
            source_sha256: source.clone(),
            dvp_input_shares: vec!["0".into(); 5],
            policy_input_shares: Vec::new(),
            quote_policy_blinding_input_shares: Vec::new(),
            standing_pool_bindings: Vec::new(),
        })
        .unwrap();
    assert!(store.exists());
    let binding = StandingPoolBinding {
        maker: 0,
        direction: 1,
        pool_id: [7; 32],
        pool_sequence: 0,
    };
    let next = rebind_standing_pool(&store, 2, 1, &source, 1, binding.clone(), "12", "34").unwrap();
    assert_eq!(next.generation, 2);
    assert_eq!(next.dvp_input_shares, vec!["0", "0", "12", "34", "0"]);
    assert_eq!(next.standing_pool_binding(0, 1), Some(&binding));
    assert_eq!(store.load().unwrap(), next);
    let mut consumed = binding.clone();
    consumed.pool_sequence = 1;
    assert!(rebind_standing_pool(&store, 2, 1, &source, 2, consumed, "1", "2").is_err());
    assert!(rebind_standing_pool(&store, 2, 1, &source, 1, binding, "1", "2").is_err());
    // Legacy state files without bindings still load.
    let legacy: MpcSecretState = serde_json::from_str(
            r#"{"version":1,"node":2,"generation":1,"source_sha256":"00","dvp_input_shares":[],"policy_input_shares":[]}"#,
        )
        .unwrap();
    assert!(legacy.standing_pool_bindings.is_empty());
}

#[test]
fn public_execution_receipt_excludes_local_path_but_binds_persistence() {
    let receipt = ResidentExecutionReceipt {
        node: 2,
        slot: 9,
        lane: 1,
        batch_digest: [3; 32],
        source_digest: "04".repeat(32),
        state_generation: 1,
        frame_count: 7,
        input_count: 32,
        elapsed_ns: 99,
        stdout_digest: [5; 32],
        stderr_digest: [6; 32],
        persistence_path: PathBuf::from("/private/a/Transactions-P2.data"),
        persistence_digest: [7; 32],
    };
    receipt
        .validate_against(2, 9, 1, [3; 32], &"04".repeat(32))
        .unwrap();
    let digest = receipt.public_digest().unwrap();
    let mut moved = receipt.clone();
    moved.persistence_path = PathBuf::from("/private/b/Transactions-P2.data");
    assert_eq!(moved.public_digest().unwrap(), digest);
    moved.persistence_digest[0] ^= 1;
    assert_ne!(moved.public_digest().unwrap(), digest);
}
