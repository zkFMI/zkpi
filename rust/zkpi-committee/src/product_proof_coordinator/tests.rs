use super::*;

#[cfg(test)]
mod completion_tests {
    use super::*;
    use crate::application_crypto::SigningKey;

    #[derive(Default)]
    struct RecordingParty {
        operations: Vec<String>,
    }

    impl ProofPartyRpc for RecordingParty {
        fn call(&mut self, method: &str, _params: Value) -> Result<Value, String> {
            self.operations.push(method.to_string());
            match method {
                "complete" => Ok(json!({"completed": true})),
                "complete_observer" => Ok(json!({"observer_completed": true})),
                _ => Err(format!("unexpected operation {method}")),
            }
        }
    }

    #[test]
    fn completion_consumes_proofs_only_on_the_configured_three_of_seven_quorum() {
        let mut parties = (0..COMMITTEE_SIZE)
            .map(|_| RecordingParty::default())
            .collect::<Vec<_>>();
        complete_product_proof(&mut parties, [9; 32]).unwrap();
        for (index, party) in parties.iter().enumerate() {
            let expected = if SIGNING_QUORUM.contains(&(index + 1)) {
                "complete"
            } else {
                "complete_observer"
            };
            assert_eq!(party.operations, [expected]);
        }
    }

    #[test]
    fn planned_job_id_matches_the_seven_signed_execution_receipts() {
        let execution = ProductExecutionRequest {
            lane: 3,
            slot: 17,
            generation: 2,
            frame_count: 1,
            input_count: 49,
            order_digest: [91; 32],
            nodes: (0..COMMITTEE_SIZE)
                .map(|node| ExecutionAttestationInput {
                    batch_digest: [u8::try_from(node + 1).unwrap(); 32],
                    source_digest: [73; 32],
                    stdout_digest: [u8::try_from(node + 11).unwrap(); 32],
                    stderr_digest: [u8::try_from(node + 21).unwrap(); 32],
                    persistence_digest: [u8::try_from(node + 31).unwrap(); 32],
                })
                .collect(),
        };
        let planned = execution.job_id().unwrap();
        let signing = (0..COMMITTEE_SIZE)
            .map(|node| SigningKey::from_bytes(&[u8::try_from(node + 1).unwrap(); 64]))
            .collect::<Vec<_>>();
        let signed = execution
            .receipt_statements()
            .unwrap()
            .into_iter()
            .zip(&signing)
            .map(|(statement, key)| statement.sign(key).unwrap())
            .collect::<Vec<_>>();
        let trusted = signing
            .iter()
            .map(SigningKey::verifying_key)
            .collect::<Vec<_>>();
        let certified = verify_execution_lane(&signed, &trusted, execution.order_digest).unwrap();
        let certified_job = live_proof_job_id(
            u32::try_from(certified.slot).unwrap(),
            usize::try_from(certified.lane).unwrap(),
            certified.digest,
        )
        .unwrap();
        assert_eq!(planned, certified_job);
    }

    #[test]
    fn job_id_changes_when_one_persistence_receipt_changes() {
        let mut execution = ProductExecutionRequest {
            lane: 0,
            slot: 1,
            generation: 1,
            frame_count: 1,
            input_count: 7,
            order_digest: [81; 32],
            nodes: (0..COMMITTEE_SIZE)
                .map(|node| ExecutionAttestationInput {
                    batch_digest: [u8::try_from(node + 1).unwrap(); 32],
                    source_digest: [71; 32],
                    stdout_digest: [u8::try_from(node + 11).unwrap(); 32],
                    stderr_digest: [u8::try_from(node + 21).unwrap(); 32],
                    persistence_digest: [u8::try_from(node + 31).unwrap(); 32],
                })
                .collect(),
        };
        let before = execution.job_id().unwrap();
        execution.nodes[4].persistence_digest[0] ^= 1;
        assert_ne!(before, execution.job_id().unwrap());
    }
}
