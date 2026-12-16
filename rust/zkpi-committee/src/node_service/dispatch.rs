use super::*;

pub(super) fn canonical_digest(value: &Value) -> Result<[u8; 32], String> {
    Ok(Sha256::digest(serde_json::to_vec(value).map_err(|error| error.to_string())?).into())
}

pub(super) fn result_hex32(
    object: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<[u8; 32], String> {
    hex::decode(
        object
            .get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("approved computation omitted {key}"))?,
    )
    .map_err(|_| format!("approved computation returned malformed {key}"))?
    .try_into()
    .map_err(|_| format!("approved computation returned malformed {key}"))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn dispatch(
    node: u16,
    instance_id: [u8; 32],
    boot_id: [u8; 32],
    fingerprint: &str,
    principal: &Principal,
    principals: &BTreeMap<String, Principal>,
    kyb_policy: Option<&KybPolicy>,
    slot_keys: &NodeSealingKeys,
    store: &NodeStore,
    registry: Option<&ProgramRegistry>,
    rate_policy: RateLimitPolicy,
    request: &Value,
) -> Result<Value, String> {
    if request.get("version").and_then(Value::as_u64) != Some(VERSION) {
        return Err("unsupported node-service version".into());
    }
    let request_id = request
        .get("request_id")
        .and_then(Value::as_str)
        .filter(|value| (1..=128).contains(&value.len()))
        .ok_or_else(|| "request_id must contain 1..128 characters".to_string())?;
    let request_digest = canonical_digest(request)?;
    if let Some(cached) = store.cached(fingerprint, request_id, &request_digest)? {
        return Ok(cached);
    }
    match request.get("operation").and_then(Value::as_str) {
        Some("health") => {
            let deployment_id = request
                .get("deployment_id")
                .and_then(Value::as_str)
                .unwrap_or("local");
            let response = json!({
                "ok": true,
                "node": node,
                "status": "ready",
                "version": VERSION,
                "instance_id": hex::encode(instance_id),
                "boot_id": hex::encode(boot_id),
                "os_installation_id": hex::encode(os_installation_boundary_id(deployment_id)?),
            });
            store.cache(fingerprint, request_id, &request_digest, &response)?;
            Ok(response)
        }
        Some("submit") => {
            if principal.role != Role::Client {
                return Err("only client principals may submit frames".into());
            }
            let encoded = request
                .get("frame")
                .and_then(Value::as_str)
                .ok_or_else(|| "frame is not valid base64".to_string())?;
            let raw = BASE64
                .decode(encoded)
                .map_err(|_| "frame is not valid base64".to_string())?;
            if raw.len() != FRAME_BYTES {
                return Err("submitted frame has the wrong fixed size".into());
            }
            let frame = Frame::decode(&raw).map_err(|error| error.to_string())?;
            if frame.node != node
                || request.get("slot").and_then(Value::as_u64) != Some(u64::from(frame.slot))
            {
                return Err("submitted frame belongs to another node or slot".into());
            }
            if !frame_is_authentic(
                principal
                    .frame_key
                    .as_deref()
                    .expect("client key validated"),
                &frame,
            ) {
                return Err("submitted frame MAC is invalid".into());
            }
            let admission_claim_digest: [u8; 32] = hex::decode(
                request
                    .get("admission_claim_digest")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        "admission_claim_digest must be 32-byte hexadecimal".to_string()
                    })?,
            )
            .map_err(|_| "admission_claim_digest must be 32-byte hexadecimal".to_string())?
            .try_into()
            .map_err(|_| "admission_claim_digest must be 32-byte hexadecimal".to_string())?;
            if admission_claim_digest == ZERO_MANIFEST_DIGEST {
                return Err("admission claim digest must be non-zero".into());
            }
            let scope_nullifier = kyb_policy
                .ok_or_else(|| "resident node has no KYB verification policy".to_string())?
                .verify_principal(fingerprint, principal)?;
            let expected = expected_clients(principals);
            store.submit_frame_request(
                node,
                fingerprint,
                request_id,
                &request_digest,
                &frame,
                &raw,
                &admission_claim_digest,
                &scope_nullifier,
                rate_policy.current_epoch(),
                rate_policy.limits,
                &population_digest(&expected),
                expected.len(),
            )
        }
        Some("close_slot") => {
            if principal.role != Role::Coordinator {
                return Err("only the coordinator may close a slot".into());
            }
            let slot = request
                .get("slot")
                .and_then(Value::as_u64)
                .and_then(|slot| u32::try_from(slot).ok())
                .ok_or_else(|| "slot to close is invalid".to_string())?;
            let expected = expected_clients(principals);
            let expected_digest = population_digest(&expected);
            store.close_slot_request(
                fingerprint,
                request_id,
                &request_digest,
                slot,
                &expected_digest,
                |stored| seal_stored_slot(node, slot, &expected, stored, slot_keys),
            )
        }
        Some("admission_position") => {
            if principal.role != Role::Coordinator {
                return Err("only the coordinator may read admission positions".into());
            }
            let slot = request
                .get("slot")
                .and_then(Value::as_u64)
                .and_then(|slot| u32::try_from(slot).ok())
                .ok_or_else(|| "admission slot is invalid".to_string())?;
            let principal_digest: [u8; 32] = hex::decode(
                request
                    .get("principal_digest")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "principal_digest must be 32-byte hexadecimal".to_string())?,
            )
            .map_err(|_| "principal_digest must be 32-byte hexadecimal".to_string())?
            .try_into()
            .map_err(|_| "principal_digest must be 32-byte hexadecimal".to_string())?;
            let position = store.admission_position(slot, &principal_digest)?;
            let attestation = NodeAdmissionAttestation {
                node,
                slot: u64::from(slot),
                sequence: position.sequence,
                principal_digest,
                ticket_id: position.ticket_id,
                claim_digest: position.claim_digest,
                batch_digest: position.batch_digest,
                order_digest: position.order_digest,
                signature: Signature::from_bytes(&[0; 64]),
            }
            .sign(&slot_keys.node)?;
            let response = json!({
                "ok": true,
                "node": node,
                "slot": slot,
                "principal_digest": hex::encode(principal_digest),
                "sequence": position.sequence,
                "ticket_id": hex::encode(position.ticket_id),
                "batch_digest": hex::encode(position.batch_digest),
                "order_digest": hex::encode(position.order_digest),
                "admission_claim_digest": hex::encode(position.claim_digest),
                "node_attestation": hex::encode(attestation.signature.to_bytes()),
            });
            store.cache(fingerprint, request_id, &request_digest, &response)?;
            Ok(response)
        }
        Some("compute") => {
            if principal.role != Role::Coordinator {
                return Err("only the coordinator may start a computation".into());
            }
            let registry = registry
                .ok_or_else(|| "this node has no registered computation handler".to_string())?;
            let slot = request
                .get("slot")
                .and_then(Value::as_u64)
                .and_then(|slot| u32::try_from(slot).ok())
                .ok_or_else(|| "computation slot is invalid".to_string())?;
            let sealed = store.sealed_execution(slot)?;
            let result = registry.execute_sealed(request, &sealed)?;
            let object = result
                .as_object()
                .ok_or_else(|| "computation handler returned a non-object".to_string())?;
            let mut response = serde_json::Map::new();
            response.insert("ok".into(), Value::Bool(true));
            response.insert("node".into(), Value::from(node));
            for (key, value) in object {
                response.insert(key.clone(), value.clone());
            }
            if registry.is_circuit_approved() {
                let attestation = NodeExecutionAttestation {
                    node,
                    slot: u64::from(slot),
                    lane: response
                        .get("lane")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| "approved computation omitted its lane".to_string())?,
                    batch_digest: result_hex32(&response, "batch_digest")?,
                    source_digest: result_hex32(&response, "mpc_source_digest")?,
                    state_generation: response
                        .get("mpc_state_generation")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| {
                            "approved computation omitted its state generation".to_string()
                        })?,
                    frame_count: response
                        .get("mpc_frame_count")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| {
                            "approved computation omitted its frame count".to_string()
                        })?,
                    input_count: response
                        .get("mpc_input_count")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| {
                            "approved computation omitted its input count".to_string()
                        })?,
                    stdout_digest: result_hex32(&response, "mpc_stdout_digest")?,
                    stderr_digest: result_hex32(&response, "mpc_stderr_digest")?,
                    persistence_digest: result_hex32(&response, "mpc_persistence_digest")?,
                    receipt_digest: result_hex32(&response, "mpc_execution_digest")?,
                    signature: Signature::from_bytes(&[0; 64]),
                }
                .sign(&slot_keys.node)?;
                response.insert(
                    "mpc_execution_attestation".into(),
                    Value::String(hex::encode(attestation.signature.to_bytes())),
                );
            }
            let response = Value::Object(response);
            store.cache(fingerprint, request_id, &request_digest, &response)?;
            Ok(response)
        }
        _ => Err("unknown node-service operation".into()),
    }
}

pub struct ResidentNodeClient {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) tls: ClientTlsConfig,
    pub(super) server_name: String,
    pub(super) attempts: usize,
    pub(super) stream: Option<SslStream<TcpStream>>,
}

impl ResidentNodeClient {
    pub fn new(
        host: impl Into<String>,
        port: u16,
        tls: ClientTlsConfig,
        server_name: impl Into<String>,
        attempts: usize,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            tls,
            server_name: server_name.into(),
            attempts: attempts.max(1),
            stream: None,
        }
    }

    pub fn connect(&mut self) -> Result<(), String> {
        let tcp = TcpStream::connect((self.host.as_str(), self.port))
            .map_err(|error| error.to_string())?;
        tcp.set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(|error| error.to_string())?;
        tcp.set_write_timeout(Some(Duration::from_secs(10)))
            .map_err(|error| error.to_string())?;
        self.stream = Some(
            self.tls
                .connector
                .connect(&self.server_name, tcp)
                .map_err(|error| error.to_string())?,
        );
        Ok(())
    }

    pub fn close(&mut self) {
        if let Some(mut stream) = self.stream.take() {
            let _ = stream.shutdown();
            let _ = stream.get_ref().shutdown(Shutdown::Both);
        }
    }

    pub fn call(&mut self, request: &Value) -> Result<Value, String> {
        let record = encode_record(request)?;
        let mut last = String::new();
        for attempt in 0..self.attempts {
            let result = (|| {
                if self.stream.is_none() {
                    self.connect()?;
                }
                let stream = self.stream.as_mut().expect("client connected");
                stream
                    .write_all(&record)
                    .map_err(|error| error.to_string())?;
                stream.flush().map_err(|error| error.to_string())?;
                let mut response = [0_u8; RECORD_BYTES];
                stream
                    .read_exact(&mut response)
                    .map_err(|error| error.to_string())?;
                decode_record(&response)
            })();
            match result {
                Ok(response) => return Ok(response),
                Err(error) => {
                    last = error;
                    self.close();
                    if attempt + 1 < self.attempts {
                        thread::sleep(Duration::from_millis((50_u64 << attempt.min(3)).min(500)));
                    }
                }
            }
        }
        Err(format!(
            "node service remained unavailable after reconnects: {last}"
        ))
    }
}

impl Drop for ResidentNodeClient {
    fn drop(&mut self) {
        self.close();
    }
}
