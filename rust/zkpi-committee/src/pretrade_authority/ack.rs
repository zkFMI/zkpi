use super::*;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WireBinding {
    party: u8,
    owner_index: u16,
    direction: u8,
    owner_handle: String,
    facility_id: String,
    reserve_id: String,
    mandate_digest: String,
    policy_digest: String,
    amount_commitment: String,
    reserve_receipt_digest: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WireAck {
    version: u8,
    private_pretrade_ack: bool,
    authority_digest: String,
    defmi_id: String,
    after_state_root: String,
    bindings: Vec<WireBinding>,
    signer_public: String,
    signature: String,
}

impl PretradeAcknowledgement {
    fn sorted_bindings(&self) -> Result<Vec<&PretradeReservationBinding>, String> {
        if self.bindings.is_empty() || self.bindings.len() > MAX_AUTHORITIES {
            return Err("pre-trade acknowledgement binding population is invalid".into());
        }
        let mut values = self.bindings.iter().collect::<Vec<_>>();
        values.sort_by_key(|value| (value.party, value.owner_index, value.direction as u8));
        if values.windows(2).any(|pair| {
            (pair[0].party, pair[0].owner_index, pair[0].direction as u8)
                == (pair[1].party, pair[1].owner_index, pair[1].direction as u8)
        }) {
            return Err("pre-trade acknowledgement repeats a reservation authority".into());
        }
        for value in &values {
            nonzero(&value.owner_handle, "reservation owner handle")?;
            CompressedRistretto(value.owner_handle)
                .decompress()
                .ok_or_else(|| "reservation owner handle is not canonical".to_string())?;
            for (name, id) in [
                ("facility id", &value.facility_id),
                ("reserve id", &value.reserve_id),
                ("mandate digest", &value.mandate_digest),
                ("amount commitment", &value.amount_commitment),
                ("reserve receipt", &value.reserve_receipt_digest),
            ] {
                nonzero(id, name)?;
            }
            if (value.party == ReservationParty::Maker) != (value.policy_digest != ZERO) {
                return Err("Maker/Taker policy binding is inconsistent".into());
            }
        }
        Ok(values)
    }

    pub fn unsigned(&self) -> Result<Vec<u8>, String> {
        nonzero(&self.authority_digest, "authority digest")?;
        nonzero(&self.defmi_id, "DeFMI id")?;
        nonzero(&self.after_state_root, "DeFMI state root")?;
        VerifyingKey::from_bytes(&self.signer_public)
            .map_err(|_| "pre-trade acknowledgement key is malformed".to_string())?;
        let bindings = self.sorted_bindings()?;
        let mut body = ACK_DOMAIN.to_vec();
        body.extend_from_slice(&self.authority_digest);
        body.extend_from_slice(&self.defmi_id);
        body.extend_from_slice(&self.after_state_root);
        body.extend_from_slice(&(bindings.len() as u32).to_be_bytes());
        for value in bindings {
            body.push(value.party as u8);
            body.extend_from_slice(&value.owner_index.to_be_bytes());
            body.push(value.direction as u8);
            for id in [
                &value.owner_handle,
                &value.facility_id,
                &value.reserve_id,
                &value.mandate_digest,
                &value.policy_digest,
                &value.amount_commitment,
                &value.reserve_receipt_digest,
            ] {
                body.extend_from_slice(id);
            }
        }
        body.extend_from_slice(&self.signer_public);
        Ok(body)
    }

    pub fn sign(mut self, key: &SigningKey) -> Result<Self, String> {
        if self.signer_public != key.verifying_key().to_bytes() {
            return Err("pre-trade acknowledgement signing key differs".into());
        }
        self.signature = key.try_sign(&self.unsigned()?)?;
        Ok(self)
    }

    pub fn verify(&self, trusted: &VerifyingKey) -> Result<(), String> {
        if self.signer_public != trusted.to_bytes() {
            return Err("pre-trade acknowledgement is not from the pinned DeFMI".into());
        }
        trusted
            .verify(&self.unsigned()?, &self.signature)
            .map_err(|_| "pre-trade acknowledgement signature is invalid".to_string())
    }

    pub fn digest(&self) -> Result<[u8; 32], String> {
        Ok(Sha256::new()
            .chain_update(self.unsigned()?)
            .chain_update(self.signature.to_bytes())
            .finalize()
            .into())
    }

    pub fn binding_for(
        &self,
        party: ReservationParty,
        owner_handle: &[u8; 32],
        direction: Direction,
    ) -> Result<&PretradeReservationBinding, String> {
        self.bindings
            .iter()
            .find(|value| {
                value.party == party
                    && value.owner_handle == *owner_handle
                    && value.direction == direction
            })
            .ok_or_else(|| "pre-trade acknowledgement lacks the selected reservation".into())
    }
}

fn ack_wire(value: &PretradeAcknowledgement) -> Result<WireAck, String> {
    value.unsigned()?;
    Ok(WireAck {
        version: ACK_VERSION,
        private_pretrade_ack: true,
        authority_digest: hex::encode(value.authority_digest),
        defmi_id: hex::encode(value.defmi_id),
        after_state_root: hex::encode(value.after_state_root),
        bindings: value
            .sorted_bindings()?
            .into_iter()
            .map(|binding| WireBinding {
                party: binding.party as u8,
                owner_index: binding.owner_index,
                direction: binding.direction as u8,
                owner_handle: hex::encode(binding.owner_handle),
                facility_id: hex::encode(binding.facility_id),
                reserve_id: hex::encode(binding.reserve_id),
                mandate_digest: hex::encode(binding.mandate_digest),
                policy_digest: hex::encode(binding.policy_digest),
                amount_commitment: hex::encode(binding.amount_commitment),
                reserve_receipt_digest: hex::encode(binding.reserve_receipt_digest),
            })
            .collect(),
        signer_public: hex::encode(value.signer_public),
        signature: hex::encode(value.signature.to_bytes()),
    })
}

fn ack_from_wire(value: WireAck) -> Result<PretradeAcknowledgement, String> {
    if value.version != ACK_VERSION
        || !value.private_pretrade_ack
        || value.bindings.is_empty()
        || value.bindings.len() > MAX_AUTHORITIES
    {
        return Err("pre-trade acknowledgement header is invalid".into());
    }
    let acknowledgement = PretradeAcknowledgement {
        authority_digest: parse32(&value.authority_digest, "acknowledged authority")?,
        defmi_id: parse32(&value.defmi_id, "acknowledged DeFMI")?,
        after_state_root: parse32(&value.after_state_root, "acknowledged state root")?,
        bindings: value
            .bindings
            .into_iter()
            .map(|wire| {
                Ok(PretradeReservationBinding {
                    party: ReservationParty::try_from(wire.party)?,
                    owner_index: wire.owner_index,
                    direction: direction(wire.direction)?,
                    owner_handle: parse32(&wire.owner_handle, "reservation owner")?,
                    facility_id: parse32(&wire.facility_id, "reservation facility")?,
                    reserve_id: parse32(&wire.reserve_id, "reservation id")?,
                    mandate_digest: parse32(&wire.mandate_digest, "reservation mandate")?,
                    policy_digest: parse32(&wire.policy_digest, "reservation policy")?,
                    amount_commitment: parse32(&wire.amount_commitment, "reservation amount")?,
                    reserve_receipt_digest: parse32(
                        &wire.reserve_receipt_digest,
                        "reservation receipt",
                    )?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?,
        signer_public: parse32(&value.signer_public, "acknowledgement signer")?,
        signature: Signature::from_bytes(&parse_signature(
            &value.signature,
            "acknowledgement signature",
        )?),
    };
    acknowledgement.unsigned()?;
    Ok(acknowledgement)
}

fn private_file(path: &Path) -> Result<Vec<u8>, String> {
    let metadata = path.metadata().map_err(|error| error.to_string())?;
    if !metadata.is_file()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.len() > MAX_FILE
    {
        return Err("pre-trade exchange must be a bounded private regular file".into());
    }
    fs::read(path).map_err(|error| error.to_string())
}

fn write_private(path: &Path, bytes: &[u8], prefix: &str) -> Result<(), String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    let temporary: PathBuf = parent.join(format!(".{prefix}-{}.tmp", rand::random::<u64>()));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|error| error.to_string())?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|error| error.to_string())?;
        fs::rename(&temporary, path).map_err(|error| error.to_string())?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|error| error.to_string())?;
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| error.to_string())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

pub fn write_authority_private(
    path: impl AsRef<Path>,
    value: &PretradeAuthorityBundle,
) -> Result<(), String> {
    let bytes =
        serde_json::to_vec_pretty(&authority_wire(value)?).map_err(|error| error.to_string())?;
    write_private(path.as_ref(), &bytes, "qomm-pretrade-authority")
}

pub fn read_authority_private(path: impl AsRef<Path>) -> Result<PretradeAuthorityBundle, String> {
    let value: WireAuthorityBundle = serde_json::from_slice(&private_file(path.as_ref())?)
        .map_err(|error| format!("pre-trade authority JSON is invalid: {error}"))?;
    authority_from_wire(value)
}

pub fn encode_ack(value: &PretradeAcknowledgement) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&ack_wire(value)?).map_err(|error| error.to_string())
}

pub fn decode_ack(bytes: &[u8]) -> Result<PretradeAcknowledgement, String> {
    let value: WireAck = serde_json::from_slice(bytes)
        .map_err(|error| format!("pre-trade acknowledgement JSON is invalid: {error}"))?;
    ack_from_wire(value)
}

pub fn write_ack_private(
    path: impl AsRef<Path>,
    value: &PretradeAcknowledgement,
) -> Result<(), String> {
    write_private(
        path.as_ref(),
        &serde_json::to_vec_pretty(&ack_wire(value)?).map_err(|error| error.to_string())?,
        "qomm-pretrade-ack",
    )
}

pub fn read_ack_private(path: impl AsRef<Path>) -> Result<PretradeAcknowledgement, String> {
    decode_ack(&private_file(path.as_ref())?)
}
