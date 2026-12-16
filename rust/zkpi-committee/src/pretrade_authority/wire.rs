use super::*;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireRegistry {
    cohort: String,
    registry_epoch: u64,
    expires_at: u64,
    points: Vec<String>,
    issuer: String,
    registry_id: String,
    signature: String,
}

impl WireRegistry {
    fn from_value(value: &SignedCohortRegistry) -> Self {
        Self {
            cohort: value.cohort.clone(),
            registry_epoch: value.registry_epoch,
            expires_at: value.expires_at,
            points: value
                .points
                .iter()
                .map(|point| hex::encode(point.compress().to_bytes()))
                .collect(),
            issuer: hex::encode(value.issuer.to_bytes()),
            registry_id: hex::encode(value.registry_id),
            signature: hex::encode(&value.signature),
        }
    }

    fn into_value(self) -> Result<SignedCohortRegistry, String> {
        Ok(SignedCohortRegistry {
            cohort: self.cohort,
            registry_epoch: self.registry_epoch,
            expires_at: self.expires_at,
            points: self
                .points
                .iter()
                .enumerate()
                .map(|(index, value)| point(value, &format!("registry point {index}")))
                .collect::<Result<Vec<_>, _>>()?,
            issuer: zkpi_proofs::kyb::KybIssuerKey::from_bytes(
                &hex::decode(&self.issuer).map_err(|_| "malformed registry issuer".to_string())?,
            )
            .map_err(|_| "registry issuer is malformed".to_string())?,
            registry_id: parse32(&self.registry_id, "registry id")?,
            signature: hex::decode(&self.signature)
                .map_err(|_| "malformed registry signature".to_string())?,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WirePresentation {
    cohort: String,
    registry_id: String,
    scope: String,
    context_hash: String,
    nullifier: String,
    challenges: Vec<String>,
    responses: Vec<String>,
}

impl WirePresentation {
    fn from_value(value: &KybPresentation) -> Self {
        Self {
            cohort: value.cohort.clone(),
            registry_id: hex::encode(value.registry_id),
            scope: hex::encode(&value.scope),
            context_hash: hex::encode(value.context_hash),
            nullifier: hex::encode(value.proof.nullifier.compress().to_bytes()),
            challenges: value
                .proof
                .challenges
                .iter()
                .map(|value| hex::encode(value.to_bytes()))
                .collect(),
            responses: value
                .proof
                .responses
                .iter()
                .map(|value| hex::encode(value.to_bytes()))
                .collect(),
        }
    }

    fn into_value(self) -> Result<KybPresentation, String> {
        let challenges = self
            .challenges
            .iter()
            .enumerate()
            .map(|(index, value)| scalar(value, &format!("membership challenge {index}")))
            .collect::<Result<Vec<_>, _>>()?;
        let responses = self
            .responses
            .iter()
            .enumerate()
            .map(|(index, value)| scalar(value, &format!("membership response {index}")))
            .collect::<Result<Vec<_>, _>>()?;
        if challenges.is_empty() || challenges.len() != responses.len() {
            return Err("membership proof response population is invalid".into());
        }
        Ok(KybPresentation {
            cohort: self.cohort,
            registry_id: parse32(&self.registry_id, "presentation registry id")?,
            scope: hex::decode(&self.scope)
                .map_err(|_| "presentation scope is malformed".to_string())?,
            context_hash: parse32(&self.context_hash, "presentation context")?,
            proof: MembershipProof {
                nullifier: point(&self.nullifier, "presentation nullifier")?,
                challenges,
                responses,
            },
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireMakerMandate {
    venue_id: String,
    defmi_id: String,
    policy_digest: String,
    policy_version: u64,
    asset_id: String,
    direction: u8,
    reserve_id: String,
    maximum_amount_commitment: String,
    maker_handle: String,
    entity_commitment: String,
    kyb_presentation_digest: String,
    valid_from: u64,
    valid_until: u64,
    auto_execute: bool,
    maker_public: String,
    signature: String,
}

impl WireMakerMandate {
    fn from_value(value: &MakerPolicyMandate) -> Self {
        Self {
            venue_id: hex::encode(value.venue_id),
            defmi_id: hex::encode(value.defmi_id),
            policy_digest: hex::encode(value.policy_digest),
            policy_version: value.policy_version,
            asset_id: hex::encode(value.asset_id),
            direction: value.direction as u8,
            reserve_id: hex::encode(value.reserve_id),
            maximum_amount_commitment: hex::encode(value.maximum_amount_commitment),
            maker_handle: hex::encode(value.maker_handle),
            entity_commitment: hex::encode(value.entity_commitment),
            kyb_presentation_digest: hex::encode(value.kyb_presentation_digest),
            valid_from: value.valid_from,
            valid_until: value.valid_until,
            auto_execute: value.auto_execute,
            maker_public: hex::encode(value.maker_public),
            signature: hex::encode(value.signature.to_bytes()),
        }
    }

    fn into_value(self) -> Result<MakerPolicyMandate, String> {
        let value = MakerPolicyMandate {
            venue_id: parse32(&self.venue_id, "Maker venue")?,
            defmi_id: parse32(&self.defmi_id, "Maker DeFMI")?,
            policy_digest: parse32(&self.policy_digest, "Maker policy")?,
            policy_version: self.policy_version,
            asset_id: parse32(&self.asset_id, "Maker asset")?,
            direction: direction(self.direction)?,
            reserve_id: parse32(&self.reserve_id, "Maker reserve")?,
            maximum_amount_commitment: parse32(
                &self.maximum_amount_commitment,
                "Maker maximum amount",
            )?,
            maker_handle: parse32(&self.maker_handle, "Maker handle")?,
            entity_commitment: parse32(&self.entity_commitment, "Maker entity")?,
            kyb_presentation_digest: parse32(
                &self.kyb_presentation_digest,
                "Maker KYB presentation",
            )?,
            valid_from: self.valid_from,
            valid_until: self.valid_until,
            auto_execute: self.auto_execute,
            maker_public: parse32(&self.maker_public, "Maker public key")?,
            signature: Signature::from_bytes(&parse_signature(&self.signature, "Maker signature")?),
        };
        value.unsigned()?;
        Ok(value)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireTakerMandate {
    venue_id: String,
    defmi_id: String,
    rfq_nullifier: String,
    asset_id: String,
    reserve_asset_id: String,
    direction: u8,
    quantity_commitment: String,
    limit_price_commitment: String,
    maximum_fee_commitment: String,
    maximum_amount_commitment: String,
    reserve_id: String,
    taker_handle: String,
    entity_commitment: String,
    kyb_presentation_digest: String,
    admission_ticket_id: String,
    admission_slot: u64,
    fill_mask_commitment: String,
    deadline: u64,
    allow_partial: bool,
    auto_settle: bool,
    taker_public: String,
    signature: String,
}

impl WireTakerMandate {
    fn from_value(value: &TakerExecutionMandate) -> Self {
        Self {
            venue_id: hex::encode(value.venue_id),
            defmi_id: hex::encode(value.defmi_id),
            rfq_nullifier: hex::encode(value.rfq_nullifier),
            asset_id: hex::encode(value.asset_id),
            reserve_asset_id: hex::encode(value.reserve_asset_id),
            direction: value.direction as u8,
            quantity_commitment: hex::encode(value.quantity_commitment),
            limit_price_commitment: hex::encode(value.limit_price_commitment),
            maximum_fee_commitment: hex::encode(value.maximum_fee_commitment),
            maximum_amount_commitment: hex::encode(value.maximum_amount_commitment),
            reserve_id: hex::encode(value.reserve_id),
            taker_handle: hex::encode(value.taker_handle),
            entity_commitment: hex::encode(value.entity_commitment),
            kyb_presentation_digest: hex::encode(value.kyb_presentation_digest),
            admission_ticket_id: hex::encode(value.admission_ticket_id),
            admission_slot: value.admission_slot,
            fill_mask_commitment: hex::encode(value.fill_mask_commitment),
            deadline: value.deadline,
            allow_partial: value.allow_partial,
            auto_settle: value.auto_settle,
            taker_public: hex::encode(value.taker_public),
            signature: hex::encode(value.signature.to_bytes()),
        }
    }

    fn into_value(self) -> Result<TakerExecutionMandate, String> {
        let value = TakerExecutionMandate {
            venue_id: parse32(&self.venue_id, "Taker venue")?,
            defmi_id: parse32(&self.defmi_id, "Taker DeFMI")?,
            rfq_nullifier: parse32(&self.rfq_nullifier, "Taker RFQ")?,
            asset_id: parse32(&self.asset_id, "Taker asset")?,
            reserve_asset_id: parse32(&self.reserve_asset_id, "Taker reserve asset")?,
            direction: direction(self.direction)?,
            quantity_commitment: parse32(&self.quantity_commitment, "Taker quantity")?,
            limit_price_commitment: parse32(&self.limit_price_commitment, "Taker limit")?,
            maximum_fee_commitment: parse32(&self.maximum_fee_commitment, "Taker fee")?,
            maximum_amount_commitment: parse32(
                &self.maximum_amount_commitment,
                "Taker maximum amount",
            )?,
            reserve_id: parse32(&self.reserve_id, "Taker reserve")?,
            taker_handle: parse32(&self.taker_handle, "Taker handle")?,
            entity_commitment: parse32(&self.entity_commitment, "Taker entity")?,
            kyb_presentation_digest: parse32(
                &self.kyb_presentation_digest,
                "Taker KYB presentation",
            )?,
            admission_ticket_id: parse32(&self.admission_ticket_id, "Taker ticket")?,
            admission_slot: self.admission_slot,
            fill_mask_commitment: parse32(
                &self.fill_mask_commitment,
                "Taker fill mask commitment",
            )?,
            deadline: self.deadline,
            allow_partial: self.allow_partial,
            auto_settle: self.auto_settle,
            taker_public: parse32(&self.taker_public, "Taker public key")?,
            signature: Signature::from_bytes(&parse_signature(&self.signature, "Taker signature")?),
        };
        value.unsigned()?;
        Ok(value)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireOpening {
    amount: u64,
    blinding: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireMakerAuthority {
    maker_index: u16,
    mandate: WireMakerMandate,
    identity_context: String,
    presentation: WirePresentation,
    acceptance_opening: WireOpening,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireTakerAuthority {
    client_index: u16,
    mandate: WireTakerMandate,
    identity_context: String,
    presentation: WirePresentation,
    acceptance_opening: WireOpening,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireAuthorityBundle {
    version: u8,
    private_pretrade_authority: bool,
    acceptance_only_openings: bool,
    created_at: u64,
    venue_id: String,
    defmi_id: String,
    traded_asset_id: String,
    cash_asset_id: String,
    identity_scope: String,
    required_cohort: String,
    identity_provider: String,
    identity_evidence_digest: String,
    registry: WireRegistry,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    admission: Option<WireAdmission>,
    settlement_verifier: WireSettlementVerifier,
    makers: Vec<WireMakerAuthority>,
    takers: Vec<WireTakerAuthority>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireSettlementVerifier {
    epoch: u64,
    quote_registry_digest: String,
    quote_eligibility_bits: u16,
    quote_span_bits: u16,
    amount_bits: u16,
    price_bits: u16,
    max_horizon: u64,
    frost_public: String,
    pq_committee: zkpi::QuorumPolicy,
    valid_from: u64,
    valid_until: u64,
}

pub(super) fn settlement_verifier_wire(
    value: &PretradeSettlementVerifier,
) -> Result<WireSettlementVerifier, String> {
    if value.epoch == 0
        || value.quote_registry_digest == ZERO
        || value.quote_eligibility_bits == 0
        || value.quote_eligibility_bits > 62
        || value.quote_span_bits == 0
        || value.quote_span_bits > 64
        || value.amount_bits == 0
        || value.amount_bits > 64
        || value.price_bits == 0
        || value.price_bits > 64
        || value.max_horizon == 0
        || value.valid_from == 0
        || value.valid_until < value.valid_from
    {
        return Err("pre-trade settlement verifier is outside its bounds".into());
    }
    let frost_public = value
        .frost_public
        .serialize()
        .map_err(|_| "pre-trade FROST public package serialization failed".to_string())?;
    if frost_public.is_empty() || frost_public.len() > 64 * 1024 {
        return Err("pre-trade FROST public package is outside its bound".into());
    }
    zkpi::validate_settlement_committee(&value.pq_committee, &value.frost_public)
        .map_err(str::to_string)?;
    Ok(WireSettlementVerifier {
        epoch: value.epoch,
        quote_registry_digest: hex::encode(value.quote_registry_digest),
        quote_eligibility_bits: value.quote_eligibility_bits,
        quote_span_bits: value.quote_span_bits,
        amount_bits: value.amount_bits,
        price_bits: value.price_bits,
        max_horizon: value.max_horizon,
        frost_public: hex::encode(frost_public),
        pq_committee: value.pq_committee.clone(),
        valid_from: value.valid_from,
        valid_until: value.valid_until,
    })
}

pub(super) fn settlement_verifier_from_wire(
    value: WireSettlementVerifier,
) -> Result<PretradeSettlementVerifier, String> {
    let frost_public_raw = hex::decode(value.frost_public)
        .map_err(|_| "pre-trade FROST public package is not hexadecimal".to_string())?;
    let result = PretradeSettlementVerifier {
        epoch: value.epoch,
        quote_registry_digest: parse32(&value.quote_registry_digest, "quote registry digest")?,
        quote_eligibility_bits: value.quote_eligibility_bits,
        quote_span_bits: value.quote_span_bits,
        amount_bits: value.amount_bits,
        price_bits: value.price_bits,
        max_horizon: value.max_horizon,
        frost_public: frost::keys::PublicKeyPackage::deserialize(&frost_public_raw)
            .map_err(|_| "pre-trade FROST public package is invalid".to_string())?,
        pq_committee: value.pq_committee,
        valid_from: value.valid_from,
        valid_until: value.valid_until,
    };
    let canonical = settlement_verifier_wire(&result)?;
    if canonical.frost_public != hex::encode(frost_public_raw) {
        return Err("pre-trade FROST public package is not canonical".into());
    }
    Ok(result)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireAdmissionAttestation {
    node: u16,
    slot: u64,
    sequence: u64,
    principal_digest: String,
    ticket_id: String,
    claim_digest: String,
    batch_digest: String,
    order_digest: String,
    signature: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireAdmission {
    epoch: u64,
    node_keys: Vec<String>,
    lanes: Vec<Vec<WireAdmissionAttestation>>,
}

pub(super) fn admission_wire(value: &PretradeAdmission) -> Result<WireAdmission, String> {
    if value.epoch == 0
        || value.node_keys.len() != COMMITTEE_NODES
        || value.lanes.is_empty()
        || value.lanes.len() > MAX_AUTHORITIES
    {
        return Err("pre-trade admission population is invalid".into());
    }
    let keys = value
        .node_keys
        .iter()
        .map(|raw| {
            VerifyingKey::from_bytes(raw)
                .map_err(|_| "pre-trade admission key is malformed".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut certified = value
        .lanes
        .iter()
        .map(|lane| verify_admission_lane(lane, &keys))
        .collect::<Result<Vec<_>, _>>()?;
    certified.sort_by_key(|lane| lane.sequence);
    if certified
        .iter()
        .enumerate()
        .any(|(index, lane)| lane.sequence != index as u64 + 1)
    {
        return Err("pre-trade admission lanes are incomplete or reordered".into());
    }
    Ok(WireAdmission {
        epoch: value.epoch,
        node_keys: value.node_keys.iter().map(hex::encode).collect(),
        lanes: value
            .lanes
            .iter()
            .map(|lane| {
                lane.iter()
                    .map(|entry| {
                        entry.unsigned()?;
                        Ok(WireAdmissionAttestation {
                            node: entry.node,
                            slot: entry.slot,
                            sequence: entry.sequence,
                            principal_digest: hex::encode(entry.principal_digest),
                            ticket_id: hex::encode(entry.ticket_id),
                            claim_digest: hex::encode(entry.claim_digest),
                            batch_digest: hex::encode(entry.batch_digest),
                            order_digest: hex::encode(entry.order_digest),
                            signature: hex::encode(entry.signature.to_bytes()),
                        })
                    })
                    .collect()
            })
            .collect::<Result<Vec<Vec<_>>, String>>()?,
    })
}

pub(super) fn admission_from_wire(value: WireAdmission) -> Result<PretradeAdmission, String> {
    let result = PretradeAdmission {
        epoch: value.epoch,
        node_keys: value
            .node_keys
            .iter()
            .map(|value| parse32(value, "admission node key"))
            .collect::<Result<Vec<_>, _>>()?,
        lanes: value
            .lanes
            .into_iter()
            .map(|lane| {
                lane.into_iter()
                    .map(|entry| {
                        let attestation = NodeAdmissionAttestation {
                            node: entry.node,
                            slot: entry.slot,
                            sequence: entry.sequence,
                            principal_digest: parse32(
                                &entry.principal_digest,
                                "admission principal",
                            )?,
                            ticket_id: parse32(&entry.ticket_id, "admission ticket")?,
                            claim_digest: parse32(&entry.claim_digest, "admission claim")?,
                            batch_digest: parse32(&entry.batch_digest, "admission batch")?,
                            order_digest: parse32(&entry.order_digest, "admission order")?,
                            signature: Signature::from_bytes(&parse_signature(
                                &entry.signature,
                                "admission signature",
                            )?),
                        };
                        attestation.unsigned()?;
                        Ok(attestation)
                    })
                    .collect()
            })
            .collect::<Result<Vec<Vec<_>>, String>>()?,
    };
    admission_wire(&result)?;
    Ok(result)
}

pub(super) fn authority_wire(
    value: &PretradeAuthorityBundle,
) -> Result<WireAuthorityBundle, String> {
    if value.created_at == 0
        || value.identity_scope.is_empty()
        || value.required_cohort.is_empty()
        || value.identity_provider.is_empty()
        || value.identity_evidence_digest == [0; 32]
        || value.makers.is_empty()
        || value.takers.is_empty()
        || value.makers.len() + value.takers.len() > MAX_AUTHORITIES
    {
        return Err("pre-trade authority population or metadata is invalid".into());
    }
    for (name, id) in [
        ("venue", &value.venue_id),
        ("DeFMI", &value.defmi_id),
        ("traded asset", &value.traded_asset_id),
        ("cash asset", &value.cash_asset_id),
    ] {
        nonzero(id, name)?;
    }
    Ok(WireAuthorityBundle {
        version: AUTHORITY_VERSION,
        private_pretrade_authority: true,
        acceptance_only_openings: true,
        created_at: value.created_at,
        venue_id: hex::encode(value.venue_id),
        defmi_id: hex::encode(value.defmi_id),
        traded_asset_id: hex::encode(value.traded_asset_id),
        cash_asset_id: hex::encode(value.cash_asset_id),
        identity_scope: hex::encode(&value.identity_scope),
        required_cohort: value.required_cohort.clone(),
        identity_provider: value.identity_provider.clone(),
        identity_evidence_digest: hex::encode(value.identity_evidence_digest),
        registry: WireRegistry::from_value(&value.registry),
        admission: value.admission.as_ref().map(admission_wire).transpose()?,
        settlement_verifier: settlement_verifier_wire(&value.settlement_verifier)?,
        makers: value
            .makers
            .iter()
            .map(|authority| WireMakerAuthority {
                maker_index: authority.maker_index,
                mandate: WireMakerMandate::from_value(&authority.mandate),
                identity_context: hex::encode(&authority.identity_context),
                presentation: WirePresentation::from_value(&authority.presentation),
                acceptance_opening: WireOpening {
                    amount: authority.acceptance_opening.amount,
                    blinding: hex::encode(authority.acceptance_opening.blinding.to_bytes()),
                },
            })
            .collect(),
        takers: value
            .takers
            .iter()
            .map(|authority| WireTakerAuthority {
                client_index: authority.client_index,
                mandate: WireTakerMandate::from_value(&authority.mandate),
                identity_context: hex::encode(&authority.identity_context),
                presentation: WirePresentation::from_value(&authority.presentation),
                acceptance_opening: WireOpening {
                    amount: authority.acceptance_opening.amount,
                    blinding: hex::encode(authority.acceptance_opening.blinding.to_bytes()),
                },
            })
            .collect(),
    })
}

pub(super) fn authority_from_wire(
    value: WireAuthorityBundle,
) -> Result<PretradeAuthorityBundle, String> {
    if value.version != AUTHORITY_VERSION
        || !value.private_pretrade_authority
        || !value.acceptance_only_openings
        || value.makers.is_empty()
        || value.takers.is_empty()
        || value.makers.len() + value.takers.len() > MAX_AUTHORITIES
    {
        return Err("pre-trade authority header is invalid".into());
    }
    let mut maker_keys = BTreeSet::new();
    let makers = value
        .makers
        .into_iter()
        .map(|wire| {
            let mandate = wire.mandate.into_value()?;
            if !maker_keys.insert((wire.maker_index, mandate.direction as u8)) {
                return Err("pre-trade authority repeats a Maker direction".into());
            }
            Ok(MakerPretradeAuthority {
                maker_index: wire.maker_index,
                mandate,
                identity_context: hex::decode(wire.identity_context)
                    .map_err(|_| "Maker identity context is malformed".to_string())?,
                presentation: wire.presentation.into_value()?,
                acceptance_opening: AcceptanceOpening {
                    amount: wire.acceptance_opening.amount,
                    blinding: scalar(
                        &wire.acceptance_opening.blinding,
                        "Maker reservation blinding",
                    )?,
                },
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let mut taker_keys = BTreeSet::new();
    let takers = value
        .takers
        .into_iter()
        .map(|wire| {
            if !taker_keys.insert(wire.client_index) {
                return Err("pre-trade authority repeats a Taker client".into());
            }
            Ok(TakerPretradeAuthority {
                client_index: wire.client_index,
                mandate: wire.mandate.into_value()?,
                identity_context: hex::decode(wire.identity_context)
                    .map_err(|_| "Taker identity context is malformed".to_string())?,
                presentation: wire.presentation.into_value()?,
                acceptance_opening: AcceptanceOpening {
                    amount: wire.acceptance_opening.amount,
                    blinding: scalar(
                        &wire.acceptance_opening.blinding,
                        "Taker reservation blinding",
                    )?,
                },
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let result = PretradeAuthorityBundle {
        created_at: value.created_at,
        venue_id: parse32(&value.venue_id, "authority venue")?,
        defmi_id: parse32(&value.defmi_id, "authority DeFMI")?,
        traded_asset_id: parse32(&value.traded_asset_id, "authority traded asset")?,
        cash_asset_id: parse32(&value.cash_asset_id, "authority cash asset")?,
        identity_scope: hex::decode(&value.identity_scope)
            .map_err(|_| "authority identity scope is malformed".to_string())?,
        required_cohort: value.required_cohort,
        identity_provider: value.identity_provider,
        identity_evidence_digest: parse32(
            &value.identity_evidence_digest,
            "external identity evidence",
        )?,
        registry: value.registry.into_value()?,
        admission: value.admission.map(admission_from_wire).transpose()?,
        settlement_verifier: settlement_verifier_from_wire(value.settlement_verifier)?,
        makers,
        takers,
    };
    authority_wire(&result)?;
    Ok(result)
}
