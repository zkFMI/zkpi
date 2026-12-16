use super::*;

/// One resident node's signed statement that a legal-entity principal
/// submitted a particular pre-trade mandate commitment in a fixed slot.
///
/// `claim_digest` is opaque to the node.  For a real RFQ it is the digest of
/// the Taker's already-signed execution mandate; cover traffic uses an equally
/// sized random digest.  The statement is produced only after the slot closes,
/// so a coordinator cannot replace the mandate after seeing the quote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeAdmissionAttestation {
    pub node: u16,
    pub slot: u64,
    pub sequence: u64,
    pub principal_digest: [u8; 32],
    pub ticket_id: [u8; 32],
    pub claim_digest: [u8; 32],
    pub batch_digest: [u8; 32],
    pub order_digest: [u8; 32],
    pub signature: Signature,
}

impl NodeAdmissionAttestation {
    pub fn unsigned(&self) -> Result<Vec<u8>, String> {
        if usize::from(self.node) >= COMMITTEE_NODES
            || self.sequence == 0
            || self.sequence > i64::MAX as u64
            || self.slot > i64::MAX as u64
            || [
                self.principal_digest,
                self.ticket_id,
                self.claim_digest,
                self.batch_digest,
                self.order_digest,
            ]
            .contains(&ZERO)
        {
            return Err("node admission attestation is incomplete".into());
        }
        let mut body = Vec::with_capacity(NODE_ADMISSION_DOMAIN.len() + 2 + 16 + 32 * 5);
        body.extend_from_slice(NODE_ADMISSION_DOMAIN);
        body.extend_from_slice(&self.node.to_be_bytes());
        body.extend_from_slice(&self.slot.to_be_bytes());
        body.extend_from_slice(&self.sequence.to_be_bytes());
        body.extend_from_slice(&self.principal_digest);
        body.extend_from_slice(&self.ticket_id);
        body.extend_from_slice(&self.claim_digest);
        body.extend_from_slice(&self.batch_digest);
        body.extend_from_slice(&self.order_digest);
        Ok(body)
    }

    pub fn sign(mut self, key: &SigningKey) -> Result<Self, String> {
        self.signature = key.try_sign(&self.unsigned()?)?;
        Ok(self)
    }

    pub fn verify(&self, key: &VerifyingKey) -> bool {
        self.unsigned()
            .is_ok_and(|body| key.verify(&body, &self.signature).is_ok())
    }
}

/// Canonical fixed-width wire used to carry one complete seven-node admission
/// lane from the MPC services to DeFMI.  It contains only digests and node
/// signatures; the legal-entity identifier and RFQ fields are not serialized.
pub fn encode_admission_attestations(
    attestations: &[NodeAdmissionAttestation],
) -> Result<Vec<u8>, String> {
    if attestations.len() != COMMITTEE_NODES {
        return Err("admission attestation wire needs exactly seven nodes".into());
    }
    let mut values = attestations.to_vec();
    values.sort_by_key(|value| value.node);
    let mut out = Vec::with_capacity(ADMISSION_WIRE_MAGIC.len() + 2 + values.len() * 242);
    out.extend_from_slice(ADMISSION_WIRE_MAGIC);
    out.extend_from_slice(&(values.len() as u16).to_be_bytes());
    for value in values {
        value.unsigned()?;
        out.extend_from_slice(&value.node.to_be_bytes());
        out.extend_from_slice(&value.slot.to_be_bytes());
        out.extend_from_slice(&value.sequence.to_be_bytes());
        for digest in [
            value.principal_digest,
            value.ticket_id,
            value.claim_digest,
            value.batch_digest,
            value.order_digest,
        ] {
            out.extend_from_slice(&digest);
        }
        out.extend_from_slice(&value.signature.to_bytes());
    }
    Ok(out)
}

pub fn decode_admission_attestations(raw: &[u8]) -> Result<Vec<NodeAdmissionAttestation>, String> {
    const RECORD_BYTES: usize = 2 + 8 + 8 + 32 * 5 + SIGNATURE_BYTES;
    let header = ADMISSION_WIRE_MAGIC.len() + 2;
    if raw.len() < header || &raw[..ADMISSION_WIRE_MAGIC.len()] != ADMISSION_WIRE_MAGIC {
        return Err("admission attestation wire has an invalid header".into());
    }
    let count = u16::from_be_bytes(
        raw[ADMISSION_WIRE_MAGIC.len()..header]
            .try_into()
            .expect("two-byte admission count"),
    ) as usize;
    if count != COMMITTEE_NODES || raw.len() != header + count * RECORD_BYTES {
        return Err("admission attestation wire has the wrong population or length".into());
    }
    let mut offset = header;
    let mut take = |length: usize| {
        let value = &raw[offset..offset + length];
        offset += length;
        value
    };
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        let node = u16::from_be_bytes(take(2).try_into().expect("two-byte node"));
        let slot = u64::from_be_bytes(take(8).try_into().expect("eight-byte slot"));
        let sequence = u64::from_be_bytes(take(8).try_into().expect("eight-byte sequence"));
        let mut digest = || -> [u8; 32] { take(32).try_into().expect("32-byte digest") };
        let value = NodeAdmissionAttestation {
            node,
            slot,
            sequence,
            principal_digest: digest(),
            ticket_id: digest(),
            claim_digest: digest(),
            batch_digest: digest(),
            order_digest: digest(),
            signature: Signature::try_from(take(SIGNATURE_BYTES))
                .map_err(|error| error.to_string())?,
        };
        value.unsigned()?;
        values.push(value);
    }
    if values
        .iter()
        .enumerate()
        .any(|(expected, value)| usize::from(value.node) != expected)
    {
        return Err("admission attestation wire is not in canonical node order".into());
    }
    Ok(values)
}

/// One resident node's signed public receipt for an approved MP-SPDZ run.
/// Digests bind the node-local stdout, stderr and proof persistence bytes;
/// secret shares, local paths and clear quote values never enter this record.
#[derive(Clone, Debug)]
pub struct NodeExecutionAttestation {
    pub node: u16,
    pub slot: u64,
    pub lane: u64,
    pub batch_digest: [u8; 32],
    pub source_digest: [u8; 32],
    pub state_generation: u64,
    pub frame_count: u64,
    pub input_count: u64,
    pub stdout_digest: [u8; 32],
    pub stderr_digest: [u8; 32],
    pub persistence_digest: [u8; 32],
    pub receipt_digest: [u8; 32],
    pub signature: Signature,
}

impl NodeExecutionAttestation {
    pub fn recompute_receipt_digest(&self) -> Result<[u8; 32], String> {
        let slot = u32::try_from(self.slot)
            .map_err(|_| "execution receipt slot is outside the MPC range".to_string())?;
        let mut hash = Sha256::new();
        hash.update(EXECUTION_RECEIPT_DOMAIN);
        hash.update(self.node.to_be_bytes());
        hash.update(slot.to_be_bytes());
        hash.update(self.lane.to_be_bytes());
        hash.update(self.batch_digest);
        hash.update(self.source_digest);
        hash.update(self.state_generation.to_be_bytes());
        hash.update(self.frame_count.to_be_bytes());
        hash.update(self.input_count.to_be_bytes());
        hash.update(self.stdout_digest);
        hash.update(self.stderr_digest);
        hash.update(self.persistence_digest);
        Ok(hash.finalize().into())
    }

    pub fn unsigned(&self) -> Result<Vec<u8>, String> {
        if usize::from(self.node) >= COMMITTEE_NODES
            || self.lane > 4095
            || self.state_generation == 0
            || !(1..=4096).contains(&self.frame_count)
            || self.input_count == 0
            || self.input_count > 1_000_000
            || [
                self.batch_digest,
                self.source_digest,
                self.stdout_digest,
                self.stderr_digest,
                self.persistence_digest,
                self.receipt_digest,
            ]
            .contains(&ZERO)
            || self.recompute_receipt_digest()? != self.receipt_digest
        {
            return Err("node execution attestation is incomplete or inconsistent".into());
        }
        let mut body = Vec::with_capacity(NODE_EXECUTION_DOMAIN.len() + 2 + 8 * 6 + 32 * 6);
        body.extend_from_slice(NODE_EXECUTION_DOMAIN);
        body.extend_from_slice(&self.node.to_be_bytes());
        body.extend_from_slice(&self.slot.to_be_bytes());
        body.extend_from_slice(&self.lane.to_be_bytes());
        body.extend_from_slice(&self.batch_digest);
        body.extend_from_slice(&self.source_digest);
        body.extend_from_slice(&self.state_generation.to_be_bytes());
        body.extend_from_slice(&self.frame_count.to_be_bytes());
        body.extend_from_slice(&self.input_count.to_be_bytes());
        body.extend_from_slice(&self.stdout_digest);
        body.extend_from_slice(&self.stderr_digest);
        body.extend_from_slice(&self.persistence_digest);
        body.extend_from_slice(&self.receipt_digest);
        Ok(body)
    }

    pub fn sign(mut self, key: &SigningKey) -> Result<Self, String> {
        self.signature = key.try_sign(&self.unsigned()?)?;
        Ok(self)
    }

    pub fn verify(&self, key: &VerifyingKey) -> bool {
        self.unsigned()
            .is_ok_and(|body| key.verify(&body, &self.signature).is_ok())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertifiedExecutionLane {
    pub slot: u64,
    pub lane: u64,
    pub cluster_digest: [u8; 32],
    pub source_digest: [u8; 32],
    pub digest: [u8; 32],
}

/// Verify exactly one signed receipt per resident node and bind the proof
/// persistence files to the same sealed batch that was admitted for the slot.
pub fn verify_execution_lane(
    attestations: &[NodeExecutionAttestation],
    trusted_node_keys: &[VerifyingKey],
    order_digest: [u8; 32],
) -> Result<CertifiedExecutionLane, String> {
    if attestations.len() != COMMITTEE_NODES || trusted_node_keys.len() != COMMITTEE_NODES {
        return Err("execution lane needs exactly seven attestations and trusted keys".into());
    }
    let mut ordered = attestations.to_vec();
    ordered.sort_by_key(|value| value.node);
    for (expected, value) in ordered.iter().enumerate() {
        if usize::from(value.node) != expected || !value.verify(&trusted_node_keys[expected]) {
            return Err("execution lane contains an unknown, duplicate, or invalid node".into());
        }
    }
    derive_execution_lane(&ordered, order_digest)
}

/// Derive the public execution-lane digest from deterministic MPC receipt
/// fields before proof parties sign them. This is a transcript construction,
/// not a certification: callers must still use [`verify_execution_lane`] on
/// the signed receipts before accepting an execution.
pub fn derive_execution_lane(
    attestations: &[NodeExecutionAttestation],
    order_digest: [u8; 32],
) -> Result<CertifiedExecutionLane, String> {
    if attestations.len() != COMMITTEE_NODES {
        return Err("execution lane needs exactly seven receipt statements".into());
    }
    let mut ordered = attestations.to_vec();
    ordered.sort_by_key(|value| value.node);
    for (expected, value) in ordered.iter().enumerate() {
        if usize::from(value.node) != expected || value.unsigned().is_err() {
            return Err("execution lane contains an incomplete or duplicate receipt".into());
        }
    }
    let first = &ordered[0];
    if ordered.iter().skip(1).any(|value| {
        value.slot != first.slot
            || value.lane != first.lane
            || value.source_digest != first.source_digest
            || value.state_generation != first.state_generation
            || value.frame_count != first.frame_count
            || value.input_count != first.input_count
    }) {
        return Err("resident nodes disagree on the execution slot, source, or shape".into());
    }
    let slot = u32::try_from(first.slot)
        .map_err(|_| "execution lane slot is outside the resident-node range".to_string())?;
    let node_batches = ordered
        .iter()
        .map(|value| (value.node, value.batch_digest))
        .collect::<Vec<_>>();
    let cluster_digest = cluster_batch_digest(slot, order_digest, &node_batches)?;
    let mut hash = Sha256::new();
    hash.update(EXECUTION_LANE_DOMAIN);
    hash.update(first.slot.to_be_bytes());
    hash.update(first.lane.to_be_bytes());
    hash.update(cluster_digest);
    hash.update(first.source_digest);
    hash.update(first.state_generation.to_be_bytes());
    hash.update(first.frame_count.to_be_bytes());
    hash.update(first.input_count.to_be_bytes());
    for value in &ordered {
        hash.update(value.node.to_be_bytes());
        hash.update(value.receipt_digest);
    }
    Ok(CertifiedExecutionLane {
        slot: first.slot,
        lane: first.lane,
        cluster_digest,
        source_digest: first.source_digest,
        digest: hash.finalize().into(),
    })
}

pub(super) fn encode_execution_attestation_wire(
    attestations: &[NodeExecutionAttestation],
) -> Result<Vec<u8>, String> {
    let mut values = attestations.to_vec();
    values.sort_by_key(|value| value.node);
    let mut out = Vec::with_capacity(EXECUTION_WIRE_MAGIC.len() + 2 + values.len() * 346);
    out.extend_from_slice(EXECUTION_WIRE_MAGIC);
    out.extend_from_slice(&(values.len() as u16).to_be_bytes());
    for value in values {
        value.unsigned()?;
        out.extend_from_slice(&value.node.to_be_bytes());
        out.extend_from_slice(&value.slot.to_be_bytes());
        out.extend_from_slice(&value.lane.to_be_bytes());
        for digest in [
            value.batch_digest,
            value.source_digest,
            value.stdout_digest,
            value.stderr_digest,
            value.persistence_digest,
            value.receipt_digest,
        ] {
            out.extend_from_slice(&digest);
        }
        out.extend_from_slice(&value.state_generation.to_be_bytes());
        out.extend_from_slice(&value.frame_count.to_be_bytes());
        out.extend_from_slice(&value.input_count.to_be_bytes());
        out.extend_from_slice(&value.signature.to_bytes());
    }
    Ok(out)
}

pub fn encode_execution_attestations(
    attestations: &[NodeExecutionAttestation],
) -> Result<Vec<u8>, String> {
    if attestations.len() != COMMITTEE_NODES {
        return Err("execution attestation wire needs exactly seven nodes".into());
    }
    encode_execution_attestation_wire(attestations)
}

/// Encode one node-local execution attestation for transport to the proof
/// coordinator.  This is deliberately distinct from the canonical seven-node
/// bundle accepted by DeFMI.
pub fn encode_node_execution_attestation(
    attestation: &NodeExecutionAttestation,
) -> Result<Vec<u8>, String> {
    encode_execution_attestation_wire(std::slice::from_ref(attestation))
}

pub(super) fn decode_execution_attestation_wire(
    raw: &[u8],
    expected_count: usize,
) -> Result<Vec<NodeExecutionAttestation>, String> {
    const RECORD_BYTES: usize = 2 + 8 + 8 + 32 * 6 + 8 * 3 + SIGNATURE_BYTES;
    let header = EXECUTION_WIRE_MAGIC.len() + 2;
    if raw.len() < header || &raw[..EXECUTION_WIRE_MAGIC.len()] != EXECUTION_WIRE_MAGIC {
        return Err("execution attestation wire has an invalid header".into());
    }
    let count = u16::from_be_bytes(
        raw[EXECUTION_WIRE_MAGIC.len()..header]
            .try_into()
            .expect("two-byte execution count"),
    ) as usize;
    if count != expected_count || raw.len() != header + count * RECORD_BYTES {
        return Err("execution attestation wire has the wrong population or length".into());
    }
    let mut offset = header;
    let mut take = |length: usize| {
        let value = &raw[offset..offset + length];
        offset += length;
        value
    };
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        let node = u16::from_be_bytes(take(2).try_into().expect("two-byte node"));
        let slot = u64::from_be_bytes(take(8).try_into().expect("eight-byte slot"));
        let lane = u64::from_be_bytes(take(8).try_into().expect("eight-byte lane"));
        let mut digest = || -> [u8; 32] { take(32).try_into().expect("32-byte digest") };
        let batch_digest = digest();
        let source_digest = digest();
        let stdout_digest = digest();
        let stderr_digest = digest();
        let persistence_digest = digest();
        let receipt_digest = digest();
        let state_generation =
            u64::from_be_bytes(take(8).try_into().expect("eight-byte generation"));
        let frame_count = u64::from_be_bytes(take(8).try_into().expect("eight-byte frame count"));
        let input_count = u64::from_be_bytes(take(8).try_into().expect("eight-byte input count"));
        let signature =
            Signature::try_from(take(SIGNATURE_BYTES)).map_err(|error| error.to_string())?;
        let value = NodeExecutionAttestation {
            node,
            slot,
            lane,
            batch_digest,
            source_digest,
            state_generation,
            frame_count,
            input_count,
            stdout_digest,
            stderr_digest,
            persistence_digest,
            receipt_digest,
            signature,
        };
        value.unsigned()?;
        values.push(value);
    }
    Ok(values)
}

pub fn decode_execution_attestations(raw: &[u8]) -> Result<Vec<NodeExecutionAttestation>, String> {
    let values = decode_execution_attestation_wire(raw, COMMITTEE_NODES)?;
    if values
        .iter()
        .enumerate()
        .any(|(expected, value)| usize::from(value.node) != expected)
    {
        return Err("execution attestation wire is not in canonical node order".into());
    }
    Ok(values)
}

/// Decode exactly one node-local response.  The caller still verifies that the
/// returned node is the party it contacted before assembling the seven-node
/// canonical bundle.
pub fn decode_node_execution_attestation(raw: &[u8]) -> Result<NodeExecutionAttestation, String> {
    let mut values = decode_execution_attestation_wire(raw, 1)?;
    let value = values
        .pop()
        .ok_or_else(|| "node execution attestation is absent".to_string())?;
    if usize::from(value.node) >= COMMITTEE_NODES {
        return Err("node execution attestation names a node outside the committee".into());
    }
    Ok(value)
}

/// Committee-verified public binding for one fixed-population lane.  It
/// contains no RFQ amount, direction, price limit, or real/cover bit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertifiedAdmissionLane {
    pub slot: u64,
    pub sequence: u64,
    pub principal_digest: [u8; 32],
    pub ticket_id: [u8; 32],
    pub claim_digest: [u8; 32],
    pub cluster_digest: [u8; 32],
    pub order_digest: [u8; 32],
}

impl CertifiedAdmissionLane {
    /// Digest stored in DeFMI's fixed-population batch.  A real Taker later
    /// proves that `claim_digest` is its signed mandate digest; covers advance
    /// the same opaque digest without an observable type flag.
    pub fn digest(&self, venue_id: [u8; 32], epoch: u64) -> Result<[u8; 32], String> {
        if venue_id == ZERO || epoch == 0 {
            return Err("certified admission needs a venue and non-zero epoch".into());
        }
        Ok(Sha256::new()
            .chain_update(CERTIFIED_ADMISSION_DOMAIN)
            .chain_update(venue_id)
            .chain_update(epoch.to_be_bytes())
            .chain_update(self.slot.to_be_bytes())
            .chain_update(self.sequence.to_be_bytes())
            .chain_update(self.ticket_id)
            .chain_update(self.claim_digest)
            .chain_update(self.cluster_digest)
            .chain_update(self.order_digest)
            .finalize()
            .into())
    }
}

/// Verify exactly seven resident-node attestations and collapse them to one
/// committee-wide lane.  Each node may have a different share-frame batch
/// digest, while every content-independent ordering field must agree.
pub fn verify_admission_lane(
    attestations: &[NodeAdmissionAttestation],
    trusted_node_keys: &[VerifyingKey],
) -> Result<CertifiedAdmissionLane, String> {
    if attestations.len() != COMMITTEE_NODES || trusted_node_keys.len() != COMMITTEE_NODES {
        return Err("admission lane needs exactly seven attestations and trusted keys".into());
    }
    let mut ordered = attestations.to_vec();
    ordered.sort_by_key(|attestation| attestation.node);
    for (expected, attestation) in ordered.iter().enumerate() {
        if usize::from(attestation.node) != expected
            || !attestation.verify(&trusted_node_keys[expected])
        {
            return Err("admission lane contains an unknown, duplicate, or invalid node".into());
        }
    }
    let first = &ordered[0];
    if ordered.iter().skip(1).any(|value| {
        value.slot != first.slot
            || value.sequence != first.sequence
            || value.principal_digest != first.principal_digest
            || value.ticket_id != first.ticket_id
            || value.claim_digest != first.claim_digest
            || value.order_digest != first.order_digest
    }) {
        return Err("resident nodes disagree on the admitted principal, claim, or order".into());
    }
    let node_batches = ordered
        .iter()
        .map(|value| (value.node, value.batch_digest))
        .collect::<Vec<_>>();
    let slot = u32::try_from(first.slot)
        .map_err(|_| "admission slot is outside the resident-node range".to_string())?;
    Ok(CertifiedAdmissionLane {
        slot: first.slot,
        sequence: first.sequence,
        principal_digest: first.principal_digest,
        ticket_id: first.ticket_id,
        claim_digest: first.claim_digest,
        cluster_digest: cluster_batch_digest(slot, first.order_digest, &node_batches)?,
        order_digest: first.order_digest,
    })
}

/// Identifier the authenticated Taker can bind into its mandate before it
/// submits the opaque frame. Every committee node derives the same value from
/// the TLS principal and slot; no post-quote signature is needed.
pub fn principal_ticket_id(slot: u32, principal: &str) -> Result<[u8; 32], String> {
    if principal.is_empty() || principal.len() > 512 {
        return Err("admission principal must contain 1..512 bytes".into());
    }
    Ok(Sha256::new()
        .chain_update(PRINCIPAL_TICKET_DOMAIN)
        .chain_update(slot.to_be_bytes())
        .chain_update((principal.len() as u64).to_be_bytes())
        .chain_update(principal.as_bytes())
        .finalize()
        .into())
}

pub fn admission_principal_digest(principal: &str) -> Result<[u8; 32], String> {
    if principal.is_empty() || principal.len() > 512 {
        return Err("admission principal must contain 1..512 bytes".into());
    }
    Ok(Sha256::new()
        .chain_update(PRINCIPAL_DIGEST_DOMAIN)
        .chain_update((principal.len() as u64).to_be_bytes())
        .chain_update(principal.as_bytes())
        .finalize()
        .into())
}

/// Bind the common principal order to every node's distinct share-frame
/// batch. A coordinator cannot substitute one node's view or omit a node while
/// constructing the ordered admission consumed by DeFMI.
pub fn cluster_batch_digest(
    slot: u32,
    order_digest: [u8; 32],
    node_batches: &[(u16, [u8; 32])],
) -> Result<[u8; 32], String> {
    if order_digest == ZERO || node_batches.len() != COMMITTEE_NODES {
        return Err("cluster batch needs a non-zero order and exactly seven nodes".into());
    }
    let mut ordered = node_batches.to_vec();
    ordered.sort_by_key(|(node, _)| *node);
    for (expected, (node, batch)) in ordered.iter().enumerate() {
        if usize::from(*node) != expected || *batch == ZERO {
            return Err("cluster batch nodes must be exactly 0..6 with non-zero digests".into());
        }
    }
    let mut hash = Sha256::new();
    hash.update(CLUSTER_BATCH_DOMAIN);
    hash.update(slot.to_be_bytes());
    hash.update(order_digest);
    for (node, batch) in ordered {
        hash.update(node.to_be_bytes());
        hash.update(batch);
    }
    Ok(hash.finalize().into())
}
