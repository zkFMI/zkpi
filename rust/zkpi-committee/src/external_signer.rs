//! Process-isolated Ed25519 signing boundary for HSM/KMS adapters.
//!
//! QOMM sends only an already domain-separated message to a fixed executable
//! and verifies the returned signature against a pinned public key. The
//! executable may be backed by PKCS#11, a cloud KMS or a local acceptance
//! emulator; the application process never receives private-key bytes.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const PROTOCOL_VERSION: u8 = 1;
pub const HYBRID_PROTOCOL_VERSION: u8 = 3;
pub const MAX_EXTERNAL_SIGN_MESSAGE: usize = 64 << 10;
pub const MAX_EXTERNAL_SIGN_REQUEST: u64 = 96 << 10;
pub const MAX_EXTERNAL_SIGN_RESPONSE: u64 = 16 << 10;

pub trait Ed25519MessageSigner {
    fn key_id(&self) -> &str;
    fn verifying_key(&self) -> VerifyingKey;
    fn sign_message(&self, message: &[u8]) -> Result<Signature, String>;
}

impl Ed25519MessageSigner for SigningKey {
    fn key_id(&self) -> &str {
        "in-process-acceptance-key"
    }

    fn verifying_key(&self) -> VerifyingKey {
        SigningKey::verifying_key(self)
    }

    fn sign_message(&self, message: &[u8]) -> Result<Signature, String> {
        Ok(self.sign(message))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSignRequest {
    pub version: u8,
    pub key_id: String,
    pub message: String,
}

impl ExternalSignRequest {
    pub fn new(key_id: &str, message: &[u8]) -> Result<Self, String> {
        if key_id.is_empty()
            || key_id.len() > 256
            || message.is_empty()
            || message.len() > MAX_EXTERNAL_SIGN_MESSAGE
        {
            return Err("external signing request exceeds its bounds".into());
        }
        Ok(Self {
            version: PROTOCOL_VERSION,
            key_id: key_id.into(),
            message: BASE64.encode(message),
        })
    }

    pub fn decode_message(&self) -> Result<Vec<u8>, String> {
        if self.version != PROTOCOL_VERSION || self.key_id.is_empty() || self.key_id.len() > 256 {
            return Err("unsupported external signing request".into());
        }
        let message = BASE64
            .decode(&self.message)
            .map_err(|_| "external signing message is not base64".to_string())?;
        if message.is_empty() || message.len() > MAX_EXTERNAL_SIGN_MESSAGE {
            return Err("external signing message exceeds its bounds".into());
        }
        Ok(message)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSignResponse {
    pub version: u8,
    pub key_id: String,
    pub signature: String,
}

impl ExternalSignResponse {
    pub fn new(key_id: &str, signature: &Signature) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            key_id: key_id.into(),
            signature: hex::encode(signature.to_bytes()),
        }
    }

    fn signature(&self, expected_key_id: &str) -> Result<Signature, String> {
        if self.version != PROTOCOL_VERSION || self.key_id != expected_key_id {
            return Err("external signer returned another protocol version or key".into());
        }
        let raw: [u8; 64] = hex::decode(&self.signature)
            .map_err(|_| "external signer signature is not hexadecimal".to_string())?
            .try_into()
            .map_err(|_| "external signer signature is not 64 bytes".to_string())?;
        Ok(Signature::from_bytes(&raw))
    }
}

#[derive(Clone, Debug)]
pub struct CommandEd25519Signer {
    executable: PathBuf,
    fixed_arguments: Vec<String>,
    key_id: String,
    public_key: VerifyingKey,
    timeout: Duration,
}

impl CommandEd25519Signer {
    pub fn new(
        executable: impl Into<PathBuf>,
        fixed_arguments: Vec<String>,
        key_id: impl Into<String>,
        public_key: VerifyingKey,
        timeout: Duration,
    ) -> Result<Self, String> {
        let executable = executable.into();
        let key_id = key_id.into();
        if !executable.is_absolute()
            || key_id.is_empty()
            || key_id.len() > 256
            || fixed_arguments.len() > 32
            || fixed_arguments
                .iter()
                .any(|argument| argument.len() > 4096 || argument.contains('\0'))
            || timeout < Duration::from_millis(10)
            || timeout > Duration::from_secs(30)
        {
            return Err("external signer configuration is invalid".into());
        }
        let metadata = fs::symlink_metadata(&executable).map_err(|error| error.to_string())?;
        let mode = metadata.permissions().mode();
        if !metadata.file_type().is_file() || mode & 0o111 == 0 || mode & 0o022 != 0 {
            return Err("external signer must be a non-writable executable regular file".into());
        }
        Ok(Self {
            executable,
            fixed_arguments,
            key_id,
            public_key,
            timeout,
        })
    }

    pub fn executable(&self) -> &Path {
        &self.executable
    }
}

impl Ed25519MessageSigner for CommandEd25519Signer {
    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn verifying_key(&self) -> VerifyingKey {
        self.public_key
    }

    fn sign_message(&self, message: &[u8]) -> Result<Signature, String> {
        let request = serde_json::to_vec(&ExternalSignRequest::new(&self.key_id, message)?)
            .map_err(|error| error.to_string())?;
        let output = invoke(
            &self.executable,
            &self.fixed_arguments,
            self.timeout,
            request,
        )?;
        let response: ExternalSignResponse = serde_json::from_slice(&output)
            .map_err(|_| "external signer response is malformed".to_string())?;
        let signature = response.signature(&self.key_id)?;
        self.public_key
            .verify(message, &signature)
            .map_err(|_| "external signer returned an invalid signature".to_string())?;
        Ok(signature)
    }
}

fn invoke(
    executable: &Path,
    fixed_arguments: &[String],
    timeout: Duration,
    request: Vec<u8>,
) -> Result<Vec<u8>, String> {
    if request.len() as u64 > MAX_EXTERNAL_SIGN_REQUEST {
        return Err("serialized external signing request exceeds its bound".into());
    }
    let mut child = Command::new(executable)
        .args(fixed_arguments)
        .arg("--sign")
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("external signer could not start: {error}"))?;
    let mut request_stream = child
        .stdin
        .take()
        .ok_or_else(|| "external signer has no request stream".to_string())?;
    let response_stream = child
        .stdout
        .take()
        .ok_or_else(|| "external signer has no response stream".to_string())?;

    // Both pipe directions run outside the supervising thread. Otherwise a
    // signer that never reads stdin, or writes until stdout fills, can block
    // before the timeout loop is reached. Killing the child closes both
    // pipes, so the workers terminate and can be joined without leaking a
    // background task.
    let writer = thread::spawn(move || {
        request_stream
            .write_all(&request)
            .map_err(|error| format!("external signer request failed: {error}"))
    });
    let reader = thread::spawn(move || {
        let mut output = Vec::new();
        response_stream
            .take(MAX_EXTERNAL_SIGN_RESPONSE + 1)
            .read_to_end(&mut output)
            .map_err(|error| error.to_string())?;
        Ok::<Vec<u8>, String>(output)
    });
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|error| error.to_string())? {
            break status;
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            let _ = writer.join();
            let _ = reader.join();
            return Err("external signer timed out".into());
        }
        thread::sleep(Duration::from_millis(5));
    };
    writer
        .join()
        .map_err(|_| "external signer request worker panicked".to_string())??;
    let output = reader
        .join()
        .map_err(|_| "external signer response worker panicked".to_string())??;
    if !status.success() {
        return Err("external signer rejected the request".into());
    }
    if output.is_empty() || output.len() as u64 > MAX_EXTERNAL_SIGN_RESPONSE {
        return Err("external signer response exceeds its bound".into());
    }
    Ok(output)
}

impl ExternalSignRequest {
    /// Version 2 is exclusively ML-DSA-65 with the Attestation purpose.
    pub fn new_pq(key_id: &str, message: &[u8]) -> Result<Self, String> {
        let mut request = Self::new(key_id, message)?;
        request.version = 2;
        Ok(request)
    }
    pub fn decode_pq_message(&self) -> Result<Vec<u8>, String> {
        if self.version != 2 {
            return Err("unsupported PQ signing protocol".into());
        }
        let mut request = self.clone();
        request.version = PROTOCOL_VERSION;
        request.decode_message()
    }
}
impl ExternalSignResponse {
    pub fn new_pq(key_id: &str, signature: &[u8]) -> Result<Self, String> {
        if signature.len() != 3309 {
            return Err("external ML-DSA-65 signature has invalid length".into());
        }
        Ok(Self {
            version: 2,
            key_id: key_id.into(),
            signature: hex::encode(signature),
        })
    }
}
/// An issuance authority must provide both independently pinned keys.
pub trait CsdMessageSigner: Ed25519MessageSigner {
    fn pq_public_key(&self) -> Vec<u8>;
    fn sign_pq_message(&self, message: &[u8]) -> Result<Vec<u8>, String>;
}
/// Uses the same bounded process protocol for the two separately held keys.
/// No private key material crosses the process boundary.
#[derive(Clone, Debug)]
pub struct CommandCsdSigner {
    classical: CommandEd25519Signer,
    pq_arguments: Vec<String>,
    pq_key_id: String,
    pq_public: Vec<u8>,
}
impl CommandCsdSigner {
    pub fn new(
        classical: CommandEd25519Signer,
        pq_arguments: Vec<String>,
        pq_key_id: String,
        pq_public: Vec<u8>,
    ) -> Result<Self, String> {
        // Validate the shared executable and independently selected PQ command.
        CommandEd25519Signer::new(
            classical.executable.clone(),
            pq_arguments.clone(),
            pq_key_id.clone(),
            classical.public_key,
            classical.timeout,
        )?;
        if pq_key_id == classical.key_id
            || pq_public.len() != 1952
            || pq_public.iter().all(|byte| *byte == 0)
        {
            return Err("CSD requires a separate ML-DSA-65 key".into());
        }
        Ok(Self {
            classical,
            pq_arguments,
            pq_key_id,
            pq_public,
        })
    }
}
impl Ed25519MessageSigner for CommandCsdSigner {
    fn key_id(&self) -> &str {
        self.classical.key_id()
    }
    fn verifying_key(&self) -> VerifyingKey {
        self.classical.verifying_key()
    }
    fn sign_message(&self, message: &[u8]) -> Result<Signature, String> {
        self.classical.sign_message(message)
    }
}
impl CsdMessageSigner for CommandCsdSigner {
    fn pq_public_key(&self) -> Vec<u8> {
        self.pq_public.clone()
    }
    fn sign_pq_message(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        use zkfmi_crypto::traits::Verifier as _;
        let request = serde_json::to_vec(&ExternalSignRequest::new_pq(&self.pq_key_id, message)?)
            .map_err(|error| error.to_string())?;
        let output = invoke(
            &self.classical.executable,
            &self.pq_arguments,
            self.classical.timeout,
            request,
        )?;
        let response: ExternalSignResponse = serde_json::from_slice(&output)
            .map_err(|_| "external PQ signer response is malformed".to_string())?;
        if response.version != 2 || response.key_id != self.pq_key_id {
            return Err("external PQ signer returned another protocol version or key".into());
        }
        let signature = hex::decode(response.signature)
            .map_err(|_| "external PQ signature is not hexadecimal".to_string())?;
        zkfmi_crypto::backend::MlDsa65Verifier
            .verify(
                zkfmi_crypto::key::KeyPurpose::Attestation,
                &self.pq_public,
                message,
                &signature,
            )
            .map_err(|_| "external signer returned an invalid PQ signature".to_string())?;
        Ok(signature)
    }
}

/// Process-isolated request for hybrid Ed25519 + ML-DSA-65 signing bound to a
/// [`zkfmi_crypto::key::KeyPurpose`] (protocol version 3).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HybridExternalSignRequest {
    pub version: u8,
    pub key_id: String,
    pub purpose: zkfmi_crypto::key::KeyPurpose,
    pub message: String,
}

impl HybridExternalSignRequest {
    pub fn new(
        key_id: &str,
        purpose: zkfmi_crypto::key::KeyPurpose,
        message: &[u8],
    ) -> Result<Self, String> {
        if key_id.is_empty()
            || key_id.len() > 256
            || message.is_empty()
            || message.len() > MAX_EXTERNAL_SIGN_MESSAGE
        {
            return Err("hybrid external signing request exceeds its bounds".into());
        }
        Ok(Self {
            version: HYBRID_PROTOCOL_VERSION,
            key_id: key_id.into(),
            purpose,
            message: BASE64.encode(message),
        })
    }

    pub fn decode_message(&self) -> Result<Vec<u8>, String> {
        if self.version != HYBRID_PROTOCOL_VERSION
            || self.key_id.is_empty()
            || self.key_id.len() > 256
        {
            return Err("unsupported hybrid external signing request".into());
        }
        let message = BASE64
            .decode(&self.message)
            .map_err(|_| "hybrid external signing message is not base64".to_string())?;
        if message.is_empty() || message.len() > MAX_EXTERNAL_SIGN_MESSAGE {
            return Err("hybrid external signing message exceeds its bounds".into());
        }
        Ok(message)
    }
}

/// Process-isolated response carrying both mandatory classical (Ed25519) and
/// post-quantum (ML-DSA-65) signature components (protocol version 3).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HybridExternalSignResponse {
    pub version: u8,
    pub key_id: String,
    pub purpose: zkfmi_crypto::key::KeyPurpose,
    pub classical_signature: String,
    pub pq_signature: String,
}

impl HybridExternalSignResponse {
    pub fn new(
        key_id: &str,
        purpose: zkfmi_crypto::key::KeyPurpose,
        signature: &zkfmi_crypto::hybrid::signature::HybridSignature,
    ) -> Result<Self, String> {
        if key_id.is_empty() || key_id.len() > 256 {
            return Err("hybrid external signer key_id exceeds its bounds".into());
        }
        if signature.classical.len() != 64
            || signature.pq.len() != zkfmi_crypto::suite::ML_DSA_65_SIG_BYTES
        {
            return Err("hybrid signature component has invalid length".into());
        }
        Ok(Self {
            version: HYBRID_PROTOCOL_VERSION,
            key_id: key_id.into(),
            purpose,
            classical_signature: hex::encode(&signature.classical),
            pq_signature: hex::encode(&signature.pq),
        })
    }

    pub fn into_hybrid_signature(
        &self,
        expected_key_id: &str,
        expected_purpose: zkfmi_crypto::key::KeyPurpose,
    ) -> Result<zkfmi_crypto::hybrid::signature::HybridSignature, String> {
        if self.version != HYBRID_PROTOCOL_VERSION
            || self.key_id != expected_key_id
            || self.purpose != expected_purpose
        {
            return Err(
                "hybrid external signer returned mismatched protocol version, key, or purpose"
                    .into(),
            );
        }
        let classical = hex::decode(&self.classical_signature)
            .map_err(|_| "hybrid classical signature is not hexadecimal".to_string())?;
        let pq = hex::decode(&self.pq_signature)
            .map_err(|_| "hybrid PQ signature is not hexadecimal".to_string())?;
        if classical.len() != 64 || pq.len() != zkfmi_crypto::suite::ML_DSA_65_SIG_BYTES {
            return Err("hybrid signature component has invalid length".into());
        }
        Ok(zkfmi_crypto::hybrid::signature::HybridSignature { classical, pq })
    }
}

/// Signing boundary for domain-separated hybrid Ed25519 + ML-DSA-65 signatures.
pub trait HybridMessageSigner {
    fn key_id(&self) -> &str;
    fn purpose(&self) -> zkfmi_crypto::key::KeyPurpose;
    fn hybrid_public_key(&self) -> &[u8];
    fn sign_hybrid_message(
        &self,
        message: &[u8],
    ) -> Result<zkfmi_crypto::hybrid::signature::HybridSignature, String>;
}

/// In-process hybrid signer adapter for acceptance testing and local runners.
pub struct InProcessHybridSigner {
    key_id: String,
    purpose: zkfmi_crypto::key::KeyPurpose,
    signer: zkfmi_crypto::hybrid::signature::HybridSigner,
    public_key: Vec<u8>,
}

impl InProcessHybridSigner {
    pub fn new(
        key_id: impl Into<String>,
        purpose: zkfmi_crypto::key::KeyPurpose,
        signer: zkfmi_crypto::hybrid::signature::HybridSigner,
    ) -> Result<Self, String> {
        use zkfmi_crypto::traits::Signer as _;
        let key_id = key_id.into();
        if key_id.is_empty() || key_id.len() > 256 {
            return Err("hybrid signer key_id is invalid".into());
        }
        let public_key = signer.public_key();
        Ok(Self {
            key_id,
            purpose,
            signer,
            public_key,
        })
    }
}

impl HybridMessageSigner for InProcessHybridSigner {
    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn purpose(&self) -> zkfmi_crypto::key::KeyPurpose {
        self.purpose
    }

    fn hybrid_public_key(&self) -> &[u8] {
        &self.public_key
    }

    fn sign_hybrid_message(
        &self,
        message: &[u8],
    ) -> Result<zkfmi_crypto::hybrid::signature::HybridSignature, String> {
        if message.is_empty() || message.len() > MAX_EXTERNAL_SIGN_MESSAGE {
            return Err("hybrid signing message exceeds its bounds".into());
        }
        self.signer
            .sign_hybrid(self.purpose, message)
            .map_err(|error| format!("hybrid signing failed: {error}"))
    }
}

/// Process-isolated hybrid (Ed25519 + ML-DSA-65) HSM/KMS signer adapter.
///
/// Sends only the domain-separated message and [`zkfmi_crypto::key::KeyPurpose`]
/// to a pinned executable and verifies both returned signature components
/// against the pinned hybrid public key before returning.
#[derive(Clone, Debug)]
pub struct CommandHybridSigner {
    executable: PathBuf,
    fixed_arguments: Vec<String>,
    key_id: String,
    purpose: zkfmi_crypto::key::KeyPurpose,
    hybrid_public_key: Vec<u8>,
    timeout: Duration,
}

impl CommandHybridSigner {
    pub fn new(
        executable: impl Into<PathBuf>,
        fixed_arguments: Vec<String>,
        key_id: impl Into<String>,
        purpose: zkfmi_crypto::key::KeyPurpose,
        hybrid_public_key: Vec<u8>,
        timeout: Duration,
    ) -> Result<Self, String> {
        let executable = executable.into();
        let key_id = key_id.into();
        if !executable.is_absolute()
            || key_id.is_empty()
            || key_id.len() > 256
            || fixed_arguments.len() > 32
            || fixed_arguments
                .iter()
                .any(|argument| argument.len() > 4096 || argument.contains('\0'))
            || timeout < Duration::from_millis(10)
            || timeout > Duration::from_secs(30)
        {
            return Err("hybrid external signer configuration is invalid".into());
        }
        let expected_pk_len = 32 + zkfmi_crypto::suite::ML_DSA_65_PK_BYTES;
        if hybrid_public_key.len() != expected_pk_len {
            return Err("hybrid external signer public key has invalid length".into());
        }
        let classical_bytes: [u8; 32] = hybrid_public_key[..32]
            .try_into()
            .map_err(|_| "hybrid classical public key prefix invalid".to_string())?;
        VerifyingKey::from_bytes(&classical_bytes)
            .map_err(|_| "hybrid classical public key is invalid Ed25519".to_string())?;
        if hybrid_public_key[32..].iter().all(|byte| *byte == 0) {
            return Err("hybrid PQ public key cannot be all zeroes".into());
        }
        let metadata = fs::symlink_metadata(&executable).map_err(|error| error.to_string())?;
        let mode = metadata.permissions().mode();
        if !metadata.file_type().is_file() || mode & 0o111 == 0 || mode & 0o022 != 0 {
            return Err("external signer must be a non-writable executable regular file".into());
        }
        Ok(Self {
            executable,
            fixed_arguments,
            key_id,
            purpose,
            hybrid_public_key,
            timeout,
        })
    }

    /// Construct a process-isolated hybrid signer pinned directly to a validated
    /// [`zkfmi_crypto::key::KeyRecord`] for suite `Ed25519MlDsa65`.
    pub fn from_key_record(
        executable: impl Into<PathBuf>,
        fixed_arguments: Vec<String>,
        record: &zkfmi_crypto::key::KeyRecord,
        timeout: Duration,
    ) -> Result<Self, String> {
        record
            .validate()
            .map_err(|error| format!("key record validation failed: {error}"))?;
        if record.suite
            != zkfmi_crypto::suite::Suite::new(zkfmi_crypto::suite::SuiteId::Ed25519MlDsa65)
        {
            return Err("key record suite must be Ed25519MlDsa65".into());
        }
        Self::new(
            executable,
            fixed_arguments,
            record.key_id.as_str(),
            record.purpose,
            record.public_key.clone(),
            timeout,
        )
    }

    pub fn executable(&self) -> &Path {
        &self.executable
    }
}

impl HybridMessageSigner for CommandHybridSigner {
    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn purpose(&self) -> zkfmi_crypto::key::KeyPurpose {
        self.purpose
    }

    fn hybrid_public_key(&self) -> &[u8] {
        &self.hybrid_public_key
    }

    fn sign_hybrid_message(
        &self,
        message: &[u8],
    ) -> Result<zkfmi_crypto::hybrid::signature::HybridSignature, String> {
        let request = serde_json::to_vec(&HybridExternalSignRequest::new(
            &self.key_id,
            self.purpose,
            message,
        )?)
        .map_err(|error| error.to_string())?;
        let output = invoke(
            &self.executable,
            &self.fixed_arguments,
            self.timeout,
            request,
        )?;
        let response: HybridExternalSignResponse = serde_json::from_slice(&output)
            .map_err(|_| "hybrid external signer response is malformed".to_string())?;
        let signature = response.into_hybrid_signature(&self.key_id, self.purpose)?;
        zkfmi_crypto::hybrid::signature::HybridVerifier
            .verify_hybrid(self.purpose, &self.hybrid_public_key, message, &signature)
            .map_err(|_| "hybrid external signer returned an invalid signature".to_string())?;
        Ok(signature)
    }
}
