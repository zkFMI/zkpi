use super::*;

pub struct EncryptedKeyStore {
    pub path: PathBuf,
    passphrase: Vec<u8>,
}

impl fmt::Debug for EncryptedKeyStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EncryptedKeyStore")
            .field("path", &self.path)
            .field("passphrase", &"[redacted]")
            .finish()
    }
}

impl EncryptedKeyStore {
    pub fn new(path: impl Into<PathBuf>, passphrase: &[u8]) -> Result<Self, String> {
        if passphrase.len() < 12 {
            return Err("key-store passphrase must contain at least 12 bytes".into());
        }
        Ok(Self {
            path: path.into(),
            passphrase: passphrase.to_vec(),
        })
    }

    pub fn initialize(&self) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        let _lock = FileLock::acquire(&self.path)?;
        if self.path.exists() {
            return Err(format!("{} already exists", self.path.display()));
        }
        self.write_unlocked(&StoreData {
            version: 1,
            generation: 0,
            keys: Vec::new(),
        })
    }

    fn read_unlocked(&self) -> Result<StoreData, String> {
        let metadata = self.path.metadata().map_err(|error| error.to_string())?;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "refusing key store with mode {mode:o}; expected 600"
            ));
        }
        let mut raw = Vec::new();
        File::open(&self.path)
            .and_then(|mut file| file.read_to_end(&mut raw))
            .map_err(|error| error.to_string())?;
        let minimum = MAGIC.len() + SALT_BYTES + NONCE_BYTES + 16;
        if raw.len() < minimum || raw.get(..MAGIC.len()) != Some(MAGIC) {
            return Err("not a QOMM encrypted key store".into());
        }
        let mut at = MAGIC.len();
        let salt = &raw[at..at + SALT_BYTES];
        at += SALT_BYTES;
        let nonce: &[u8; NONCE_BYTES] = raw[at..at + NONCE_BYTES].try_into().expect("fixed nonce");
        at += NONCE_BYTES;
        let clear = decrypt_authenticated(
            &derive_secret_key(&self.passphrase, salt)?,
            nonce,
            AAD,
            &raw[at..],
        )?;
        let data: StoreData = serde_json::from_slice(&clear)
            .map_err(|_| "key-store authentication failed".to_string())?;
        if data.version != 1 {
            return Err("unsupported or malformed key-store payload".into());
        }
        Ok(data)
    }

    fn write_unlocked(&self, data: &StoreData) -> Result<(), String> {
        let mut salt = [0_u8; SALT_BYTES];
        let mut nonce = [0_u8; NONCE_BYTES];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);
        let clear = serde_json::to_vec(data).map_err(|error| error.to_string())?;
        let ciphertext = encrypt_authenticated(
            &derive_secret_key(&self.passphrase, &salt)?,
            &nonce,
            AAD,
            &clear,
        )?;
        let mut payload =
            Vec::with_capacity(MAGIC.len() + SALT_BYTES + NONCE_BYTES + ciphertext.len());
        payload.extend_from_slice(MAGIC);
        payload.extend_from_slice(&salt);
        payload.extend_from_slice(&nonce);
        payload.extend_from_slice(&ciphertext);
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        let mut temp = parent.join(format!(
            ".{}.{}.tmp",
            self.path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("qomm-key"),
            rand::random::<u64>()
        ));
        while temp.exists() {
            temp.set_extension(format!("{}.tmp", rand::random::<u64>()));
        }
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp)
                .map_err(|error| error.to_string())?;
            file.write_all(&payload)
                .map_err(|error| error.to_string())?;
            file.sync_all().map_err(|error| error.to_string())?;
            fs::rename(&temp, &self.path).map_err(|error| error.to_string())?;
            fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600))
                .map_err(|error| error.to_string())?;
            File::open(parent)
                .and_then(|directory| directory.sync_all())
                .map_err(|error| error.to_string())?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result
    }

    fn mutate<T>(
        &self,
        operation: impl FnOnce(&mut StoreData) -> Result<T, String>,
    ) -> Result<T, String> {
        let _lock = FileLock::acquire(&self.path)?;
        let mut data = self.read_unlocked()?;
        let output = operation(&mut data)?;
        data.generation = data
            .generation
            .checked_add(1)
            .ok_or_else(|| "key-store generation overflow".to_string())?;
        self.write_unlocked(&data)?;
        Ok(output)
    }

    pub fn snapshot(&self) -> Result<PublicSnapshot, String> {
        let _lock = FileLock::acquire(&self.path)?;
        let data = self.read_unlocked()?;
        Ok(PublicSnapshot {
            version: data.version,
            generation: data.generation,
            keys: data.keys.iter().map(PublicKeyRecord::from).collect(),
        })
    }

    pub fn generate(
        &self,
        purpose: &str,
        kind: KeyKind,
        now: u64,
        lifetime: u64,
        metadata: BTreeMap<String, Value>,
    ) -> Result<String, String> {
        if purpose.is_empty() || lifetime == 0 {
            return Err("purpose and positive lifetime are required".into());
        }
        let (public, private) = match kind {
            KeyKind::HybridSignature => {
                let mut seed = Zeroizing::new([0; 64]);
                OsRng
                    .try_fill_bytes(seed.as_mut())
                    .map_err(|error| error.to_string())?;
                let key = crate::application_crypto::SigningKey::from_bytes(&seed);
                (
                    key.verifying_key().to_bytes().to_vec(),
                    Zeroizing::new(seed.to_vec()),
                )
            }
            KeyKind::MlDsa65 => {
                use zkfmi_crypto::traits::Signer;
                let key = zkfmi_crypto::backend::MlDsa65Signer::generate()
                    .map_err(|error| error.to_string())?;
                (key.public_key(), key.custody_seed())
            }
            KeyKind::Ed25519 => {
                let key = SigningKey::generate(&mut OsRng);
                (
                    key.verifying_key().to_bytes().to_vec(),
                    Zeroizing::new(key.to_bytes().to_vec()),
                )
            }
            KeyKind::X25519 => {
                let key = X25519PrivateKey::generate()?;
                (
                    key.public_key()?.raw_public_key()?.to_vec(),
                    Zeroizing::new(key.raw_private_key()?.to_vec()),
                )
            }
            KeyKind::HybridKem => {
                let mut seed = Zeroizing::new([0_u8; 96]);
                OsRng
                    .try_fill_bytes(seed.as_mut())
                    .map_err(|error| error.to_string())?;
                let key = WinnerPrivateKey::from_seed(&seed);
                (
                    key.public_key()?.raw_public_key()?,
                    Zeroizing::new(seed.to_vec()),
                )
            }
            KeyKind::Ristretto => {
                let secret = Scalar::random(&mut OsRng);
                (
                    (RISTRETTO_BASEPOINT_POINT * secret)
                        .compress()
                        .to_bytes()
                        .to_vec(),
                    Zeroizing::new(secret.to_bytes().to_vec()),
                )
            }
        };
        self.mutate(|data| {
            if kind != KeyKind::HybridSignature
                && data.keys.iter().any(|record| {
                    record.purpose == purpose && record.kind == KeyKind::HybridSignature
                })
            {
                return Err("a hybrid signing purpose cannot rotate to a weaker suite".into());
            }
            if kind != KeyKind::MlDsa65
                && data
                    .keys
                    .iter()
                    .any(|record| record.purpose == purpose && record.kind == KeyKind::MlDsa65)
            {
                return Err("an ML-DSA purpose cannot rotate to a classical key".into());
            }
            if kind != KeyKind::HybridKem
                && data
                    .keys
                    .iter()
                    .any(|record| record.purpose == purpose && record.kind == KeyKind::HybridKem)
            {
                return Err("a hybrid KEM purpose cannot rotate back to a classical key".into());
            }
            let generation = data
                .keys
                .iter()
                .filter(|record| record.purpose == purpose)
                .map(|record| record.purpose_generation)
                .max()
                .unwrap_or(0)
                + 1;
            let key_id = hex::encode(
                Sha256::new()
                    .chain_update(b"QOMM:KEY-ID:v1")
                    .chain_update(purpose.as_bytes())
                    .chain_update(&public)
                    .finalize(),
            );
            for record in &mut data.keys {
                if record.purpose == purpose && record.state == "active" {
                    record.state = "retired".into();
                    record.retired_at = Some(now);
                }
            }
            data.keys.push(KeyRecord {
                key_id: key_id.clone(),
                purpose: purpose.into(),
                purpose_generation: generation,
                kind,
                public: BASE64.encode(public),
                private: BASE64.encode(private.as_slice()),
                created_at: now,
                not_after: now
                    .checked_add(lifetime)
                    .ok_or_else(|| "key lifetime overflow".to_string())?,
                state: "active".into(),
                retired_at: None,
                revoked_at: None,
                revocation_reason: None,
                metadata,
            });
            Ok(key_id)
        })
    }

    pub fn rotate(
        &self,
        purpose: &str,
        kind: KeyKind,
        now: u64,
        lifetime: u64,
        metadata: BTreeMap<String, Value>,
    ) -> Result<String, String> {
        self.generate(purpose, kind, now, lifetime, metadata)
    }

    pub fn revoke(&self, key_id: &str, now: u64, reason: &str) -> Result<(), String> {
        if reason.trim().is_empty() {
            return Err("a revocation reason is required".into());
        }
        self.mutate(|data| {
            let record = data
                .keys
                .iter_mut()
                .find(|record| record.key_id == key_id)
                .ok_or_else(|| format!("unknown key {key_id}"))?;
            if record.state == "revoked" {
                return Err("the key is already revoked".into());
            }
            record.state = "revoked".into();
            record.revoked_at = Some(now);
            record.revocation_reason = Some(reason.into());
            Ok(())
        })
    }

    fn record(&self, key_id: &str) -> Result<KeyRecord, String> {
        let _lock = FileLock::acquire(&self.path)?;
        self.read_unlocked()?
            .keys
            .into_iter()
            .find(|record| record.key_id == key_id)
            .ok_or_else(|| format!("unknown key {key_id}"))
    }

    pub fn private_key(
        &self,
        key_id: &str,
        at: u64,
        allow_retired: bool,
    ) -> Result<StoredPrivateKey, String> {
        let record = self.record(key_id)?;
        if record.state == "revoked" || at > record.not_after || at < record.created_at {
            return Err("the key is revoked, expired or not yet valid".into());
        }
        if record.state != "active" && !allow_retired {
            return Err("the key is no longer active".into());
        }
        let bytes = Zeroizing::new(
            BASE64
                .decode(&record.private)
                .map_err(|error| error.to_string())?,
        );
        if record.kind == KeyKind::HybridSignature {
            let seed: &[u8; 64] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| "stored hybrid signature seed is not 64 bytes".to_string())?;
            let key = crate::application_crypto::SigningKey::from_bytes(seed);
            if BASE64.encode(key.verifying_key().to_bytes()) != record.public {
                return Err(
                    "stored hybrid signature fingerprint does not match its independent seeds"
                        .into(),
                );
            }
            return Ok(StoredPrivateKey::HybridSignature(Box::new(key)));
        }
        if record.kind == KeyKind::HybridKem {
            let seed: &[u8; 96] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| "stored hybrid KEM seed is not 96 bytes".to_string())?;
            let key = WinnerPrivateKey::from_seed(seed);
            if BASE64.encode(key.public_key()?.raw_public_key()?) != record.public {
                return Err("stored hybrid KEM public key does not match its seed".into());
            }
            return Ok(StoredPrivateKey::HybridKem(key));
        }
        let raw: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| "stored private key is not 32 bytes".to_string())?;
        match record.kind {
            KeyKind::MlDsa65 => {
                use zkfmi_crypto::traits::Signer;
                let key = zkfmi_crypto::backend::MlDsa65Signer::from_seed(&raw);
                if BASE64.encode(key.public_key()) != record.public {
                    return Err("stored ML-DSA public key does not match its seed".into());
                }
                Ok(StoredPrivateKey::MlDsa65(std::sync::Arc::new(key)))
            }
            KeyKind::Ed25519 => Ok(StoredPrivateKey::Ed25519(Box::new(SigningKey::from_bytes(
                &raw,
            )))),
            KeyKind::X25519 => Ok(StoredPrivateKey::X25519(X25519PrivateKey::from_raw(&raw)?)),
            KeyKind::HybridKem | KeyKind::HybridSignature => unreachable!("handled above"),
            KeyKind::Ristretto => {
                let secret = Option::<Scalar>::from(Scalar::from_canonical_bytes(raw))
                    .filter(|secret| *secret != Scalar::ZERO)
                    .ok_or_else(|| "stored Ristretto scalar is not canonical".to_string())?;
                Ok(StoredPrivateKey::Ristretto(secret))
            }
        }
    }

    pub fn private_keys_for(
        &self,
        purpose: &str,
        at: u64,
        include_retired: bool,
    ) -> Result<Vec<StoredPrivateKey>, String> {
        let snapshot = {
            let _lock = FileLock::acquire(&self.path)?;
            self.read_unlocked()?
        };
        snapshot
            .keys
            .into_iter()
            .filter(|record| {
                record.purpose == purpose
                    && record.state != "revoked"
                    && at <= record.not_after
                    && at >= record.created_at
                    && (record.state == "active" || include_retired)
            })
            .map(|record| self.private_key(&record.key_id, at, include_retired))
            .collect()
    }

    pub fn public_manifest(
        &self,
        signer_id: &str,
        issued_at: u64,
    ) -> Result<PublicManifest, String> {
        let signing = self.private_key(signer_id, issued_at, false)?;
        let signing = signing
            .hybrid_signature()
            .ok_or_else(|| "public manifests require a hybrid signing key".to_string())?;
        let snapshot = self.snapshot()?;
        let mut records = snapshot.keys;
        records.sort_by(|left, right| left.key_id.cmp(&right.key_id));
        let mut manifest = PublicManifest {
            generation: snapshot.generation,
            issued_at,
            records,
            signer_id: signer_id.into(),
            signature: Signature::from_bytes(&[]),
        };
        manifest.signature = signing.try_sign(&manifest.unsigned()?)?;
        Ok(manifest)
    }

    pub fn materialize_pkcs8(
        &self,
        key_id: &str,
        target: impl AsRef<Path>,
        at: u64,
    ) -> Result<PathBuf, String> {
        let key = self.private_key(key_id, at, false)?;
        let (id, raw) = match key {
            StoredPrivateKey::HybridSignature(_) => {
                return Err(
                    "hybrid signature seeds cannot be materialized as classical PKCS#8".into(),
                )
            }
            StoredPrivateKey::MlDsa65(_) => {
                return Err("ML-DSA seeds cannot be materialized as classical PKCS#8".into())
            }
            StoredPrivateKey::Ed25519(key) => (Id::ED25519, key.to_bytes()),
            StoredPrivateKey::X25519(key) => (Id::X25519, key.raw_private_key()?),
            StoredPrivateKey::HybridKem(_) => {
                return Err("hybrid KEM seeds cannot be materialized as classical PKCS#8".into())
            }
            StoredPrivateKey::Ristretto(_) => {
                return Err("Ristretto credentials cannot be materialized as PKCS#8".into())
            }
        };
        let pkey = PKey::private_key_from_raw_bytes(&raw, id).map_err(|error| error.to_string())?;
        let pem = pkey
            .private_key_to_pem_pkcs8()
            .map_err(|error| error.to_string())?;
        secure_write(target.as_ref(), &pem, 0o600)
    }
}

pub(super) fn secure_write(path: &Path, payload: &[u8], mode: u32) -> Result<PathBuf, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let temp = parent.join(format!(".qomm-{}.tmp", rand::random::<u64>()));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&temp)
            .map_err(|error| error.to_string())?;
        file.write_all(payload).map_err(|error| error.to_string())?;
        file.sync_all().map_err(|error| error.to_string())?;
        fs::rename(&temp, path).map_err(|error| error.to_string())?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|error| error.to_string())?;
        Ok(path.to_path_buf())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}
