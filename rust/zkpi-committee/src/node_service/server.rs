use super::*;

#[derive(Clone)]
pub struct ServerTlsConfig {
    pub(super) acceptor: Arc<SslAcceptor>,
}

pub fn load_owner_private_key(path: impl AsRef<Path>) -> Result<PKey<Private>, String> {
    const MAX_PRIVATE_KEY_BYTES: usize = 128 * 1024;
    let path = path.as_ref();
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| format!("TLS private key cannot be opened safely: {error}"))?;
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    // SAFETY: geteuid has no preconditions and reveals no key material.
    let effective_uid = unsafe { libc::geteuid() };
    if !metadata.is_file()
        || metadata.uid() != effective_uid
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.len() == 0
        || metadata.len() > MAX_PRIVATE_KEY_BYTES as u64
    {
        return Err(
            "TLS private key must be a bounded owner-only regular file owned by the service user"
                .into(),
        );
    }
    let mut encoded = Vec::with_capacity(metadata.len() as usize);
    Read::by_ref(&mut file)
        .take((MAX_PRIVATE_KEY_BYTES + 1) as u64)
        .read_to_end(&mut encoded)
        .map_err(|error| error.to_string())?;
    PKey::private_key_from_pem(&encoded)
        .or_else(|_| PKey::private_key_from_der(&encoded))
        .map_err(|_| "TLS private key is not an unencrypted PEM or DER private key".into())
}

pub fn server_ssl_context(
    cert: impl AsRef<Path>,
    key: impl AsRef<Path>,
    ca: impl AsRef<Path>,
) -> Result<ServerTlsConfig, String> {
    let private_key = load_owner_private_key(key)?;
    let mut builder = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server())
        .map_err(|error| error.to_string())?;
    zkfmi_crypto::tls::require_pqc_transport(
        &mut builder,
        SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
    )
    .map_err(|error| error.to_string())?;
    builder
        .set_certificate_chain_file(cert)
        .map_err(|error| error.to_string())?;
    builder
        .set_private_key(&private_key)
        .map_err(|error| error.to_string())?;
    builder.set_ca_file(ca).map_err(|error| error.to_string())?;

    builder
        .check_private_key()
        .map_err(|error| error.to_string())?;
    Ok(ServerTlsConfig {
        acceptor: Arc::new(builder.build()),
    })
}

#[derive(Clone)]
pub struct ClientTlsConfig {
    pub(super) connector: Arc<SslConnector>,
}

pub fn client_ssl_context(
    cert: impl AsRef<Path>,
    key: impl AsRef<Path>,
    ca: impl AsRef<Path>,
) -> Result<ClientTlsConfig, String> {
    let private_key = load_owner_private_key(key)?;
    let mut builder =
        SslConnector::builder(SslMethod::tls_client()).map_err(|error| error.to_string())?;
    zkfmi_crypto::tls::require_pqc_transport(&mut builder, SslVerifyMode::PEER)
        .map_err(|error| error.to_string())?;
    builder
        .set_certificate_chain_file(cert)
        .map_err(|error| error.to_string())?;
    builder
        .set_private_key(&private_key)
        .map_err(|error| error.to_string())?;
    builder.set_ca_file(ca).map_err(|error| error.to_string())?;

    builder
        .check_private_key()
        .map_err(|error| error.to_string())?;
    Ok(ClientTlsConfig {
        connector: Arc::new(builder.build()),
    })
}

impl ClientTlsConfig {
    /// Open one mutually authenticated TLS 1.3 connection using the same
    /// certificate policy as the resident-node client.  The proof-party
    /// protocol is newline-delimited rather than fixed-record, so it reuses
    /// the TLS boundary without reusing the resident wire codec.
    pub fn connect_tcp(
        &self,
        host: &str,
        port: u16,
        server_name: &str,
        timeout: Duration,
    ) -> Result<SslStream<TcpStream>, String> {
        let tcp = TcpStream::connect((host, port)).map_err(|error| error.to_string())?;
        tcp.set_read_timeout(Some(timeout))
            .and_then(|_| tcp.set_write_timeout(Some(timeout)))
            .map_err(|error| error.to_string())?;
        self.connector
            .connect(server_name, tcp)
            .map_err(|error| error.to_string())
    }
}

pub struct ResidentNodeServer {
    pub node: u16,
    pub(super) host: String,
    pub port: u16,
    pub(super) tls: ServerTlsConfig,
    pub(super) principals: BTreeMap<String, Principal>,
    pub(super) kyb_policy: Option<Arc<KybPolicy>>,
    pub(super) slot_keys: Arc<NodeSealingKeys>,
    pub(super) store: Arc<NodeStore>,
    pub(super) registry: Option<Arc<ProgramRegistry>>,
    pub(super) rate_policy: RateLimitPolicy,
    pub(super) idle_timeout: Duration,
    pub(super) response_delay: Duration,
    pub(super) instance_id: [u8; 32],
    pub(super) boot_id: [u8; 32],
    pub(super) stop: Arc<AtomicBool>,
    pub(super) dispatch_lock: Arc<Mutex<()>>,
    pub(super) handle: Option<JoinHandle<()>>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn serve_authenticated_stream<S>(
    stream: S,
    acceptor: Arc<SslAcceptor>,
    principals: Arc<BTreeMap<String, Principal>>,
    kyb_policy: Option<Arc<KybPolicy>>,
    slot_keys: Arc<NodeSealingKeys>,
    store: Arc<NodeStore>,
    registry: Option<Arc<ProgramRegistry>>,
    rate_policy: RateLimitPolicy,
    dispatch_lock: Arc<Mutex<()>>,
    node: u16,
    instance_id: [u8; 32],
    boot_id: [u8; 32],
    response_delay: Duration,
) where
    S: Read + Write + std::fmt::Debug,
{
    let mut stream = match acceptor.accept(stream) {
        Ok(stream) => stream,
        Err(error) => {
            eprintln!("node service TLS handshake failed: {error}");
            return;
        }
    };
    let Some(certificate) = stream.ssl().peer_certificate() else {
        eprintln!("node service mutual TLS authentication failed: peer sent no certificate");
        return;
    };
    let der = match certificate.to_der() {
        Ok(der) => der,
        Err(error) => {
            eprintln!("node service could not encode the peer certificate: {error}");
            return;
        }
    };
    let fingerprint = certificate_fingerprint(&der);
    let Some(principal) = principals.get(&fingerprint).cloned() else {
        eprintln!("node service mutual TLS authentication failed: unknown certificate fingerprint");
        return;
    };
    let mut record = [0_u8; RECORD_BYTES];
    loop {
        if let Err(error) = stream.read_exact(&mut record) {
            // A client may deliberately keep one authenticated connection idle
            // between fixed-record calls, or close it without a TLS close_notify.
            // Darwin reports the configured read timeout as WouldBlock (EAGAIN).
            // These are connection lifecycle events, not malformed records.
            if !matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::WouldBlock
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::ConnectionReset
            ) {
                eprintln!("node service fixed-record read failed: {error}");
            }
            break;
        }
        let response = match decode_record(&record).and_then(|request| {
            let _serial = dispatch_lock.lock().expect("dispatch lock");
            dispatch(
                node,
                instance_id,
                boot_id,
                &fingerprint,
                &principal,
                &principals,
                kyb_policy.as_deref(),
                &slot_keys,
                &store,
                registry.as_deref(),
                rate_policy,
                &request,
            )
        }) {
            Ok(response) => response,
            Err(message) => json!({
                "ok": false,
                "error": "Error",
                "message": message.chars().take(256).collect::<String>(),
            }),
        };
        if !response_delay.is_zero() {
            thread::sleep(response_delay);
        }
        let response = match encode_record(&response) {
            Ok(response) => response,
            Err(error) => {
                eprintln!("node service fixed-record encoding failed: {error}");
                break;
            }
        };
        if let Err(error) = stream.write_all(&response) {
            if !matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
            ) {
                eprintln!("node service fixed-record write failed: {error}");
            }
            break;
        }
        if let Err(error) = stream.flush() {
            if !matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
            ) {
                eprintln!("node service TLS flush failed: {error}");
            }
            break;
        }
    }
}

impl ResidentNodeServer {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        node: u16,
        host: impl Into<String>,
        port: u16,
        tls: ServerTlsConfig,
        principals: BTreeMap<String, Principal>,
        kyb_policy: Option<Arc<KybPolicy>>,
        slot_keys: NodeSealingKeys,
        store: Arc<NodeStore>,
        registry: Option<Arc<ProgramRegistry>>,
        rate_policy: RateLimitPolicy,
        idle_timeout: Duration,
        response_delay: Duration,
    ) -> Result<Self, String> {
        if rate_policy.slots_per_epoch == 0 {
            return Err("rate-limit epoch must contain at least one slot".into());
        }
        if registry
            .as_ref()
            .is_some_and(|registry| !registry.is_circuit_approved())
        {
            return Err(
                "resident nodes require a qomm-dsl-approved qomm-mpc program registry".into(),
            );
        }
        if principals
            .values()
            .any(|principal| principal.role == Role::Client)
            && kyb_policy.is_none()
        {
            return Err("resident nodes require a KYB policy for client principals".into());
        }
        if let Some(policy) = kyb_policy.as_deref() {
            for (fingerprint, principal) in &principals {
                if principal.role == Role::Client {
                    policy.verify_principal(fingerprint, principal)?;
                }
            }
        }
        let public_keys = slot_keys.public_keys();
        let instance_id: [u8; 32] = Sha256::new()
            .chain_update(b"QOMM:NODE:INSTANCE:v1")
            .chain_update(node.to_be_bytes())
            .chain_update(public_keys[0].as_bytes())
            .chain_update(public_keys[1].as_bytes())
            .chain_update(public_keys[2].as_bytes())
            .finalize()
            .into();
        let mut boot_id = [0_u8; 32];
        OsRng.fill_bytes(&mut boot_id);
        Ok(Self {
            node,
            host: host.into(),
            port,
            tls,
            principals,
            kyb_policy,
            slot_keys: Arc::new(slot_keys),
            store,
            registry,
            rate_policy,
            idle_timeout,
            response_delay,
            instance_id,
            boot_id,
            stop: Arc::new(AtomicBool::new(false)),
            dispatch_lock: Arc::new(Mutex::new(())),
            handle: None,
        })
    }

    pub fn start(&mut self) -> Result<u16, String> {
        let listener = TcpListener::bind((self.host.as_str(), self.port))
            .map_err(|error| error.to_string())?;
        listener
            .set_nonblocking(true)
            .map_err(|error| error.to_string())?;
        self.port = listener
            .local_addr()
            .map_err(|error| error.to_string())?
            .port();
        let acceptor = Arc::clone(&self.tls.acceptor);
        let principals = Arc::new(self.principals.clone());
        let kyb_policy = self.kyb_policy.clone();
        let slot_keys = Arc::clone(&self.slot_keys);
        let store = Arc::clone(&self.store);
        let registry = self.registry.clone();
        let rate_policy = self.rate_policy;
        let stop = Arc::clone(&self.stop);
        let dispatch_lock = Arc::clone(&self.dispatch_lock);
        let node = self.node;
        let instance_id = self.instance_id;
        let boot_id = self.boot_id;
        let idle_timeout = self.idle_timeout;
        let response_delay = self.response_delay;
        self.handle = Some(thread::spawn(move || {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            while !stop.load(Ordering::Acquire) {
                let mut index = 0;
                while index < workers.len() {
                    if workers[index].is_finished() {
                        let worker = workers.swap_remove(index);
                        let _ = worker.join();
                    } else {
                        index += 1;
                    }
                }
                match listener.accept() {
                    Ok((stream, _)) => {
                        if workers.len() >= MAX_RESIDENT_CONNECTIONS {
                            eprintln!(
                                "node service rejected a connection above its fixed worker bound"
                            );
                            drop(stream);
                            continue;
                        }
                        let acceptor = Arc::clone(&acceptor);
                        let principals = Arc::clone(&principals);
                        let kyb_policy = kyb_policy.clone();
                        let slot_keys = Arc::clone(&slot_keys);
                        let store = Arc::clone(&store);
                        let registry = registry.clone();
                        let dispatch_lock = Arc::clone(&dispatch_lock);
                        workers.push(thread::spawn(move || {
                            // Darwin can propagate O_NONBLOCK from the listener to an
                            // accepted socket.  `SslAcceptor::accept` below performs a
                            // blocking handshake and treats WANT_READ/WANT_WRITE as an
                            // incomplete handshake, so always restore blocking mode.
                            if let Err(error) = stream.set_nonblocking(false) {
                                eprintln!(
                                    "node service could not make an accepted socket blocking: {error}"
                                );
                                return;
                            }
                            if let Err(error) = stream.set_read_timeout(Some(idle_timeout)) {
                                eprintln!(
                                    "node service could not set the accepted socket read timeout: {error}"
                                );
                                return;
                            }
                            if let Err(error) = stream.set_write_timeout(Some(idle_timeout)) {
                                eprintln!(
                                    "node service could not set the accepted socket write timeout: {error}"
                                );
                                return;
                            }
                            serve_authenticated_stream(
                                stream,
                                acceptor,
                                principals,
                                kyb_policy,
                                slot_keys,
                                store,
                                registry,
                                rate_policy,
                                dispatch_lock,
                                node,
                                instance_id,
                                boot_id,
                                response_delay,
                            );
                        }));
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => {
                        eprintln!("node service listener accept failed: {error}");
                        break;
                    }
                }
            }
            for worker in workers {
                let _ = worker.join();
            }
        }));
        Ok(self.port)
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if self.handle.is_some() {
            let _ = TcpStream::connect((self.host.as_str(), self.port));
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }

    /// Exercise the identical TLS and request path over an already-connected
    /// OS socket pair.  This exists for environments whose sandbox forbids
    /// `bind(2)`; production callers should use [`Self::start`].
    pub fn local_client(
        &self,
        tls: ClientTlsConfig,
        server_name: impl Into<String>,
        attempts: usize,
    ) -> ResidentNodeLocalClient {
        ResidentNodeLocalClient {
            acceptor: Arc::clone(&self.tls.acceptor),
            principals: Arc::new(self.principals.clone()),
            kyb_policy: self.kyb_policy.clone(),
            slot_keys: Arc::clone(&self.slot_keys),
            store: Arc::clone(&self.store),
            registry: self.registry.clone(),
            rate_policy: self.rate_policy,
            dispatch_lock: Arc::clone(&self.dispatch_lock),
            node: self.node,
            instance_id: self.instance_id,
            boot_id: self.boot_id,
            idle_timeout: self.idle_timeout,
            response_delay: self.response_delay,
            tls,
            server_name: server_name.into(),
            attempts: attempts.max(1),
            stream: None,
            worker: None,
        }
    }
}

impl Drop for ResidentNodeServer {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct ResidentNodeLocalClient {
    pub(super) acceptor: Arc<SslAcceptor>,
    pub(super) principals: Arc<BTreeMap<String, Principal>>,
    pub(super) kyb_policy: Option<Arc<KybPolicy>>,
    pub(super) slot_keys: Arc<NodeSealingKeys>,
    pub(super) store: Arc<NodeStore>,
    pub(super) registry: Option<Arc<ProgramRegistry>>,
    pub(super) rate_policy: RateLimitPolicy,
    pub(super) dispatch_lock: Arc<Mutex<()>>,
    pub(super) node: u16,
    pub(super) instance_id: [u8; 32],
    pub(super) boot_id: [u8; 32],
    pub(super) idle_timeout: Duration,
    pub(super) response_delay: Duration,
    pub(super) tls: ClientTlsConfig,
    pub(super) server_name: String,
    pub(super) attempts: usize,
    pub(super) stream: Option<SslStream<UnixStream>>,
    pub(super) worker: Option<JoinHandle<()>>,
}

impl ResidentNodeLocalClient {
    pub fn connect(&mut self) -> Result<(), String> {
        let (server_stream, client_stream) =
            UnixStream::pair().map_err(|error| error.to_string())?;
        server_stream
            .set_read_timeout(Some(self.idle_timeout))
            .map_err(|error| error.to_string())?;
        server_stream
            .set_write_timeout(Some(self.idle_timeout))
            .map_err(|error| error.to_string())?;
        client_stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(|error| error.to_string())?;
        client_stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .map_err(|error| error.to_string())?;
        let acceptor = Arc::clone(&self.acceptor);
        let principals = Arc::clone(&self.principals);
        let kyb_policy = self.kyb_policy.clone();
        let slot_keys = Arc::clone(&self.slot_keys);
        let store = Arc::clone(&self.store);
        let registry = self.registry.clone();
        let dispatch_lock = Arc::clone(&self.dispatch_lock);
        let rate_policy = self.rate_policy;
        let node = self.node;
        let instance_id = self.instance_id;
        let boot_id = self.boot_id;
        let response_delay = self.response_delay;
        let worker = thread::spawn(move || {
            serve_authenticated_stream(
                server_stream,
                acceptor,
                principals,
                kyb_policy,
                slot_keys,
                store,
                registry,
                rate_policy,
                dispatch_lock,
                node,
                instance_id,
                boot_id,
                response_delay,
            );
        });
        match self.tls.connector.connect(&self.server_name, client_stream) {
            Ok(stream) => {
                self.stream = Some(stream);
                self.worker = Some(worker);
                Ok(())
            }
            Err(error) => {
                let _ = worker.join();
                Err(error.to_string())
            }
        }
    }

    pub fn close(&mut self) {
        if let Some(mut stream) = self.stream.take() {
            let _ = stream.shutdown();
            let _ = stream.get_ref().shutdown(Shutdown::Both);
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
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
                let stream = self.stream.as_mut().expect("local client connected");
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

impl Drop for ResidentNodeLocalClient {
    fn drop(&mut self) {
        self.close();
    }
}
