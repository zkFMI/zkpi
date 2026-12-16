use super::*;

pub fn create_ca(common_name: &str, lifetime_days: u32) -> Result<(PKey<Private>, X509), String> {
    if common_name.trim().is_empty() || lifetime_days == 0 {
        return Err("certificate identity and positive lifetime are required".into());
    }
    let key = zkfmi_crypto::tls::generate_authentication_key()?;
    let mut name = X509NameBuilder::new().map_err(|error| error.to_string())?;
    name.append_entry_by_nid(Nid::COMMONNAME, common_name)
        .map_err(|error| error.to_string())?;
    let name = name.build();
    let mut builder = X509::builder().map_err(|error| error.to_string())?;
    builder.set_version(2).map_err(|error| error.to_string())?;
    let mut serial = BigNum::new().map_err(|error| error.to_string())?;
    serial
        .rand(159, MsbOption::MAYBE_ZERO, false)
        .map_err(|error| error.to_string())?;
    let serial = serial.to_asn1_integer().map_err(|e| e.to_string())?;
    builder
        .set_serial_number(&serial)
        .map_err(|error| error.to_string())?;
    builder
        .set_subject_name(&name)
        .map_err(|error| error.to_string())?;
    builder
        .set_issuer_name(&name)
        .map_err(|error| error.to_string())?;
    builder
        .set_pubkey(&key)
        .map_err(|error| error.to_string())?;
    let not_before = Asn1Time::days_from_now(0).map_err(|e| e.to_string())?;
    builder
        .set_not_before(&not_before)
        .map_err(|error| error.to_string())?;
    let not_after = Asn1Time::days_from_now(lifetime_days).map_err(|e| e.to_string())?;
    builder
        .set_not_after(&not_after)
        .map_err(|error| error.to_string())?;
    builder
        .append_extension(
            BasicConstraints::new()
                .critical()
                .ca()
                .pathlen(0)
                .build()
                .map_err(|e| e.to_string())?,
        )
        .map_err(|error| error.to_string())?;
    builder
        .append_extension(
            KeyUsage::new()
                .critical()
                .digital_signature()
                .key_cert_sign()
                .crl_sign()
                .build()
                .map_err(|e| e.to_string())?,
        )
        .map_err(|error| error.to_string())?;
    let subject = SubjectKeyIdentifier::new()
        .build(&builder.x509v3_context(None, None))
        .map_err(|error| error.to_string())?;
    builder
        .append_extension(subject)
        .map_err(|error| error.to_string())?;
    builder
        .sign(&key, MessageDigest::null())
        .map_err(|error| error.to_string())?;
    Ok((key, builder.build()))
}

pub fn issue_mutual_tls_certificate(
    ca_key: &PKey<Private>,
    ca_cert: &X509,
    common_name: &str,
    dns_names: &[&str],
    ip_addresses: &[&str],
    lifetime_days: u32,
) -> Result<(PKey<Private>, X509), String> {
    let (key, request) = create_mutual_tls_request(common_name)?;
    let certificate = issue_mutual_tls_certificate_from_csr(
        ca_key,
        ca_cert,
        &request,
        common_name,
        dns_names,
        ip_addresses,
        lifetime_days,
    )?;
    Ok((key, certificate))
}

/// Generate a node-local ML-DSA-65 key and certificate-signing request.
///
/// The private key never has to cross the node boundary: an offline authority
/// can call [`issue_mutual_tls_certificate_from_csr`] with only the returned
/// request.  DNS names and addresses are deliberately supplied by the
/// authority from its approved deployment specification rather than trusted
/// from an unaudited CSR extension.
pub fn create_mutual_tls_request(common_name: &str) -> Result<(PKey<Private>, X509Req), String> {
    if common_name.trim().is_empty() {
        return Err("mutual-TLS request requires a common name".into());
    }
    let key = zkfmi_crypto::tls::generate_authentication_key()?;
    let mut name = X509NameBuilder::new().map_err(|error| error.to_string())?;
    name.append_entry_by_nid(Nid::COMMONNAME, common_name)
        .map_err(|error| error.to_string())?;
    let name = name.build();
    let mut builder = X509Req::builder().map_err(|error| error.to_string())?;
    builder.set_version(0).map_err(|error| error.to_string())?;
    builder
        .set_subject_name(&name)
        .map_err(|error| error.to_string())?;
    builder
        .set_pubkey(&key)
        .map_err(|error| error.to_string())?;
    builder
        .sign(&key, MessageDigest::null())
        .map_err(|error| error.to_string())?;
    Ok((key, builder.build()))
}

/// Issue one mutual-TLS certificate from a node-generated CSR.
///
/// The authority fixes the identity and SANs from governance-approved input,
/// verifies proof of possession, and refuses a CSR whose subject was swapped
/// for another node.  It never receives the node private key.
pub fn issue_mutual_tls_certificate_from_csr(
    ca_key: &PKey<Private>,
    ca_cert: &X509,
    request: &X509Req,
    common_name: &str,
    dns_names: &[&str],
    ip_addresses: &[&str],
    lifetime_days: u32,
) -> Result<X509, String> {
    if common_name.trim().is_empty() || lifetime_days == 0 {
        return Err("certificate identity and positive lifetime are required".into());
    }
    let request_key = request.public_key().map_err(|error| error.to_string())?;
    let ca_public = ca_cert.public_key().map_err(|error| error.to_string())?;
    if !request_key.is_a(openssl::pkey::KeyType::ML_DSA_65)
        || !ca_key.is_a(openssl::pkey::KeyType::ML_DSA_65)
        || !ca_key.public_eq(&ca_public)
        || !zkfmi_crypto::tls::certificate_uses_pqc_authentication(ca_cert)
    {
        return Err("mutual TLS requires an ML-DSA-65 CA and node request".into());
    }
    if !request
        .verify(&request_key)
        .map_err(|error| error.to_string())?
    {
        return Err("certificate request proof of possession is invalid".into());
    }
    let request_common_names = request
        .subject_name()
        .entries_by_nid(Nid::COMMONNAME)
        .map(|entry| entry.data().to_string().map_err(|error| error.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    if request_common_names.as_slice() != [common_name] {
        return Err("certificate request common name does not match the approved node".into());
    }

    let mut name = X509NameBuilder::new().map_err(|error| error.to_string())?;
    name.append_entry_by_nid(Nid::COMMONNAME, common_name)
        .map_err(|error| error.to_string())?;
    let name = name.build();
    let mut builder = X509::builder().map_err(|error| error.to_string())?;
    builder.set_version(2).map_err(|error| error.to_string())?;
    let mut serial = BigNum::new().map_err(|error| error.to_string())?;
    serial
        .rand(159, MsbOption::MAYBE_ZERO, false)
        .map_err(|error| error.to_string())?;
    let serial = serial
        .to_asn1_integer()
        .map_err(|error| error.to_string())?;
    builder
        .set_serial_number(&serial)
        .map_err(|error| error.to_string())?;
    builder
        .set_subject_name(&name)
        .map_err(|error| error.to_string())?;
    builder
        .set_issuer_name(ca_cert.subject_name())
        .map_err(|error| error.to_string())?;
    builder
        .set_pubkey(&request_key)
        .map_err(|error| error.to_string())?;
    let not_before = Asn1Time::days_from_now(0).map_err(|error| error.to_string())?;
    builder
        .set_not_before(&not_before)
        .map_err(|error| error.to_string())?;
    let not_after = Asn1Time::days_from_now(lifetime_days).map_err(|error| error.to_string())?;
    builder
        .set_not_after(&not_after)
        .map_err(|error| error.to_string())?;
    builder
        .append_extension(
            BasicConstraints::new()
                .critical()
                .build()
                .map_err(|error| error.to_string())?,
        )
        .map_err(|error| error.to_string())?;
    builder
        .append_extension(
            KeyUsage::new()
                .critical()
                .digital_signature()
                .build()
                .map_err(|error| error.to_string())?,
        )
        .map_err(|error| error.to_string())?;
    builder
        .append_extension(
            ExtendedKeyUsage::new()
                .server_auth()
                .client_auth()
                .build()
                .map_err(|error| error.to_string())?,
        )
        .map_err(|error| error.to_string())?;
    let mut san = SubjectAlternativeName::new();
    for name in dns_names {
        san.dns(name);
    }
    for address in ip_addresses {
        san.ip(address);
    }
    if !dns_names.is_empty() || !ip_addresses.is_empty() {
        let extension = san
            .build(&builder.x509v3_context(Some(ca_cert), None))
            .map_err(|error| error.to_string())?;
        builder
            .append_extension(extension)
            .map_err(|error| error.to_string())?;
    }
    let authority = AuthorityKeyIdentifier::new()
        .keyid(true)
        .build(&builder.x509v3_context(Some(ca_cert), None))
        .map_err(|error| error.to_string())?;
    builder
        .append_extension(authority)
        .map_err(|error| error.to_string())?;
    builder
        .sign(ca_key, MessageDigest::null())
        .map_err(|error| error.to_string())?;
    Ok(builder.build())
}

/// Store a node-local CSR bundle without weakening private-key permissions.
pub fn write_tls_request_bundle(
    directory: impl AsRef<Path>,
    name: &str,
    private_key: &PKey<Private>,
    request: &X509Req,
) -> Result<(PathBuf, PathBuf), String> {
    let directory = directory.as_ref();
    fs::create_dir_all(directory).map_err(|error| error.to_string())?;
    let key_path = secure_write(
        &directory.join(format!("{name}.key.pem")),
        &private_key
            .private_key_to_pem_pkcs8()
            .map_err(|error| error.to_string())?,
        0o600,
    )?;
    let request_path = secure_write(
        &directory.join(format!("{name}.csr.pem")),
        &request.to_pem().map_err(|error| error.to_string())?,
        0o644,
    )?;
    Ok((key_path, request_path))
}

pub fn write_tls_bundle(
    directory: impl AsRef<Path>,
    name: &str,
    private_key: &PKey<Private>,
    certificate: &X509,
    ca_cert: &X509,
) -> Result<(PathBuf, PathBuf, PathBuf), String> {
    let directory = directory.as_ref();
    fs::create_dir_all(directory).map_err(|error| error.to_string())?;
    let key_path = secure_write(
        &directory.join(format!("{name}.key.pem")),
        &private_key
            .private_key_to_pem_pkcs8()
            .map_err(|e| e.to_string())?,
        0o600,
    )?;
    let cert_path = secure_write(
        &directory.join(format!("{name}.cert.pem")),
        &certificate.to_pem().map_err(|error| error.to_string())?,
        0o644,
    )?;
    let ca_path = secure_write(
        &directory.join("ca.cert.pem"),
        &ca_cert.to_pem().map_err(|error| error.to_string())?,
        0o644,
    )?;
    Ok((key_path, cert_path, ca_path))
}
