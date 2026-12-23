use crate::PkiError;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateSigningRequestParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
    PKCS_ECDSA_P256_SHA256,
};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use x509_parser::prelude::{FromDer, X509Certificate};

const ROOT_CA_TTL_DAYS: i64 = 3650;
const INTERMEDIATE_CA_TTL_DAYS: i64 = 1825;
const DEFAULT_SERVER_CERT_TTL_DAYS: u32 = 365;
const DEFAULT_ADMIN_CERT_TTL_DAYS: u32 = 90;

/// Result of issuing a certificate along with its freshly generated private key.
#[derive(Debug, Clone)]
pub struct IssuedCert {
    /// Leaf certificate PEM followed by the Intermediate CA certificate PEM.
    pub cert_pem: String,
    /// PKCS#8 private key PEM.
    pub key_pem: String,
    /// Lowercase hex-encoded X.509 serial number of the leaf certificate.
    pub serial_hex: String,
    /// Expiration timestamp (Unix seconds).
    pub expires_at_unix: i64,
}

/// X.509 OrganizationalUnit (`OU`) value embedded in administrator client certificates.
pub const ROLE_ADMIN: &str = "cm-admin";
/// X.509 OrganizationalUnit (`OU`) value embedded in managed node agent client certificates.
pub const ROLE_AGENT: &str = "cm-agent";

/// Embedded two-tier Certificate Authority (Root CA + Intermediate CA).
#[derive(Debug, Clone)]
pub struct CertificateAuthority {
    root_cert_pem: String,
    root_key_pem: String,
    intermediate_cert_pem: String,
    intermediate_key_pem: String,
}

impl CertificateAuthority {
    /// Generates a fresh Root CA and Intermediate CA signed by the Root CA.
    pub fn generate(org_name: &str) -> Result<Self, PkiError> {
        let now = OffsetDateTime::now_utc();

        // 1. Root CA
        let root_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut root_params = CertificateParams::default();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        root_params.distinguished_name = rcgen::DistinguishedName::new();
        root_params
            .distinguished_name
            .push(DnType::CommonName, format!("{org_name} Root CA"));
        root_params.serial_number = Some(random_serial_number().0);
        root_params.not_before = now - Duration::minutes(5);
        root_params.not_after = now + Duration::days(ROOT_CA_TTL_DAYS);

        let root_cert = root_params.self_signed(&root_key)?;

        // 2. Intermediate CA
        let inter_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut inter_params = CertificateParams::default();
        inter_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        inter_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        inter_params.distinguished_name = rcgen::DistinguishedName::new();
        inter_params
            .distinguished_name
            .push(DnType::CommonName, format!("{org_name} Intermediate CA"));
        inter_params.serial_number = Some(random_serial_number().0);
        inter_params.not_before = now - Duration::minutes(5);
        inter_params.not_after = now + Duration::days(INTERMEDIATE_CA_TTL_DAYS);

        let inter_cert = inter_params.signed_by(&inter_key, &root_cert, &root_key)?;

        Ok(Self {
            root_cert_pem: root_cert.pem(),
            root_key_pem: root_key.serialize_pem(),
            intermediate_cert_pem: inter_cert.pem(),
            intermediate_key_pem: inter_key.serialize_pem(),
        })
    }

    /// Saves the CA certificates and private keys to `dir`.
    /// On Unix systems, private key files are restricted to mode `0600`.
    pub fn save_to_dir(&self, dir: &Path) -> Result<(), PkiError> {
        fs::create_dir_all(dir)?;
        fs::write(dir.join("root-ca.crt"), &self.root_cert_pem)?;
        write_private_file(&dir.join("root-ca.key"), &self.root_key_pem)?;
        fs::write(dir.join("intermediate-ca.crt"), &self.intermediate_cert_pem)?;
        write_private_file(&dir.join("intermediate-ca.key"), &self.intermediate_key_pem)?;
        fs::write(dir.join("ca-chain.pem"), self.ca_chain_pem())?;
        Ok(())
    }

    /// Loads an existing Root CA and Intermediate CA from `dir`.
    pub fn load_from_dir(dir: &Path) -> Result<Self, PkiError> {
        let root_cert_pem = fs::read_to_string(dir.join("root-ca.crt"))?;
        let root_key_pem = fs::read_to_string(dir.join("root-ca.key"))?;
        let intermediate_cert_pem = fs::read_to_string(dir.join("intermediate-ca.crt"))?;
        let intermediate_key_pem = fs::read_to_string(dir.join("intermediate-ca.key"))?;

        let ca = Self {
            root_cert_pem,
            root_key_pem,
            intermediate_cert_pem,
            intermediate_key_pem,
        };
        // Validate that the loaded intermediate key and cert can be reconstructed cleanly.
        let _ = ca.intermediate_issuer()?;
        Ok(ca)
    }

    /// Loads an existing CA from `dir` if present, otherwise generates and saves a new one.
    pub fn load_or_generate(dir: &Path, org_name: &str) -> Result<Self, PkiError> {
        if dir.join("intermediate-ca.crt").exists() && dir.join("intermediate-ca.key").exists() {
            Self::load_from_dir(dir)
        } else {
            let ca = Self::generate(org_name)?;
            ca.save_to_dir(dir)?;
            Ok(ca)
        }
    }

    pub fn root_cert_pem(&self) -> &str {
        &self.root_cert_pem
    }

    pub fn intermediate_cert_pem(&self) -> &str {
        &self.intermediate_cert_pem
    }

    /// Returns the PEM chain containing the Intermediate CA followed by the Root CA.
    pub fn ca_chain_pem(&self) -> String {
        format!(
            "{}\n{}",
            self.intermediate_cert_pem.trim_end(),
            self.root_cert_pem.trim_end()
        )
    }

    /// Signs a node CSR using the Intermediate CA and returns `(cert_pem, serial_hex, expires_at_unix)`.
    ///
    /// The returned `cert_pem` contains the signed leaf certificate followed by the Intermediate CA
    /// certificate so mTLS peers can verify the full chain against the Root CA.
    pub fn sign_csr(
        &self,
        csr_pem: &str,
        node_id: &str,
        ttl_days: u32,
    ) -> Result<(String, String, i64), PkiError> {
        let (issuer_cert, issuer_key) = self.intermediate_issuer()?;
        let mut csr_params = CertificateSigningRequestParams::from_pem(csr_pem)?;

        let now = OffsetDateTime::now_utc();
        let expires_at = now + Duration::days(i64::from(ttl_days.max(1)));
        let (serial, serial_hex) = random_serial_number();

        // Enforce server-controlled attributes (CN = node_id, non-CA, ClientAuth EKU, TTL, serial).
        csr_params.params.is_ca = IsCa::NoCa;
        csr_params.params.serial_number = Some(serial);
        csr_params.params.not_before = now - Duration::minutes(5);
        csr_params.params.not_after = expires_at;
        csr_params.params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        csr_params.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        csr_params.params.distinguished_name = rcgen::DistinguishedName::new();
        csr_params
            .params
            .distinguished_name
            .push(DnType::CommonName, node_id);
        csr_params
            .params
            .distinguished_name
            .push(DnType::OrganizationalUnitName, ROLE_AGENT);

        let leaf_cert = csr_params.signed_by(&issuer_cert, &issuer_key)?;
        let cert_chain_pem = format!(
            "{}\n{}",
            leaf_cert.pem().trim_end(),
            self.intermediate_cert_pem.trim_end()
        );

        Ok((cert_chain_pem, serial_hex, expires_at.unix_timestamp()))
    }

    /// Issues a TLS server certificate for `cm-server` with the given DNS/IP SANs (default 365-day TTL).
    pub fn issue_server_cert(&self, sans: &[String]) -> Result<IssuedCert, PkiError> {
        self.issue_server_cert_with_ttl(sans, DEFAULT_SERVER_CERT_TTL_DAYS)
    }

    /// Issues a TLS server certificate for `cm-server` with a custom TTL in days.
    pub fn issue_server_cert_with_ttl(
        &self,
        sans: &[String],
        ttl_days: u32,
    ) -> Result<IssuedCert, PkiError> {
        let (issuer_cert, issuer_key) = self.intermediate_issuer()?;
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;

        let now = OffsetDateTime::now_utc();
        let expires_at = now + Duration::days(i64::from(ttl_days.max(1)));
        let (serial, serial_hex) = random_serial_number();

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.serial_number = Some(serial);
        params.not_before = now - Duration::minutes(5);
        params.not_after = expires_at;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let cn = sans
            .first()
            .cloned()
            .unwrap_or_else(|| "cm-server".to_string());
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, cn);

        for san in sans {
            if let Ok(ip) = san.parse::<IpAddr>() {
                params.subject_alt_names.push(SanType::IpAddress(ip));
            } else {
                let dns = san
                    .clone()
                    .try_into()
                    .map_err(|e: rcgen::Error| PkiError::Rcgen(e))?;
                params.subject_alt_names.push(SanType::DnsName(dns));
            }
        }

        let leaf_cert = params.signed_by(&key_pair, &issuer_cert, &issuer_key)?;
        let cert_pem = format!(
            "{}\n{}",
            leaf_cert.pem().trim_end(),
            self.intermediate_cert_pem.trim_end()
        );

        Ok(IssuedCert {
            cert_pem,
            key_pem: key_pair.serialize_pem(),
            serial_hex,
            expires_at_unix: expires_at.unix_timestamp(),
        })
    }

    /// Issues an mTLS client certificate for an administrator (`cmctl`) with default 90-day TTL.
    pub fn issue_admin_cert(&self, cn: &str) -> Result<IssuedCert, PkiError> {
        self.issue_admin_cert_with_ttl(cn, DEFAULT_ADMIN_CERT_TTL_DAYS)
    }

    /// Issues an mTLS client certificate for an administrator (`cmctl`) with a custom TTL in days.
    pub fn issue_admin_cert_with_ttl(
        &self,
        cn: &str,
        ttl_days: u32,
    ) -> Result<IssuedCert, PkiError> {
        let (issuer_cert, issuer_key) = self.intermediate_issuer()?;
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;

        let now = OffsetDateTime::now_utc();
        let expires_at = now + Duration::days(i64::from(ttl_days.max(1)));
        let (serial, serial_hex) = random_serial_number();

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.serial_number = Some(serial);
        params.not_before = now - Duration::minutes(5);
        params.not_after = expires_at;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, cn);
        params
            .distinguished_name
            .push(DnType::OrganizationalUnitName, ROLE_ADMIN);

        let leaf_cert = params.signed_by(&key_pair, &issuer_cert, &issuer_key)?;
        let cert_pem = format!(
            "{}\n{}",
            leaf_cert.pem().trim_end(),
            self.intermediate_cert_pem.trim_end()
        );

        Ok(IssuedCert {
            cert_pem,
            key_pem: key_pair.serialize_pem(),
            serial_hex,
            expires_at_unix: expires_at.unix_timestamp(),
        })
    }

    fn intermediate_issuer(&self) -> Result<(Certificate, KeyPair), PkiError> {
        let key_pair = KeyPair::from_pem(&self.intermediate_key_pem)?;
        let params = CertificateParams::from_ca_cert_pem(&self.intermediate_cert_pem)?;
        let cert = params.self_signed(&key_pair)?;
        Ok((cert, key_pair))
    }
}

/// Generates a fresh ECDSA P-256 private key and PKCS#10 CSR for a managed node.
///
/// Returns `(private_key_pem, csr_pem)`.
pub fn generate_node_csr(node_id: &str, hostname: &str) -> Result<(String, String), PkiError> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, node_id);
    if !hostname.trim().is_empty() {
        if let Ok(ip) = hostname.parse::<IpAddr>() {
            params.subject_alt_names.push(SanType::IpAddress(ip));
        } else if let Ok(dns) = hostname.to_string().try_into() {
            params.subject_alt_names.push(SanType::DnsName(dns));
        }
    }
    let csr = params.serialize_request(&key_pair)?;
    Ok((key_pair.serialize_pem(), csr.pem()?))
}

/// Extracts `(common_name, serial_hex)` from a DER-encoded X.509 certificate.
pub fn extract_client_identity(cert_der: &[u8]) -> Result<(String, String), PkiError> {
    let (cn, serial_hex, _) = extract_client_identity_with_role(cert_der)?;
    Ok((cn, serial_hex))
}

/// Extracts `(common_name, serial_hex, role_ou)` from a DER-encoded X.509 certificate.
pub fn extract_client_identity_with_role(
    cert_der: &[u8],
) -> Result<(String, String, Option<String>), PkiError> {
    let (_, cert) =
        X509Certificate::from_der(cert_der).map_err(|e| PkiError::X509Parse(e.to_string()))?;

    let cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(|s| s.to_string())
        .ok_or_else(|| PkiError::MissingAttribute("Subject CommonName (CN)".to_string()))?;

    let role_ou = cert
        .subject()
        .iter_organizational_unit()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(|s| s.to_string());

    let serial_bytes = cert.tbs_certificate.raw_serial();
    let serial_hex = hex::encode(serial_bytes);

    Ok((cn, serial_hex, role_ou))
}

fn random_serial_number() -> (SerialNumber, String) {
    let mut bytes = *Uuid::new_v4().as_bytes();
    // Ensure positive ASN.1 INTEGER (clear MSB) and non-zero leading byte to avoid DER padding mismatch.
    bytes[0] = (bytes[0] & 0x7F) | 0x01;
    let serial_hex = hex::encode(bytes);
    (SerialNumber::from_slice(&bytes), serial_hex)
}

fn write_private_file(path: &Path, content: &str) -> Result<(), PkiError> {
    fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
