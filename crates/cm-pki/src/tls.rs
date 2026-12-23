use crate::PkiError;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::io::BufReader;
use std::sync::{Arc, Once};

static CRYPTO_PROVIDER_INIT: Once = Once::new();

#[allow(deprecated)]
fn ring_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Ensures the `rustls` `ring` crypto provider is installed as the process default.
/// Safe to call multiple times from any thread.
pub fn ensure_crypto_provider() {
    CRYPTO_PROVIDER_INIT.call_once(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Builds a **TLS 1.3 ONLY** server configuration without client certificate authentication
/// (used for `EnrollmentService`, where nodes authenticate with a one-time bootstrap token).
pub fn build_server_tls_config(
    server_cert_pem: &str,
    server_key_pem: &str,
) -> Result<ServerConfig, PkiError> {
    ensure_crypto_provider();
    let certs = parse_certs_pem(server_cert_pem)?;
    let key = parse_private_key_pem(server_key_pem)?;

    let mut config = ServerConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| PkiError::TlsConfig(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| PkiError::TlsConfig(e.to_string()))?;

    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}

/// Builds a **TLS 1.3 ONLY** mutual TLS (mTLS) server configuration requiring every client
/// to present a valid certificate signed by `ca_cert_pem`.
pub fn build_server_mtls_config(
    server_cert_pem: &str,
    server_key_pem: &str,
    ca_cert_pem: &str,
) -> Result<ServerConfig, PkiError> {
    ensure_crypto_provider();
    let certs = parse_certs_pem(server_cert_pem)?;
    let key = parse_private_key_pem(server_key_pem)?;
    let root_store = build_root_store(ca_cert_pem)?;
    let provider = ring_provider();

    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider.clone())
            .build()
            .map_err(|e| PkiError::TlsConfig(e.to_string()))?;

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| PkiError::TlsConfig(e.to_string()))?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(certs, key)
        .map_err(|e| PkiError::TlsConfig(e.to_string()))?;

    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}

/// Builds a **TLS 1.3 ONLY** client configuration that verifies the server against `ca_cert_pem`
/// without presenting a client certificate (used during initial enrollment).
pub fn build_client_tls_config(ca_cert_pem: &str) -> Result<ClientConfig, PkiError> {
    ensure_crypto_provider();
    let root_store = build_root_store(ca_cert_pem)?;

    let mut config = ClientConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| PkiError::TlsConfig(e.to_string()))?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}

/// Builds a **TLS 1.3 ONLY** mutual TLS (mTLS) client configuration verifying the server against
/// `ca_cert_pem` and authenticating with `client_cert_pem` + `client_key_pem`.
pub fn build_client_mtls_config(
    ca_cert_pem: &str,
    client_cert_pem: &str,
    client_key_pem: &str,
) -> Result<ClientConfig, PkiError> {
    ensure_crypto_provider();
    let root_store = build_root_store(ca_cert_pem)?;
    let client_certs = parse_certs_pem(client_cert_pem)?;
    let client_key = parse_private_key_pem(client_key_pem)?;

    let mut config = ClientConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| PkiError::TlsConfig(e.to_string()))?
        .with_root_certificates(root_store)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| PkiError::TlsConfig(e.to_string()))?;

    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}

fn parse_certs_pem(pem: &str) -> Result<Vec<CertificateDer<'static>>, PkiError> {
    let mut reader = BufReader::new(pem.as_bytes());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| PkiError::PemParse(e.to_string()))?;
    if certs.is_empty() {
        return Err(PkiError::PemParse(
            "no PEM certificates found in input".to_string(),
        ));
    }
    Ok(certs)
}

fn parse_private_key_pem(pem: &str) -> Result<PrivateKeyDer<'static>, PkiError> {
    let mut reader = BufReader::new(pem.as_bytes());
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| PkiError::PemParse(e.to_string()))?
        .ok_or_else(|| PkiError::PemParse("no PEM private key found in input".to_string()))
}

fn build_root_store(ca_cert_pem: &str) -> Result<RootCertStore, PkiError> {
    let ca_certs = parse_certs_pem(ca_cert_pem)?;
    let mut store = RootCertStore::empty();
    let (added, _) = store.add_parsable_certificates(ca_certs);
    if added == 0 {
        return Err(PkiError::TlsConfig(
            "failed to add any valid CA certificates to root store".to_string(),
        ));
    }
    Ok(store)
}
