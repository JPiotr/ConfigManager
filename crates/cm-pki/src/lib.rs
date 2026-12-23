//! PKI (Root + Intermediate CA), CSR enrollment, X.509 identity extraction,
//! and strict TLS 1.3 / mTLS 1.3 `rustls` builders for ConfigManager.

pub mod ca;
pub mod error;
pub mod secrets;
pub mod tls;

pub use ca::{
    extract_client_identity, extract_client_identity_with_role, generate_node_csr,
    CertificateAuthority, IssuedCert, ROLE_ADMIN, ROLE_AGENT,
};
pub use error::PkiError;
pub use secrets::SecretBox;
pub use tls::{
    build_client_mtls_config, build_client_tls_config, build_server_mtls_config,
    build_server_tls_config, ensure_crypto_provider,
};

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use rustls::ProtocolVersion;
    use std::io::BufReader;
    use std::sync::Arc;
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    #[test]
    fn ca_generate_save_load_and_sign_csr() {
        let dir = tempdir().expect("tempdir");
        let ca = CertificateAuthority::generate("ConfigManager Test").expect("generate CA");
        ca.save_to_dir(dir.path()).expect("save CA");

        let loaded = CertificateAuthority::load_from_dir(dir.path()).expect("load CA");
        assert_eq!(loaded.root_cert_pem(), ca.root_cert_pem());
        assert_eq!(loaded.intermediate_cert_pem(), ca.intermediate_cert_pem());

        let (node_key_pem, csr_pem) =
            generate_node_csr("node-web-01", "web-01.internal").expect("generate CSR");
        assert!(node_key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(csr_pem.contains("BEGIN CERTIFICATE REQUEST"));

        let (cert_pem, serial_hex, expires_at) = loaded
            .sign_csr(&csr_pem, "node-web-01", 14)
            .expect("sign CSR");
        assert!(cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(!serial_hex.is_empty());
        assert!(expires_at > 0);

        // Extract CN and serial from leaf DER
        let mut reader = BufReader::new(cert_pem.as_bytes());
        let leaf_der = rustls_pemfile::certs(&mut reader)
            .next()
            .expect("leaf cert")
            .expect("valid DER");
        let (cn, extracted_serial, role) =
            extract_client_identity_with_role(leaf_der.as_ref()).expect("extract identity");
        assert_eq!(cn, "node-web-01");
        assert_eq!(extracted_serial, serial_hex);
        assert_eq!(role.as_deref(), Some(ROLE_AGENT));
    }

    #[test]
    fn issue_server_and_admin_certs() {
        let ca = CertificateAuthority::generate("ConfigManager").expect("generate CA");

        let server = ca
            .issue_server_cert(&["localhost".into(), "127.0.0.1".into()])
            .expect("server cert");
        assert!(server.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(server.key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(!server.serial_hex.is_empty());

        let admin = ca.issue_admin_cert("admin-alice").expect("admin cert");
        let mut reader = BufReader::new(admin.cert_pem.as_bytes());
        let leaf_der = rustls_pemfile::certs(&mut reader)
            .next()
            .expect("admin leaf")
            .expect("valid DER");
        let (cn, serial, role) =
            extract_client_identity_with_role(leaf_der.as_ref()).expect("extract admin id");
        assert_eq!(cn, "admin-alice");
        assert_eq!(serial, admin.serial_hex);
        assert_eq!(role.as_deref(), Some(ROLE_ADMIN));
    }

    #[tokio::test]
    async fn tls13_enrollment_and_mtls13_handshake_end_to_end() {
        let ca = CertificateAuthority::generate("ConfigManager E2E").expect("generate CA");
        let server_cert = ca
            .issue_server_cert(&["localhost".into(), "127.0.0.1".into()])
            .expect("server cert");

        // 1. Server-auth TLS 1.3 handshake (EnrollmentService)
        let srv_cfg = build_server_tls_config(&server_cert.cert_pem, &server_cert.key_pem)
            .expect("server tls config");
        let cli_cfg = build_client_tls_config(ca.root_cert_pem()).expect("client tls config");

        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
        let connector = TlsConnector::from(Arc::new(cli_cfg));

        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let srv_task = tokio::spawn(async move {
            let mut tls = acceptor.accept(server_io).await.expect("server accept");
            assert_eq!(
                tls.get_ref().1.protocol_version(),
                Some(ProtocolVersion::TLSv1_3)
            );
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.expect("read ping");
            assert_eq!(&buf, b"ping");
            tls.write_all(b"pong").await.expect("write pong");
            tls.flush().await.expect("flush");
        });

        let server_name = ServerName::try_from("localhost").expect("server name");
        let mut client_tls = connector
            .connect(server_name.clone(), client_io)
            .await
            .expect("client connect");
        assert_eq!(
            client_tls.get_ref().1.protocol_version(),
            Some(ProtocolVersion::TLSv1_3)
        );
        client_tls.write_all(b"ping").await.expect("write ping");
        client_tls.flush().await.expect("flush");
        let mut resp = [0u8; 4];
        client_tls.read_exact(&mut resp).await.expect("read pong");
        assert_eq!(&resp, b"pong");
        srv_task.await.expect("srv task");

        // 2. Mutual TLS 1.3 handshake (AgentService / AdminService)
        let (node_key_pem, csr_pem) =
            generate_node_csr("node-42", "node-42.local").expect("node csr");
        let (node_cert_pem, expected_serial, _) =
            ca.sign_csr(&csr_pem, "node-42", 14).expect("sign node csr");

        let mtls_srv_cfg = build_server_mtls_config(
            &server_cert.cert_pem,
            &server_cert.key_pem,
            ca.root_cert_pem(),
        )
        .expect("server mtls config");
        let mtls_cli_cfg =
            build_client_mtls_config(ca.root_cert_pem(), &node_cert_pem, &node_key_pem)
                .expect("client mtls config");

        let mtls_acceptor = TlsAcceptor::from(Arc::new(mtls_srv_cfg));
        let mtls_connector = TlsConnector::from(Arc::new(mtls_cli_cfg));

        let (c_io, s_io) = tokio::io::duplex(16 * 1024);
        let expected_serial_clone = expected_serial.clone();
        let mtls_srv_task = tokio::spawn(async move {
            let mut tls = mtls_acceptor.accept(s_io).await.expect("mtls accept");
            let (_, conn) = tls.get_ref();
            assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
            let peer_certs = conn.peer_certificates().expect("peer certs present");
            let (cn, serial) =
                extract_client_identity(peer_certs[0].as_ref()).expect("extract peer identity");
            assert_eq!(cn, "node-42");
            assert_eq!(serial, expected_serial_clone);
            tls.write_all(b"ok").await.expect("write ok");
            tls.flush().await.expect("flush");
        });

        let mut c_tls = mtls_connector
            .connect(server_name.clone(), c_io)
            .await
            .expect("mtls client connect");
        let mut ok_buf = [0u8; 2];
        c_tls.read_exact(&mut ok_buf).await.expect("read ok");
        assert_eq!(&ok_buf, b"ok");
        mtls_srv_task.await.expect("mtls srv task");

        // 3. mTLS server rejects client presenting certificate from an untrusted CA
        let rogue_ca = CertificateAuthority::generate("Rogue CA").expect("rogue ca");
        let rogue_client = rogue_ca.issue_admin_cert("rogue").expect("rogue cert");

        let mtls_srv_cfg2 = build_server_mtls_config(
            &server_cert.cert_pem,
            &server_cert.key_pem,
            ca.root_cert_pem(),
        )
        .expect("server mtls config");
        let rogue_cli_cfg = build_client_mtls_config(
            ca.root_cert_pem(),
            &rogue_client.cert_pem,
            &rogue_client.key_pem,
        )
        .expect("rogue client config");

        let acceptor2 = TlsAcceptor::from(Arc::new(mtls_srv_cfg2));
        let connector2 = TlsConnector::from(Arc::new(rogue_cli_cfg));
        let (c_io2, s_io2) = tokio::io::duplex(16 * 1024);
        let srv_reject_task = tokio::spawn(async move { acceptor2.accept(s_io2).await });
        let cli_res = connector2.connect(server_name, c_io2).await;
        let srv_res = srv_reject_task.await.expect("join reject task");
        assert!(
            srv_res.is_err() || cli_res.is_err(),
            "rogue client certificate must be rejected"
        );
    }
}
