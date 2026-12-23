use anyhow::{Context, Result};
use cm_pki::build_client_mtls_config;
use cm_proto::admin_service_client::AdminServiceClient;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use std::path::Path;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

/// Maximum gRPC message size (64 MiB) for consistency with server/agent OTA transfers.
const MAX_GRPC_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

/// Connection parameters for establishing a strict mTLS 1.3 gRPC channel to `AdminService`.
pub struct ClientConnectionConfig<'a> {
    pub server_url: &'a str,
    pub ca_path: &'a Path,
    pub cert_path: &'a Path,
    pub key_path: &'a Path,
    pub server_name: &'a str,
}

/// Connects to the ConfigManager control plane `AdminService` over strict mTLS 1.3.
pub async fn connect_admin(cfg: ClientConnectionConfig<'_>) -> Result<AdminServiceClient<Channel>> {
    let ca_pem = std::fs::read_to_string(cfg.ca_path)
        .with_context(|| format!("failed to read CA PEM file: {}", cfg.ca_path.display()))?;
    let cert_pem = std::fs::read_to_string(cfg.cert_path).with_context(|| {
        format!(
            "failed to read client certificate PEM file: {}",
            cfg.cert_path.display()
        )
    })?;
    let key_pem = std::fs::read_to_string(cfg.key_path).with_context(|| {
        format!(
            "failed to read client private key PEM file: {}",
            cfg.key_path.display()
        )
    })?;

    let tls_cfg = build_client_mtls_config(&ca_pem, &cert_pem, &key_pem)
        .context("failed to build mTLS 1.3 client configuration")?;
    let connector = TlsConnector::from(Arc::new(tls_cfg));

    let sni = ServerName::try_from(cfg.server_name.to_string())
        .map_err(|_| anyhow::anyhow!("invalid TLS server name: '{}'", cfg.server_name))?;

    let endpoint = Endpoint::from_shared(cfg.server_url.to_string())
        .with_context(|| format!("invalid server URL: '{}'", cfg.server_url))?;

    let channel = endpoint
        .connect_with_connector(service_fn(move |uri: Uri| {
            let connector = connector.clone();
            let sni = sni.clone();
            async move {
                let host = uri.host().unwrap_or("127.0.0.1");
                let port = uri.port_u16().unwrap_or(8443);
                let tcp = TcpStream::connect((host, port)).await?;
                let tls_stream = connector.connect(sni, tcp).await?;
                Ok::<_, std::io::Error>(TokioIo::new(tls_stream))
            }
        }))
        .await
        .with_context(|| format!("failed to connect via mTLS 1.3 to {}", cfg.server_url))?;

    Ok(AdminServiceClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES))
}
