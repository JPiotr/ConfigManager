use crate::db::Database;
use crate::drift::spawn_drift_monitor;
use crate::grpc::admin::AdminServiceImpl;
use crate::grpc::agent::AgentServiceImpl;
use crate::grpc::enrollment::EnrollmentServiceImpl;
use crate::http::http_router;
use crate::registry::AgentRegistry;
use crate::state::{generate_random_token, ControlPlaneState};
use crate::tls_listener::tls_incoming;
use anyhow::{Context, Result};
use cm_pki::{
    build_server_mtls_config, build_server_tls_config, CertificateAuthority, IssuedCert, SecretBox,
};
use cm_proto::admin_service_server::AdminServiceServer;
use cm_proto::agent_service_server::AgentServiceServer;
use cm_proto::enrollment_service_server::EnrollmentServiceServer;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tonic::transport::Server;
use tracing::{info, warn};

/// Maximum gRPC message size (64 MiB) to allow pushing static `cm-agent` binaries over mTLS 1.3.
pub const MAX_GRPC_MESSAGE_SIZE: usize = 64 * 1024 * 1024;

/// Configuration options for starting `cm-server`.
#[derive(Debug, Clone)]
pub struct ServerOptions {
    pub data_dir: PathBuf,
    pub agent_bins_dir: PathBuf,
    pub mtls_addr: SocketAddr,
    pub enroll_addr: SocketAddr,
    pub http_addr: Option<SocketAddr>,
    pub advertise_host: Option<String>,
    pub server_sans: Vec<String>,
    pub org_name: String,
    pub in_memory_db: bool,
    pub auto_upgrade_agents: bool,
    pub http_auth_token: Option<String>,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./data"),
            agent_bins_dir: PathBuf::from("./agent-bins"),
            mtls_addr: "0.0.0.0:8443".parse().expect("valid default mtls_addr"),
            enroll_addr: "0.0.0.0:8444".parse().expect("valid default enroll_addr"),
            http_addr: Some("127.0.0.1:8080".parse().expect("valid default http_addr")),
            advertise_host: None,
            server_sans: vec!["localhost".to_string(), "127.0.0.1".to_string()],
            org_name: "ConfigManager".to_string(),
            in_memory_db: false,
            auto_upgrade_agents: true,
            http_auth_token: None,
        }
    }
}

/// Handle to a running `cm-server` instance (supports ephemeral ports and graceful shutdown).
pub struct RunningServer {
    pub enroll_addr: SocketAddr,
    pub mtls_addr: SocketAddr,
    pub http_addr: Option<SocketAddr>,
    pub state: ControlPlaneState,
    pub admin_cert: IssuedCert,
    shutdown_tx: watch::Sender<bool>,
    enroll_handle: JoinHandle<Result<()>>,
    mtls_handle: JoinHandle<Result<()>>,
    http_handle: Option<JoinHandle<Result<()>>>,
    drift_handle: JoinHandle<()>,
}

impl RunningServer {
    /// Signals all listeners and background tasks to shut down gracefully.
    pub fn shutdown(&self) {
        self.state.registry.disconnect_all();
        let _ = self.shutdown_tx.send(true);
    }

    /// Waits for all server tasks and the drift monitor to finish.
    /// If any lingering HTTP/2 connection has not closed within 3 seconds, aborts remaining
    /// tasks and returns `Ok(())` so Ctrl+C exits cleanly.
    pub async fn wait(self) -> Result<()> {
        let enroll_abort = self.enroll_handle.abort_handle();
        let mtls_abort = self.mtls_handle.abort_handle();
        let http_abort = self.http_handle.as_ref().map(|h| h.abort_handle());
        let drift_abort = self.drift_handle.abort_handle();

        let join_fut = async move {
            let http_fut = async {
                if let Some(h) = self.http_handle {
                    h.await.context("HTTP server task panicked")??;
                }
                Ok::<(), anyhow::Error>(())
            };
            let (r1, r2, r3, r4) = tokio::join!(
                self.enroll_handle,
                self.mtls_handle,
                http_fut,
                self.drift_handle
            );
            r1.context("enrollment server task panicked")??;
            r2.context("mTLS server task panicked")??;
            r3?;
            r4.context("drift monitor task panicked")?;
            Ok::<(), anyhow::Error>(())
        };

        match tokio::time::timeout(Duration::from_secs(3), join_fut).await {
            Ok(res) => res,
            Err(_) => {
                warn!("graceful shutdown timed out after 3s with lingering connections; aborting remaining server tasks");
                enroll_abort.abort();
                mtls_abort.abort();
                if let Some(h) = http_abort {
                    h.abort();
                }
                drift_abort.abort();
                Ok(())
            }
        }
    }
}

/// Initializes PKI, SQLite storage, and starts both the Enrollment (TLS 1.3)
/// and Agent/Admin (mTLS 1.3) gRPC servers.
pub async fn start_server(opts: ServerOptions) -> Result<RunningServer> {
    fs::create_dir_all(&opts.data_dir)
        .with_context(|| format!("failed to create data_dir {}", opts.data_dir.display()))?;

    // 1. Load or generate Root + Intermediate CA
    let ca_dir = opts.data_dir.join("ca");
    let ca = Arc::new(
        CertificateAuthority::load_or_generate(&ca_dir, &opts.org_name)
            .context("failed to initialize CertificateAuthority")?,
    );

    // 2. Load or issue server TLS certificate
    let mut effective_sans = opts.server_sans.clone();
    if let Some(ref host) = opts.advertise_host {
        let host = host.trim();
        if !host.is_empty() && !effective_sans.iter().any(|s| s == host) {
            effective_sans.push(host.to_string());
        }
    }
    let server_cert_dir = opts.data_dir.join("server");
    let (server_cert_pem, server_key_pem) =
        load_or_issue_server_cert(&ca, &server_cert_dir, &effective_sans)?;

    // 3. Load or issue initial admin client certificate for cmctl
    let admin_dir = opts.data_dir.join("admin");
    let admin_cert = load_or_issue_admin_cert(&ca, &admin_dir, "admin")?;

    // 4. Open SQLite database & initialize SecretBox
    let db = if opts.in_memory_db {
        Database::connect_in_memory().await?
    } else {
        Database::connect(&opts.data_dir.join("cm.db")).await?
    };

    let secret_box = if opts.in_memory_db {
        Arc::new(SecretBox::generate())
    } else {
        Arc::new(
            SecretBox::load_or_generate_with_env(
                &opts.data_dir.join("secrets.key"),
                "CM_MASTER_KEY",
            )
            .context("failed to initialize secrets master key")?,
        )
    };

    let http_auth_token = resolve_http_auth_token(&opts)?;

    // 5. Bind TCP listeners (resolving ephemeral port 0 if requested)
    let enroll_listener = TcpListener::bind(opts.enroll_addr)
        .await
        .with_context(|| format!("failed to bind enrollment listener on {}", opts.enroll_addr))?;
    let enroll_bound_addr = enroll_listener.local_addr()?;

    let mtls_listener = TcpListener::bind(opts.mtls_addr)
        .await
        .with_context(|| format!("failed to bind mTLS listener on {}", opts.mtls_addr))?;
    let mtls_bound_addr = mtls_listener.local_addr()?;

    // 6. Build strict TLS 1.3 and mTLS 1.3 rustls acceptors
    let enroll_tls_cfg = build_server_tls_config(&server_cert_pem, &server_key_pem)
        .context("failed to build enrollment TLS 1.3 config")?;
    let mtls_tls_cfg =
        build_server_mtls_config(&server_cert_pem, &server_key_pem, ca.root_cert_pem())
            .context("failed to build mTLS 1.3 config")?;

    let enroll_acceptor = TlsAcceptor::from(Arc::new(enroll_tls_cfg));
    let mtls_acceptor = TlsAcceptor::from(Arc::new(mtls_tls_cfg));

    // 7. Construct shared control plane state
    let (default_enroll_addr, default_mtls_addr) = match opts
        .advertise_host
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())
    {
        Some(host) => (
            format!("{host}:{}", enroll_bound_addr.port()),
            format!("{host}:{}", mtls_bound_addr.port()),
        ),
        None => (enroll_bound_addr.to_string(), mtls_bound_addr.to_string()),
    };

    let registry = Arc::new(AgentRegistry::new());
    let state = ControlPlaneState::new(
        db,
        ca,
        registry,
        opts.agent_bins_dir,
        default_enroll_addr,
        default_mtls_addr,
    )
    .with_secret_box(secret_box)
    .with_auto_upgrade_agents(opts.auto_upgrade_agents)
    .with_http_auth_token(http_auth_token);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // 8. Launch Enrollment gRPC server (TLS 1.3 server-auth)
    let enroll_service = EnrollmentServiceImpl::new(state.clone());
    let enroll_incoming =
        tls_incoming(enroll_listener, enroll_acceptor, false, shutdown_rx.clone());
    let mut enroll_sd = shutdown_rx.clone();
    let enroll_handle = tokio::spawn(async move {
        Server::builder()
            .add_service(EnrollmentServiceServer::new(enroll_service))
            .serve_with_incoming_shutdown(enroll_incoming, async move {
                let _ = enroll_sd.wait_for(|v| *v).await;
            })
            .await
            .context("enrollment gRPC server failed")
    });

    // 9. Launch Agent + Admin gRPC server (mTLS 1.3)
    let agent_service = AgentServiceImpl::new(state.clone());
    let admin_service = AdminServiceImpl::new(state.clone());
    let mtls_incoming = tls_incoming(mtls_listener, mtls_acceptor, true, shutdown_rx.clone());
    let mut mtls_sd = shutdown_rx.clone();
    let mtls_handle = tokio::spawn(async move {
        Server::builder()
            .add_service(
                AgentServiceServer::new(agent_service)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_SIZE)
                    .max_encoding_message_size(MAX_GRPC_MESSAGE_SIZE),
            )
            .add_service(
                AdminServiceServer::new(admin_service)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_SIZE)
                    .max_encoding_message_size(MAX_GRPC_MESSAGE_SIZE),
            )
            .serve_with_incoming_shutdown(mtls_incoming, async move {
                let _ = mtls_sd.wait_for(|v| *v).await;
            })
            .await
            .context("mTLS gRPC server failed")
    });

    // 10. Optionally launch HTTP REST API + embedded Web UI
    let (http_bound_addr, http_handle) = if let Some(http_bind) = opts.http_addr {
        let http_listener = TcpListener::bind(http_bind)
            .await
            .with_context(|| format!("failed to bind HTTP listener on {http_bind}"))?;
        let bound = http_listener.local_addr()?;
        let router = http_router(state.clone());
        let mut http_sd = shutdown_rx.clone();
        let handle = tokio::spawn(async move {
            axum::serve(http_listener, router)
                .with_graceful_shutdown(async move {
                    let _ = http_sd.wait_for(|v| *v).await;
                })
                .await
                .context("HTTP API server failed")
        });
        (Some(bound), Some(handle))
    } else {
        (None, None)
    };

    // 11. Spawn periodic drift detection / auto-reconciliation background task
    let drift_handle = spawn_drift_monitor(state.clone(), shutdown_rx);

    info!(
        enroll_addr = %enroll_bound_addr,
        mtls_addr = %mtls_bound_addr,
        http_addr = ?http_bound_addr,
        data_dir = %opts.data_dir.display(),
        admin_dir = %admin_dir.display(),
        "cm-server listening (TLS 1.3 enrollment + mTLS 1.3 control plane + HTTP Web UI)"
    );

    Ok(RunningServer {
        enroll_addr: enroll_bound_addr,
        mtls_addr: mtls_bound_addr,
        http_addr: http_bound_addr,
        state,
        admin_cert,
        shutdown_tx,
        enroll_handle,
        mtls_handle,
        http_handle,
        drift_handle,
    })
}

fn load_or_issue_server_cert(
    ca: &CertificateAuthority,
    dir: &Path,
    sans: &[String],
) -> Result<(String, String)> {
    let cert_path = dir.join("server.crt");
    let key_path = dir.join("server.key");

    if cert_path.exists() && key_path.exists() {
        let cert_pem = fs::read_to_string(&cert_path)?;
        let key_pem = fs::read_to_string(&key_path)?;
        return Ok((cert_pem, key_pem));
    }

    fs::create_dir_all(dir)?;
    let issued = ca
        .issue_server_cert(sans)
        .context("failed to issue server TLS certificate")?;
    fs::write(&cert_path, &issued.cert_pem)?;
    write_private_key(&key_path, &issued.key_pem)?;
    Ok((issued.cert_pem, issued.key_pem))
}

fn load_or_issue_admin_cert(ca: &CertificateAuthority, dir: &Path, cn: &str) -> Result<IssuedCert> {
    let cert_path = dir.join("admin.crt");
    let key_path = dir.join("admin.key");
    let ca_path = dir.join("ca.pem");

    if cert_path.exists() && key_path.exists() {
        let cert_pem = fs::read_to_string(&cert_path)?;
        let key_pem = fs::read_to_string(&key_path)?;
        if !ca_path.exists() {
            fs::write(&ca_path, ca.root_cert_pem())?;
        }
        return Ok(IssuedCert {
            cert_pem,
            key_pem,
            serial_hex: String::new(),
            expires_at_unix: 0,
        });
    }

    fs::create_dir_all(dir)?;
    let issued = ca
        .issue_admin_cert(cn)
        .context("failed to issue initial admin client certificate")?;
    fs::write(&cert_path, &issued.cert_pem)?;
    write_private_key(&key_path, &issued.key_pem)?;
    fs::write(&ca_path, ca.root_cert_pem())?;
    info!(
        admin_cert = %cert_path.display(),
        admin_key = %key_path.display(),
        ca_pem = %ca_path.display(),
        "generated initial admin mTLS credentials"
    );
    Ok(issued)
}

fn resolve_http_auth_token(opts: &ServerOptions) -> Result<String> {
    if let Some(tok) = opts
        .http_auth_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        info!("using configured HTTP Web UI authentication token");
        return Ok(tok.to_string());
    }

    if opts.in_memory_db {
        return Ok(generate_random_token());
    }

    let token_path = opts.data_dir.join("webui.token");
    if token_path.exists() {
        let existing = fs::read_to_string(&token_path)
            .with_context(|| format!("failed to read Web UI token file {}", token_path.display()))?
            .trim()
            .to_string();
        if !existing.is_empty() {
            info!(
                token_file = %token_path.display(),
                "loaded Web UI authentication token from disk"
            );
            return Ok(existing);
        }
    }

    let generated = generate_random_token();
    write_private_key(&token_path, &format!("{generated}\n"))?;
    info!(
        token_file = %token_path.display(),
        "generated Web UI authentication token (read token from file to sign in)"
    );
    Ok(generated)
}

fn write_private_key(path: &Path, content: &str) -> Result<()> {
    fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
