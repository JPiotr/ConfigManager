pub mod admin;
pub mod agent;
pub mod enrollment;

use crate::state::ControlPlaneState;
use crate::tls_listener::TlsConnectInfo;
use tonic::{Extensions, Status};

/// Authenticated peer identity extracted from an mTLS client certificate.
#[derive(Debug, Clone)]
pub struct PeerIdentity {
    pub cn: String,
    pub serial_hex: String,
    pub role: Option<String>,
    pub remote_addr: Option<String>,
}

/// Extracts and validates the mTLS peer identity from Tonic request extensions,
/// rejecting requests whose client certificate has been revoked.
#[allow(clippy::result_large_err)]
pub async fn verify_mtls_peer(
    state: &ControlPlaneState,
    extensions: &Extensions,
) -> Result<PeerIdentity, Status> {
    let info = extensions.get::<TlsConnectInfo>().ok_or_else(|| {
        Status::unauthenticated("missing TLS connection metadata (mTLS required)")
    })?;

    let cn = info
        .peer_cn
        .clone()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Status::unauthenticated("missing client certificate CommonName"))?;

    let serial_hex = info
        .peer_serial
        .clone()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Status::unauthenticated("missing client certificate serial number"))?;

    let revoked =
        state.db.is_revoked(&serial_hex).await.map_err(|e| {
            Status::internal(format!("failed to check certificate revocation: {e}"))
        })?;

    if revoked {
        return Err(Status::permission_denied(format!(
            "client certificate '{serial_hex}' has been revoked"
        )));
    }

    Ok(PeerIdentity {
        cn,
        serial_hex,
        role: info.peer_role.clone(),
        remote_addr: info.remote_addr.map(|a| a.ip().to_string()),
    })
}

/// Verifies the mTLS peer certificate and strictly requires the `OU=cm-admin` role.
#[allow(clippy::result_large_err)]
pub async fn verify_admin_peer(
    state: &ControlPlaneState,
    extensions: &Extensions,
) -> Result<PeerIdentity, Status> {
    let peer = verify_mtls_peer(state, extensions).await?;
    if peer.role.as_deref() != Some(cm_pki::ROLE_ADMIN) {
        return Err(Status::permission_denied(
            "administrator certificate (OU=cm-admin) required",
        ));
    }
    Ok(peer)
}

/// Verifies the mTLS peer certificate and requires an agent certificate.
///
/// Rejects `OU=cm-admin` certificates on `AgentService`. Allows `OU=cm-agent`, or `None`
/// only for backwards-compatibility with pre-hardening agent certs whose CN is not `"admin"`.
#[allow(clippy::result_large_err)]
pub async fn verify_agent_peer(
    state: &ControlPlaneState,
    extensions: &Extensions,
) -> Result<PeerIdentity, Status> {
    let peer = verify_mtls_peer(state, extensions).await?;
    match peer.role.as_deref() {
        Some(cm_pki::ROLE_AGENT) => Ok(peer),
        Some(cm_pki::ROLE_ADMIN) => Err(Status::permission_denied("agent certificate required")),
        None if peer.cn != "admin" => Ok(peer),
        _ => Err(Status::permission_denied("agent certificate required")),
    }
}
