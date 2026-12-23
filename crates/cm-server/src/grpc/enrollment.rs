use crate::db::NodeRecord;
use crate::state::ControlPlaneState;
use crate::tls_listener::TlsConnectInfo;
use chrono::Utc;
use cm_proto::enrollment_service_server::EnrollmentService;
use cm_proto::{EnrollRequest, EnrollResponse};
use serde_json::json;
use tonic::{Request, Response, Status};
use tracing::{info, warn};

/// gRPC implementation of `EnrollmentService` (served over server-auth TLS 1.3).
#[derive(Clone)]
pub struct EnrollmentServiceImpl {
    state: ControlPlaneState,
}

impl EnrollmentServiceImpl {
    pub fn new(state: ControlPlaneState) -> Self {
        Self { state }
    }
}

#[tonic::async_trait]
impl EnrollmentService for EnrollmentServiceImpl {
    async fn enroll(
        &self,
        request: Request<EnrollRequest>,
    ) -> Result<Response<EnrollResponse>, Status> {
        let remote_addr = request
            .extensions()
            .get::<TlsConnectInfo>()
            .and_then(|info| info.remote_addr)
            .map(|a| a.ip().to_string())
            .unwrap_or_default();

        let rate_key = if remote_addr.is_empty() {
            "unknown"
        } else {
            remote_addr.as_str()
        };

        let req = request.into_inner();
        let node_id = req.node_id.trim().to_string();

        if !self
            .state
            .enrollment_rate_limiter
            .check_and_record(rate_key)
        {
            warn!(%node_id, peer = %rate_key, "enrollment rate limit exceeded");
            let _ = self
                .state
                .db
                .record_audit(
                    rate_key,
                    "enroll_rate_limited",
                    &node_id,
                    &json!({ "remote_addr": rate_key }).to_string(),
                    false,
                )
                .await;
            return Err(Status::resource_exhausted(
                "too many enrollment attempts; retry later",
            ));
        }
        if node_id.is_empty() {
            return Err(Status::invalid_argument("node_id must not be empty"));
        }
        if req.bootstrap_token.trim().is_empty() {
            return Err(Status::unauthenticated("bootstrap_token must not be empty"));
        }
        if req.csr_pem.trim().is_empty() {
            return Err(Status::invalid_argument("csr_pem must not be empty"));
        }

        let now = Utc::now().timestamp();
        let tags = match self
            .state
            .db
            .consume_bootstrap_token(&req.bootstrap_token, &node_id, now)
            .await
        {
            Ok(Some(tags)) => tags,
            Ok(None) => {
                warn!(%node_id, %remote_addr, "rejected enrollment with invalid, expired, or used token");
                let _ = self
                    .state
                    .db
                    .record_audit(
                        &node_id,
                        "enroll",
                        &node_id,
                        &json!({
                            "reason": "invalid, expired, or already used bootstrap token",
                            "remote_addr": remote_addr
                        })
                        .to_string(),
                        false,
                    )
                    .await;
                return Err(Status::unauthenticated(
                    "invalid, expired, or already used bootstrap token",
                ));
            }
            Err(e) => {
                return Err(Status::internal(format!(
                    "failed to validate bootstrap token: {e}"
                )));
            }
        };

        let (cert_pem, serial_hex, expires_at_unix) =
            match self
                .state
                .ca
                .sign_csr(&req.csr_pem, &node_id, self.state.node_cert_ttl_days)
            {
                Ok(signed) => signed,
                Err(e) => {
                    warn!(%node_id, error = %e, "CSR signing failed during enrollment");
                    let _ = self
                        .state
                        .db
                        .record_audit(
                            &node_id,
                            "enroll",
                            &node_id,
                            &json!({"reason": format!("CSR signing failed: {e}")}).to_string(),
                            false,
                        )
                        .await;
                    return Err(Status::invalid_argument(format!("invalid CSR: {e}")));
                }
            };

        let node_record = NodeRecord {
            node_id: node_id.clone(),
            hostname: req.hostname.clone(),
            arch: req.arch.clone(),
            tags,
            status: "enrolled".to_string(),
            last_seen_unix: now,
            cert_serial: serial_hex.clone(),
            cert_expires_unix: expires_at_unix,
            enrolled_at_unix: now,
            agent_version: String::new(),
            address: remote_addr.clone(),
        };

        self.state
            .db
            .upsert_node(&node_record)
            .await
            .map_err(|e| Status::internal(format!("failed to persist enrolled node: {e}")))?;

        let _ = self
            .state
            .db
            .record_audit(
                &node_id,
                "enroll",
                &node_id,
                &json!({
                    "cert_serial": serial_hex,
                    "expires_at_unix": expires_at_unix,
                    "hostname": req.hostname,
                    "arch": req.arch,
                    "remote_addr": remote_addr
                })
                .to_string(),
                true,
            )
            .await;

        info!(%node_id, serial = %serial_hex, "node enrolled successfully");

        Ok(Response::new(EnrollResponse {
            cert_pem,
            ca_chain_pem: self.state.ca.ca_chain_pem(),
            expires_at_unix,
        }))
    }
}
