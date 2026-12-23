use crate::bootstrap::{bootstrap_via_ssh, BootstrapParams};
use crate::db::{AuditLogFilter, ManagedManifestRow, NodeRecord};
use crate::drift::run_drift_check_once;
use crate::grpc::admin::{
    dispatch_container_action, dispatch_fetch_logs, dispatch_firewall_operation,
    dispatch_package_operation, dispatch_teardown_manifest, DispatchError, FirewallOpParams,
};
use crate::state::{constant_time_eq, redact_diff_report_json, ControlPlaneState};
use crate::upgrade::{resolve_node_arch_and_sha, upgrade_node_if_needed_with_actor};
use axum::extract::{Path, Query, Request as AxumRequest, State};
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::Utc;
use cm_core::{
    parse_manifest_yaml, redact_secrets, DriftPolicy, FileSpec, FileState, Manifest, PackageSpec,
    PackageState, ServiceSpec, ServiceState, TargetSelector,
};
use cm_proto::server_command::Payload as ServerPayload;
use cm_proto::{ApplyManifestCommand, DiffManifestCommand, ServerCommand};
use futures::future::join_all;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::str::FromStr;
use tracing::{info, warn};
use uuid::Uuid;

const WEBUI_HTML: &str = include_str!("webui.html");

/// Builds the Axum HTTP router serving the embedded Web UI (`GET /`) and JSON REST API (`/api/*`).
pub fn http_router(state: ControlPlaneState) -> Router {
    Router::new()
        .route("/", get(index_html))
        .route("/api/health", get(api_health))
        .route("/api/auth/status", get(api_auth_status))
        .route("/api/auth/login", post(api_auth_login))
        .route("/api/auth/logout", post(api_auth_logout))
        .route("/api/nodes", get(api_list_nodes))
        .route("/api/nodes/bootstrap", post(api_bootstrap_node))
        .route("/api/nodes/upgrade", post(api_upgrade_all_nodes))
        .route("/api/nodes/:id", get(api_get_node))
        .route("/api/nodes/:id/revoke", post(api_revoke_node))
        .route("/api/nodes/:id/upgrade", post(api_upgrade_node))
        .route("/api/nodes/:id/inventory", get(api_get_inventory))
        .route("/api/nodes/:id/logs", get(api_fetch_logs))
        .route(
            "/api/nodes/:id/container-action",
            post(api_container_action),
        )
        .route("/api/nodes/:id/service-action", post(api_service_action))
        .route("/api/nodes/:id/package-action", post(api_package_action))
        .route("/api/nodes/:id/packages/op", post(api_package_operation))
        .route("/api/nodes/:id/hosts", post(api_edit_hosts))
        .route("/api/nodes/:id/ntp", post(api_configure_ntp))
        .route(
            "/api/nodes/:id/firewall",
            get(api_get_firewall_status).post(api_firewall_operation),
        )
        .route("/api/presets", get(api_list_presets))
        .route("/api/diff", post(api_diff_manifest))
        .route("/api/apply", post(api_apply_manifest))
        .route(
            "/api/manifests",
            get(api_list_manifests).post(api_put_manifest),
        )
        .route("/api/manifests/:name", delete(api_delete_manifest))
        .route("/api/manifests/:name/teardown", post(api_teardown_manifest))
        .route("/api/drift", get(api_list_drift_events))
        .route("/api/drift/check", post(api_trigger_drift_check))
        .route(
            "/api/secrets",
            get(api_list_secrets)
                .post(api_set_secret)
                .delete(api_delete_secret),
        )
        .route("/api/vars/:node_id", get(api_list_node_vars))
        .route(
            "/api/vars",
            post(api_set_node_var).delete(api_delete_node_var),
        )
        .route("/api/audit", get(api_list_audit_logs))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            api_auth_middleware,
        ))
        .layer(middleware::from_fn(security_headers_middleware))
        .with_state(state)
}

fn is_request_authenticated(headers: &HeaderMap, expected_token: &str) -> bool {
    if expected_token.is_empty() {
        return false;
    }

    // 1. Check `Authorization: Bearer <token>`
    if let Some(auth_val) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = auth_val.trim();
        if let Some(rest) = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
        {
            if constant_time_eq(rest.trim().as_bytes(), expected_token.as_bytes()) {
                return true;
            }
        }
    }

    // 2. Check `Cookie: ... cm_session=<token> ...`
    for cookie_hdr in headers.get_all(header::COOKIE) {
        if let Ok(cookie_str) = cookie_hdr.to_str() {
            for part in cookie_str.split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    if k.trim() == "cm_session"
                        && constant_time_eq(v.trim().as_bytes(), expected_token.as_bytes())
                    {
                        return true;
                    }
                }
            }
        }
    }

    false
}

async fn api_auth_middleware(
    State(state): State<ControlPlaneState>,
    req: AxumRequest,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let is_public = !path.starts_with("/api/")
        || path == "/api/health"
        || path == "/api/auth/login"
        || path == "/api/auth/logout"
        || path == "/api/auth/status";

    if is_public || is_request_authenticated(req.headers(), &state.http_auth_token) {
        return next.run(req).await;
    }

    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "unauthorized" })),
    )
        .into_response()
}

async fn security_headers_middleware(req: AxumRequest, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

async fn api_auth_status(
    State(state): State<ControlPlaneState>,
    headers: HeaderMap,
) -> Json<Value> {
    let authenticated = is_request_authenticated(&headers, &state.http_auth_token);
    Json(json!({ "authenticated": authenticated }))
}

#[derive(Debug, Deserialize)]
struct LoginBody {
    token: String,
}

async fn api_auth_login(
    State(state): State<ControlPlaneState>,
    Json(body): Json<LoginBody>,
) -> Response {
    let candidate = body.token.trim();
    if !constant_time_eq(candidate.as_bytes(), state.http_auth_token.as_bytes()) {
        warn!("rejected HTTP Web UI login attempt with invalid token");
        let _ = state
            .db
            .record_audit(
                "http-api",
                "http_login",
                "webui",
                &json!({ "reason": "invalid authentication token" }).to_string(),
                false,
            )
            .await;
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }

    let cookie_val = format!(
        "cm_session={}; HttpOnly; SameSite=Strict; Path=/",
        state.http_auth_token
    );
    let mut resp = (StatusCode::OK, Json(json!({ "authenticated": true }))).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie_val) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

async fn api_auth_logout() -> Response {
    let mut resp = (StatusCode::OK, Json(json!({ "authenticated": false }))).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("cm_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
    );
    resp
}

struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: msg.into(),
        }
    }

    fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: msg.into(),
        }
    }

    fn unavailable(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: msg.into(),
        }
    }

    fn internal(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: msg.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

impl From<DispatchError> for ApiError {
    fn from(err: DispatchError) -> Self {
        match err {
            DispatchError::InvalidArgument(msg) => ApiError::bad_request(msg),
            DispatchError::NotFound(msg) => ApiError::not_found(msg),
            DispatchError::Unavailable(msg) => ApiError::unavailable(msg),
            DispatchError::Internal(msg) => ApiError::internal(msg),
        }
    }
}

type ApiResult<T> = Result<Json<T>, ApiError>;

async fn index_html() -> Html<&'static str> {
    Html(WEBUI_HTML)
}

async fn api_health(State(state): State<ControlPlaneState>) -> ApiResult<Value> {
    let connected = state.registry.connected_node_ids().len();
    Ok(Json(json!({
        "status": "ok",
        "nodes_connected": connected,
        "timestamp_unix": Utc::now().timestamp(),
    })))
}

#[derive(Debug, Deserialize, Default)]
struct NodesQuery {
    #[serde(default)]
    tag: Option<String>,
}

#[derive(Debug, Serialize)]
struct HttpNodeInfo {
    node_id: String,
    hostname: String,
    arch: String,
    tags: Vec<String>,
    status: String,
    last_seen_unix: i64,
    cert_serial: String,
    cert_expires_unix: i64,
    enrolled_at_unix: i64,
    agent_version: String,
    address: String,
    uptime_secs: u64,
    load_avg_1m: f64,
    cpu_usage_percent: f64,
    memory_used_bytes: u64,
    memory_total_bytes: u64,
    disk_used_bytes: u64,
    disk_total_bytes: u64,
    available_package_managers: Vec<String>,
}

fn build_http_node_info(mut rec: NodeRecord, state: &ControlPlaneState) -> HttpNodeInfo {
    if rec.status != "revoked" {
        if state.registry.is_connected(&rec.node_id) {
            rec.status = "online".to_string();
        } else if rec.status == "online" {
            rec.status = "offline".to_string();
        }
    }

    let rt = state.registry.get_agent_runtime(&rec.node_id);
    let address = rt
        .as_ref()
        .map(|r| r.address.as_str())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or(rec.address);
    let agent_version = rt
        .as_ref()
        .map(|r| r.agent_version.as_str())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or(rec.agent_version);
    let arch = if rec.arch.is_empty() {
        rt.as_ref().map(|r| r.arch.clone()).unwrap_or_default()
    } else {
        rec.arch
    };

    let (
        uptime_secs,
        load_avg_1m,
        cpu_usage_percent,
        memory_used_bytes,
        memory_total_bytes,
        disk_used_bytes,
        disk_total_bytes,
        available_package_managers,
    ) = match rt {
        Some(r) => (
            r.uptime_secs,
            r.load_avg_1m,
            r.cpu_usage_percent,
            r.memory_used_bytes,
            r.memory_total_bytes,
            r.disk_used_bytes,
            r.disk_total_bytes,
            r.available_package_managers,
        ),
        None => (0, 0.0, 0.0, 0, 0, 0, 0, Vec::new()),
    };

    HttpNodeInfo {
        node_id: rec.node_id,
        hostname: rec.hostname,
        arch,
        tags: rec.tags,
        status: rec.status,
        last_seen_unix: rec.last_seen_unix,
        cert_serial: rec.cert_serial,
        cert_expires_unix: rec.cert_expires_unix,
        enrolled_at_unix: rec.enrolled_at_unix,
        agent_version,
        address,
        uptime_secs,
        load_avg_1m,
        cpu_usage_percent,
        memory_used_bytes,
        memory_total_bytes,
        disk_used_bytes,
        disk_total_bytes,
        available_package_managers,
    }
}

async fn api_list_nodes(
    State(state): State<ControlPlaneState>,
    Query(q): Query<NodesQuery>,
) -> ApiResult<Value> {
    let filter_tags: Vec<String> = q
        .tag
        .into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();

    let records = state
        .db
        .list_nodes(&filter_tags)
        .await
        .map_err(|e| ApiError::internal(format!("failed to list nodes: {e}")))?;

    let nodes: Vec<HttpNodeInfo> = records
        .into_iter()
        .map(|rec| build_http_node_info(rec, &state))
        .collect();

    Ok(Json(json!({ "nodes": nodes })))
}

async fn api_get_node(
    State(state): State<ControlPlaneState>,
    Path(id): Path<String>,
) -> ApiResult<Value> {
    let rec = state
        .db
        .get_node(&id)
        .await
        .map_err(|e| ApiError::internal(format!("failed to query node: {e}")))?
        .ok_or_else(|| ApiError::not_found(format!("node '{id}' not found")))?;

    Ok(Json(json!({ "node": build_http_node_info(rec, &state) })))
}

#[derive(Debug, Deserialize, Default)]
struct RevokeBody {
    #[serde(default)]
    reason: String,
}

async fn api_revoke_node(
    State(state): State<ControlPlaneState>,
    Path(id): Path<String>,
    body: Option<Json<RevokeBody>>,
) -> ApiResult<Value> {
    let node = state
        .db
        .get_node(&id)
        .await
        .map_err(|e| ApiError::internal(format!("failed to query node: {e}")))?
        .ok_or_else(|| ApiError::not_found(format!("node '{id}' not found")))?;

    let reason = body
        .map(|b| b.0.reason.trim().to_string())
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| "revoked via HTTP API".to_string());
    let now = Utc::now().timestamp();

    if !node.cert_serial.is_empty() {
        state
            .db
            .revoke_cert(&node.cert_serial, &node.node_id, &reason, now)
            .await
            .map_err(|e| ApiError::internal(format!("failed to record cert revocation: {e}")))?;
    }

    state
        .db
        .update_node_status(&node.node_id, "revoked")
        .await
        .map_err(|e| ApiError::internal(format!("failed to update node status: {e}")))?;

    let disconnected = state.registry.disconnect_agent(&node.node_id);

    let _ = state
        .db
        .record_audit(
            "http-api",
            "revoke_node",
            &node.node_id,
            &json!({
                "revoked_serial": node.cert_serial,
                "reason": reason,
                "disconnected_active_stream": disconnected,
            })
            .to_string(),
            true,
        )
        .await;

    Ok(Json(json!({
        "success": true,
        "revoked_serial": node.cert_serial,
        "message": format!("node '{}' certificate revoked", node.node_id),
    })))
}

#[derive(Debug, Serialize)]
struct HttpNodeUpgradeResult {
    node_id: String,
    upgraded: bool,
    up_to_date: bool,
    target_sha256: String,
    message: String,
}

impl From<cm_proto::NodeUpgradeResult> for HttpNodeUpgradeResult {
    fn from(r: cm_proto::NodeUpgradeResult) -> Self {
        Self {
            node_id: r.node_id,
            upgraded: r.upgraded,
            up_to_date: r.up_to_date,
            target_sha256: r.target_sha256,
            message: r.message,
        }
    }
}

async fn run_http_upgrade_for_node(
    state: ControlPlaneState,
    node_id: String,
) -> HttpNodeUpgradeResult {
    let (arch, current_sha) = match resolve_node_arch_and_sha(&state, &node_id).await {
        Ok(pair) => pair,
        Err(e) => {
            return HttpNodeUpgradeResult {
                node_id,
                upgraded: false,
                up_to_date: false,
                target_sha256: String::new(),
                message: format!("failed to query node metadata: {e}"),
            };
        }
    };

    match upgrade_node_if_needed_with_actor(
        &state,
        "http-api",
        &node_id,
        &arch,
        &current_sha,
        false,
    )
    .await
    {
        Ok(res) => HttpNodeUpgradeResult::from(res),
        Err(e) => HttpNodeUpgradeResult {
            node_id,
            upgraded: false,
            up_to_date: false,
            target_sha256: String::new(),
            message: format!("upgrade failed: {e}"),
        },
    }
}

async fn api_upgrade_node(
    State(state): State<ControlPlaneState>,
    Path(id): Path<String>,
) -> ApiResult<Value> {
    let res = run_http_upgrade_for_node(state, id).await;
    Ok(Json(json!({
        "node_id": res.node_id,
        "upgraded": res.upgraded,
        "up_to_date": res.up_to_date,
        "target_sha256": res.target_sha256,
        "message": res.message,
        "results": [res],
    })))
}

async fn api_upgrade_all_nodes(State(state): State<ControlPlaneState>) -> ApiResult<Value> {
    let mut ids = state.registry.connected_node_ids();
    ids.sort();

    let futs = ids
        .into_iter()
        .map(|node_id| run_http_upgrade_for_node(state.clone(), node_id));
    let results: Vec<HttpNodeUpgradeResult> = join_all(futs).await;

    Ok(Json(json!({ "results": results })))
}

#[derive(Debug, Deserialize)]
struct BootstrapBody {
    host: String,
    #[serde(default = "default_ssh_port")]
    port: u16,
    username: String,
    ssh_private_key_pem: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    node_id: String,
    #[serde(default)]
    server_address: String,
}

fn default_ssh_port() -> u16 {
    22
}

async fn api_bootstrap_node(
    State(state): State<ControlPlaneState>,
    Json(req): Json<BootstrapBody>,
) -> ApiResult<Value> {
    if req.host.trim().is_empty() || req.username.trim().is_empty() {
        return Err(ApiError::bad_request("'host' and 'username' are required"));
    }

    let node_id = if req.node_id.trim().is_empty() {
        format!("node-{}", &Uuid::new_v4().to_string()[..8])
    } else {
        req.node_id.trim().to_string()
    };

    let raw_token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let expires_at = Utc::now().timestamp() + state.bootstrap_token_ttl_secs;

    state
        .db
        .create_bootstrap_token(&raw_token, &node_id, &req.tags, expires_at)
        .await
        .map_err(|e| ApiError::internal(format!("failed to create bootstrap token: {e}")))?;

    let (enroll_addr, mtls_addr) = derive_server_addresses(
        &req.server_address,
        &state.default_enroll_addr,
        &state.default_mtls_addr,
    );

    let params = BootstrapParams {
        host: req.host.clone(),
        port: req.port,
        username: req.username.clone(),
        ssh_private_key_pem: req.ssh_private_key_pem,
        node_id: node_id.clone(),
        bootstrap_token: raw_token,
        ca_cert_pem: state.ca.root_cert_pem().to_string(),
        enroll_addr,
        mtls_addr,
        agent_bins_dir: state.agent_bins_dir.clone(),
    };

    match bootstrap_via_ssh(&params).await {
        Ok(outcome) => {
            let _ = state
                .db
                .record_audit(
                    "http-api",
                    "bootstrap_node",
                    &outcome.node_id,
                    &json!({
                        "host": req.host,
                        "arch": outcome.detected_arch,
                        "tags": req.tags,
                    })
                    .to_string(),
                    true,
                )
                .await;
            info!(node_id = %outcome.node_id, arch = %outcome.detected_arch, "node bootstrapped via HTTP API");
            Ok(Json(json!({
                "node_id": outcome.node_id,
                "detected_arch": outcome.detected_arch,
                "success": true,
                "message": "node bootstrapped and cm-agent service started",
            })))
        }
        Err(e) => {
            warn!(%node_id, host = %req.host, error = %e, "node bootstrap via HTTP API failed");
            let _ = state
                .db
                .record_audit(
                    "http-api",
                    "bootstrap_node",
                    &node_id,
                    &json!({ "host": req.host, "error": e.to_string() }).to_string(),
                    false,
                )
                .await;
            Ok(Json(json!({
                "node_id": node_id,
                "detected_arch": "",
                "success": false,
                "message": format!("bootstrap failed: {e:#}"),
            })))
        }
    }
}

#[derive(Debug, Deserialize, Default)]
struct InventoryQuery {
    #[serde(default)]
    refresh: bool,
}

async fn api_get_inventory(
    State(state): State<ControlPlaneState>,
    Path(id): Path<String>,
    Query(q): Query<InventoryQuery>,
) -> ApiResult<Value> {
    if q.refresh {
        let report = state
            .registry
            .request_inventory_and_await(&id, true, true, state.command_timeout)
            .await
            .map_err(|e| ApiError::unavailable(e.to_string()))?;

        let collected_at = if report.collected_at_unix > 0 {
            report.collected_at_unix
        } else {
            Utc::now().timestamp()
        };

        let _ = state
            .db
            .save_inventory(&id, &report.snapshot_json, collected_at)
            .await;

        let snapshot: Value = serde_json::from_str(&report.snapshot_json)
            .unwrap_or_else(|_| json!(report.snapshot_json));
        return Ok(Json(json!({
            "node_id": id,
            "collected_at_unix": collected_at,
            "snapshot": snapshot,
            "snapshot_json": report.snapshot_json,
        })));
    }

    let (snapshot_json, collected_at_unix) = state
        .db
        .get_inventory(&id)
        .await
        .map_err(|e| ApiError::internal(format!("failed to read inventory: {e}")))?
        .ok_or_else(|| {
            ApiError::not_found(format!("no cached inventory snapshot for node '{id}'"))
        })?;

    let snapshot: Value =
        serde_json::from_str(&snapshot_json).unwrap_or_else(|_| json!(snapshot_json));
    Ok(Json(json!({
        "node_id": id,
        "collected_at_unix": collected_at_unix,
        "snapshot": snapshot,
        "snapshot_json": snapshot_json,
    })))
}

#[derive(Debug, Deserialize, Default)]
struct LogsQuery {
    #[serde(default)]
    source_type: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    tail: Option<u32>,
    #[serde(default)]
    working_dir: String,
}

async fn api_fetch_logs(
    State(state): State<ControlPlaneState>,
    Path(id): Path<String>,
    Query(q): Query<LogsQuery>,
) -> ApiResult<Value> {
    let tail_lines = q.tail.unwrap_or(200);
    let resp = dispatch_fetch_logs(
        &state,
        &id,
        &q.source_type,
        &q.target,
        tail_lines,
        &q.working_dir,
    )
    .await
    .map_err(ApiError::from)?;

    Ok(Json(json!({
        "node_id": resp.node_id,
        "source_type": resp.source_type,
        "target": resp.target,
        "logs": resp.logs,
        "success": resp.success,
        "error_message": resp.error_message,
    })))
}

#[derive(Debug, Deserialize)]
struct ContainerActionBody {
    target_type: String,
    target: String,
    action: String,
    #[serde(default)]
    working_dir: String,
}

async fn api_container_action(
    State(state): State<ControlPlaneState>,
    Path(id): Path<String>,
    Json(req): Json<ContainerActionBody>,
) -> ApiResult<Value> {
    let resp = dispatch_container_action(
        &state,
        "http-api",
        &id,
        &req.target_type,
        &req.target,
        &req.action,
        &req.working_dir,
    )
    .await
    .map_err(ApiError::from)?;

    Ok(Json(json!({
        "node_id": resp.node_id,
        "success": resp.success,
        "output": resp.output,
        "error_message": resp.error_message,
    })))
}

#[derive(Debug, Deserialize)]
struct ServiceActionBody {
    service: String,
    state: String,
    #[serde(default)]
    enabled: Option<bool>,
}

async fn api_service_action(
    State(state): State<ControlPlaneState>,
    Path(id): Path<String>,
    Json(req): Json<ServiceActionBody>,
) -> ApiResult<Value> {
    let node_id = id.trim();
    if node_id.is_empty() {
        return Err(ApiError::bad_request("'node_id' must not be empty"));
    }

    let service = req.service.trim();
    if service.is_empty() {
        return Err(ApiError::bad_request("'service' must not be empty"));
    }

    let state_str = req.state.trim().to_ascii_lowercase();
    let svc_state = match state_str.as_str() {
        "running" => ServiceState::Running,
        "stopped" => ServiceState::Stopped,
        "restarted" => ServiceState::Restarted,
        "reloaded" => ServiceState::Reloaded,
        _ => {
            return Err(ApiError::bad_request(format!(
                "invalid service state '{state_str}'; expected 'running', 'stopped', 'restarted', or 'reloaded'"
            )));
        }
    };

    if !state.registry.is_connected(node_id) {
        return Err(ApiError::unavailable(format!(
            "agent '{node_id}' is not currently connected"
        )));
    }

    let manifest = Manifest {
        name: format!("quick-service-action-{service}"),
        targets: TargetSelector {
            nodes: vec![node_id.to_string()],
            tags: Vec::new(),
        },
        variables: Default::default(),
        packages: Vec::new(),
        files: Vec::new(),
        services: vec![ServiceSpec {
            name: service.to_string(),
            enabled: req.enabled,
            state: svc_state,
        }],
        docker_compose: Vec::new(),
    };

    let manifest_yaml = serde_yaml::to_string(&manifest)
        .map_err(|e| ApiError::internal(format!("failed to serialize service manifest: {e}")))?;

    let cmd = ServerCommand {
        command_id: Uuid::new_v4().to_string(),
        timestamp_unix: Utc::now().timestamp(),
        payload: Some(ServerPayload::ApplyManifest(ApplyManifestCommand {
            manifest_yaml,
            template_files: HashMap::new(),
            variables: HashMap::new(),
            dry_run: false,
        })),
    };

    let res = state
        .registry
        .send_command_and_await(node_id, cmd, state.command_timeout)
        .await
        .map_err(|e| ApiError::unavailable(e.to_string()))?;

    let _ = state
        .db
        .record_audit(
            "http-api",
            "service_action",
            node_id,
            &json!({
                "service": service,
                "state": state_str,
                "enabled": req.enabled,
            })
            .to_string(),
            res.success,
        )
        .await;

    Ok(Json(json!({
        "node_id": node_id,
        "success": res.success,
        "report_json": res.report_json,
        "error_message": res.error_message,
    })))
}

#[derive(Debug, Deserialize)]
struct PackageActionBody {
    package: String,
    state: String,
}

async fn api_package_action(
    State(state): State<ControlPlaneState>,
    Path(id): Path<String>,
    Json(req): Json<PackageActionBody>,
) -> ApiResult<Value> {
    let node_id = id.trim();
    if node_id.is_empty() {
        return Err(ApiError::bad_request("'node_id' must not be empty"));
    }

    let package = req.package.trim();
    if package.is_empty() {
        return Err(ApiError::bad_request("'package' must not be empty"));
    }

    let state_str = req.state.trim().to_ascii_lowercase();
    let pkg_state = match state_str.as_str() {
        "present" => PackageState::Present,
        "latest" => PackageState::Latest,
        "absent" => PackageState::Absent,
        _ => {
            return Err(ApiError::bad_request(format!(
                "invalid package state '{state_str}'; expected 'present', 'latest', or 'absent'"
            )));
        }
    };

    if !state.registry.is_connected(node_id) {
        return Err(ApiError::unavailable(format!(
            "agent '{node_id}' is not currently connected"
        )));
    }

    let manifest = Manifest {
        name: format!("quick-package-action-{package}"),
        targets: TargetSelector {
            nodes: vec![node_id.to_string()],
            tags: Vec::new(),
        },
        variables: Default::default(),
        packages: vec![PackageSpec {
            name: package.to_string(),
            state: pkg_state,
            version: None,
        }],
        files: Vec::new(),
        services: Vec::new(),
        docker_compose: Vec::new(),
    };

    let manifest_yaml = serde_yaml::to_string(&manifest)
        .map_err(|e| ApiError::internal(format!("failed to serialize package manifest: {e}")))?;

    let cmd = ServerCommand {
        command_id: Uuid::new_v4().to_string(),
        timestamp_unix: Utc::now().timestamp(),
        payload: Some(ServerPayload::ApplyManifest(ApplyManifestCommand {
            manifest_yaml,
            template_files: HashMap::new(),
            variables: HashMap::new(),
            dry_run: false,
        })),
    };

    let res = state
        .registry
        .send_command_and_await(node_id, cmd, state.command_timeout)
        .await
        .map_err(|e| ApiError::unavailable(e.to_string()))?;

    let _ = state
        .db
        .record_audit(
            "http-api",
            "package_action",
            node_id,
            &json!({
                "package": package,
                "state": state_str,
            })
            .to_string(),
            res.success,
        )
        .await;

    Ok(Json(json!({
        "node_id": node_id,
        "success": res.success,
        "report_json": res.report_json,
        "error_message": res.error_message,
    })))
}

const MAX_HOSTS_CONTENT_BYTES: usize = 128 * 1024;

#[derive(Debug, Deserialize)]
struct EditHostsBody {
    content: String,
}

async fn api_edit_hosts(
    State(state): State<ControlPlaneState>,
    Path(id): Path<String>,
    Json(req): Json<EditHostsBody>,
) -> ApiResult<Value> {
    let node_id = id.trim();
    if node_id.is_empty() {
        return Err(ApiError::bad_request("'node_id' must not be empty"));
    }

    if req.content.trim().is_empty() {
        return Err(ApiError::bad_request("'content' must not be empty"));
    }
    if req.content.len() > MAX_HOSTS_CONTENT_BYTES {
        return Err(ApiError::bad_request(format!(
            "'content' exceeds maximum size of {MAX_HOSTS_CONTENT_BYTES} bytes"
        )));
    }
    if req.content.as_bytes().contains(&0) {
        return Err(ApiError::bad_request(
            "'content' must not contain NUL bytes",
        ));
    }

    if !state.registry.is_connected(node_id) {
        return Err(ApiError::unavailable(format!(
            "agent '{node_id}' is not currently connected"
        )));
    }

    let manifest = Manifest {
        name: "edit-etc-hosts".to_string(),
        targets: TargetSelector {
            nodes: vec![node_id.to_string()],
            tags: Vec::new(),
        },
        variables: Default::default(),
        packages: Vec::new(),
        files: vec![FileSpec {
            path: "/etc/hosts".to_string(),
            state: FileState::Present,
            content: Some(req.content.clone()),
            template: None,
            owner: Some("root:root".to_string()),
            mode: Some("0644".to_string()),
            validate_cmd: None,
            notify_service: None,
        }],
        services: Vec::new(),
        docker_compose: Vec::new(),
    };

    let manifest_yaml = serde_yaml::to_string(&manifest)
        .map_err(|e| ApiError::internal(format!("failed to serialize hosts manifest: {e}")))?;

    let cmd = ServerCommand {
        command_id: Uuid::new_v4().to_string(),
        timestamp_unix: Utc::now().timestamp(),
        payload: Some(ServerPayload::ApplyManifest(ApplyManifestCommand {
            manifest_yaml,
            template_files: HashMap::new(),
            variables: HashMap::new(),
            dry_run: false,
        })),
    };

    let res = state
        .registry
        .send_command_and_await(node_id, cmd, state.command_timeout)
        .await
        .map_err(|e| ApiError::unavailable(e.to_string()))?;

    let _ = state
        .db
        .record_audit(
            "http-api",
            "edit_hosts",
            node_id,
            &json!({
                "path": "/etc/hosts",
                "bytes": req.content.len(),
            })
            .to_string(),
            res.success,
        )
        .await;

    Ok(Json(json!({
        "node_id": node_id,
        "success": res.success,
        "report_json": res.report_json,
        "error_message": res.error_message,
    })))
}

#[derive(Debug, Deserialize)]
struct ConfigureNtpBody {
    #[serde(default)]
    ntp_servers: Vec<String>,
    #[serde(default)]
    timezone: Option<String>,
    #[serde(default)]
    ntp_enabled: Option<bool>,
}

fn is_valid_ntp_server(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
}

fn is_valid_timezone(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('-')
        && !s.starts_with('/')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+'))
}

async fn api_configure_ntp(
    State(state): State<ControlPlaneState>,
    Path(id): Path<String>,
    Json(req): Json<ConfigureNtpBody>,
) -> ApiResult<Value> {
    let node_id = id.trim();
    if node_id.is_empty() {
        return Err(ApiError::bad_request("'node_id' must not be empty"));
    }

    let mut clean_servers = Vec::with_capacity(req.ntp_servers.len());
    for raw in &req.ntp_servers {
        let srv = raw.trim();
        if !is_valid_ntp_server(srv) {
            return Err(ApiError::bad_request(format!(
                "invalid NTP server '{raw}'; must contain only ASCII alphanumeric characters, '.', '-', or ':' and not start with '-'"
            )));
        }
        clean_servers.push(srv.to_string());
    }

    let clean_tz = match req.timezone.as_deref().map(str::trim) {
        Some("") | None => None,
        Some(tz) => {
            if !is_valid_timezone(tz) {
                return Err(ApiError::bad_request(format!(
                    "invalid timezone '{tz}'; must contain only ASCII alphanumeric characters, '/', '_', '-', or '+', and not start with '-' or contain '..'"
                )));
            }
            Some(tz.to_string())
        }
    };

    if !state.registry.is_connected(node_id) {
        return Err(ApiError::unavailable(format!(
            "agent '{node_id}' is not currently connected"
        )));
    }

    let timesyncd_conf = format!("[Time]\nNTP={}\n", clean_servers.join(" "));
    let ntp_bool = if req.ntp_enabled == Some(false) {
        "false"
    } else {
        "true"
    };
    let validate_cmd = match (&clean_tz, req.ntp_enabled) {
        (Some(tz), _) => Some(format!(
            "if command -v timedatectl >/dev/null 2>&1; then timedatectl set-timezone {tz} && timedatectl set-ntp {ntp_bool}; fi"
        )),
        (None, Some(enabled)) => {
            let b = if enabled { "true" } else { "false" };
            Some(format!(
                "if command -v timedatectl >/dev/null 2>&1; then timedatectl set-ntp {b}; fi"
            ))
        }
        (None, None) => None,
    };

    let svc_state = if req.ntp_enabled == Some(false) {
        ServiceState::Stopped
    } else {
        ServiceState::Restarted
    };

    let manifest = Manifest {
        name: "configure-ntp-timesyncd".to_string(),
        targets: TargetSelector {
            nodes: vec![node_id.to_string()],
            tags: Vec::new(),
        },
        variables: Default::default(),
        packages: Vec::new(),
        files: vec![FileSpec {
            path: "/etc/systemd/timesyncd.conf".to_string(),
            state: FileState::Present,
            content: Some(timesyncd_conf),
            template: None,
            owner: Some("root:root".to_string()),
            mode: Some("0644".to_string()),
            validate_cmd,
            notify_service: None,
        }],
        services: vec![ServiceSpec {
            name: "systemd-timesyncd".to_string(),
            enabled: req.ntp_enabled,
            state: svc_state,
        }],
        docker_compose: Vec::new(),
    };

    let manifest_yaml = serde_yaml::to_string(&manifest)
        .map_err(|e| ApiError::internal(format!("failed to serialize NTP manifest: {e}")))?;

    let cmd = ServerCommand {
        command_id: Uuid::new_v4().to_string(),
        timestamp_unix: Utc::now().timestamp(),
        payload: Some(ServerPayload::ApplyManifest(ApplyManifestCommand {
            manifest_yaml,
            template_files: HashMap::new(),
            variables: HashMap::new(),
            dry_run: false,
        })),
    };

    let res = state
        .registry
        .send_command_and_await(node_id, cmd, state.command_timeout)
        .await
        .map_err(|e| ApiError::unavailable(e.to_string()))?;

    let _ = state
        .db
        .record_audit(
            "http-api",
            "configure_ntp",
            node_id,
            &json!({
                "ntp_servers": clean_servers,
                "timezone": clean_tz,
                "ntp_enabled": req.ntp_enabled,
            })
            .to_string(),
            res.success,
        )
        .await;

    Ok(Json(json!({
        "node_id": node_id,
        "success": res.success,
        "report_json": res.report_json,
        "error_message": res.error_message,
    })))
}

#[derive(Debug, Deserialize)]
struct PackageOpBody {
    operation: String,
    #[serde(default)]
    package_manager: String,
    #[serde(default)]
    query: String,
}

#[derive(Debug, Serialize)]
struct HttpPackageSearchResult {
    name: String,
    version: String,
    description: String,
    manager: String,
}

async fn api_package_operation(
    State(state): State<ControlPlaneState>,
    Path(id): Path<String>,
    Json(req): Json<PackageOpBody>,
) -> ApiResult<Value> {
    let resp = dispatch_package_operation(
        &state,
        "http-api",
        &id,
        &req.operation,
        &req.package_manager,
        &req.query,
    )
    .await
    .map_err(ApiError::from)?;

    let results: Vec<HttpPackageSearchResult> = resp
        .results
        .into_iter()
        .map(|r| HttpPackageSearchResult {
            name: r.name,
            version: r.version,
            description: r.description,
            manager: r.manager,
        })
        .collect();

    Ok(Json(json!({
        "node_id": resp.node_id,
        "success": resp.success,
        "package_manager_used": resp.package_manager_used,
        "output": resp.output,
        "results": results,
        "error_message": resp.error_message,
    })))
}

#[derive(Debug, Deserialize, Default)]
struct FirewallStatusQuery {
    #[serde(default)]
    backend: String,
}

#[derive(Debug, Deserialize)]
struct FirewallOpBody {
    operation: String,
    #[serde(default)]
    backend: String,
    #[serde(default)]
    port: String,
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    from_ip: String,
    #[serde(default)]
    comment: String,
    #[serde(default)]
    rule_id: String,
}

#[derive(Debug, Serialize)]
struct HttpFirewallRuleEntry {
    id: String,
    action: String,
    direction: String,
    port: String,
    protocol: String,
    from_ip: String,
    raw: String,
    comment: String,
}

fn firewall_response_to_json(resp: cm_proto::FirewallOperationResponse) -> Value {
    let rules: Vec<HttpFirewallRuleEntry> = resp
        .rules
        .into_iter()
        .map(|r| HttpFirewallRuleEntry {
            id: r.id,
            action: r.action,
            direction: r.direction,
            port: r.port,
            protocol: r.protocol,
            from_ip: r.from_ip,
            raw: r.raw,
            comment: r.comment,
        })
        .collect();

    json!({
        "node_id": resp.node_id,
        "success": resp.success,
        "backend": resp.backend,
        "enabled": resp.enabled,
        "default_policy": resp.default_policy,
        "rules": rules,
        "output": resp.output,
        "error_message": resp.error_message,
    })
}

async fn api_get_firewall_status(
    State(state): State<ControlPlaneState>,
    Path(id): Path<String>,
    Query(q): Query<FirewallStatusQuery>,
) -> ApiResult<Value> {
    let resp = dispatch_firewall_operation(
        &state,
        "http-api",
        FirewallOpParams {
            node_id: id,
            operation: "status".to_string(),
            backend: q.backend,
            ..Default::default()
        },
    )
    .await
    .map_err(ApiError::from)?;

    Ok(Json(firewall_response_to_json(resp)))
}

async fn api_firewall_operation(
    State(state): State<ControlPlaneState>,
    Path(id): Path<String>,
    Json(req): Json<FirewallOpBody>,
) -> ApiResult<Value> {
    let resp = dispatch_firewall_operation(
        &state,
        "http-api",
        FirewallOpParams {
            node_id: id,
            operation: req.operation,
            backend: req.backend,
            port: req.port,
            protocol: req.protocol,
            action: req.action,
            from_ip: req.from_ip,
            comment: req.comment,
            rule_id: req.rule_id,
        },
    )
    .await
    .map_err(ApiError::from)?;

    Ok(Json(firewall_response_to_json(resp)))
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ConfigPreset {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub description: &'static str,
    pub tags: Vec<&'static str>,
    pub manifest_yaml: &'static str,
}

pub(crate) fn builtin_presets() -> Vec<ConfigPreset> {
    vec![
        ConfigPreset {
            id: "nginx-web",
            name: "Nginx Web Server",
            category: "Web",
            description: "Installs Nginx, deploys a validated /healthz endpoint config, and ensures nginx.service is enabled and running.",
            tags: vec!["nginx", "web", "http", "systemd"],
            manifest_yaml: r#"name: nginx-web
targets:
  tags: ["role:web"]
packages:
  - name: nginx
    state: present
files:
  - path: /etc/nginx/conf.d/health.conf
    content: |
      server {
          listen 8080;
          server_name _;
          location /healthz {
              access_log off;
              return 200 "ok\n";
          }
      }
    owner: root:root
    mode: "0644"
    validate_cmd: "nginx -t"
    notify_service: nginx.service
services:
  - name: nginx.service
    enabled: true
    state: running
"#,
        },
        ConfigPreset {
            id: "ssh-hardening",
            name: "OpenSSH Hardening",
            category: "Security",
            description: "Deploys a hardened OpenSSH drop-in (/etc/ssh/sshd_config.d/99-hardening.conf) with sshd -t validation before reload.",
            tags: vec!["ssh", "security", "hardening", "cis"],
            manifest_yaml: r#"name: ssh-hardening
targets:
  tags: []
files:
  - path: /etc/ssh/sshd_config.d/99-hardening.conf
    content: |
      PermitRootLogin prohibit-password
      PasswordAuthentication no
      KbdInteractiveAuthentication no
      PubkeyAuthentication yes
      MaxAuthTries 3
      X11Forwarding no
      ClientAliveInterval 300
      ClientAliveCountMax 2
    owner: root:root
    mode: "0600"
    validate_cmd: "sshd -t"
    notify_service: sshd.service
services:
  - name: sshd.service
    enabled: true
    state: running
"#,
        },
        ConfigPreset {
            id: "docker-monitoring",
            name: "Docker Monitoring Stack",
            category: "Monitoring",
            description: "Runs Prometheus Node Exporter and cAdvisor via Docker Compose for host and container metrics.",
            tags: vec!["docker", "compose", "prometheus", "monitoring"],
            manifest_yaml: r#"name: docker-monitoring
targets:
  tags: ["role:docker"]
docker_compose:
  - project: monitoring
    path: /opt/monitoring/docker-compose.yml
    state: up
    content: |
      services:
        node-exporter:
          image: prom/node-exporter:v1.8.2
          container_name: node-exporter
          restart: unless-stopped
          network_mode: host
          pid: host
          volumes:
            - /:/host:ro,rslave
          command:
            - '--path.rootfs=/host'
        cadvisor:
          image: gcr.io/cadvisor/cadvisor:v0.49.1
          container_name: cadvisor
          restart: unless-stopped
          ports:
            - "8081:8080"
          volumes:
            - /:/rootfs:ro
            - /var/run:/var/run:ro
            - /sys:/sys:ro
            - /var/lib/docker/:/var/lib/docker:ro
"#,
        },
        ConfigPreset {
            id: "redis-cache",
            name: "Redis Cache Server",
            category: "Database",
            description: "Installs redis-server, applies a memory-bounded localhost configuration, and enables redis-server.service.",
            tags: vec!["redis", "cache", "database", "systemd"],
            manifest_yaml: r#"name: redis-cache
targets:
  tags: ["role:cache"]
packages:
  - name: redis-server
    state: present
files:
  - path: /etc/redis/redis.conf
    content: |
      bind 127.0.0.1 ::1
      protected-mode yes
      port 6379
      supervised systemd
      maxmemory 256mb
      maxmemory-policy allkeys-lru
      save 900 1
      save 300 10
    owner: root:root
    mode: "0640"
    notify_service: redis-server.service
services:
  - name: redis-server.service
    enabled: true
    state: running
"#,
        },
        ConfigPreset {
            id: "base-tools",
            name: "Base Admin Utilities",
            category: "System",
            description: "Ensures essential Linux administration utilities (htop, curl, jq, vim, ufw) are installed on target nodes.",
            tags: vec!["base", "tools", "utilities", "ufw"],
            manifest_yaml: r#"name: base-tools
targets:
  tags: []
packages:
  - name: htop
    state: present
  - name: curl
    state: present
  - name: jq
    state: present
  - name: vim
    state: present
  - name: ufw
    state: present
"#,
        },
    ]
}

async fn api_list_presets() -> ApiResult<Value> {
    Ok(Json(json!({ "presets": builtin_presets() })))
}

#[derive(Debug, Deserialize)]
struct DiffApplyBody {
    manifest_yaml: String,
    #[serde(default)]
    template_files: HashMap<String, String>,
    #[serde(default)]
    variables: HashMap<String, String>,
    #[serde(default)]
    target_node_ids: Vec<String>,
    #[serde(default)]
    dry_run: bool,
}

#[derive(Debug, Serialize)]
struct HttpNodeDiffResult {
    node_id: String,
    success: bool,
    diff_report_json: String,
    diff_report: Option<Value>,
    error_message: String,
}

#[derive(Debug, Serialize)]
struct HttpNodeApplyResult {
    node_id: String,
    success: bool,
    apply_report_json: String,
    apply_report: Option<Value>,
    error_message: String,
}

async fn resolve_targets(
    state: &ControlPlaneState,
    explicit_ids: &[String],
    manifest: &cm_core::Manifest,
) -> Result<Vec<String>, ApiError> {
    if !explicit_ids.is_empty() {
        return Ok(explicit_ids.to_vec());
    }
    let all_nodes = state
        .db
        .list_nodes(&[])
        .await
        .map_err(|e| ApiError::internal(format!("failed to list nodes: {e}")))?;

    Ok(all_nodes
        .into_iter()
        .filter(|n| n.status != "revoked")
        .filter(|n| manifest.targets.matches(&n.node_id, &n.tags))
        .map(|n| n.node_id)
        .collect())
}

async fn api_diff_manifest(
    State(state): State<ControlPlaneState>,
    Json(req): Json<DiffApplyBody>,
) -> ApiResult<Value> {
    let manifest = parse_manifest_yaml(&req.manifest_yaml)
        .map_err(|e| ApiError::bad_request(format!("invalid manifest YAML: {e}")))?;

    let target_ids = resolve_targets(&state, &req.target_node_ids, &manifest).await?;

    let futs = target_ids.iter().map(|node_id| {
        let state = state.clone();
        let manifest_yaml = req.manifest_yaml.clone();
        let template_files = req.template_files.clone();
        let req_vars = req.variables.clone();
        let node_id = node_id.clone();

        async move {
            let (merged_vars, secret_values) = match state
                .resolve_node_vars_and_secrets(&node_id, &req_vars)
                .await
            {
                Ok(pair) => pair,
                Err(e) => {
                    return HttpNodeDiffResult {
                        node_id,
                        success: false,
                        diff_report_json: String::new(),
                        diff_report: None,
                        error_message: format!("failed to resolve variables/secrets: {e}"),
                    };
                }
            };

            let cmd = ServerCommand {
                command_id: Uuid::new_v4().to_string(),
                timestamp_unix: Utc::now().timestamp(),
                payload: Some(ServerPayload::DiffManifest(DiffManifestCommand {
                    manifest_yaml,
                    template_files,
                    variables: merged_vars,
                })),
            };

            match state
                .registry
                .send_command_and_await(&node_id, cmd, state.command_timeout)
                .await
            {
                Ok(res) => {
                    let redacted_json = redact_diff_report_json(&res.report_json, &secret_values);
                    let parsed = serde_json::from_str::<Value>(&redacted_json).ok();
                    HttpNodeDiffResult {
                        node_id,
                        success: res.success,
                        diff_report_json: redacted_json,
                        diff_report: parsed,
                        error_message: redact_secrets(&res.error_message, &secret_values),
                    }
                }
                Err(e) => HttpNodeDiffResult {
                    node_id,
                    success: false,
                    diff_report_json: String::new(),
                    diff_report: None,
                    error_message: redact_secrets(&e.to_string(), &secret_values),
                },
            }
        }
    });

    let results = join_all(futs).await;
    let all_ok = results.iter().all(|r| r.success);

    let _ = state
        .db
        .record_audit(
            "http-api",
            "diff_manifest",
            &target_ids.join(","),
            &json!({ "manifest": manifest.name, "target_count": results.len() }).to_string(),
            all_ok,
        )
        .await;

    Ok(Json(json!({ "results": results })))
}

async fn api_apply_manifest(
    State(state): State<ControlPlaneState>,
    Json(req): Json<DiffApplyBody>,
) -> ApiResult<Value> {
    let manifest = parse_manifest_yaml(&req.manifest_yaml)
        .map_err(|e| ApiError::bad_request(format!("invalid manifest YAML: {e}")))?;

    let target_ids = resolve_targets(&state, &req.target_node_ids, &manifest).await?;

    let futs = target_ids.iter().map(|node_id| {
        let state = state.clone();
        let manifest_yaml = req.manifest_yaml.clone();
        let template_files = req.template_files.clone();
        let req_vars = req.variables.clone();
        let dry_run = req.dry_run;
        let node_id = node_id.clone();

        async move {
            let (merged_vars, secret_values) = match state
                .resolve_node_vars_and_secrets(&node_id, &req_vars)
                .await
            {
                Ok(pair) => pair,
                Err(e) => {
                    return HttpNodeApplyResult {
                        node_id,
                        success: false,
                        apply_report_json: String::new(),
                        apply_report: None,
                        error_message: format!("failed to resolve variables/secrets: {e}"),
                    };
                }
            };

            let cmd = ServerCommand {
                command_id: Uuid::new_v4().to_string(),
                timestamp_unix: Utc::now().timestamp(),
                payload: Some(ServerPayload::ApplyManifest(ApplyManifestCommand {
                    manifest_yaml,
                    template_files,
                    variables: merged_vars,
                    dry_run,
                })),
            };

            match state
                .registry
                .send_command_and_await(&node_id, cmd, state.command_timeout)
                .await
            {
                Ok(res) => {
                    let redacted_json = redact_secrets(&res.report_json, &secret_values);
                    let parsed = serde_json::from_str::<Value>(&redacted_json).ok();
                    HttpNodeApplyResult {
                        node_id,
                        success: res.success,
                        apply_report_json: redacted_json,
                        apply_report: parsed,
                        error_message: redact_secrets(&res.error_message, &secret_values),
                    }
                }
                Err(e) => HttpNodeApplyResult {
                    node_id,
                    success: false,
                    apply_report_json: String::new(),
                    apply_report: None,
                    error_message: redact_secrets(&e.to_string(), &secret_values),
                },
            }
        }
    });

    let results = join_all(futs).await;
    let all_ok = results.iter().all(|r| r.success);

    let _ = state
        .db
        .record_audit(
            "http-api",
            "apply_manifest",
            &target_ids.join(","),
            &json!({
                "manifest": manifest.name,
                "dry_run": req.dry_run,
                "target_count": results.len(),
            })
            .to_string(),
            all_ok,
        )
        .await;

    Ok(Json(json!({ "results": results })))
}

async fn api_list_manifests(State(state): State<ControlPlaneState>) -> ApiResult<Value> {
    let manifests = state
        .db
        .list_managed_manifests()
        .await
        .map_err(|e| ApiError::internal(format!("failed to list managed manifests: {e}")))?;
    Ok(Json(json!({ "manifests": manifests })))
}

#[derive(Debug, Deserialize)]
struct PutManifestBody {
    manifest_yaml: String,
    #[serde(default)]
    template_files: HashMap<String, String>,
    #[serde(default = "default_drift_policy")]
    drift_policy: String,
    #[serde(default = "default_check_interval")]
    check_interval_secs: u64,
    #[serde(default = "default_enabled")]
    enabled: bool,
}

fn default_drift_policy() -> String {
    "alert".to_string()
}

fn default_check_interval() -> u64 {
    300
}

fn default_enabled() -> bool {
    true
}

async fn api_put_manifest(
    State(state): State<ControlPlaneState>,
    Json(req): Json<PutManifestBody>,
) -> ApiResult<Value> {
    let manifest = parse_manifest_yaml(&req.manifest_yaml)
        .map_err(|e| ApiError::bad_request(format!("invalid manifest YAML: {e}")))?;

    let policy = DriftPolicy::from_str(&req.drift_policy)
        .map_err(|e| ApiError::bad_request(format!("invalid drift_policy: {e}")))?;

    let check_interval_secs = if req.check_interval_secs == 0 {
        300
    } else {
        req.check_interval_secs
    };

    let row = ManagedManifestRow {
        name: manifest.name.clone(),
        manifest_yaml: req.manifest_yaml,
        template_files: req.template_files,
        drift_policy: policy.as_str().to_string(),
        check_interval_secs,
        enabled: req.enabled,
        updated_at_unix: Utc::now().timestamp(),
    };

    state
        .db
        .put_managed_manifest(&row)
        .await
        .map_err(|e| ApiError::internal(format!("failed to save managed manifest: {e}")))?;

    let _ = state
        .db
        .record_audit(
            "http-api",
            "put_managed_manifest",
            &row.name,
            &json!({
                "drift_policy": row.drift_policy,
                "check_interval_secs": row.check_interval_secs,
                "enabled": row.enabled,
            })
            .to_string(),
            true,
        )
        .await;

    Ok(Json(json!({
        "name": row.name,
        "success": true,
        "message": format!("managed manifest '{}' saved", row.name),
    })))
}

async fn api_delete_manifest(
    State(state): State<ControlPlaneState>,
    Path(name): Path<String>,
) -> ApiResult<Value> {
    let deleted = state
        .db
        .delete_managed_manifest(&name)
        .await
        .map_err(|e| ApiError::internal(format!("failed to delete managed manifest: {e}")))?;

    let _ = state
        .db
        .record_audit(
            "http-api",
            "delete_managed_manifest",
            &name,
            &json!({ "deleted": deleted }).to_string(),
            deleted,
        )
        .await;

    Ok(Json(json!({ "success": deleted, "name": name })))
}

#[derive(Debug, Deserialize, Default)]
struct TeardownManifestBody {
    #[serde(default)]
    target_node_ids: Option<Vec<String>>,
    #[serde(default)]
    remove_packages: Option<bool>,
    #[serde(default)]
    delete_after: Option<bool>,
}

async fn api_teardown_manifest(
    State(state): State<ControlPlaneState>,
    Path(name): Path<String>,
    body: Option<Json<TeardownManifestBody>>,
) -> ApiResult<Value> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let target_node_ids = req.target_node_ids.unwrap_or_default();
    let remove_packages = req.remove_packages.unwrap_or(false);
    let delete_after = req.delete_after.unwrap_or(true);

    let resp = dispatch_teardown_manifest(
        &state,
        "http-api",
        &name,
        &target_node_ids,
        remove_packages,
        delete_after,
    )
    .await
    .map_err(ApiError::from)?;

    let results: Vec<HttpNodeApplyResult> = resp
        .results
        .into_iter()
        .map(|r| {
            let parsed = serde_json::from_str::<Value>(&r.apply_report_json).ok();
            HttpNodeApplyResult {
                node_id: r.node_id,
                success: r.success,
                apply_report_json: r.apply_report_json,
                apply_report: parsed,
                error_message: r.error_message,
            }
        })
        .collect();

    Ok(Json(json!({
        "name": resp.name,
        "manifest_deleted": resp.manifest_deleted,
        "results": results,
    })))
}

#[derive(Debug, Deserialize, Default)]
struct DriftQuery {
    #[serde(default)]
    node_id: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
}

async fn api_list_drift_events(
    State(state): State<ControlPlaneState>,
    Query(q): Query<DriftQuery>,
) -> ApiResult<Value> {
    let filter = q
        .node_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let events = state
        .db
        .list_drift_events(filter, q.limit.unwrap_or(100))
        .await
        .map_err(|e| ApiError::internal(format!("failed to list drift events: {e}")))?;
    Ok(Json(json!({ "events": events })))
}

#[derive(Debug, Deserialize, Default)]
struct DriftCheckBody {
    #[serde(default)]
    node_id: Option<String>,
}

async fn api_trigger_drift_check(
    State(state): State<ControlPlaneState>,
    body: Option<Json<DriftCheckBody>>,
) -> ApiResult<Value> {
    let node_filter = body
        .and_then(|b| b.0.node_id)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let events = run_drift_check_once(&state, node_filter.as_deref())
        .await
        .map_err(|e| ApiError::internal(format!("drift check failed: {e}")))?;

    let _ = state
        .db
        .record_audit(
            "http-api",
            "trigger_drift_check",
            node_filter.as_deref().unwrap_or("*"),
            &json!({ "events_recorded": events.len() }).to_string(),
            true,
        )
        .await;

    Ok(Json(json!({ "events": events })))
}

#[derive(Debug, Deserialize, Default)]
struct SecretsQuery {
    #[serde(default)]
    node_id: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

async fn api_list_secrets(
    State(state): State<ControlPlaneState>,
    Query(q): Query<SecretsQuery>,
) -> ApiResult<Value> {
    let filter = q
        .node_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let secrets = state
        .db
        .list_secret_metadata(filter)
        .await
        .map_err(|e| ApiError::internal(format!("failed to list secrets: {e}")))?;
    Ok(Json(json!({ "secrets": secrets })))
}

#[derive(Debug, Deserialize)]
struct SetSecretBody {
    name: String,
    value: String,
    #[serde(default)]
    node_id: String,
}

async fn api_set_secret(
    State(state): State<ControlPlaneState>,
    Json(req): Json<SetSecretBody>,
) -> ApiResult<Value> {
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError::bad_request("secret 'name' must not be empty"));
    }
    let node_id = req.node_id.trim();

    let ciphertext = state
        .secret_box
        .encrypt(&req.value)
        .map_err(|e| ApiError::internal(format!("failed to encrypt secret: {e}")))?;

    state
        .db
        .set_secret(name, node_id, &ciphertext, Utc::now().timestamp())
        .await
        .map_err(|e| ApiError::internal(format!("failed to save secret: {e}")))?;

    let scope = if node_id.is_empty() {
        "global"
    } else {
        node_id
    };
    let _ = state
        .db
        .record_audit(
            "http-api",
            "set_secret",
            node_id,
            &json!({ "name": name, "scope": scope }).to_string(),
            true,
        )
        .await;

    Ok(Json(json!({
        "success": true,
        "message": format!("secret '{name}' saved (scope: {scope})"),
    })))
}

#[derive(Debug, Deserialize, Default)]
struct DeleteSecretBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    node_id: String,
}

async fn api_delete_secret(
    State(state): State<ControlPlaneState>,
    Query(q): Query<SecretsQuery>,
    body: Option<Json<DeleteSecretBody>>,
) -> ApiResult<Value> {
    let (name, node_id) = match body {
        Some(Json(b)) if !b.name.trim().is_empty() => {
            (b.name.trim().to_string(), b.node_id.trim().to_string())
        }
        _ => (
            q.name.unwrap_or_default().trim().to_string(),
            q.node_id.unwrap_or_default().trim().to_string(),
        ),
    };
    if name.is_empty() {
        return Err(ApiError::bad_request("secret 'name' must not be empty"));
    }

    let deleted = state
        .db
        .delete_secret(&name, &node_id)
        .await
        .map_err(|e| ApiError::internal(format!("failed to delete secret: {e}")))?;

    let scope = if node_id.is_empty() {
        "global"
    } else {
        &node_id
    };
    let _ = state
        .db
        .record_audit(
            "http-api",
            "delete_secret",
            &node_id,
            &json!({ "name": name, "scope": scope, "deleted": deleted }).to_string(),
            deleted,
        )
        .await;

    Ok(Json(json!({ "success": deleted })))
}

async fn api_list_node_vars(
    State(state): State<ControlPlaneState>,
    Path(node_id): Path<String>,
) -> ApiResult<Value> {
    let filter = match node_id.trim() {
        "" | "*" | "all" => None,
        other => Some(other),
    };
    let variables = state
        .db
        .list_node_variables(filter)
        .await
        .map_err(|e| ApiError::internal(format!("failed to list node variables: {e}")))?;
    Ok(Json(json!({ "variables": variables })))
}

#[derive(Debug, Deserialize)]
struct SetVarBody {
    node_id: String,
    key: String,
    value: String,
}

async fn api_set_node_var(
    State(state): State<ControlPlaneState>,
    Json(req): Json<SetVarBody>,
) -> ApiResult<Value> {
    let node_id = req.node_id.trim();
    let key = req.key.trim();
    if node_id.is_empty() || key.is_empty() {
        return Err(ApiError::bad_request("'node_id' and 'key' are required"));
    }

    state
        .db
        .set_node_variable(node_id, key, &req.value, Utc::now().timestamp())
        .await
        .map_err(|e| ApiError::internal(format!("failed to save node variable: {e}")))?;

    let _ = state
        .db
        .record_audit(
            "http-api",
            "set_node_variable",
            node_id,
            &json!({ "key": key }).to_string(),
            true,
        )
        .await;

    Ok(Json(json!({
        "success": true,
        "message": format!("variable '{key}' saved for node '{node_id}'"),
    })))
}

#[derive(Debug, Deserialize, Default)]
struct DeleteVarParams {
    #[serde(default)]
    node_id: Option<String>,
    #[serde(default)]
    key: Option<String>,
}

async fn api_delete_node_var(
    State(state): State<ControlPlaneState>,
    Query(q): Query<DeleteVarParams>,
    body: Option<Json<DeleteVarParams>>,
) -> ApiResult<Value> {
    let (node_id, key) = match body {
        Some(Json(b)) if b.node_id.is_some() || b.key.is_some() => (
            b.node_id.unwrap_or_default().trim().to_string(),
            b.key.unwrap_or_default().trim().to_string(),
        ),
        _ => (
            q.node_id.unwrap_or_default().trim().to_string(),
            q.key.unwrap_or_default().trim().to_string(),
        ),
    };
    if node_id.is_empty() || key.is_empty() {
        return Err(ApiError::bad_request("'node_id' and 'key' are required"));
    }

    let deleted = state
        .db
        .delete_node_variable(&node_id, &key)
        .await
        .map_err(|e| ApiError::internal(format!("failed to delete node variable: {e}")))?;

    let _ = state
        .db
        .record_audit(
            "http-api",
            "delete_node_variable",
            &node_id,
            &json!({ "key": key, "deleted": deleted }).to_string(),
            deleted,
        )
        .await;

    Ok(Json(json!({ "success": deleted })))
}

#[derive(Debug, Deserialize, Default)]
struct AuditQuery {
    #[serde(default)]
    node_id: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    search: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
}

async fn api_list_audit_logs(
    State(state): State<ControlPlaneState>,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Value> {
    let filter = AuditLogFilter {
        node_id: q.node_id,
        action: q.action,
        status: q.status,
        search: q.search,
        limit: q.limit.unwrap_or(100),
    };
    let entries = state
        .db
        .list_audit_logs_filtered(&filter)
        .await
        .map_err(|e| ApiError::internal(format!("failed to query audit logs: {e}")))?;
    Ok(Json(json!({ "entries": entries })))
}

fn derive_server_addresses(
    override_server: &str,
    default_enroll: &str,
    default_mtls: &str,
) -> (String, String) {
    let trimmed = override_server.trim();
    if trimmed.is_empty() {
        return (default_enroll.to_string(), default_mtls.to_string());
    }

    let enroll_port = default_enroll
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(8444);
    let mtls_port = default_mtls
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(8443);

    if let Some((host, _port)) = trimmed.rsplit_once(':') {
        let host = host.trim_matches(|c| c == '[' || c == ']');
        (format!("{host}:{enroll_port}"), trimmed.to_string())
    } else {
        (
            format!("{trimmed}:{enroll_port}"),
            format!("{trimmed}:{mtls_port}"),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;
    use crate::registry::AgentRegistry;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use cm_pki::CertificateAuthority;
    use cm_proto::CommandResult;
    use std::sync::Arc;
    use tempfile::tempdir;
    use tokio::sync::mpsc;
    use tower::ServiceExt;

    const TEST_HTTP_TOKEN: &str = "test-http-auth-token-0123456789abcdef";

    async fn test_state() -> (ControlPlaneState, tempfile::TempDir) {
        let dir = tempdir().expect("create tempdir");
        let ca = Arc::new(
            CertificateAuthority::load_or_generate(&dir.path().join("ca"), "Test CA")
                .expect("init CA"),
        );
        let db = Database::connect(&dir.path().join("cm.db"))
            .await
            .expect("open SQLite DB");
        let registry = Arc::new(AgentRegistry::new());
        let state = ControlPlaneState::new(
            db,
            ca,
            registry,
            dir.path().join("agent-bins"),
            "127.0.0.1:8444".to_string(),
            "127.0.0.1:8443".to_string(),
        )
        .with_http_auth_token(TEST_HTTP_TOKEN);
        (state, dir)
    }

    async fn send_json_request(
        app: &Router,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let req_builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {TEST_HTTP_TOKEN}"));
        let req = match body {
            Some(v) => req_builder
                .header("content-type", "application/json")
                .body(Body::from(v.to_string()))
                .unwrap(),
            None => req_builder.body(Body::empty()).unwrap(),
        };
        let resp = app.clone().oneshot(req).await.expect("oneshot request");
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes).to_string() }));
        (status, json)
    }

    #[tokio::test]
    async fn http_logs_endpoint_validates_input_handles_offline_and_dispatches_live() {
        let (state, _dir) = test_state().await;
        let app = http_router(state.clone());

        // Invalid source_type -> 400 Bad Request
        let (status, _) = send_json_request(
            &app,
            "GET",
            "/api/nodes/node-1/logs?source_type=invalid&target=nginx.service",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Missing target -> 400 Bad Request
        let (status, _) = send_json_request(
            &app,
            "GET",
            "/api/nodes/node-1/logs?source_type=systemd",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Offline node -> 503 Service Unavailable
        let (status, body) = send_json_request(
            &app,
            "GET",
            "/api/nodes/node-1/logs?source_type=systemd&target=nginx.service&tail=50",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(body["error"]
            .as_str()
            .unwrap_or("")
            .contains("not currently connected"));

        // Connected mock agent receives FetchLogsCommand and returns logs JSON
        let (tx, mut rx) = mpsc::channel::<ServerCommand>(4);
        state.registry.register_agent("node-1".to_string(), tx);
        let reg = state.registry.clone();
        let responder = tokio::spawn(async move {
            let cmd = rx.recv().await.expect("receive FetchLogsCommand");
            match cmd.payload {
                Some(ServerPayload::FetchLogs(fl)) => {
                    assert_eq!(fl.source_type, "compose");
                    assert_eq!(fl.target, "web-stack");
                    assert_eq!(fl.tail_lines, 50);
                    assert_eq!(fl.working_dir, "/srv/web");
                }
                other => panic!("unexpected payload: {other:?}"),
            }
            reg.complete_command(CommandResult {
                command_id: cmd.command_id,
                success: true,
                status: "ok".to_string(),
                report_json: json!({ "logs": "line1\nline2\n" }).to_string(),
                error_message: String::new(),
            });
        });

        let (status, body) = send_json_request(
            &app,
            "GET",
            "/api/nodes/node-1/logs?source_type=compose&target=web-stack&tail=50&working_dir=%2Fsrv%2Fweb",
            None,
        )
        .await;
        responder.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["node_id"], "node-1");
        assert_eq!(body["source_type"], "compose");
        assert_eq!(body["target"], "web-stack");
        assert_eq!(body["logs"], "line1\nline2\n");
        assert_eq!(body["success"], true);
    }

    #[tokio::test]
    async fn http_container_action_endpoint_validates_input_handles_offline_and_audits() {
        let (state, _dir) = test_state().await;
        let app = http_router(state.clone());

        // Invalid target_type -> 400
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/container-action",
            Some(json!({ "target_type": "podman", "target": "web", "action": "restart" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Invalid action for docker -> 400
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/container-action",
            Some(json!({ "target_type": "docker", "target": "web", "action": "up" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Offline node -> 503
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/container-action",
            Some(json!({ "target_type": "docker", "target": "web", "action": "restart" })),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

        // Connected mock agent receives ContainerActionCommand and records audit entry
        let (tx, mut rx) = mpsc::channel::<ServerCommand>(4);
        state.registry.register_agent("node-1".to_string(), tx);
        let reg = state.registry.clone();
        let responder = tokio::spawn(async move {
            let cmd = rx.recv().await.expect("receive ContainerActionCommand");
            match cmd.payload {
                Some(ServerPayload::ContainerAction(ca)) => {
                    assert_eq!(ca.target_type, "compose");
                    assert_eq!(ca.target, "app-stack");
                    assert_eq!(ca.action, "up");
                    assert_eq!(ca.working_dir, "/opt/app");
                }
                other => panic!("unexpected payload: {other:?}"),
            }
            reg.complete_command(CommandResult {
                command_id: cmd.command_id,
                success: true,
                status: "ok".to_string(),
                report_json: json!({ "output": "Container app-stack Started" }).to_string(),
                error_message: String::new(),
            });
        });

        let (status, body) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/container-action",
            Some(json!({
                "target_type": "compose",
                "target": "app-stack",
                "action": "up",
                "working_dir": "/opt/app"
            })),
        )
        .await;
        responder.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["success"], true);
        assert_eq!(body["output"], "Container app-stack Started");

        let audits = state.db.list_audit_logs(Some("node-1"), 10).await.unwrap();
        assert!(audits.iter().any(|a| a.action == "container_action"));
    }

    #[tokio::test]
    async fn http_service_action_endpoint_validates_input_handles_offline_and_generates_manifest() {
        let (state, _dir) = test_state().await;
        let app = http_router(state.clone());

        // Empty service -> 400
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/service-action",
            Some(json!({ "service": "  ", "state": "running" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Invalid state -> 400
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/service-action",
            Some(json!({ "service": "nginx.service", "state": "explode" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Offline node -> 503
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/service-action",
            Some(json!({ "service": "nginx.service", "state": "restarted", "enabled": true })),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

        // Connected mock agent receives valid ApplyManifestCommand with ServiceSpec
        let (tx, mut rx) = mpsc::channel::<ServerCommand>(4);
        state.registry.register_agent("node-1".to_string(), tx);
        let reg = state.registry.clone();
        let responder = tokio::spawn(async move {
            let cmd = rx.recv().await.expect("receive ApplyManifestCommand");
            match cmd.payload {
                Some(ServerPayload::ApplyManifest(apply)) => {
                    let manifest = parse_manifest_yaml(&apply.manifest_yaml)
                        .expect("service action manifest must parse");
                    assert_eq!(manifest.services.len(), 1);
                    assert_eq!(manifest.services[0].name, "nginx.service");
                    assert_eq!(manifest.services[0].state, ServiceState::Restarted);
                    assert_eq!(manifest.services[0].enabled, Some(true));
                }
                other => panic!("unexpected payload: {other:?}"),
            }
            reg.complete_command(CommandResult {
                command_id: cmd.command_id,
                success: true,
                status: "applied".to_string(),
                report_json: r#"{"status":"applied"}"#.to_string(),
                error_message: String::new(),
            });
        });

        let (status, body) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/service-action",
            Some(json!({ "service": "nginx.service", "state": "restarted", "enabled": true })),
        )
        .await;
        responder.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["node_id"], "node-1");
        assert_eq!(body["success"], true);

        let audits = state.db.list_audit_logs(Some("node-1"), 10).await.unwrap();
        assert!(audits.iter().any(|a| a.action == "service_action"));
    }

    #[tokio::test]
    async fn http_package_action_endpoint_validates_input_handles_offline_and_generates_manifest() {
        let (state, _dir) = test_state().await;
        let app = http_router(state.clone());

        // Empty package -> 400
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/package-action",
            Some(json!({ "package": "", "state": "present" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Invalid state -> 400
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/package-action",
            Some(json!({ "package": "htop", "state": "purged" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Offline node -> 503
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/package-action",
            Some(json!({ "package": "htop", "state": "present" })),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

        // Connected mock agent receives valid ApplyManifestCommand with PackageSpec
        let (tx, mut rx) = mpsc::channel::<ServerCommand>(4);
        state.registry.register_agent("node-1".to_string(), tx);
        let reg = state.registry.clone();
        let responder = tokio::spawn(async move {
            let cmd = rx.recv().await.expect("receive ApplyManifestCommand");
            match cmd.payload {
                Some(ServerPayload::ApplyManifest(apply)) => {
                    let manifest = parse_manifest_yaml(&apply.manifest_yaml)
                        .expect("package action manifest must parse");
                    assert_eq!(manifest.packages.len(), 1);
                    assert_eq!(manifest.packages[0].name, "htop");
                    assert_eq!(manifest.packages[0].state, PackageState::Latest);
                }
                other => panic!("unexpected payload: {other:?}"),
            }
            reg.complete_command(CommandResult {
                command_id: cmd.command_id,
                success: true,
                status: "applied".to_string(),
                report_json: r#"{"status":"applied"}"#.to_string(),
                error_message: String::new(),
            });
        });

        let (status, body) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/package-action",
            Some(json!({ "package": "htop", "state": "latest" })),
        )
        .await;
        responder.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["node_id"], "node-1");
        assert_eq!(body["success"], true);

        let audits = state.db.list_audit_logs(Some("node-1"), 10).await.unwrap();
        assert!(audits.iter().any(|a| a.action == "package_action"));
    }

    #[tokio::test]
    async fn webui_html_contains_inventory_quick_actions_and_logs_modal() {
        let (state, _dir) = test_state().await;
        let app = http_router(state);

        let resp = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(bytes.to_vec()).unwrap();

        // Inventory quick action controls
        assert!(html.contains("Filter services..."));
        assert!(html.contains("Filter packages..."));
        assert!(html.contains("runServiceAction("));
        assert!(html.contains("runContainerAction("));
        assert!(html.contains("installPackage("));
        assert!(html.contains("removePackage("));
        assert!(html.contains("Docker Compose Projects"));
        assert!(html.contains("/service-action"));
        assert!(html.contains("/container-action"));
        assert!(html.contains("/package-action"));

        // Logs modal controls
        assert!(html.contains("id=\"logs-modal\""));
        assert!(html.contains("id=\"logs-tail-select\""));
        assert!(html.contains("value=\"50\""));
        assert!(html.contains("value=\"200\""));
        assert!(html.contains("value=\"500\""));
        assert!(html.contains("copyModalLogs()"));
        assert!(html.contains("closeLogsModal()"));
        assert!(html.contains("Escape"));

        // Nodes tab IP / Agent Version / Resource metric columns
        assert!(html.contains("<th>IP Address</th>"));
        assert!(html.contains("<th>Agent Version</th>"));
        assert!(html.contains("<th>CPU / Load</th>"));
        assert!(html.contains("<th>RAM</th>"));
        assert!(html.contains("<th>Disk</th>"));
        assert!(html.contains("<th>Cert Expiry</th>"));

        // Inventory resource cards & Package Management toolbar
        assert!(html.contains("CPU / Load 1m"));
        assert!(html.contains("Disk /"));
        assert!(html.contains("id=\"pkg-manager-select\""));
        assert!(html.contains("Update Cache"));
        assert!(html.contains("Upgrade All Packages"));
        assert!(html.contains("Search repo packages..."));
        assert!(html.contains("Search Repo"));
        assert!(html.contains("/packages/op"));
        assert!(html.contains("searchRepoPackages("));
        assert!(html.contains("runPackageOp("));
        assert!(html.contains("id=\"pkg-op-output-panel\""));

        // Audit Log filter bar & expandable details
        assert!(html.contains("id=\"audit-node-filter\""));
        assert!(html.contains("id=\"audit-action-filter\""));
        assert!(html.contains("id=\"audit-status-filter\""));
        assert!(html.contains("id=\"audit-search-filter\""));
        assert!(html.contains("value=\"package_operation\""));
        assert!(html.contains("value=\"drifted\""));
        assert!(html.contains("value=\"reconciled\""));
        assert!(html.contains("resetAuditFilters()"));
        assert!(html.contains("formatAuditDetails("));

        // Responsive layout & Live Action Progress Bar
        assert!(html.contains("@media (max-width: 900px)"));
        assert!(html.contains("@media (max-width: 600px)"));
        assert!(html.contains(".table-wrap"));
        assert!(html.contains("id=\"action-progress-bar\""));
        assert!(html.contains("runWithProgress("));

        // Firewall tab & controls
        assert!(html.contains("data-tab=\"firewall\""));
        assert!(html.contains("id=\"tab-firewall\""));
        assert!(html.contains("id=\"fw-node-select\""));
        assert!(html.contains("id=\"fw-backend-select\""));
        assert!(html.contains("Enable Firewall"));
        assert!(html.contains("Disable Firewall"));
        assert!(html.contains("id=\"fw-rule-action\""));
        assert!(html.contains("id=\"fw-rule-port\""));
        assert!(html.contains("id=\"fw-rule-protocol\""));
        assert!(html.contains("id=\"fw-rule-from\""));
        assert!(html.contains("id=\"fw-rule-comment\""));
        assert!(html.contains("+ Add Rule"));
        assert!(html.contains("id=\"fw-rules-tbody\""));
        assert!(html.contains("addFirewallRule("));
        assert!(html.contains("deleteFirewallRule("));
        assert!(html.contains("value=\"firewall_operation\""));

        // Config Search, Presets Catalog & YAML Configuration Editor
        assert!(html.contains("id=\"config-search-input\""));
        assert!(html.contains("Search saved configs & presets by name, tag, or YAML..."));
        assert!(html.contains("id=\"presets-grid\""));
        assert!(html.contains("/api/presets"));
        assert!(html.contains("YAML Configuration Editor"));
        assert!(html.contains("Save Config"));
        assert!(html.contains("Diff on Selected Node"));
        assert!(html.contains("Apply on Selected Node"));
        assert!(html.contains("editManifest("));
        assert!(html.contains("usePreset("));
        assert!(html.contains("runConfigEditorAction("));
        assert!(html.contains("deleteCurrentManifest("));

        // Teardown Confirmation Modal & Audit filter
        assert!(html.contains("value=\"teardown_manifest\""));
        assert!(html.contains("id=\"teardown-modal\""));
        assert!(html.contains("id=\"td-node-select\""));
        assert!(html.contains("id=\"td-remove-packages\""));
        assert!(html.contains("id=\"td-delete-after\""));
        assert!(html.contains("All matching online nodes"));
        assert!(html.contains("Also uninstall packages declared in this manifest"));
        assert!(html.contains("Remove configuration from Control Plane after teardown"));
        assert!(html.contains("Confirm Teardown"));
        assert!(html.contains("openTeardownModal("));
        assert!(html.contains("submitTeardownManifest("));
        assert!(html.contains("/teardown"));

        // Help & Configuration Guide Modal
        assert!(html.contains("id=\"help-modal\""));
        assert!(html.contains("openHelpModal()"));
        assert!(html.contains("closeHelpModal()"));
        assert!(html.contains("? Help"));
    }

    #[tokio::test]
    async fn http_nodes_merge_live_ip_version_and_resource_telemetry() {
        let (state, _dir) = test_state().await;
        let app = http_router(state.clone());

        state
            .db
            .upsert_node(&NodeRecord {
                node_id: "node-live-1".to_string(),
                hostname: "web-01.lan".to_string(),
                arch: "x86_64".to_string(),
                tags: vec!["role:web".to_string()],
                status: "enrolled".to_string(),
                last_seen_unix: 1000,
                cert_serial: "abc123".to_string(),
                cert_expires_unix: 2000,
                enrolled_at_unix: 900,
                agent_version: String::new(),
                address: String::new(),
            })
            .await
            .unwrap();

        let (tx, _rx) = mpsc::channel::<ServerCommand>(4);
        state.registry.register_agent("node-live-1".to_string(), tx);
        state.registry.update_agent_heartbeat(
            "node-live-1",
            &cm_proto::Heartbeat {
                agent_version: "0.2.5".to_string(),
                uptime_secs: 3661,
                load_avg_1m: 0.75,
                binary_sha256: "deadbeef".to_string(),
                arch: "x86_64".to_string(),
                cpu_usage_percent: 42.5,
                memory_used_bytes: 2 * 1024 * 1024 * 1024,
                memory_total_bytes: 8 * 1024 * 1024 * 1024,
                disk_used_bytes: 20 * 1024 * 1024 * 1024,
                disk_total_bytes: 100 * 1024 * 1024 * 1024,
                available_package_managers: vec!["apt".to_string()],
            },
            Some("10.20.30.40"),
        );

        let (status, list_body) = send_json_request(&app, "GET", "/api/nodes", None).await;
        assert_eq!(status, StatusCode::OK);
        let node = &list_body["nodes"][0];
        assert_eq!(node["node_id"], "node-live-1");
        assert_eq!(node["status"], "online");
        assert_eq!(node["address"], "10.20.30.40");
        assert_eq!(node["agent_version"], "0.2.5");
        assert_eq!(node["uptime_secs"], 3661);
        assert_eq!(node["cpu_usage_percent"], 42.5);
        assert_eq!(node["load_avg_1m"], 0.75);
        assert_eq!(node["memory_used_bytes"], 2_u64 * 1024 * 1024 * 1024);
        assert_eq!(node["memory_total_bytes"], 8_u64 * 1024 * 1024 * 1024);
        assert_eq!(node["disk_used_bytes"], 20_u64 * 1024 * 1024 * 1024);
        assert_eq!(node["disk_total_bytes"], 100_u64 * 1024 * 1024 * 1024);
        assert_eq!(node["available_package_managers"], json!(["apt"]));

        let (status, get_body) =
            send_json_request(&app, "GET", "/api/nodes/node-live-1", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(get_body["node"]["address"], "10.20.30.40");
        assert_eq!(get_body["node"]["agent_version"], "0.2.5");
        assert_eq!(get_body["node"]["cpu_usage_percent"], 42.5);
    }

    #[tokio::test]
    async fn http_package_operation_endpoint_validates_searches_installs_and_audits() {
        let (state, _dir) = test_state().await;
        let app = http_router(state.clone());

        // Invalid operation -> 400
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/packages/op",
            Some(json!({ "operation": "nuke", "package_manager": "apt", "query": "nginx" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Invalid package_manager -> 400
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/packages/op",
            Some(json!({ "operation": "search", "package_manager": "brew", "query": "nginx" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Missing query for search -> 400
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/packages/op",
            Some(json!({ "operation": "search", "package_manager": "auto", "query": "   " })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Offline node -> 503
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/packages/op",
            Some(json!({ "operation": "update_cache", "package_manager": "auto" })),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

        // Connected mock agent handles search (no audit) and install (records audit)
        let (tx, mut rx) = mpsc::channel::<ServerCommand>(4);
        state.registry.register_agent("node-1".to_string(), tx);
        let reg = state.registry.clone();
        let responder = tokio::spawn(async move {
            // 1. Search command
            let cmd1 = rx.recv().await.expect("receive search PackageOp");
            match cmd1.payload {
                Some(ServerPayload::PackageOp(op)) => {
                    assert_eq!(op.operation, "search");
                    assert_eq!(op.package_manager, "apt");
                    assert_eq!(op.query, "nginx");
                }
                other => panic!("unexpected payload: {other:?}"),
            }
            reg.complete_command(CommandResult {
                command_id: cmd1.command_id,
                success: true,
                status: "ok".to_string(),
                report_json: json!({
                    "package_manager_used": "apt",
                    "output": "found 1 package",
                    "results": [{
                        "name": "nginx",
                        "version": "1.24.0",
                        "description": "small, powerful web server",
                        "manager": "apt"
                    }]
                })
                .to_string(),
                error_message: String::new(),
            });

            // 2. Install command
            let cmd2 = rx.recv().await.expect("receive install PackageOp");
            match cmd2.payload {
                Some(ServerPayload::PackageOp(op)) => {
                    assert_eq!(op.operation, "install");
                    assert_eq!(op.package_manager, "auto");
                    assert_eq!(op.query, "nginx");
                }
                other => panic!("unexpected payload: {other:?}"),
            }
            reg.complete_command(CommandResult {
                command_id: cmd2.command_id,
                success: true,
                status: "ok".to_string(),
                report_json: json!({
                    "package_manager_used": "apt",
                    "output": "Setting up nginx (1.24.0)...",
                    "results": []
                })
                .to_string(),
                error_message: String::new(),
            });
        });

        let (status, search_body) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/packages/op",
            Some(json!({ "operation": "search", "package_manager": "apt", "query": "nginx" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(search_body["success"], true);
        assert_eq!(search_body["package_manager_used"], "apt");
        assert_eq!(search_body["results"][0]["name"], "nginx");
        assert_eq!(search_body["results"][0]["version"], "1.24.0");

        // Search must NOT create an audit entry
        let audits_after_search = state.db.list_audit_logs(Some("node-1"), 10).await.unwrap();
        assert!(audits_after_search.is_empty());

        let (status, install_body) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/packages/op",
            Some(json!({ "operation": "install", "package_manager": "", "query": "nginx" })),
        )
        .await;
        responder.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(install_body["success"], true);
        assert_eq!(install_body["package_manager_used"], "apt");
        assert!(install_body["output"]
            .as_str()
            .unwrap()
            .contains("Setting up nginx"));

        let audits_after_install = state.db.list_audit_logs(Some("node-1"), 10).await.unwrap();
        assert_eq!(audits_after_install.len(), 1);
        assert_eq!(audits_after_install[0].action, "package_operation");
    }

    #[tokio::test]
    async fn http_audit_endpoint_filters_by_node_action_status_and_search() {
        let (state, _dir) = test_state().await;
        let app = http_router(state.clone());

        state
            .db
            .record_audit(
                "admin",
                "apply_manifest",
                "node-a",
                r#"{"manifest":"web"}"#,
                true,
            )
            .await
            .unwrap();
        state
            .db
            .record_audit(
                "http-api",
                "package_operation",
                "node-b",
                r#"{"operation":"install","query":"htop"}"#,
                false,
            )
            .await
            .unwrap();
        state
            .db
            .record_audit(
                "drift-monitor",
                "drift_alert",
                "node-a",
                r#"{"status":"drifted","manifest":"base"}"#,
                true,
            )
            .await
            .unwrap();
        state
            .db
            .record_audit(
                "drift-monitor",
                "drift_reconcile",
                "node-b",
                r#"{"status":"reconciled","manifest":"base"}"#,
                true,
            )
            .await
            .unwrap();

        // Filter by node_id
        let (status, body) =
            send_json_request(&app, "GET", "/api/audit?node_id=node-a", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["entries"].as_array().unwrap().len(), 2);

        // Filter by action
        let (status, body) =
            send_json_request(&app, "GET", "/api/audit?action=package_operation", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["entries"].as_array().unwrap().len(), 1);
        assert_eq!(body["entries"][0]["target"], "node-b");

        // Filter by status=failed
        let (status, body) = send_json_request(&app, "GET", "/api/audit?status=failed", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["entries"].as_array().unwrap().len(), 1);
        assert_eq!(body["entries"][0]["action"], "package_operation");

        // Filter by status=drifted
        let (status, body) =
            send_json_request(&app, "GET", "/api/audit?status=drifted", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["entries"].as_array().unwrap().len(), 1);
        assert_eq!(body["entries"][0]["action"], "drift_alert");

        // Filter by status=reconciled
        let (status, body) =
            send_json_request(&app, "GET", "/api/audit?status=reconciled", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["entries"].as_array().unwrap().len(), 1);
        assert_eq!(body["entries"][0]["action"], "drift_reconcile");

        // Filter by search text
        let (status, body) = send_json_request(&app, "GET", "/api/audit?search=htop", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["entries"].as_array().unwrap().len(), 1);
        assert_eq!(body["entries"][0]["action"], "package_operation");

        // Limit
        let (status, body) = send_json_request(&app, "GET", "/api/audit?limit=2", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["entries"].as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn http_firewall_endpoints_validate_handle_offline_dispatch_and_audit() {
        let (state, _dir) = test_state().await;
        let app = http_router(state.clone());

        // Invalid operation -> 400
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/firewall",
            Some(json!({ "operation": "flush_all", "backend": "ufw" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Invalid backend -> 400
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/firewall",
            Some(json!({ "operation": "status", "backend": "pf" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Missing port for add_rule -> 400
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/firewall",
            Some(json!({ "operation": "add_rule", "backend": "auto", "action": "allow" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Missing rule_id for delete_rule -> 400
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/firewall",
            Some(json!({ "operation": "delete_rule", "backend": "ufw", "rule_id": "  " })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Offline node -> 503 for GET status and POST add_rule
        let (status, _) =
            send_json_request(&app, "GET", "/api/nodes/node-1/firewall?backend=auto", None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/firewall",
            Some(json!({
                "operation": "add_rule",
                "backend": "ufw",
                "port": "443",
                "protocol": "tcp",
                "action": "allow",
                "from_ip": "any",
                "comment": "HTTPS"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

        // Connected mock agent handles GET status (no audit) and POST add_rule (records audit)
        let (tx, mut rx) = mpsc::channel::<ServerCommand>(4);
        state.registry.register_agent("node-1".to_string(), tx);
        let reg = state.registry.clone();
        let responder = tokio::spawn(async move {
            // 1. Status command
            let cmd1 = rx.recv().await.expect("receive status FirewallOp");
            match cmd1.payload {
                Some(ServerPayload::FirewallOp(fw)) => {
                    assert_eq!(fw.operation, "status");
                    assert_eq!(fw.backend, "auto");
                }
                other => panic!("unexpected payload: {other:?}"),
            }
            reg.complete_command(CommandResult {
                command_id: cmd1.command_id,
                success: true,
                status: "ok".to_string(),
                report_json: json!({
                    "backend": "ufw",
                    "enabled": true,
                    "default_policy": "deny (incoming), allow (outgoing)",
                    "rules": [{
                        "id": "1",
                        "action": "allow",
                        "direction": "in",
                        "port": "22",
                        "protocol": "tcp",
                        "from_ip": "any",
                        "raw": "22/tcp ALLOW IN Anywhere",
                        "comment": "SSH"
                    }],
                    "output": "Status: active"
                })
                .to_string(),
                error_message: String::new(),
            });

            // 2. Add rule command
            let cmd2 = rx.recv().await.expect("receive add_rule FirewallOp");
            match cmd2.payload {
                Some(ServerPayload::FirewallOp(fw)) => {
                    assert_eq!(fw.operation, "add_rule");
                    assert_eq!(fw.backend, "ufw");
                    assert_eq!(fw.port, "443");
                    assert_eq!(fw.protocol, "tcp");
                    assert_eq!(fw.action, "allow");
                    assert_eq!(fw.from_ip, "any");
                    assert_eq!(fw.comment, "HTTPS");
                }
                other => panic!("unexpected payload: {other:?}"),
            }
            reg.complete_command(CommandResult {
                command_id: cmd2.command_id,
                success: true,
                status: "ok".to_string(),
                report_json: json!({
                    "backend": "ufw",
                    "enabled": true,
                    "default_policy": "deny (incoming), allow (outgoing)",
                    "rules": [
                        {
                            "id": "1",
                            "action": "allow",
                            "direction": "in",
                            "port": "22",
                            "protocol": "tcp",
                            "from_ip": "any",
                            "raw": "22/tcp ALLOW IN Anywhere",
                            "comment": "SSH"
                        },
                        {
                            "id": "2",
                            "action": "allow",
                            "direction": "in",
                            "port": "443",
                            "protocol": "tcp",
                            "from_ip": "any",
                            "raw": "443/tcp ALLOW IN Anywhere # HTTPS",
                            "comment": "HTTPS"
                        }
                    ],
                    "output": "Rule added"
                })
                .to_string(),
                error_message: String::new(),
            });
        });

        let (status, status_body) =
            send_json_request(&app, "GET", "/api/nodes/node-1/firewall?backend=auto", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(status_body["success"], true);
        assert_eq!(status_body["backend"], "ufw");
        assert_eq!(status_body["enabled"], true);
        assert_eq!(status_body["rules"].as_array().unwrap().len(), 1);
        assert_eq!(status_body["rules"][0]["port"], "22");

        // Status check must NOT create an audit entry
        let audits_after_status = state.db.list_audit_logs(Some("node-1"), 10).await.unwrap();
        assert!(audits_after_status.is_empty());

        let (status, add_body) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-1/firewall",
            Some(json!({
                "operation": "add_rule",
                "backend": "ufw",
                "port": "443",
                "protocol": "tcp",
                "action": "allow",
                "from_ip": "any",
                "comment": "HTTPS"
            })),
        )
        .await;
        responder.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(add_body["success"], true);
        assert_eq!(add_body["rules"].as_array().unwrap().len(), 2);
        assert_eq!(add_body["rules"][1]["port"], "443");

        let audits_after_add = state.db.list_audit_logs(Some("node-1"), 10).await.unwrap();
        assert_eq!(audits_after_add.len(), 1);
        assert_eq!(audits_after_add[0].action, "firewall_operation");
    }

    #[tokio::test]
    async fn http_presets_endpoint_returns_valid_parseable_manifests() {
        let (state, _dir) = test_state().await;
        let app = http_router(state);

        let (status, body) = send_json_request(&app, "GET", "/api/presets", None).await;
        assert_eq!(status, StatusCode::OK);

        let presets = body["presets"].as_array().expect("presets array");
        assert_eq!(presets.len(), 5);

        let expected_ids = [
            "nginx-web",
            "ssh-hardening",
            "docker-monitoring",
            "redis-cache",
            "base-tools",
        ];
        for expected in expected_ids {
            assert!(
                presets.iter().any(|p| p["id"] == expected),
                "missing preset '{expected}'"
            );
        }

        for preset in presets {
            let id = preset["id"].as_str().expect("preset id");
            let yaml = preset["manifest_yaml"].as_str().expect("manifest_yaml");
            let parsed = parse_manifest_yaml(yaml)
                .unwrap_or_else(|e| panic!("preset '{id}' failed to parse: {e}"));
            assert_eq!(parsed.name, id);
        }
    }

    #[tokio::test]
    async fn http_teardown_manifest_handles_missing_offline_and_connected_nodes() {
        let (state, _dir) = test_state().await;
        let app = http_router(state.clone());

        // 1. Missing manifest -> 404
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/manifests/does-not-exist/teardown",
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // 2. Existing manifest with no online nodes + delete_after=true -> deletes manifest & logs audit
        let sample_yaml = r#"name: web-stack
targets:
  tags: ["role:web"]
packages:
  - name: nginx
    state: present
files:
  - path: /etc/nginx/conf.d/app.conf
    content: "server {}"
services:
  - name: nginx.service
    enabled: true
    state: running
"#;
        state
            .db
            .put_managed_manifest(&ManagedManifestRow {
                name: "web-stack".to_string(),
                manifest_yaml: sample_yaml.to_string(),
                template_files: HashMap::new(),
                drift_policy: "alert".to_string(),
                check_interval_secs: 300,
                enabled: true,
                updated_at_unix: Utc::now().timestamp(),
            })
            .await
            .unwrap();

        let (status, body) = send_json_request(
            &app,
            "POST",
            "/api/manifests/web-stack/teardown",
            Some(json!({ "remove_packages": false, "delete_after": true })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["name"], "web-stack");
        assert_eq!(body["manifest_deleted"], true);
        assert_eq!(body["results"].as_array().unwrap().len(), 0);
        assert!(state
            .db
            .get_managed_manifest("web-stack")
            .await
            .unwrap()
            .is_none());

        let audits = state
            .db
            .list_audit_logs(Some("web-stack"), 10)
            .await
            .unwrap();
        assert!(audits.iter().any(|a| a.action == "teardown_manifest"));

        // 3. Re-save manifest, register matching online node, verify ApplyManifestCommand teardown YAML
        state
            .db
            .put_managed_manifest(&ManagedManifestRow {
                name: "web-stack".to_string(),
                manifest_yaml: sample_yaml.to_string(),
                template_files: HashMap::new(),
                drift_policy: "alert".to_string(),
                check_interval_secs: 300,
                enabled: true,
                updated_at_unix: Utc::now().timestamp(),
            })
            .await
            .unwrap();

        state
            .db
            .upsert_node(&NodeRecord {
                node_id: "node-web-1".to_string(),
                hostname: "web-1".to_string(),
                arch: "x86_64".to_string(),
                tags: vec!["role:web".to_string()],
                status: "online".to_string(),
                last_seen_unix: 1000,
                cert_serial: "s1".to_string(),
                cert_expires_unix: 2000,
                enrolled_at_unix: 900,
                agent_version: "0.2.0".to_string(),
                address: "10.0.0.10".to_string(),
            })
            .await
            .unwrap();

        let (tx, mut rx) = mpsc::channel::<ServerCommand>(4);
        state.registry.register_agent("node-web-1".to_string(), tx);
        let reg = state.registry.clone();
        let responder = tokio::spawn(async move {
            let cmd = rx
                .recv()
                .await
                .expect("receive teardown ApplyManifestCommand");
            match cmd.payload {
                Some(ServerPayload::ApplyManifest(apply)) => {
                    let parsed = parse_manifest_yaml(&apply.manifest_yaml)
                        .expect("teardown manifest must parse");
                    assert_eq!(parsed.services[0].state, ServiceState::Stopped);
                    assert_eq!(parsed.services[0].enabled, Some(false));
                    assert_eq!(parsed.files[0].state, cm_core::FileState::Absent);
                    assert_eq!(parsed.packages.len(), 1);
                    assert_eq!(parsed.packages[0].state, PackageState::Absent);
                }
                other => panic!("unexpected payload: {other:?}"),
            }
            reg.complete_command(CommandResult {
                command_id: cmd.command_id,
                success: true,
                status: "applied".to_string(),
                report_json: r#"{"status":"applied"}"#.to_string(),
                error_message: String::new(),
            });
        });

        let (status, body) = send_json_request(
            &app,
            "POST",
            "/api/manifests/web-stack/teardown",
            Some(json!({ "remove_packages": true, "delete_after": false })),
        )
        .await;
        responder.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["name"], "web-stack");
        assert_eq!(body["manifest_deleted"], false);
        assert_eq!(body["results"].as_array().unwrap().len(), 1);
        assert_eq!(body["results"][0]["node_id"], "node-web-1");
        assert_eq!(body["results"][0]["success"], true);
        assert!(state
            .db
            .get_managed_manifest("web-stack")
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn http_auth_enforces_token_cookie_and_security_headers() {
        let (state, _dir) = test_state().await;
        let app = http_router(state.clone());

        // 1. Unauthenticated GET /api/nodes -> 401 Unauthorized + security headers
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/nodes")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers()
                .get("x-frame-options")
                .and_then(|v| v.to_str().ok()),
            Some("DENY")
        );
        assert_eq!(
            resp.headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers()
                .get("referrer-policy")
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );

        // 2. GET /api/auth/status unauthenticated -> { authenticated: false }
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/auth/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let status_json: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(status_json["authenticated"], false);

        // 3. POST /api/auth/login with wrong token -> 401 + audit log entry
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"token":"wrong-token"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let audits = state.db.list_audit_logs(None, 10).await.unwrap();
        assert!(audits
            .iter()
            .any(|a| a.action == "http_login" && !a.success));

        // 4. POST /api/auth/login with valid token -> 200 + Set-Cookie: cm_session=...; HttpOnly; SameSite=Strict
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({ "token": TEST_HTTP_TOKEN }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let set_cookie = resp
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .expect("Set-Cookie header present")
            .to_string();
        assert!(set_cookie.contains(&format!("cm_session={TEST_HTTP_TOKEN}")));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));

        // 5. Authenticated GET /api/nodes using the cookie -> 200 + security headers
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/nodes")
                    .header(header::COOKIE, format!("cm_session={TEST_HTTP_TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("x-frame-options")
                .and_then(|v| v.to_str().ok()),
            Some("DENY")
        );
        assert_eq!(
            resp.headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert!(
            resp.headers().get("access-control-allow-origin").is_none(),
            "wildcard CORS must not be set"
        );

        // 6. POST /api/auth/logout clears cookie
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/logout")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let cleared = resp
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .expect("Set-Cookie clear header");
        assert!(cleared.contains("Max-Age=0"));
    }

    #[tokio::test]
    async fn http_edit_hosts_validates_input_handles_offline_and_dispatches_live() {
        let (state, _dir) = test_state().await;
        let app = http_router(state.clone());

        // 1. Empty / whitespace content -> 400
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-hosts-1/hosts",
            Some(json!({ "content": "   \n  " })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // 2. Oversized (> 128 KiB) -> 400
        let oversized = "a".repeat(MAX_HOSTS_CONTENT_BYTES + 1);
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-hosts-1/hosts",
            Some(json!({ "content": oversized })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // 3. NUL byte -> 400
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-hosts-1/hosts",
            Some(json!({ "content": "127.0.0.1\0localhost\n" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // 4. Offline node -> 503
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-hosts-1/hosts",
            Some(json!({ "content": "127.0.0.1 localhost\n" })),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

        // 5. Connected node -> dispatches ApplyManifestCommand & records edit_hosts audit
        let (tx, mut rx) = mpsc::channel::<ServerCommand>(4);
        state
            .registry
            .register_agent("node-hosts-1".to_string(), tx);
        let reg = state.registry.clone();
        let hosts_payload = "127.0.0.1 localhost\n10.0.0.5 db.internal\n".to_string();
        let expected_content = hosts_payload.clone();
        let responder = tokio::spawn(async move {
            let cmd = rx.recv().await.expect("receive ApplyManifestCommand");
            match cmd.payload {
                Some(ServerPayload::ApplyManifest(apply)) => {
                    let parsed =
                        parse_manifest_yaml(&apply.manifest_yaml).expect("parse hosts manifest");
                    assert_eq!(parsed.files.len(), 1);
                    let f = &parsed.files[0];
                    assert_eq!(f.path, "/etc/hosts");
                    assert_eq!(f.state, FileState::Present);
                    assert_eq!(f.owner.as_deref(), Some("root:root"));
                    assert_eq!(f.mode.as_deref(), Some("0644"));
                    assert_eq!(f.content.as_deref(), Some(expected_content.as_str()));
                }
                other => panic!("unexpected payload: {other:?}"),
            }
            reg.complete_command(CommandResult {
                command_id: cmd.command_id,
                success: true,
                status: "applied".to_string(),
                report_json: r#"{"status":"applied"}"#.to_string(),
                error_message: String::new(),
            });
        });

        let (status, body) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-hosts-1/hosts",
            Some(json!({ "content": hosts_payload })),
        )
        .await;
        responder.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["node_id"], "node-hosts-1");
        assert_eq!(body["success"], true);

        let audits = state
            .db
            .list_audit_logs(Some("node-hosts-1"), 10)
            .await
            .unwrap();
        assert!(audits.iter().any(|a| a.action == "edit_hosts" && a.success));
    }

    #[tokio::test]
    async fn http_configure_ntp_validates_input_handles_offline_and_dispatches_live() {
        let (state, _dir) = test_state().await;
        let app = http_router(state.clone());

        // 1. Invalid NTP servers -> 400
        for bad_srv in [
            "pool.ntp.org; rm -rf /",
            "-leading-dash.ntp.org",
            "has space.ntp.org",
            "",
        ] {
            let (status, _) = send_json_request(
                &app,
                "POST",
                "/api/nodes/node-ntp-1/ntp",
                Some(json!({ "ntp_servers": [bad_srv] })),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "expected 400 for bad NTP server '{bad_srv}'"
            );
        }

        // 2. Invalid timezones -> 400
        for bad_tz in [
            "../etc/passwd",
            "-Europe/Warsaw",
            "Europe/Warsaw; id",
            "/Europe/Warsaw",
        ] {
            let (status, _) = send_json_request(
                &app,
                "POST",
                "/api/nodes/node-ntp-1/ntp",
                Some(json!({ "ntp_servers": ["0.pool.ntp.org"], "timezone": bad_tz })),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "expected 400 for bad timezone '{bad_tz}'"
            );
        }

        // 3. Offline node -> 503
        let (status, _) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-ntp-1/ntp",
            Some(json!({
                "ntp_servers": ["0.pool.ntp.org", "2001:db8::1"],
                "timezone": "Europe/Warsaw",
                "ntp_enabled": true
            })),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

        // 4. Connected node (enabled + timezone) -> dispatches ApplyManifestCommand & records configure_ntp audit
        let (tx, mut rx) = mpsc::channel::<ServerCommand>(4);
        state.registry.register_agent("node-ntp-1".to_string(), tx);
        let reg = state.registry.clone();
        let responder = tokio::spawn(async move {
            let cmd = rx.recv().await.expect("receive first NTP command");
            match cmd.payload {
                Some(ServerPayload::ApplyManifest(apply)) => {
                    let parsed =
                        parse_manifest_yaml(&apply.manifest_yaml).expect("parse NTP manifest");
                    assert_eq!(parsed.files.len(), 1);
                    let f = &parsed.files[0];
                    assert_eq!(f.path, "/etc/systemd/timesyncd.conf");
                    assert_eq!(f.owner.as_deref(), Some("root:root"));
                    assert_eq!(f.mode.as_deref(), Some("0644"));
                    assert_eq!(
                        f.content.as_deref(),
                        Some("[Time]\nNTP=0.pool.ntp.org 1.pool.ntp.org\n")
                    );
                    let vcmd = f.validate_cmd.as_deref().expect("validate_cmd present");
                    assert!(vcmd.contains("timedatectl set-timezone Europe/Warsaw"));
                    assert!(vcmd.contains("timedatectl set-ntp true"));

                    assert_eq!(parsed.services.len(), 1);
                    assert_eq!(parsed.services[0].name, "systemd-timesyncd");
                    assert_eq!(parsed.services[0].enabled, Some(true));
                    assert_eq!(parsed.services[0].state, ServiceState::Restarted);
                }
                other => panic!("unexpected payload: {other:?}"),
            }
            reg.complete_command(CommandResult {
                command_id: cmd.command_id,
                success: true,
                status: "applied".to_string(),
                report_json: r#"{"status":"applied"}"#.to_string(),
                error_message: String::new(),
            });

            // Second command: disable NTP without timezone
            let cmd2 = rx.recv().await.expect("receive second NTP command");
            match cmd2.payload {
                Some(ServerPayload::ApplyManifest(apply)) => {
                    let parsed =
                        parse_manifest_yaml(&apply.manifest_yaml).expect("parse NTP manifest 2");
                    let vcmd = parsed.files[0]
                        .validate_cmd
                        .as_deref()
                        .expect("validate_cmd present");
                    assert!(vcmd.contains("timedatectl set-ntp false"));
                    assert!(!vcmd.contains("set-timezone"));
                    assert_eq!(parsed.services[0].enabled, Some(false));
                    assert_eq!(parsed.services[0].state, ServiceState::Stopped);
                }
                other => panic!("unexpected payload: {other:?}"),
            }
            reg.complete_command(CommandResult {
                command_id: cmd2.command_id,
                success: true,
                status: "applied".to_string(),
                report_json: r#"{"status":"applied"}"#.to_string(),
                error_message: String::new(),
            });
        });

        let (status, body) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-ntp-1/ntp",
            Some(json!({
                "ntp_servers": ["0.pool.ntp.org", "1.pool.ntp.org"],
                "timezone": "Europe/Warsaw",
                "ntp_enabled": true
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["node_id"], "node-ntp-1");
        assert_eq!(body["success"], true);

        let (status2, body2) = send_json_request(
            &app,
            "POST",
            "/api/nodes/node-ntp-1/ntp",
            Some(json!({
                "ntp_servers": [],
                "ntp_enabled": false
            })),
        )
        .await;
        responder.await.unwrap();
        assert_eq!(status2, StatusCode::OK);
        assert_eq!(body2["success"], true);

        let audits = state
            .db
            .list_audit_logs(Some("node-ntp-1"), 10)
            .await
            .unwrap();
        assert!(audits
            .iter()
            .any(|a| a.action == "configure_ntp" && a.success));
    }

    #[test]
    fn webui_html_contains_hosts_editor_and_ntp_controls() {
        assert!(WEBUI_HTML.contains("id=\"inv-hosts-editor\""));
        assert!(WEBUI_HTML.contains("Save /etc/hosts"));
        assert!(WEBUI_HTML.contains("/hosts"));
        assert!(WEBUI_HTML.contains("id=\"inv-ntp-servers\""));
        assert!(WEBUI_HTML.contains("id=\"inv-ntp-timezone\""));
        assert!(WEBUI_HTML.contains("id=\"inv-ntp-enabled\""));
        assert!(WEBUI_HTML.contains("Apply NTP Config"));
        assert!(WEBUI_HTML.contains("/ntp"));
        assert!(WEBUI_HTML.contains("value=\"edit_hosts\""));
        assert!(WEBUI_HTML.contains("value=\"configure_ntp\""));
    }
}
