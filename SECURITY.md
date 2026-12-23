# Security Architecture

ConfigManager manages remote Linux hosts with privileged operations (`root` / `systemd` / package managers / firewall). Because a control plane has wide authority over connected nodes, security controls are built directly into `cm-pki`, `cm-server`, and `cm-agent` without relying on external identity providers or third-party secret vaults.

---

## 1. Transport Security: Strict TLS 1.3 & mTLS 1.3

- All gRPC traffic uses `rustls` with the `ring` cryptographic provider and **TLS 1.3 only** (`&[&rustls::version::TLS13]`). TLS 1.2 is disabled at compile time and configuration time; OpenSSL is not linked.
- Two separate listeners enforce distinct trust boundaries:
  - **Enrollment listener (`:8444`):** Server-authenticated TLS 1.3. Clients verify the server certificate against the embedded CA and present a short-lived, single-use bootstrap token.
  - **Control listener (`:8443`):** Mutual TLS 1.3 (`AgentService` and `AdminService`). Every client must present a valid leaf certificate chaining to the Control Plane's CA.

---

## 2. Two-Tier PKI & CSR Enrollment

- `cm-pki` maintains a **Root CA** (10-year TTL) and an **Intermediate CA** (5-year TTL), both using ECDSA P-256 (`PKCS_ECDSA_P256_SHA256`).
- **Private keys never cross the network during onboarding:**
  1. `cm-server` creates a random bootstrap token, stores only its **SHA-256 hash** in SQLite with a short expiration, and uploads `cm-agent`, `ca.pem`, and a bootstrap config over SSH/SFTP.
  2. `cm-agent` generates its ECDSA P-256 private key locally (written with mode `0600` on Unix) and sends a PKCS#10 CSR with the bootstrap token to `EnrollmentService::Enroll`.
  3. `cm-server` atomically validates and consumes the token, signs a short-lived leaf certificate (default 14 days), and wipes the token from future use.
  4. `cm-agent` deletes the bootstrap token from its config file and automatically renews its certificate over the active mTLS 1.3 stream when fewer than 48 hours remain before expiry.
- **Certificate revocation:** `cmctl node revoke <node-id>` (or the Web UI) records the certificate serial number in SQLite (`revoked_certs`) and immediately drops any active agent stream. Revoked serials are rejected with `PermissionDenied` on every RPC.

---

## 3. Role Separation (RBAC) & Anti-Spoofing

Certificates carry an explicit X.509 Organizational Unit (`OU`) role assigned by the CA at signing time:

- **Administrators (`cmctl` / TUI):** `OU=cm-admin`
- **Node Agents (`cm-agent`):** `OU=cm-agent`

Enforcement in `cm-server`:
- All `AdminService` RPCs call `verify_admin_peer`, which requires `OU=cm-admin` and rejects any certificate with `OU=cm-agent`. Compromising a managed host and stealing `/etc/cm-agent/node.crt` + `node.key` does **not** grant access to `AdminService` or other nodes.
- `AgentService::Connect` calls `verify_agent_peer` (rejecting admin certs on the agent stream) and enforces **identity binding**: every incoming `AgentMessage.node_id` must match the authenticated certificate's `CommonName` (`CN`). A mismatch logs a `spoofing_blocked` audit event and terminates the stream immediately.

---

## 4. Secrets Encryption at Rest & Redaction

- Secrets stored in SQLite (`secrets` table) are encrypted using **`XChaCha20-Poly1305`** (`cm_pki::SecretBox`) with a 256-bit key and a fresh random 192-bit nonce per encryption (`v1:<base64(nonce || ciphertext)>`).
- Key management options:
  - By default, `cm-server` generates and persists `./data/secrets.key` (mode `0600` on Unix).
  - For stricter deployments, provide a base64-encoded 32-byte key via the `CM_MASTER_KEY` environment variable so the master key does not reside on disk.
- `ListSecrets` and `GET /api/secrets` return metadata only (`name`, `node_id`, `updated_at`), never plaintext values.
- Before returning diffs or writing drift/audit records, `cm-server` redacts any resolved secret value (length >= 3) with `***REDACTED***`.

---

## 5. Web UI & HTTP API Protection

- **Loopback default:** `cm-server` binds the HTTP listener to `127.0.0.1:8080` by default. Exposing it on a LAN interface requires explicitly passing `--http-addr 0.0.0.0:8080` (or `CM_HTTP_ADDR`).
- **Built-in authentication:** All `/api/*` endpoints (except `/api/health` and `/api/auth/{status,login,logout}`) require either:
  - `Authorization: Bearer <token>`, or
  - a session cookie (`cm_session`) set by `POST /api/auth/login` with flags `HttpOnly; SameSite=Strict; Path=/`.
- The token is loaded from `--http-token` / `CM_HTTP_TOKEN` or auto-generated into `./data/webui.token` (`0600`) and compared in **constant time** (`constant_time_eq`). Failed login attempts are recorded in the audit log.
- **No wildcard CORS:** Cross-origin requests are disallowed by default (same-origin policy), mitigating CSRF and browser-based access to `127.0.0.1:8080`.
- **Security headers:** Every HTTP response sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.

---

## 6. Abuse Prevention & Input Validation

- **Enrollment rate limiting:** An in-memory per-IP sliding-window rate limiter on `EnrollmentService::Enroll` caps requests at 10 attempts per 60 seconds per IP, returning `RESOURCE_EXHAUSTED` and logging `enroll_rate_limited` on abuse.
- **SSH bootstrap hygiene:** SSH private keys supplied to `BootstrapNode` are held in memory only for the duration of the bootstrap session and are never persisted to SQLite. The remote SSH server's SHA-256 host key fingerprint is logged on connection.
- **Command argument validation:** Subprocess wrappers on `cm-agent` (`journalctl`, `docker`, `ufw`, `firewall-cmd`, `iptables`, `apt-get`, `dnf`, `pacman`, `timedatectl`) invoke executables directly via `std::process::Command` without a shell (except explicit manifest `validate_cmd`) and validate target names, ports, IP/CIDRs, rule IDs, package names, and timezones against metacharacters, NUL bytes, and leading `-` option injection.
- **Audit trail:** Administrative actions (enrollment, revocation, manifests, teardown, service/container/package/firewall/hosts/NTP changes, secret mutations, OTA upgrades, drift alerts, and auth failures) are recorded in the SQLite `audit_logs` table.

---

## 7. Known Limitations & Production Hardening Checklist

Before running ConfigManager outside a private lab or VPN, consider the following operational practices:

1. **Terminate HTTPS in front of the Web UI if accessed over a network:** The built-in HTTP server serves plain HTTP on `127.0.0.1:8080`. For remote browser access, connect over an SSH tunnel, a WireGuard/Tailscale mesh, or place a TLS-terminating reverse proxy in front of `127.0.0.1:8080`.
2. **Protect `./data/` on the control plane host:** The control plane stores the CA private keys, SQLite database, and `webui.token`. Restrict filesystem permissions, enable full-disk encryption, and back up `./data/` encrypted. Where possible, supply `CM_MASTER_KEY` and `CM_HTTP_TOKEN` via your service manager's secret environment rather than on disk.
3. **Restrict network access to `:8444`:** Only keep the enrollment port reachable from subnets where you actively bootstrap new nodes.
4. **Review `validate_cmd` in manifests:** Manifest `validate_cmd` runs on the managed host with the agent's privileges (`root`), so treat manifest write access as equivalent to root access on targeted nodes.
5. **OTA binary provenance:** `cm-agent` verifies the SHA-256 digest supplied by `cm-server` and runs `--version` before swapping binaries. Protect write access to `agent-bins/` on the control plane host; for high-security environments, adding an offline Ed25519 signature check on agent binaries is recommended as a future enhancement.
