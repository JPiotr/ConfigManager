# ConfigManager

ConfigManager is a self-contained configuration management and host operations tool written in Rust. It uses a central control plane (`cm-server`) and a lightweight, statically linked Linux agent (`cm-agent`) communicating over **mTLS 1.3 gRPC**, with no external runtime dependencies on managed hosts (no Python, no JVM, no message broker, no external database).

You can manage nodes through the `cmctl` CLI, an interactive terminal UI (`cmctl tui`), or the built-in web dashboard served directly by `cm-server`.

---

## Overview

```text
                    +------------------------------------------+
                    |                cm-server                 |
  cmctl / TUI ----> |  - Embedded Root + Intermediate CA       |
  (mTLS 1.3 :8443)  |  - SQLite state, inventory & audit log   |
                    |  - Encrypted secrets (XChaCha20-Poly1305)|
  Web UI ---------> |  - Continuous drift & auto-reconcile     |
  (127.0.0.1:8080)  |  - One-shot SSH/SFTP node bootstrapper   |
                    +--------------------+---------------------+
                                         |
              +--------------------------+--------------------------+
              | TLS 1.3 (:8444)          | mTLS 1.3 (:8443)         |
              | One-time CSR Enrollment  | Persistent gRPC Stream   |
              v                          v                          |
       +------+--------------------------+------+                   |
       |                cm-agent                | (static musl bin) |
       |  - Host inventory & live metrics       |                   |
       |  - Transactional apply & auto-rollback |                   |
       |  - Logs, packages, firewall, NTP, OTA  |                   |
       +----------------------------------------+-------------------+
```

### Core Capabilities

- **Zero-dependency remote onboarding:** Bootstrap Linux hosts over SSH (`russh`/`russh-sftp`). The server detects `x86_64`/`aarch64`, uploads the static `cm-agent` binary, installs a `systemd` unit, and issues a short-lived one-time enrollment token. The agent generates its own private key locally and completes CSR enrollment over TLS 1.3.
- **Declarative configuration with transactional rollback:** Manage system packages (`apt`, `dnf`, `pacman`), templated files (`minijinja`), `systemd` services, and Docker Compose stacks from YAML manifests. File changes are staged, validated (`validate_cmd`), swapped atomically, and automatically rolled back if validation or service reload fails.
- **Continuous drift detection & auto-reconciliation:** Register manifests with `alert` or `auto_reconcile` policies to detect manual drift on remote hosts and optionally restore desired state automatically.
- **Encrypted secrets & per-node variables:** Store secrets encrypted at rest (`XChaCha20-Poly1305`) and reference them in templates via `{{ secrets.<name> }}`. Plaintext secret values are automatically redacted (`***REDACTED***`) from diffs, drift reports, and audit logs.
- **Live inventory & host operations:** Inspect OS/hardware metrics (CPU, RAM, disk, load), `systemd` units, Docker containers/Compose stacks, listening ports, installed packages, `/etc/hosts`, and NTP/timezone status. Control existing services, containers, firewall rules (`ufw`/`firewalld`/`iptables`), repository package search/upgrades, and tail live logs (`journalctl`, `docker logs`, `docker compose logs`).
- **Safe teardown:** Reverse a deployed manifest (`docker compose down`, stop/disable services, remove managed files with backup/rollback, optionally uninstall packages).
- **OTA agent self-update:** Place a newer static binary in `agent-bins/` and `cm-server` verifies SHA-256 against connected agents, pushes updates over mTLS 1.3, validates `--version`, swaps atomically, and restarts cleanly under `systemd`.
- **Three management interfaces:** Scriptable CLI (`cmctl`), responsive interactive TUI (`cmctl tui`, including external `$EDITOR`/`nvim`/`vim`/`nano` config editing), and an embedded web UI (`http://127.0.0.1:8080`).

---

## Workspace Layout

| Crate | Binary / Role | Description |
|---|---|---|
| `crates/cm-proto` | library | Protobuf / Tonic gRPC service contracts (`EnrollmentService`, `AgentService`, `AdminService`), compiled using `protoc-bin-vendored`. |
| `crates/cm-core` | library | Manifest schema, YAML validation, MiniJinja rendering, SHA-256 helpers, secret redaction, inventory and report models. |
| `crates/cm-pki` | library | Two-tier CA (Root + Intermediate), CSR generation/signing, X.509 identity & OU role extraction, strict TLS 1.3 / mTLS 1.3 `rustls` builders, and `SecretBox`. |
| `crates/cm-server` | `cm-server` | Control plane: SQLite (`sqlx`), gRPC listeners, SSH/SFTP bootstrapper, drift monitor, OTA distributor, HTTP API, and embedded web UI. |
| `crates/cm-agent` | `cm-agent` | Linux node agent: enrollment, auto-renewal, inventory & telemetry, transactional reconcile/rollback, logs, firewall, package ops, and self-update. |
| `crates/cm-cli` | `cmctl` | Admin CLI and `ratatui` TUI client. |

---

## Getting Started

### Prerequisites

**Control Plane (`cm-server` & `cmctl`):**
- Rust toolchain (`rustc` / `cargo`, edition 2021). System `protoc` is **not** required because `cm-proto` bundles `protoc-bin-vendored`.
- Docker (optional, for running `cm-server` in a container and cross-compiling static musl Linux agent binaries).

**Target Linux Hosts (managed nodes):**
- Linux (`x86_64` or `aarch64`) with `systemd`.
- Running OpenSSH server (`sshd`) with SSH key authentication for `root` (used once during bootstrap; SSH is not required afterward).
- Outbound TCP connectivity from the node to `cm-server` on ports **`8444`** (one-time TLS 1.3 enrollment) and **`8443`** (persistent mTLS 1.3 control stream).
- Matching static binary (`cm-agent-linux-x86_64` or `cm-agent-linux-aarch64`) placed in `cm-server`'s `--agent-bins-dir`, and the server's reachable IP/DNS included in `--server-sans`.

### 1. Build and Test Locally

```bash
cargo build --workspace
cargo test --workspace
```

### 2. Run the Control Plane (`cm-server`)

```bash
cargo run -p cm-server -- --data-dir ./data --agent-bins-dir ./agent-bins
```

On first start, `cm-server` initializes:
- `./data/cm.db` — SQLite state, inventory snapshots, managed manifests, and audit log
- `./data/ca/` — Root CA and Intermediate CA
- `./data/server/` — Server TLS certificate (`localhost`, `127.0.0.1`, plus any `--server-sans`)
- `./data/admin/` — Initial administrator mTLS credentials (`ca.pem`, `admin.crt`, `admin.key`)
- `./data/secrets.key` — 256-bit key for encrypted secrets (or set `CM_MASTER_KEY` in the environment)
- `./data/webui.token` — 64-char hex bearer/login token for the web UI and HTTP API

Default listening addresses:
- `0.0.0.0:8443` — mTLS 1.3 gRPC (`AgentService` + `AdminService`)
- `0.0.0.0:8444` — TLS 1.3 gRPC (`EnrollmentService`)
- `127.0.0.1:8080` — Embedded Web UI and JSON HTTP API (loopback-only by default)

#### Server Configuration Flags / Environment Variables

| Flag | Env Variable | Default | Purpose |
|---|---|---|---|
| `--data-dir` | `CM_DATA_DIR` | `./data` | Persistent PKI, SQLite DB, and token directory |
| `--agent-bins-dir` | `CM_AGENT_BINS_DIR` | `./agent-bins` | Directory holding `cm-agent-linux-<arch>` static binaries |
| `--mtls-addr` | `CM_MTLS_ADDR` | `0.0.0.0:8443` | mTLS 1.3 gRPC listen address |
| `--enroll-addr` | `CM_ENROLL_ADDR` | `0.0.0.0:8444` | TLS 1.3 enrollment listen address |
| `--http-addr` | `CM_HTTP_ADDR` | `127.0.0.1:8080` | Web UI / HTTP API listen address |
| `--http-token` | `CM_HTTP_TOKEN` | auto-generated | Override web UI / HTTP API admin token |
| `--server-sans` | `CM_SERVER_SANS` | `localhost,127.0.0.1` | Comma-separated DNS names / IPs in server cert SANs |
| `--auto-upgrade-agents` | `CM_AUTO_UPGRADE_AGENTS` | `true` | Automatically push newer agent binaries from `agent-bins/` |
| *(env only)* | `CM_MASTER_KEY` | *(uses `secrets.key`)* | Optional base64-encoded 32-byte key for `SecretBox` |

### 3. Docker Deployment & Static Linux Agent Cross-Build

Build static musl `cm-agent` binaries for `x86_64` and `aarch64`:

```bash
docker build -f docker/Dockerfile.agent-build --output type=local,dest=./docker .
mkdir -p docker/agent-bins
cp docker/out/cm-agent-linux-* docker/agent-bins/
```

Start `cm-server` with Docker Compose:

```bash
cd docker
docker compose up -d --build
```

Adjust `CM_SERVER_SANS` in [docker/docker-compose.yml](docker/docker-compose.yml) to include the hostname or IP address that remote nodes will use to reach `cm-server`.

---

## Using `cmctl`, TUI, and Web UI

### Configure `cmctl` Credentials

```bash
export CM_SERVER="https://127.0.0.1:8443"
export CM_SERVER_NAME="localhost"
export CM_CA="./data/admin/ca.pem"
export CM_CERT="./data/admin/admin.crt"
export CM_KEY="./data/admin/admin.key"
```

On Windows PowerShell:

```powershell
$env:CM_SERVER = "https://127.0.0.1:8443"
$env:CM_SERVER_NAME = "localhost"
$env:CM_CA = ".\data\admin\ca.pem"
$env:CM_CERT = ".\data\admin\admin.crt"
$env:CM_KEY = ".\data\admin\admin.key"
```

### Bootstrap a Remote Linux Host

```bash
cmctl node bootstrap 10.0.1.25 \
  --user root \
  --ssh-key ~/.ssh/id_ed25519 \
  --port 22 \
  --tag role:web \
  --tag env:prod
```

### Common CLI Commands

```bash
# Built-in offline configuration guide & cheatsheet
cmctl guide

# Launch the interactive terminal UI (press ? for keybindings)
cmctl tui

# Node lifecycle
cmctl node list
cmctl node status <node-id>
cmctl node upgrade [node-id]
cmctl node revoke <node-id> --reason "decommissioned"

# Inventory, logs, packages, firewall
cmctl inventory <node-id> --refresh
cmctl logs <node-id> --service nginx --tail 100
cmctl logs <node-id> --container nginx-metrics-nginx-exporter-1 --tail 100
cmctl pkg search <node-id> redis --manager apt
cmctl pkg upgrade <node-id> --manager apt
cmctl fw status <node-id>
cmctl fw allow <node-id> 443 --proto tcp --comment "HTTPS"

# Secrets, per-node variables, manifests, drift & teardown
cmctl secret set db_password "change-me" --node <node-id>
cmctl var set <node-id> listen_port 8080
cmctl diff examples/stack-nginx.yaml --node <node-id>
cmctl apply examples/stack-nginx.yaml --node <node-id>
cmctl manifest register examples/stack-nginx.yaml --policy auto_reconcile --interval 60
cmctl drift check --node <node-id>
cmctl manifest teardown stack-nginx --node <node-id>
cmctl audit --limit 50
```

All `cmctl` commands support `--json` for scripting.

### Web UI

Open `http://127.0.0.1:8080` in a browser and sign in with the token from `./data/webui.token` (or your configured `CM_HTTP_TOKEN`).

---

## Documentation

- [docs/CONFIGURATION_GUIDE.md](docs/CONFIGURATION_GUIDE.md) — Writing YAML manifests, templates, secrets, per-node variables, drift policies, rollback, teardown, firewall, `/etc/hosts`, and NTP configuration.
- [SECURITY.md](SECURITY.md) — Security architecture, mTLS 1.3 PKI, X.509 RBAC, secrets encryption, HTTP authentication, threat model, and hardening recommendations.

---

## Testing Notes

```bash
# Run all unit and in-memory end-to-end tests
cargo test --workspace

# Run the live loopback TCP mTLS integration test (recommended on Linux / clean hosts
# without local TLS-intercepting proxies or antivirus software)
cargo test -p cm-server --test e2e -- --ignored
```

---

## Development Notes

System architecture, requirements, security model, and live Linux/WSL verification were authored and directed by the maintainer, with AI coding assistants used to accelerate Rust/UI implementation, test authoring, and documentation drafting. All generated code was reviewed, tested (`cargo test --workspace`, `cargo clippy -- -D warnings`), and verified on target environments before release.
