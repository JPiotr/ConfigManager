# Configuration Guide

This guide explains how to define declarative configurations for Linux hosts in ConfigManager, use templates and encrypted secrets, configure drift detection and automatic rollback, and manage day-to-day host settings (services, Docker Compose, firewall, `/etc/hosts`, and NTP).

---

## 1. Manifest Structure

Configurations are written in YAML and validated locally by `cmctl` and `cm-server` before being dispatched to agents.

```yaml
name: stack-nginx

# Optional: restrict which nodes match when running drift checks or fleet-wide apply.
# If omitted (empty), the manifest matches all online nodes.
targets:
  nodes:
    - node-web-01
  tags:
    - role:web
    - env:prod

# Default template variables (can be overridden per node or via --var).
variables:
  listen_port: 80
  server_name: app.example.internal

# 1. System packages (apt / dnf / pacman auto-detected on the host)
packages:
  - name: nginx
    state: present          # present | latest | absent
  - name: curl
    state: present

# 2. Managed files (inline content or MiniJinja template)
files:
  - path: /etc/nginx/sites-available/app.conf
    state: present          # present (default) | absent
    template: templates/nginx-app.conf.j2
    owner: root:root
    mode: "0644"
    validate_cmd: "nginx -t"
    notify_service: nginx

# 3. systemd services
services:
  - name: nginx
    enabled: true
    state: running          # running | stopped | restarted | reloaded

# 4. Docker Compose stacks
docker_compose:
  - project: nginx-metrics
    path: /opt/stacks/nginx-metrics/docker-compose.yml
    state: up               # up | down | restarted
    content: |
      services:
        nginx-exporter:
          image: nginx/nginx-prometheus-exporter:1.3.0
          restart: unless-stopped
          ports:
            - "127.0.0.1:9113:9113"
          command:
            - "-nginx.scrape-uri=http://127.0.0.1:80/stub_status"
```

---

## 2. Resource Reference

### `targets`
Controls which nodes a manifest applies to when `--node` is not explicitly specified (and during continuous drift checks):
- `nodes`: list of explicit node IDs (matches if the node's ID is in the list).
- `tags`: list of required tags (matches if the node has **all** listed tags).
- Empty `targets`: matches all connected nodes.

### `packages`
- `name` (required): package name.
- `state`: `present` (install if missing), `latest` (update cache and install/upgrade), or `absent` (remove).
- `version` (optional): pin a specific version (`pkg=ver` on APT, `pkg-ver` on DNF).

On Debian/Ubuntu, if `apt-get install` fails on a fresh host or container with an empty package index, `cm-agent` automatically runs `apt-get update` and retries once.

### `files`
- `path` (required): absolute path on the remote host.
- `state`: `present` (default) or `absent` (deletes the file if it exists, backing it up first so rollback can restore it).
- `content` or `template`: specify **one** (not both).
  - `content`: inline string (also rendered through MiniJinja if it contains `{{ ... }}` or `{% ... %}`).
  - `template`: path to a `.j2` template file relative to the manifest file when loaded via `cmctl`.
- `owner` (optional): e.g. `root:root` or `www-data:www-data`.
- `mode` (optional): octal string, e.g. `"0644"` or `"0600"`.
- `validate_cmd` (optional): shell command executed to verify the configuration before finalizing.
  - If `validate_cmd` references `$CM_STAGED_FILE`, `cm-agent` validates the temporary file *before* swapping it into place (e.g. `visudo -cf "$CM_STAGED_FILE"`).
  - Otherwise, `cm-agent` atomically swaps the file and runs `validate_cmd` (e.g. `nginx -t`, `sshd -t`); if it exits non-zero, the entire transaction is rolled back.
- `notify_service` (optional): `systemd` unit reloaded/restarted when the file changes.

### `services`
- `name` (required): `systemd` unit name (e.g. `nginx` or `nginx.service`).
- `enabled` (optional `bool`): runs `systemctl enable` / `systemctl disable`.
- `state`: `running`, `stopped`, `restarted`, or `reloaded`.

### `docker_compose`
- `project` (required): Docker Compose project name (`-p`).
- `path` (required): path to `docker-compose.yml` on the remote host.
- `content` or `content_template` (optional): inline YAML or template path.
- `state`: `up` (`docker compose up -d`), `down` (`docker compose down`), or `restarted`.

---

## 3. Templates, Per-Node Variables, and Encrypted Secrets

ConfigManager uses **MiniJinja** (Jinja2 syntax) with strict undefined-variable checking so typos fail fast instead of writing broken config files.

### Variable Precedence (lowest to highest)
1. `variables:` defined inside the YAML manifest
2. Per-node variables set on the control plane (`cmctl var set <node-id> <key> <value>`)
3. Encrypted secrets (global secrets, overridden by node-scoped secrets) exposed under `secrets.<name>`
4. Ad-hoc `--var key=value` overrides passed to `cmctl diff` / `cmctl apply`

### Example Template Using Variables and Secrets

```yaml
name: app-config
variables:
  app_port: 8080
files:
  - path: /etc/myapp/config.env
    owner: root:root
    mode: "0600"
    content: |
      APP_ENV={{ app_env }}
      APP_PORT={{ app_port }}
      DATABASE_PASSWORD={{ secrets.db_password }}
```

Store the per-node variable and encrypted secret:

```bash
cmctl var set node-01 app_env production
cmctl secret set db_password "s3cr3t-value" --node node-01
```

When you run `cmctl diff`, any occurrence of `s3cr3t-value` in the diff output is automatically replaced with `***REDACTED***`.

---

## 4. Transactional Apply & Automatic Rollback

Every `apply` runs inside a transaction with a unique ID:
1. Existing files about to be modified or removed are copied to `/var/lib/cm-agent/backups/<tx-id>/`.
2. New file contents are written to a temporary file in the target directory, synced (`fsync`), assigned permissions/ownership, and atomically renamed into place.
3. If `validate_cmd`, service reload, or Docker Compose fails, `cm-agent` immediately restores all backed-up files, removes newly created files, and reports `Status: rolled_back`.

---

## 5. Continuous Drift Detection & Auto-Reconcile

Register a manifest on the control plane to monitor configuration drift automatically:

```bash
# Alert only (records drift events and audit entries without modifying the host)
cmctl manifest register examples/stack-nginx.yaml --policy alert --interval 60

# Auto-reconcile (automatically re-applies the manifest if manual changes are detected)
cmctl manifest register examples/stack-nginx.yaml --policy auto_reconcile --interval 60

# Trigger an immediate drift check and view history
cmctl drift check --node node-01
cmctl drift list
```

You can also browse built-in presets, search saved configurations, and edit manifests directly:
- **Web UI:** `Configs & Policies` tab (search, presets, YAML editor, `Save`, `Diff`, `Apply`).
- **TUI (`cmctl tui`):** Tab `3: Configs & Drift` (`/` search, `p` presets, `e` edit selected config in `nvim`/`vim`/`nano`, `n` new config, `D` diff, `A` apply).

---

## 6. Teardown / Destroy

Deleting a managed manifest (`cmctl manifest delete <name>`) only removes it from the control plane database and stops drift monitoring—it leaves deployed resources untouched on remote hosts.

To actively reverse a manifest's resources on remote hosts, use **Teardown**:

```bash
# Stops Compose stacks, stops/disables services, removes managed files,
# and removes the manifest from the control plane (packages are kept by default).
cmctl manifest teardown stack-nginx --node node-01

# Also uninstall packages declared in the manifest, or keep the manifest in DB:
cmctl manifest teardown stack-nginx --node node-01 --remove-packages --keep-manifest
```

Teardown executes in reverse dependency order (`docker_compose down` -> `services stopped/disabled` -> `files absent` -> optional `packages absent`) and is also available via the **Teardown** button in the Web UI and `X` in `cmctl tui`.

---

## 7. Day-2 Host Operations (Firewall, Packages, `/etc/hosts`, NTP)

In addition to declarative YAML manifests, you can inspect and update common host subsystems directly:

- **Firewall (`ufw` / `firewalld` / `iptables`):**
  - CLI: `cmctl fw status|enable|disable|allow|deny|delete|reload <node-id>`
  - Web UI: `Firewall` tab
  - TUI: Tab `6: Firewall` (`t` toggle enable/disable, `a` add rule, `d` delete rule, `b` switch backend)
- **Repository Package Search & System Updates:**
  - CLI: `cmctl pkg search|install|remove|update|upgrade <node-id> --manager auto|apt|dnf|pacman`
  - Web UI: `Inventory` tab -> Package Management toolbar
  - TUI: Tab `2: Inventory` (`m` package manager, `/` repo search, `u` update cache, `U` upgrade all)
- **`/etc/hosts` & NTP / Timezone:**
  - Web UI: `Inventory` tab -> `/etc/hosts Editor` and `Time & NTP Sync` cards
  - TUI: Tab `2: Inventory` (`h` edit `/etc/hosts` in external editor, `n` configure NTP servers & timezone)
- **Live Logs:**
  - CLI: `cmctl logs <node-id> --service <unit> | --container <name> | --compose <project>`
  - Web UI: `Logs` button on any service, container, or Compose project in `Inventory`
  - TUI: `l` on the selected item in `2: Inventory` (`Enter` in `5: Audit Log` opens full pretty-printed audit details)
