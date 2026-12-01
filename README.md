# Goatwarden

English | [简体中文](README.zh-CN.md)

**Goatwarden** is a self-hosted, approval-gated secret **Broker** and execution CLI (`goatwarden`) for AI coding/automation **Agents** and developers. It provides temporary, audited access to secrets without requiring plaintext `.env` files or giving Agents long-lived Secret Provider credentials.

## Key Features

- **Zero Secrets at Rest**: The Broker never stores or caches plaintext secret values in SQLite. Approved secrets are fetched just-in-time from the **Secret Provider** (Infisical OSS, with a narrow `SecretProvider` interface ready for Bitwarden) upon atomic redemption of a single-use (`one_shot`) **Grant**.
- **Deny-First YAML Policy Engine**: Top-to-bottom first-match **Policy Rules** with default-deny fallback, matching Agent identity/tags, Secret Reference globs (`prod/*`, `prod/**`), execution mode (`cli` vs `api`), optional `command_regex`, and deny-first multi-secret aggregation.
- **Human-in-the-Loop Approval & Outbound Notifiers**: Pending **Access Requests** trigger non-blocking asynchronous alerts over **Generic JSON Webhook** (HMAC-SHA256), **Telegram Bot**, and **Feishu** (HMAC timestamp+secret signing) with direct links to the Web approval page.
- **Built-in HTMX Web UI**: Embedded via `embed.FS` (zero CDN dependencies, zero Node build step) with Approver token sign-in (`HttpOnly; SameSite=Lax; Secure` signed cookies), CSRF protection, link-preview-safe `GET` inspection, live-polling `/approvals`, atomic CAS approve/deny, and filterable `/audit` views.
- **Child Environment Injection & Output Scrubbing**: `goatwarden run` passes secrets to the target process environment without writing an env file, supports same-name, rename, and `gw://` `--env-file` templates, waits via HTTP long-polling (`?wait=20s`), and scrubs raw, URL-encoded, and Base64-encoded secrets (length ≥ 6) across chunk boundaries from child `stdout`/`stderr`.
- **Immutable Audit Trail**: Every lifecycle event (`agent.created`, `agent.revoked`, `request.created`, `request.auto_approved`, `request.approved`, `request.denied`, `request.expired`, `grant.redeemed`, `command.completed`) is recorded in SQLite with zero plaintext secrets and queryable via `/v1/audit` and `/audit`.
- **Single Static Binary & Isolated Deployment**: Pure Go (`CGO_ENABLED=0`, Go 1.27+, `modernc.org/sqlite` + `ent`) with a reference multi-stage `Dockerfile`, internal-network `docker-compose.yml`, and dual-domain `Caddyfile`.

## Architecture

```mermaid
flowchart LR
    Agent["Agent / goatwarden CLI"] -->|HTTPS Bearer Key| Caddy["Caddy TLS"]
    Approver["Human Approver (Web UI / Admin CLI)"] -->|HTTPS Session + CSRF / Bearer Token| Caddy
    Caddy -->|Internal Network| Broker["Goatwarden Broker (Echo + ent/SQLite)"]
    Broker -->|Universal Auth JIT Fetch| Provider["Secret Provider (Infisical OSS)"]
    Broker -.->|Async Alerts| Notifiers["Notifiers (Webhook / Telegram / Feishu)"]
```

- **Agents never talk to the Secret Provider**: Only the Broker holds Secret Provider credentials on the internal network. Agents reference logical **Secret References** (`<namespace>/<KEY>`), keeping Infisical workspace IDs, environments, and paths hidden.
- **Separate Access Requests & Grants**: Modeling `AccessRequest` and `Grant` separately enables single-use `one_shot` Grants today and time-bounded reusable `lease` Grants later without schema rewrites.

## Security Model

- The Broker checks the **declared** command or action. `command_regex` matches a space-joined CLI argument list; it does not attest to which executable, script contents, or environment will be used. Only approve commands and Agents you trust.
- Output scrubbing reduces accidental disclosure on the managed `stdout` and `stderr` streams; it is **not a sandbox**. The child and its descendants can read injected secrets. The CLI does not control file/network writes, other processes with access to the same OS account, or arbitrary output transformations. Child commands do not inherit `GOATWARDEN_TOKEN` or `GOATWARDEN_APPROVER_TOKEN`; keep Approver credentials outside the Agent's own environment as well.
- Provider values are not persisted by the Broker. Commands, reasons, decision notes, and other supplied metadata can appear in SQLite or Notifiers: never put secret values there. Revocation prevents subsequent redemption; it cannot recall values already delivered.

## Quick Start

### Option 1: Docker Compose + Caddy (Recommended for Self-Hosting)

See [docs/deployment.md](docs/deployment.md) for the complete self-hosted deployment guide.

```sh
# 1. Configure domains and Infisical/PostgreSQL bootstrap secrets
cp .env.example .env

# 2. Start Caddy and Infisical; create the read-only Machine Identity in Infisical
docker compose up -d caddy

# 3. Fill in the Broker configuration (including the Machine Identity), then start the Broker
cp deploy/goatwarden.example.yaml deploy/goatwarden.yaml
# Edit deploy/goatwarden.yaml before continuing.
docker compose up -d --build goatwarden

# 4. Verify Broker health through Caddy
curl -fsS https://<GOATWARDEN_DOMAIN>/healthz
```

### Option 2: Build & Run Locally (Standalone Binary)

Requires Go 1.27+.

```sh
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o goatwarden ./cmd/goatwarden
```

Create a minimal local development config (using `provider.type: "memory"` and `web.cookie_secure: false` for plain HTTP on localhost):

```yaml
server:
  listen_addr: "127.0.0.1:8080"
  external_url: "http://127.0.0.1:8080"
database:
  path: "./goatwarden.db"
web:
  cookie_secure: false
approvers:
  - id: "alice"
    token: "dev-approver-token"
provider:
  type: "memory"
  static:
    dev:
      REDIS_URL: "redis://localhost:6379"
    prod:
      STRIPE_API_KEY: "sk_live_example_secret_value"
policy:
  rules:
    - name: "auto-approve-dev"
      agent_tags: ["dev"]
      secret_refs: ["dev/*"]
      effect: "auto_approve"
    - name: "require-approval-prod"
      agent_tags: ["prod"]
      secret_refs: ["prod/*"]
      modes: ["cli"]
      effect: "require_approval"
```

Start the Broker:

```sh
./goatwarden server --config ./local-dev.yaml
```

Open `http://127.0.0.1:8080/login` in your browser and sign in with your Approver token (`dev-approver-token`).

## CLI Usage

### 1. Manage Agents (Approver / Admin)

```sh
export GOATWARDEN_URL="http://127.0.0.1:8080"
export GOATWARDEN_APPROVER_TOKEN="dev-approver-token"

# Create an Agent (prints the plaintext API key once)
./goatwarden admin agents create --name dev-agent --tag dev --tag prod

# List registered Agents (supports --json)
./goatwarden admin agents list

# Immediately revoke an Agent API key
./goatwarden admin agents revoke <AGENT_ID>
```

### 2. Discover Permitted Secrets (Agent)

```sh
export GOATWARDEN_URL="http://127.0.0.1:8080"
export GOATWARDEN_TOKEN="<AGENT_API_KEY>"

# List Secret References visible to this Agent and their effective policy (zero values)
./goatwarden list
./goatwarden list --json
```

### 3. Run Commands with Ephemeral Secrets (`goatwarden run`)

`goatwarden run` supports three environment mapping layers and always requires `--` before the target command:

```sh
# 1. Same-name mapping (prod/STRIPE_API_KEY -> STRIPE_API_KEY)
./goatwarden run -s prod/STRIPE_API_KEY -r "Run billing sync" -- ./scripts/sync.sh

# 2. Explicit environment variable rename (prod/MAIN_DB_PASS -> PGPASSWORD)
./goatwarden run -s PGPASSWORD=prod/MAIN_DB_PASS --timeout 5m -- psql -U app -h db.internal

# 3. Non-sensitive env template file (--env-file)
./goatwarden run --env-file ./.env.goatwarden -- ./scripts/deploy.sh
```

Example `.env.goatwarden` template (safe to commit to Git):

```dotenv
APP_ENV=production
STRIPE_API_KEY=gw://prod/STRIPE_API_KEY
PGPASSWORD=gw://prod/MAIN_DB_PASS
```

**CLI Behavior & Exit Codes:**

| Outcome | Exit Code | Behavior |
| --- | --- | --- |
| Command executed | Child exit code | Preserves child exit code verbatim; sends best-effort completion audit (`exit_code`, `duration_ms`). |
| Denied by Policy or Approver | `77` | Prints reason to `stderr` and exits cleanly without spawning the command. |
| Approval timed out or expired | `124` | Prints timeout/expiry message to `stderr` and exits cleanly. |

All child `stdout` and `stderr` streams pass through a real-time sliding-window scrubber that replaces raw, URL-encoded, and Base64-encoded variants of redeemed secrets (length ≥ 6) with `[REDACTED]`.

## Configuration Reference

See [deploy/goatwarden.example.yaml](deploy/goatwarden.example.yaml) for a full, commented configuration covering:

- `server`: `listen_addr`, `external_url`, `request_default_ttl` (default `5m`), `request_max_ttl` (default `30m`), `grant_ttl` (default `60s`)
- `database`: SQLite file path (WAL mode, `busy_timeout`, foreign keys)
- `web`: `session_secret`, `cookie_secure` (default `true`), `session_ttl` (default `12h`)
- `approvers`: Static Approver IDs and Bearer tokens
- `provider`: `infisical` (Universal Auth + `namespaces` mapping) or `memory` (local dev)
- `policy.rules`: First-match rules (`agents`, `agent_tags`, `secret_refs`, `modes`, `command_regex`, `effect`)
- `notifiers`: `timeout`, `webhooks[]`, `telegram`, `feishu`

## API & Web Routes

| Scope | Method & Path | Description |
| --- | --- | --- |
| Agent API | `GET /v1/secrets` | List permitted Secret References and effective policy (no values) |
| Agent API | `POST /v1/requests` | Submit an Access Request (`cli` or `api` mode) |
| Agent API | `GET /v1/requests/{id}?wait=20s` | Check status or long-poll until decision/expiry |
| Agent API | `POST /v1/requests/{id}/redeem` | Atomically redeem an approved `one_shot` Grant (JIT fetch) |
| Agent API | `POST /v1/requests/{id}/complete` | Best-effort command completion audit report |
| Admin / Approver API | `GET /v1/approvals` | List Access Requests (filterable by `status`) |
| Admin / Approver API | `GET /v1/approvals/{id}` | Inspect Access Request details |
| Admin / Approver API | `POST /v1/approvals/{id}/approve` | Atomically approve and issue a `one_shot` Grant |
| Admin / Approver API | `POST /v1/approvals/{id}/deny` | Atomically deny a pending Access Request |
| Admin / Approver API | `POST /v1/admin/agents` | Create an Agent (returns API key once) |
| Admin / Approver API | `GET /v1/admin/agents` | List Agents |
| Admin / Approver API | `POST /v1/admin/agents/{id}/revoke` | Immediately revoke an Agent |
| Admin / Approver API | `GET /v1/audit` | Query paginated, filterable Audit Events |
| Web UI (HTMX) | `GET/POST /login`, `POST /logout` | Approver sign-in / sign-out |
| Web UI (HTMX) | `GET /approvals`, `GET /approvals/{id}` | Live pending queue & CSRF-protected approval review |
| Web UI (HTMX) | `GET /audit` | Filterable, paginated Audit Event viewer |
| Health | `GET /healthz` | Liveness probe (`{"status":"ok"}`) |

## Development & Testing

```sh
# Build static binary
CGO_ENABLED=0 go build ./...

# Run full test suite (HTTP API seam, CLI subprocess e2e, offline Infisical/Notifier fakes, deploy smoke tests)
CGO_ENABLED=0 go test -count=1 ./...

# Run with Go race detector
go test -race -count=1 ./...

# Run full real E2E against live Infisical OSS + Goatwarden Docker stack (OrbStack/Docker)
./e2e/run.sh

# Optionally also drive a real idle AI coding agent (e.g. Codex) via Herdr
./e2e/run.sh --herdr-pane <PANE_ID>
```

See [e2e/README.md](e2e/README.md) for details on the real container + Herdr agent E2E suite.

## Documentation

- [GLOSSARY.md](GLOSSARY.md) — Canonical domain vocabulary
- [docs/deployment.md](docs/deployment.md) — Self-hosted Docker Compose + Caddy deployment guide
- [docs/adr/](docs/adr/) — Architecture Decision Records (Broker API, Env Injection + Scrubbing, Separate Requests & Grants, JIT Fetch / Zero Secrets at Rest)
