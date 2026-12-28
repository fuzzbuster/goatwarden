# Goatwarden

English | [简体中文](README.zh-CN.md)

**Goatwarden** is a self-hosted, approval-gated secret **Broker** and execution CLI (`goatwarden`). Its primary workflow is a coding **Agent** invoking the CLI against a containerized Broker to run a command with approved secrets. Persisted secret values must be encrypted. Developers and automation scripts can use the same workflow without plaintext `.env` files or long-lived Secret Provider credentials. [Deploy with the encrypted local provider](docs/local-provider.md#start-the-broker)

## Key Features

- **Zero Secrets at Rest**: The Broker never stores or caches plaintext secret values in SQLite. Approved secrets are fetched just-in-time from the **Secret Provider** (**Infisical OSS**, **Bitwarden / Vaultwarden / NodeWarden** via native pure-Go E2EE, or the encrypted local provider) upon atomic redemption of a single-use (`one_shot`) or time-bounded reusable (`lease`) **Grant**.
- **Encrypted Local Secret Provider**: Run without an external secret backend using `provider.type: local`. Manage passwords, AK/SK, and TOTP through the CLI, Admin API, and HTMX Web UI. Single-entry writes and incremental JSON/.env imports use versions and complete operation auditing. See [local provider setup](docs/local-provider.md).
- **Deny-First YAML Policy Engine & Static Risk Scorer**: Top-to-bottom first-match **Policy Rules** with default-deny fallback, matching Agent identity/tags, Secret Reference globs (`prod/*`, `prod/**`), execution mode (`cli` vs `api`), optional `command_regex`, `allow_lease` / `max_lease_ttl`, and `max_risk` thresholds backed by a deterministic static `argv` risk analyzer (`low` / `medium` / `high`).
- **Reusable Lease Grants**: Approvers can issue scoped, time-bounded, use-limited **Lease Grants** (command-scoped by default, immediately revocable via Web UI, REST API, or CLI, automatically disabled for `high`-risk commands) so trusted workflows avoid repetitive approval prompts while recording per-use Audit Events.
- **Interactive Two-Way IM Approvals & Standard Webhooks**: Supports **Standard Webhooks** (bidirectional signed delivery + `/v1/callbacks/webhook` with challenge verification & replay dedup), **Telegram Bot** (`polling` or `webhook` with inline approve/lease/deny buttons), and **Feishu Open Platform App** (official `larksuite/oapi-sdk-go/v3` WebSocket long connection or HTTP callback with interactive cards & cross-channel state sync), alongside one-way Notifiers.
- **Built-in HTMX + SSE Web UI**: The Web approval queue is the complete list of pending requests for an Approver. Chat cards provide reminders and quick decisions. The UI is embedded via `embed.FS` (zero CDN dependencies, zero Node build step) with Approver token sign-in (`HttpOnly; SameSite=Lax; Secure` signed cookies), IP login rate limiting, CSRF protection, risk badges/signals, live SSE + polling `/approvals`, `/leases` management, and `/audit` viewer.
- **Real-Time CLI, Approver CLI & Agent-Native MCP Server**: `goatwarden run` streams approval decisions via SSE (`/v1/requests/{id}/events`) with automatic `?wait=20s` fallback, injects secrets into child process memory, and scrubs raw/URL/Base64 variants from `stdout`/`stderr`. Approvers get `goatwarden approve` and `goatwarden admin leases`; AI coding agents get `goatwarden mcp` (stdio MCP server).
- **Tamper-Evident Audit Chain & Hardening**: Every lifecycle event is linked into a sequential SHA-256 hash chain verifiable via `GET /v1/audit/verify`, paired with `BEGIN IMMEDIATE` serialized SQLite writes, versioned migrations, per-Agent request rate limits & pending quotas, idempotent `/complete` callbacks, and `env:`/`file:` config secret indirection.
- **Single Static Binary & Isolated Deployment**: Pure Go (`CGO_ENABLED=0`, Go 1.27+, `modernc.org/sqlite` + `ent`) with a reference multi-stage `Dockerfile`, internal-network `docker-compose.yml`, and dual-domain `Caddyfile`.

## Architecture

```mermaid
flowchart LR
    Agent["Agent / goatwarden CLI"] -->|HTTPS Bearer Key| Caddy["Caddy TLS"]
    Approver["Human Approver (Web UI / Admin CLI)"] -->|HTTPS Session + CSRF / Bearer Token| Caddy
    Caddy -->|Internal Network| Broker["Goatwarden Broker (Echo + ent/SQLite)"]
    Broker -->|JIT Fetch| Provider["Secret Provider (Infisical / Bitwarden / Vaultwarden / NodeWarden)"]
    Broker -->|JIT Decrypt| Local["Local Provider (Encrypted SQLite)"]
    Broker -.->|Async Alerts| Notifiers["Notifiers (Webhook / Telegram / Feishu)"]
```

- **Agents never talk to the Secret Provider**: Only the Broker holds Secret Provider credentials on the internal network. Agents reference logical **Secret References** (`<namespace>/<KEY>`), keeping Infisical workspace IDs, environments, and paths hidden.
- **Separate Access Requests & Grants**: Modeling `AccessRequest` and `Grant` separately enables both single-use `one_shot` Grants and scoped, time-bounded reusable `lease` Grants with per-use audit trails and instant revocation.

## Security Model

- The Broker checks the **declared** command or action. `command_regex` matches a space-joined CLI argument list; it does not attest to which executable, script contents, or environment will be used. Only approve commands and Agents you trust.
- Output scrubbing reduces accidental disclosure on the managed `stdout` and `stderr` streams; it is **not a sandbox**. The child and its descendants can read injected secrets. The CLI does not control file/network writes, other processes with access to the same OS account, or arbitrary output transformations. Child commands do not inherit `GOATWARDEN_TOKEN` or `GOATWARDEN_APPROVER_TOKEN`; keep Approver credentials outside the Agent's own environment as well.
- Provider values are not persisted by the Broker. Commands, reasons, decision notes, and other supplied metadata can appear in SQLite or Notifiers: never put secret values there. Revocation prevents subsequent redemption; it cannot recall values already delivered.
- The current Infisical adapter reads raw directory values into Broker memory during discovery, then returns only names. Redemption also reads the directory and returns only approved keys. This upstream read scope is described in [ADR-0004](docs/adr/0004-jit-secret-fetch-on-redeem.md).

## Quick Start

### Option 1: Container deployment

For the built-in encrypted Secret Provider, prepare the encryption key and start the single Broker container. The example below uses Infisical and Caddy. [Single-container deployment](docs/local-provider.md#start-the-broker) · [External provider deployment](docs/deployment.md)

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

### Option 2: Build and run locally for development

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

`goatwarden run` writes a JSON receipt to stdout by default and preserves the child's exit code. The receipt reports `approval_source` (`human`, `policy`, or `lease_reuse`) separately from `grant_mode`. Each scrubbed output stream is captured up to 64 KiB, with `stdout_truncated` and `stderr_truncated` flags. Use `--stream` for full, live scrubbed output to a terminal or pipeline. All three environment mappings below use `--` before the target command. [CLI receipt contract](docs/adr/0002-env-injection-with-output-scrubbing.md#命令行默认返回结构化回执)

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

### 4. Approve Requests & Manage Leases (Approver CLI)

```sh
export GOATWARDEN_URL="http://127.0.0.1:8080"
export GOATWARDEN_APPROVER_TOKEN="dev-approver-token"

# Inspect pending Access Requests (with Risk Level & signals)
./goatwarden approve list
./goatwarden approve show <REQUEST_ID>

# Approve one-shot or issue a reusable Lease Grant
./goatwarden approve allow <REQUEST_ID> --note "looks good"
./goatwarden approve allow <REQUEST_ID> --lease 15m --max-uses 10 --note "batch window"

# Deny a pending Access Request
./goatwarden approve deny <REQUEST_ID> --note "avoid shell wrapper"

# List and revoke active Lease Grants
./goatwarden admin leases list --active
./goatwarden admin leases revoke <LEASE_ID>
```

### 5. Agent-Native MCP Server (`goatwarden mcp`)

Expose Goatwarden directly to MCP-compatible AI coding clients (Claude Code, Cursor, Codex, etc.) over `stdio`:

```sh
export GOATWARDEN_URL="http://127.0.0.1:8080"
export GOATWARDEN_TOKEN="<AGENT_API_KEY>"
./goatwarden mcp
```

Exposed MCP tools (all responses are scrubbed and never contain secret values):
- `goatwarden_list_secrets` — discover permitted Secret References & effective policy
- `goatwarden_list_leases` — inspect active Lease Grants owned by this Agent
- `goatwarden_check_request` — check status, risk signals, and decision notes of an Access Request
- `goatwarden_run_command` — execute a command with ephemeral secret injection, SSE approval waiting, output scrubbing, and structured error guidance

## Configuration Reference

See [deploy/goatwarden.example.yaml](deploy/goatwarden.example.yaml) for a full, commented configuration covering:

- `server`: `listen_addr`, `external_url`, `request_default_ttl`, `request_max_ttl`, `grant_ttl`, `lease_default_ttl`, `lease_max_ttl`, `lease_default_max_uses`, `max_pending_per_agent`, `request_rate_limit_per_minute`, `request_rate_limit_burst`, `login_rate_limit_per_minute`, `login_rate_limit_burst`
- `database`: SQLite file path (WAL mode, `BEGIN IMMEDIATE`, versioned migrations)
- `web`: `session_secret`, `cookie_secure`, `session_ttl`
- `approvers`: Static Approver IDs and Bearer tokens (all secret fields support `env:VAR` and `file:/path`)
- `provider`: `infisical` (Universal Auth + `namespaces` mapping), `bitwarden` (native pure-Go E2EE for Bitwarden, Vaultwarden, and NodeWarden with folder/collection/item mapping), or `memory` (local dev)
- `policy.rules`: First-match rules (`agents`, `agent_tags`, `secret_refs`, `modes`, `command_regex`, `max_risk`, `allow_lease`, `max_lease_ttl`, `effect`)
- `notifiers`: Outbound alerts and bidirectional interactive channels (`timeout`, `lease_presets`, Standard `webhooks[]`, `webhook_callback`, `telegram` polling/webhook, `feishu` custom bot or App WebSocket/webhook)

## API & Web Routes

| Scope | Method & Path | Description |
| --- | --- | --- |
| Agent API | `GET /v1/secrets` | List permitted Secret References and effective policy (no values) |
| Agent API | `GET /v1/agent/leases` | List active Lease Grants owned by the authenticated Agent |
| Agent API | `POST /v1/requests` | Submit an Access Request (`cli` or `api` mode, with static risk scoring) |
| Agent API | `GET /v1/requests/{id}?wait=20s` | Check status or long-poll until decision/expiry |
| Agent API | `GET /v1/requests/{id}/events` | Stream live status updates over Server-Sent Events (SSE) |
| Agent API | `POST /v1/requests/{id}/redeem` | Atomically redeem an approved `one_shot` or `lease` Grant (JIT fetch) |
| Agent API | `POST /v1/requests/{id}/complete` | Idempotent command completion audit report |
| Admin / Approver API | `GET /v1/approvals`, `GET /v1/approvals/events` | List Access Requests and stream approval queue SSE events |
| Admin / Approver API | `GET /v1/approvals/{id}` | Inspect Access Request details, risk signals, and lease eligibility |
| Admin / Approver API | `POST /v1/approvals/{id}/approve` | Atomically approve and issue a `one_shot` or `lease` Grant |
| Admin / Approver API | `POST /v1/approvals/{id}/deny` | Atomically deny a pending Access Request |
| Admin / Approver API | `GET /v1/leases`, `POST /v1/leases/{id}/revoke` | List and immediately revoke Lease Grants |
| Admin / Approver API | `POST /v1/admin/agents`, `GET /v1/admin/agents`, `POST /v1/admin/agents/{id}/revoke` | Create, list, and revoke Agents |
| Admin / Approver API | `GET /v1/audit`, `GET /v1/audit/verify` | Query Audit Events and verify SHA-256 audit hash chain integrity |
| IM Callbacks | `POST /v1/callbacks/{webhook,telegram,feishu}` | Signed inbound interactive approval callbacks |
| Web UI (HTMX + SSE) | `GET/POST /login`, `POST /logout` | Approver sign-in / sign-out |
| Web UI (HTMX + SSE) | `GET /approvals`, `GET /approvals/events`, `GET /approvals/{id}` | Live pending queue, risk warnings, and CSRF-protected review |
| Web UI (HTMX + SSE) | `GET /leases`, `POST /leases/{id}/revoke` | Active Lease Grants viewer and revocation |
| Web UI (HTMX + SSE) | `GET /audit` | Filterable, paginated Audit Event viewer |
| Health | `GET /healthz` | Liveness probe (`{"status":"ok"}`) |

## Version compatibility

Keep the Broker, CLI, and MCP tools on the latest release together. When an endpoint or response field changes, integration owners update their scripts using the change notes. Compatibility with older clients is not guaranteed.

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
