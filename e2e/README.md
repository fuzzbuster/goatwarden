# Real End-to-End Test Suite (`e2e/`)

Runs a zero-mock end-to-end test stack on local Docker / OrbStack:

- **Secret Provider**: real `infisical/infisical:latest-postgres` + `postgres:16-alpine` + `redis:7-alpine`, bootstrapped headlessly via `POST /api/v1/admin/bootstrap` with a read-only (`viewer`) Universal Auth Machine Identity and 5 secrets across `dev:/`, `prod:/`, and `prod:/billing`.
- **Broker**: built from the repository's production [`Dockerfile`](../Dockerfile) (`read_only: true`, `no-new-privileges`, non-root UID 10001) talking to `http://infisical:8080` over the Docker network.
- **CLI & Notifier**: local static `goatwarden` CLI binary + local HTTP Webhook receiver verifying both Standard Webhooks (`webhook-id`, `webhook-timestamp`, `webhook-signature`) and legacy `X-Goatwarden-Signature-256` signatures.
- **Optional Real AI Agent**: drives an idle coding agent (such as Codex or `pi`) inside [Herdr](https://herdr.dev) and verifies both real secret execution (via child SHA-256 hashes) and zero secret leakage in the agent's terminal transcript.

## Prerequisites

- Docker / OrbStack (`docker compose`)
- Go 1.27+
- Python 3 (standard library only, no `pip install` needed)
- `curl`

## Usage

### 1. Full Real Stack E2E (Infisical + Goatwarden Broker + CLI + Web UI + Standard Webhooks + MCP)

```sh
./e2e/run.sh
```

What this verifies:
1. Broker `/healthz` readiness
2. `goatwarden admin agents create` / `list` (never re-exposes plaintext API key)
3. `goatwarden list` against real Infisical (3 Namespaces, 5 Secret References, zero secret values)
4. Auto-approved `dev/*` `goatwarden run` with rename mapping, real JIT fetch from Infisical, and raw / URL-encoded / Base64 output scrubbing on `stdout`/`stderr`
5. `--env-file` (`gw://` template + static vars)
6. Policy deny (`deny-prod-env-dump` → exit code `77`)
7. Human-in-the-loop approval: SSE/long-poll → async Standard Webhooks + HMAC-SHA256 delivery → HTMX Web UI CSRF `/login` → link-preview-safe `GET /approvals/{id}` → CSRF `POST /approvals/{id}/approve` → JIT fetch from root & `/billing` folders → special-character scrubbing → `one_shot` Grant replay rejected with HTTP `409`
8. Human denial via `/v1/approvals/{id}/deny` → exit code `77`
9. Immutable Audit Trail via `/v1/audit` and Web UI `/audit`
10. Command Risk Scorer & `max_risk: low` automatic escalation from `auto_approve` to `pending`
11. Reusable Lease Grants via `goatwarden approve` / `admin leases` / Web UI `/leases`: interpreter default `exact:` scope, instant Lease auto-reuse, `max_uses` exhaustion, risk-escalation blocking on broad `cmd:python3` Leases, and immediate revocation
12. Bidirectional Standard Webhooks (`/v1/callbacks/webhook`): endpoint challenge handshake, invalid signature `401`, unmapped user `403`, signed approval `200`, replay `409`, and terminal `access_request.approved` delivery linked via `original_webhook_id`
13. Agent-native stdio MCP Server (`goatwarden mcp`): `initialize`, `goatwarden_list_secrets`, `goatwarden_run_command` with `working_dir` and relative `env_files` (with output scrubbing and token isolation), `goatwarden_check_request`, `goatwarden_list_leases`, and structured `policy_denied` guidance
14. Tamper-evident Audit SHA-256 hash chain verification (`GET /v1/audit/verify`)
15. Zero secrets at rest in raw SQLite files (`goatwarden.db`, `-wal`, `-shm`) and Broker container `debug` logs
16. Immediate Agent revocation via `goatwarden admin agents revoke`

### 2. Include a Real AI Coding Agent via Herdr

Open an idle agent pane (e.g. Codex in `/tmp`) inside Herdr, inspect its pane ID with `herdr agent list`, and pass `--herdr-pane`:

```sh
./e2e/run.sh --herdr-pane w17:p1
```

### 3. Keep the Stack Running for Interactive Inspection

```sh
./e2e/run.sh --keep
```

Each run uses a new Compose project and private `e2e/.tmp/run.*` directory; it does not reset earlier runs. With `--keep`, follow the printed commands to stop the webhook and tear down that exact Compose project, then remove its run directory (it contains test credentials).

To run multiple stacks at the same time, set distinct `E2E_INFISICAL_PORT`, `E2E_BROKER_PORT`, and `E2E_WEBHOOK_PORT` values. The defaults are `18080`, `18081`, and `18082`.
