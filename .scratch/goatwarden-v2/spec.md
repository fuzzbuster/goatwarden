# Goatwarden v2 — Backend Layering, Hardening, Leases, Interactive Approvals & Agent-Native CLI

Status: in-progress

## Goals

Build on the completed MVP (`.scratch/goatwarden/spec.md`) in strict **backend-first, client-second** order:

1. **Backend Architecture Layering & Storage Foundation (B1)**: Separate HTTP transport (`internal/api` + `internal/webui`), pure domain service (`internal/broker`), and persistence (`internal/store` + `internal/store/entstore`). Keep `ent` behind `internal/store`, enforce zero `ent`/`echo` leakage into `internal/broker`, add explicit versioned SQLite migrations compatible with existing MVP databases, and serialize write transactions via `BEGIN IMMEDIATE`.
2. **Backend Hardening & Real-Time Streaming (B2)**: Add request/notification rate limiting, per-Agent pending quotas, login brute-force throttling, idempotent `/complete` callbacks, hash-chained tamper-evident Audit Events, Server-Sent Events (SSE) alongside `?wait=20s` fallback, and `env:`/`file:` secret config indirection.
3. **Reusable Lease Grants & Two-Way IM Interactive Approvals (B3)**: Activate `lease` mode on Grants (scoped TTL, max uses, optional command/directory binding, auto-reuse with per-use Audit Events, and instant revocation), add signed Telegram/Feishu interactive approval callbacks, and extend the Web UI.
4. **Broker-Side Command Risk Scorer (B4)**: Statically analyze declared CLI `argv` for exfiltration patterns (`env`, `sh -c`, `eval`, `python -c`, `base64` pipelines, unexpected network tools), attach `risk_level` and `risk_reasons` to Access Requests, highlight risks on Web UI and IM notifications, and support `max_risk` Policy Rules.
5. **CLI Approval & Execution Upgrade (C1)**: Add `goatwarden approve` (`list`/`show`/`allow`/`deny`) and `goatwarden admin leases`, upgrade `goatwarden run` to prefer SSE with long-poll fallback and surface lease/risk metadata cleanly.
6. **Agent-Native MCP Server (C2)**: Add `goatwarden mcp` (stdio MCP server) exposing Secret Reference discovery, controlled command execution, status/lease inspection, and structured actionable error guidance.

## Non-Goals (Explicitly Deferred)

- Local Egress HTTP Proxy / placeholder substitution (ADR-0002 remains in effect: process-memory env injection + output scrubbing).
- Built-in zero-knowledge / self-hosted encrypted Secret Provider vault (if ever built later, it will plug into the existing `SecretProvider` interface with an isolated storage boundary, keeping `goatwarden.db` strictly zero-secrets-at-rest per ADR-0004).

## Tickets

- `01-backend-layering-and-store-foundation.md` (B1)
- `02-backend-hardening-sse-and-audit-chain.md` (B2)
- `03-lease-grants-and-im-interactive-approvals.md` (B3)
- `04-command-risk-scorer-and-policy-controls.md` (B4)
- `05-cli-approve-leases-and-sse-run.md` (C1)
- `06-agent-native-mcp-server.md` (C2)
