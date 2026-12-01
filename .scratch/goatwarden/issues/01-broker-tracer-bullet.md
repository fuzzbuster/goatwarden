# 01: Broker tracer bullet — Agent keys, auto-approved One-Shot Grant & JIT redemption

**What to build:** Stand up the first end-to-end vertical slice of the Goatwarden Broker so an Approver can create and revoke Agents, and an Agent can submit an auto-approved Access Request, atomically redeem a single-use (`one_shot`) Grant with secrets fetched just-in-time from a Secret Provider (with zero secret plaintext ever stored in SQLite), and leave an immutable Audit Event trail.

**Blocked by:** None (can start immediately)

**Status:** resolved

- [x] Go module (`CGO_ENABLED=0` static build) is initialized with `cobra` (`server` subcommand), Echo v4 HTTP server, YAML config loading, structured `slog` logging, and `ent` backed by Pure Go SQLite (`modernc.org/sqlite` with WAL mode, `busy_timeout`, and foreign keys) auto-migrating the `Agent`, `AccessRequest`, `Grant`, and `AuditEvent` entities (with `Grant` shaped to support future `lease` mode per ADR-0003).
- [x] Approver Bearer token authentication guards Admin endpoints (`POST /v1/admin/agents`, `GET /v1/admin/agents`, `POST /v1/admin/agents/{id}/revoke`) using constant-time verification; creating an Agent returns its plaintext API key once and stores only its SHA-256 hash and prefix, and revoking an Agent immediately rejects subsequent calls with `401`.
- [x] A narrow read-only `SecretProvider` port (listing secret names and fetching requested keys for a configured Namespace) is defined and exercised with an in-memory test stub.
- [x] An authenticated Agent can call `POST /v1/requests` for an auto-approved Secret Reference, receiving an `approved` Access Request backed by a `one_shot` Grant (`max_uses=1`, short redemption TTL).
- [x] Calling `POST /v1/requests/{id}/redeem` atomically consumes the Grant, fetches the approved secrets just-in-time from the `SecretProvider`, and returns them once; a second or concurrent redemption attempt returns `409 Conflict`, an expired Grant returns `409 Conflict`, and an upstream `SecretProvider` error returns `502 Bad Gateway` without burning the Grant (per ADR-0004).
- [x] Zero secret plaintext values appear anywhere in SQLite after redemption, and immutable `AuditEvent` rows are written for Agent creation/revocation, request creation, auto-approval, and Grant redemption.
- [x] All behaviors are verified through the Broker HTTP API seam (`httptest.Server` + real SQLite + stub `SecretProvider` + controllable `Clock`).

## Comments

- Resolved on branch `feat/goatwarden` via merge `1431139` (with code-review refinements in `00cde82`).
