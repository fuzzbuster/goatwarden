# 02: Backend hardening, SSE streaming & hash-chained Audit Events (B2)

**What to build:** Harden the Broker against Agent abuse and local tampering while upgrading real-time status delivery from polling to SSE.

**Blocked by:** 01

**Status:** resolved

- [x] Add rate limiting for `POST /v1/requests`, per-Agent max concurrent `pending` request quotas (to prevent IM notification flooding), and `/login` brute-force rate limiting.
- [x] Enforce single-record idempotency on `POST /v1/requests/{id}/complete` so a single request cannot spam unlimited `command.completed` Audit Events.
- [x] Add tamper-evident hash chaining (`prev_hash`, `event_hash`) to `AuditEvent` via a versioned migration plus a verification Admin API endpoint.
- [x] Add SSE endpoints (`GET /v1/requests/{id}/events` and Web approval queue SSE) while preserving `?wait=20s` long-polling compatibility.
- [x] Support `env:` / `file:` secret references in YAML config and clear intermediate secret buffers in `InfisicalProvider.ListSecrets`.

## Comments

- Completed B2 backend hardening, SSE streaming, hash-chained Audit Events (migration v2), and config secret indirection. Verified with `CGO_ENABLED=0 go build ./...`, `go vet ./...`, `CGO_ENABLED=0 go test -count=1 ./...`, and `go test -race -count=1 ./...`.
