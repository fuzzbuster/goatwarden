# 02: Backend hardening, SSE streaming & hash-chained Audit Events (B2)

**What to build:** Harden the Broker against Agent abuse and local tampering while upgrading real-time status delivery from polling to SSE.

**Blocked by:** 01

**Status:** needs-triage

- [ ] Add rate limiting for `POST /v1/requests`, per-Agent max concurrent `pending` request quotas (to prevent IM notification flooding), and `/login` brute-force rate limiting.
- [ ] Enforce single-record idempotency on `POST /v1/requests/{id}/complete` so a single request cannot spam unlimited `command.completed` Audit Events.
- [ ] Add tamper-evident hash chaining (`prev_hash`, `event_hash`) to `AuditEvent` via a versioned migration plus a verification Admin API endpoint.
- [ ] Add SSE endpoints (`GET /v1/requests/{id}/events` and Web approval queue SSE) while preserving `?wait=20s` long-polling compatibility.
- [ ] Support `env:` / `file:` secret references in YAML config and clear intermediate secret buffers in `InfisicalProvider.ListSecrets`.
