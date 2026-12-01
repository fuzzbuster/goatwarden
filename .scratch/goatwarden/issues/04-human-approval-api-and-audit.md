# 04: Human approval Admin REST API, expiry, atomic CAS & long-polling

**What to build:** Complete the Broker's human-in-the-loop approval and audit API lifecycle so pending Access Requests can be inspected, atomically approved or denied by an Approver via REST API, automatically expired when unanswered, awaited by Agents via proxy-friendly HTTP long-polling, closed with command completion metadata, and queried through the Audit Event API.

**Blocked by:** 02: Deny-first Policy Engine & Agent secret discovery

**Status:** resolved

- [x] Approver REST endpoints (`GET /v1/approvals` filterable by `status`, `GET /v1/approvals/{id}`, `POST /v1/approvals/{id}/approve`, `POST /v1/approvals/{id}/deny`) are protected by Approver authentication and return full request context (Agent, Secret References, command or action, optional reason, client IP, timestamps, and status).
- [x] Pending Access Requests expire automatically after the configured default TTL (5 minutes by default, with any Agent-requested TTL capped at the server maximum), transitioning to `expired` and rejecting late approvals with `409 Conflict`.
- [x] Approve and deny operations execute via atomic conditional database updates (CAS) from `pending` only: concurrent approve/deny or duplicate clicks return `409 Conflict` without creating duplicate Grants or mutating a terminal request; approval atomically creates a `one_shot` Grant (`max_uses=1`, short redemption TTL) and records the Approver ID and optional decision note.
- [x] `GET /v1/requests/{id}` (scoped strictly to the owning Agent) returns current request state and supports `?wait=<duration>` long-polling (capped around 20s per poll window) that wakes immediately via in-process notification when the request leaves `pending`.
- [x] `POST /v1/requests/{id}/complete` accepts the owning Agent's best-effort completion report (`exit_code` and `duration_ms`, never stdout/stderr) and records a `command.completed` Audit Event.
- [x] `GET /v1/audit` exposes paginated, filterable immutable Audit Events (by Agent, Secret Reference, event type, and time range) covering every lifecycle transition (`request.created`, `request.auto_approved`, `request.approved`, `request.denied`, `request.expired`, `grant.redeemed`, `command.completed`, `agent.created`, `agent.revoked`) with zero plaintext secrets.
- [x] All approval flows, concurrency races, expiry transitions (via controllable `Clock`), long-polling wakeups, completion callbacks, and audit queries are verified through the Broker HTTP API seam.

## Comments

- Resolved on branch `feat/goatwarden` via merge `e7a12d9` (with code-review refinements in `00cde82`).
