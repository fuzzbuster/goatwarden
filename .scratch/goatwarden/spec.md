# Goatwarden — Approval-Gated Secret Broker & Execution CLI

Status: ready-for-agent

## Problem Statement

Developers and AI coding/automation agents frequently need access to API keys, database credentials, and cloud tokens to execute commands or call external services. Traditional workflows rely on plaintext `.env` files on disk or long-lived tokens injected into persistent shell environments, which breaks down catastrophically when AI agents are involved:

- **Context and disk leakage**: An agent can read `.env` files, dump environment variables, or echo secrets into transcripts and logs, permanently compromising static credentials.
- **No human-in-the-loop gate**: Self-hosted open-source secret managers (such as Infisical OSS and Bitwarden Secrets Manager) lock approval workflows and audit logs behind expensive enterprise licenses, leaving solo developers and small teams without an affordable way to approve sensitive secret accesses per action.
- **Over-privileged blast radius**: Handing an agent a backend secret-manager token lets it fetch every secret in an environment without showing a human what command or action the agent is about to execute.

## Solution

Goatwarden is a self-hosted, read-only secret **Broker** paired with a lightweight execution CLI (`goatwarden`), deployed behind Caddy in front of an internal **Secret Provider** (starting with Infisical OSS, with Bitwarden next).

- **Agents never talk to the Secret Provider**: Only the Broker holds Secret Provider credentials over an internal network. Agents authenticate to the Broker with revocable API keys and reference secrets via clean logical **Secret References** (`<namespace>/<KEY>`).
- **Policy-driven, human-in-the-loop approval**: Every **Access Request** is evaluated against a deny-first **Policy Rule** set. Requests requiring human approval trigger outbound alerts via pluggable **Notifiers** (Generic Webhook, Telegram, and Feishu) linking to a built-in Web approval page (backed by a first-class Admin REST API that also supports future CLI approval).
- **Zero secrets at rest & ephemeral execution**: The Broker never stores plaintext secret values in its database. Upon atomic consumption of a single-use **Grant** (`one_shot`), the Broker fetches the approved secrets just-in-time from the Secret Provider and streams them once over HTTPS. The `goatwarden run` CLI injects them strictly into a child process's memory environment, discards them when the process exits, and scrubs known secret values from process output.
- **Full immutable auditing**: Every lifecycle transition—from request submission and approval decisions to secret redemption, command exit status, and Agent key management—is recorded as an **Audit Event** with zero plaintext secrets.

## User Stories

### Secret Discovery & Environment Mapping

1. As an Agent, I want to query the Broker for the list of Secret References I am permitted to request (along with whether each requires approval or auto-approves), so that I know which keys exist without guessing or receiving secret values.
2. As an Agent, I want to request a secret using its logical Secret Reference (`<namespace>/<KEY>`) without knowing Infisical project IDs, environments, or folder paths, so that my invocation stays simple and decoupled from backend infrastructure.
3. As a developer or Agent using `goatwarden run`, I want a Secret Reference like `prod/STRIPE_API_KEY` to inject into the matching environment variable `STRIPE_API_KEY` by default, so that common keys work with zero extra mapping flags.
4. As a developer or Agent using `goatwarden run`, I want to override the target environment variable name explicitly (e.g., mapping `prod/MAIN_DB_PASS` to `PGPASSWORD`), so that differently named upstream secrets match what a target CLI expects.
5. As a developer, I want to commit a non-sensitive env template file referencing secrets via `gw://<namespace>/<KEY>` and pass it to `goatwarden run`, so that my team and AI agents can run project commands without manually enumerating every flag or storing plaintext `.env` files.

### Access Request Submission & Policy Evaluation

6. As an Agent using the CLI, I want to submit an Access Request bound to the exact command I intend to run (with an optional human-readable reason), so that an Approver can verify the command is safe before releasing secrets.
7. As a programmatic AI Agent (non-CLI), I want to call the same Broker REST API directly with an action description and optional reason, wait for approval, and redeem secrets programmatically, so that non-shell workflows benefit from the same approval and audit controls.
8. As an Approver, I want the Broker to enforce a default-deny, first-match YAML Policy Rule set matching Agent identity/tags, Secret Reference wildcards, and optional command regular expressions, so that unauthorized secret access is blocked automatically.
9. As an Approver, I want Policy Rules to allow locking high-sensitivity secrets to CLI commands matching specific patterns (rejecting pure API-mode requests without a declared command), so that programmatic callers cannot bypass command inspection on critical keys.
10. As an Approver, I want multi-secret Access Requests to evaluate using a deny-first, most-restrictive-wins policy (any `deny` rejects the whole request; otherwise any `require_approval` sends the whole request for human approval; only all `auto_approve` auto-approves), so that an Agent cannot smuggle a sensitive secret alongside a benign one.
11. As an Agent, I want low-sensitivity secrets covered by an `auto_approve` Policy Rule to issue a Grant immediately without human intervention, so that routine development tasks stay fast while still being audited.

### Human Approval & Notifications

12. As an Approver, I want to receive immediate notifications on Telegram, Feishu, and/or a generic JSON Webhook whenever a pending Access Request needs my review, including the Agent name, requested Secret References, command or action, optional reason, and a link to the Web approval page, so that I can respond promptly from any device.
13. As an Approver, I want notification delivery failures to be logged without crashing or losing the Access Request, so that a flaky IM endpoint never breaks Broker stability.
14. As an Approver, I want to sign in to the built-in Web approval page using my Approver Token (establishing an `HttpOnly`, `SameSite=Lax`, `Secure` session cookie) and click an explicit POST approve/deny button with CSRF protection, so that IM link-preview crawlers or forwarded links can never accidentally approve a request.
15. As an Approver, I want to inspect every detail of a pending Access Request—Agent, Secret References, exact command or action, optional reason, client IP, and expiration countdown—before deciding, so that I can catch prompt-injection exfiltration attempts (like `env` or `echo $KEY`).
16. As an Approver, I want full RESTful Admin API endpoints for listing pending Access Requests and approving or denying them with an Approver Bearer Token, so that I can build or use an admin CLI (`goatwarden approve`) later without changing the Broker.
17. As an Approver, I want pending Access Requests to expire automatically after a configurable default TTL (5 minutes by default), so that stale requests cannot be accidentally approved hours later.
18. As an Approver, I want approval decisions to execute atomically so that double-clicking across Telegram and Feishu notifications—or racing approve against deny/expiry—returns a conflict error instead of mutating an already-decided request.

### Ephemeral Grant Redemption & Zero Secrets at Rest

19. As an Approver, I want the Broker never to store or cache plaintext secret values in SQLite at any point in the lifecycle, so that a leaked database file or backup exposes zero credentials.
20. As an Agent, I want my approved Access Request to produce a short-lived, single-use (`one_shot`, `max_uses=1`) Grant that can only be redeemed once atomically before its TTL expires, so that leaked request IDs cannot be replayed.
21. As an Agent, I want concurrent redemption attempts on the same `one_shot` Grant to guarantee at most one success and reject all others with a conflict error, so that single-use semantics hold under concurrency.
22. As an Agent, I want the Broker to fetch secret values just-in-time from the Secret Provider on redemption and fail cleanly without burning a Grant if the Secret Provider is unreachable, so that transient upstream outages do not silently discard an approved Grant.
23. As a maintainer, I want `Access Request` and `Grant` modeled as distinct entities in the database with grant mode, usage cap, and scope fields, so that adding time-bounded reusable `lease` Grants later requires no schema overhaul.

### CLI Execution, Waiting & Output Scrubbing

24. As an Agent running `goatwarden run`, I want the CLI to wait for approval via HTTP long-polling (with proxy-friendly per-poll windows of ~20 seconds) up to a configurable timeout capped by the Broker, so that waiting minutes for human approval never hits Caddy reverse-proxy timeouts.
25. As an Agent running `goatwarden run`, I want clear, deterministic non-zero exit codes when a request is denied (exit code `77`) or times out (exit code `124`), so that calling scripts and agent loops can distinguish approval rejection from command failure.
26. As a developer or Agent running `goatwarden run`, I want redeemed secrets injected strictly into the child process's memory environment and discarded automatically when the child exits, so that no credential is ever written to disk.
27. As an Agent running `goatwarden run`, I want the child process's exit code preserved verbatim and a best-effort completion report (exit code and duration, never output text) sent to the Broker, so that the Audit Event trail reflects whether execution succeeded.
28. As an Approver, I want the CLI to pipe and stream-scrub child `stdout` and `stderr`, replacing injected secret values (raw, URL-encoded, and Base64-encoded variants of length ≥ 6) with `[REDACTED]` even across chunk boundaries—with no `--no-scrub` flag available—so that accidental or malicious output leaks do not enter LLM context.

### Agent Management & Auditing

29. As an Approver, I want Admin REST API endpoints (and CLI/bootstrap support) to create, list, tag, and immediately revoke Agents, storing only SHA-256 hashes of Agent API keys in SQLite, so that a compromised Agent key can be invalidated instantly without restarting the Broker.
30. As an Approver, I want every lifecycle action (request creation, auto-approval, approval, denial, expiration, redemption, command completion, Agent creation/revocation) persisted as an immutable Audit Event containing actor, Secret References, command/action, reason, decision, approver ID, exit code, duration, client IP, and timestamp—and never plaintext secrets—so that I have a tamper-evident record of every secret access.
31. As an Approver, I want to query Audit Events through a paginated, filterable Admin REST API (`GET /v1/audit`, filterable by Agent, Secret Reference, event type, and time range) and inspect them on a built-in Web audit page, so that incident investigation takes seconds.

### Deployment & Provider Extensibility

32. As a self-hoster, I want a single static Go binary (`CGO_ENABLED=0`) for the Broker and CLI plus a ready-to-use Docker Compose and Caddyfile template isolating Infisical OSS and the Broker on an internal network behind Caddy TLS, so that I can deploy securely in minutes.
33. As a maintainer, I want all upstream secret access isolated behind a narrow `SecretProvider` interface (listing secret names and fetching requested keys for a Namespace), so that after Infisical OSS ships we can add a Bitwarden adapter without modifying Broker policy, approval, or CLI code.

## Implementation Decisions

### Technology Stack & Distribution

- **Language & Build**: Single Go module (targeting Go 1.27+, `CGO_ENABLED=0` static binaries) producing the `goatwarden` binary with subcommands (`server`, `run`, `list`, and admin utilities) built with `spf13/cobra`.
- **Database & ORM**: Embedded SQLite via Pure Go driver `modernc.org/sqlite` (WAL mode, `busy_timeout`, foreign keys enabled) managed with `ent` (`entgo.io/ent`) schema-as-code and automatic startup migration.
- **Web Framework & UI**: Lightweight Go web framework **Echo v4** (`github.com/labstack/echo/v4`) powering both the REST API and embedded (`embed.FS`) server-rendered `html/template` + **HTMX** pages (HTMX asset vendored inside `embed.FS` for offline/intranet reliability and zero Node/frontend build pipeline) for interactive Web approval actions, live-refreshing pending queues, and filterable Audit Event views.
- **HTTP Client**: `resty` (`github.com/go-resty/resty/v2`) for the CLI client, Infisical `SecretProvider` adapter, and outbound `Notifier` adapters.
- **Configuration & Logging**: Declarative YAML configuration parsed with `gopkg.in/yaml.v3` and structured JSON logging via standard library `log/slog`.
- **Cryptographic Primitives**: Standard library `crypto/rand`, `crypto/sha256`, and constant-time comparison (`crypto/subtle`) for API keys, Approver tokens, and session secrets.

### Core Modules & Interfaces

- **Secret Provider Interface (`SecretProvider`)**: Narrow backend abstraction exposing two read-only operations scoped to a configured **Namespace**: listing available secret names (metadata only, for discovery) and fetching values for a specific set of requested key names.
  - **Infisical OSS Adapter (MVP)**: Authenticates via Universal Auth (`POST /api/v1/auth/universal-auth/login`) with in-memory token caching and automatic refresh on expiry/401; maps each Broker Namespace to an Infisical `workspaceId`, `environment`, and `secretPath`, fetching requested keys via Infisical's `/api/v3/secrets/raw` API and filtering strictly to the approved key list.
  - **Future Bitwarden Adapter**: Plugs into the same `SecretProvider` interface with no changes to Broker, Policy, or CLI.
- **Policy Engine**: Evaluates YAML Policy Rules top-to-bottom on first match per Secret Reference with a default-deny fallback. Rules match on Agent ID/tags, Secret Reference glob patterns (`prod/*`, `dev/REDIS_URL`), execution mode (`cli` vs `api`), and optional command regular expressions. Multi-secret requests aggregate using deny-first precedence (`deny` > `require_approval` > `auto_approve`).
- **Approval & Grant Coordinator**: Manages the `Access Request` lifecycle (`pending` → `approved` | `denied` | `expired`, plus `consumed` when redeemed) and issues a separate `Grant` entity upon approval (`mode=one_shot`, `max_uses=1`, `remaining_uses=1`, short redemption TTL such as 60s). All state transitions and Grant consumption execute via conditional atomic updates (CAS) at the database layer to prevent double-approval or double-redemption under concurrency. Long-polling waiters wake immediately on state change via an in-process pub/sub broadcaster keyed by request ID, falling back to poll-window expiry (~20s).
- **Redemption Pipeline (Zero Secrets at Rest)**: When an Agent calls redeem on an approved request, the Broker validates Agent ownership and Grant eligibility, fetches the approved secrets live from the `SecretProvider`, atomically decrements/consumes the Grant (rolling back or failing cleanly if the upstream fetch fails before marking consumed), records a `grant.redeemed` Audit Event, and returns the key-value map once over HTTPS without persisting it.
- **Notifier Interface (`Notifier`)**: Pluggable asynchronous fan-out interface invoked when an Access Request enters `pending`. MVP includes three adapters:
  - **Generic JSON Webhook**: Signed/configurable HTTP POST with structured request metadata and approval URL.
  - **Telegram Bot Notifier**: Sends formatted message with request summary and Web approval URL via Telegram Bot API.
  - **Feishu Notifier**: Sends formatted card/message with request summary and Web approval URL via Feishu custom bot webhook (supporting optional HMAC secret signing).
- **Audit Store**: Append-only `audit_events` entity recording every security-relevant event with structured metadata and strictly prohibiting secret values. Exposed via paginated, filterable Admin API and built-in Web audit view.
- **CLI Runner & Output Scrubber**:
  - Resolves Secret References from `-s <ref>`, `-s <ENV>=<ref>`, and `--env-file` (`gw://<namespace>/<KEY>` templates; non-`gw://` lines in an env file either pass through as non-secret config or are rejected—keep env template strictly explicit: `gw://` entries are requested from the Broker, plain literal entries pass through untouched).
  - Submits an Access Request, long-polls until terminal decision, redeems secrets into memory, launches the target child process with injected environment variables (inheriting safe base environment plus injected overrides), forwards signals, preserves exit code (`77` on denied, `124` on timeout), and sends a best-effort completion audit call.
  - **Output Scrubbing (lower-priority post-core slice)**: Pipes child `stdout` and `stderr` through a streaming sliding-window replacer that scrubs raw, URL-encoded, and Base64-encoded forms of every redeemed secret of length ≥ 6 (handling patterns split across read chunks) with no flag to disable scrubbing.

### Data Model (ent Entities)

- **Agent**: `id`, `name` (unique), `tags` (JSON string slice), `key_prefix`, `key_hash` (SHA-256 hex, unique), `revoked_at` (nullable), `created_at`.
- **AccessRequest**: `id`, `agent_id` (FK), `secret_refs` (JSON list), `mode` (`cli` | `api`), `command` (nullable JSON argv list), `action` (nullable string), `reason` (nullable string), `status` (`pending` | `approved` | `denied` | `expired` | `consumed`), `approver_id` (nullable), `decision_note` (nullable), `client_ip`, `expires_at`, `decided_at` (nullable), `created_at`.
- **Grant**: `id`, `request_id` (FK), `agent_id` (FK), `mode` (`one_shot`, extensible to `lease`), `scope_secret_refs` (JSON list), `scope_command_pattern` (nullable, reserved for future leases), `max_uses`, `remaining_uses`, `expires_at`, `consumed_at` (nullable), `created_at`.
- **AuditEvent**: `id`, `event_type`, `actor_type` (`agent` | `approver` | `system`), `actor_id`, `request_id` (nullable), `grant_id` (nullable), `secret_refs` (JSON list), `command_or_action` (nullable), `reason` (nullable), `decision` (nullable), `exit_code` (nullable), `duration_ms` (nullable), `client_ip` (nullable), `metadata` (nullable JSON), `created_at`.

### REST API Contract

- **Agent Endpoints** (authenticated with `Authorization: Bearer <agent_api_key>`):
  - `GET /v1/secrets`: Lists Secret References visible to this Agent under configured Namespaces and Policy Rules, with effective policy (`auto_approve` or `require_approval`) and zero secret values.
  - `POST /v1/requests`: Creates an Access Request (`secret_refs`, `mode`, `command` or `action`, optional `reason`, optional `ttl_seconds` capped by server max). Returns `201` with request state (`pending` or immediately `approved` when auto-approved) or `403` if denied by Policy Rule.
  - `GET /v1/requests/{id}`: Returns current request status; supports `?wait=20s` long-polling until status leaves `pending` or the wait window elapses.
  - `POST /v1/requests/{id}/redeem`: Atomically consumes the Grant, fetches secrets JIT from the Secret Provider, and returns `{ "secrets": { "<ref>": "<value>" } }` once (`409` if already consumed/expired/not approved, `502` if upstream Secret Provider fails without burning the Grant).
  - `POST /v1/requests/{id}/complete`: Best-effort audit callback reporting `{ "exit_code": <int>, "duration_ms": <int> }`.
- **Approver / Admin REST Endpoints** (authenticated with `Authorization: Bearer <approver_token>` or authenticated Web session cookie + CSRF token):
  - `GET /v1/approvals`: Lists Access Requests (filterable by `status`, defaulting to `pending`).
  - `GET /v1/approvals/{id}`: Fetches full details of an Access Request.
  - `POST /v1/approvals/{id}/approve`: Atomically transitions `pending` → `approved` and issues a `one_shot` Grant (`409` on conflict).
  - `POST /v1/approvals/{id}/deny`: Atomically transitions `pending` → `denied` (`409` on conflict).
  - `POST /v1/admin/agents`, `GET /v1/admin/agents`, `POST /v1/admin/agents/{id}/revoke`: Manages Agents and revocable API keys (plaintext key returned once on creation only).
  - `GET /v1/audit`: Paginated, filterable Audit Event query endpoint.
- **Built-in Web Routes** (server-rendered HTML + HTMX partials via Echo):
  - `GET /login`, `POST /login`, `POST /logout`: Approver Token sign-in establishing an `HttpOnly; SameSite=Lax; Secure` session cookie.
  - `GET /approvals`, `GET /approvals/{id}`: Pending request list (with HTMX polling/partial refresh) and single-request review page with CSRF-protected HTMX POST approve/deny actions returning updated status fragments cleanly (and graceful fallback for plain form POST).
  - `GET /audit`: Filterable Audit Event table view using HTMX partial swaps for filter/pagination updates.

### Deployment Boundary

- Provide reference `docker-compose.yml` and `Caddyfile` templates:
  - Infisical OSS and Goatwarden Broker run on an internal Docker network with no host-exposed plaintext ports.
  - Caddy terminates HTTPS and reverse-proxies the Broker, with clear comments showing how to restrict `/v1/admin/*`, `/v1/approvals/*`, and `/approvals/*` to Tailscale or private LAN CIDRs.
  - The Broker also runs standalone as a single binary outside Docker for local development and testing.

## Testing Decisions

### What Makes a Good Test

- Tests assert **external behavior only** (HTTP status codes, response payloads, database observable state such as zero stored secret plaintext and recorded Audit Events, CLI exit codes, child process observed env vars, and scrubbed stdout/stderr) rather than internal helper functions or mock call ordering.
- Tests avoid internal mocks: the Broker always runs against a real SQLite database via `ent`, and CLI tests spawn real lightweight child processes.

### Testing Seams

1. **Broker HTTP API Seam (Primary)**: Exercise the full Echo HTTP router and handlers via `httptest.Server` backed by a real temporary/in-memory SQLite database (`ent` + `modernc.org/sqlite`), injecting only boundary stubs for `SecretProvider`, `Notifier`, and a controllable `Clock`. Covers Agent/Approver auth, Web session + CSRF, Policy Rule evaluation (deny-first & multi-secret aggregation), atomic CAS approval/redemption concurrency, long-polling wakeup, JIT fetch failure handling, zero-at-rest guarantee, and Audit Event persistence/querying.
2. **CLI End-to-End Seam**: Invoke the `goatwarden` CLI commands (`list`, `run`) against an in-process `httptest.Server` Broker and real subprocesses to verify three-layer env mapping (same-name, explicit rename, `--env-file` `gw://` templates), long-poll waiting, exit codes (`77` denied, `124` timeout, child exit code passthrough), completion audit reporting, and streaming output scrubbing across chunk boundaries (raw, URL-encoded, Base64, min-length ≥ 6).
3. **External HTTP Adapter Seams**:
   - **Infisical `SecretProvider` Adapter**: Tested offline against a local `httptest.Server` simulating Universal Auth login, token expiry/401 refresh, and `/api/v3/secrets/raw` responses/errors.
   - **`Notifier` Adapters (Generic Webhook, Telegram, Feishu)**: Tested offline against local `httptest.Server` endpoints asserting outbound payloads, signatures/headers, and non-blocking error handling.

### Prior Art

- Greenfield repository with no existing test suite yet; the seams above establish the canonical testing architecture for all vertical-slice tickets.

## Out of Scope

- **Secret CRUD and rotation**: Goatwarden is strictly a read-only secret Broker; creating, editing, deleting, and rotating secrets remains in the upstream Secret Provider (Infisical).
- **Multi-tenancy, user registration, and OIDC/SSO**: MVP targets a solo developer or tiny team with statically configured Approver tokens.
- **Reusable Lease Grants (`mode=lease`)**: Deferred past MVP; the schema and Grant model reserve space for Leases, but MVP only issues single-use `one_shot` Grants.
- **Bitwarden Secret Provider adapter**: Planned immediately after Infisical OSS, out of scope for the initial MVP vertical slices.
- **Local Egress HTTP Proxy**: Deferred to a future milestone (see ADR-0002).
- **PTY / interactive terminal passthrough**: CLI execution uses pipe mode in MVP.
- **Native IM interactive button callbacks**: Telegram and Feishu Notifiers send rich alerts linking to the Web approval page rather than handling inbound IM callback webhooks.

## Further Notes

- **Priority ordering**: Output scrubbing (Pipe streaming secret redaction) is explicitly **lower priority** and should be scheduled as a late vertical slice after the core Broker → Approval/Notifications → CLI env-injection → Caddy deployment slices are complete and usable end-to-end.
- **Post-MVP roadmap**: (1) Bitwarden `SecretProvider` adapter, (2) time-bounded `lease` Grants approved per-request for better UX on repeated commands, and (3) admin CLI approval subcommands (`goatwarden approve <id>`) calling the already-built Admin REST API.
- **Governing ADRs**: All implementation slices must respect ADR-0001 (Broker API over ForwardAuth), ADR-0002 (Process-memory env injection with output scrubbing), ADR-0003 (Separate Access Requests and Grants for future Leases), and ADR-0004 (JIT secret fetch on Grant redemption with zero secrets at rest).
