# 07: goatwarden CLI (list & run with ephemeral memory env injection)

**What to build:** Build the `goatwarden list` and `goatwarden run` CLI subcommands so AI agents and developers can discover permitted Secret References, request secrets with three-layer environment mapping, wait transparently through human approval via long-polling, execute a target command with secrets injected strictly into child process memory (discarded on exit), and report command completion to the Broker.

**Blocked by:** 04: Human approval Admin REST API, expiry, atomic CAS & long-polling

**Status:** resolved

- [x] CLI configuration reads Broker URL and Agent API Key from flags or environment variables (e.g., `GOATWARDEN_URL`, `GOATWARDEN_TOKEN`) and communicates via `resty`.
- [x] `goatwarden list` calls `GET /v1/secrets` and prints the Agent's permitted Secret References and effective policy (`auto_approve` / `require_approval`) in human-readable and `--json` formats, never showing secret values.
- [x] `goatwarden run` supports all three environment mapping layers: same-name default (`-s prod/STRIPE_API_KEY` → `STRIPE_API_KEY`), explicit rename (`-s PGPASSWORD=prod/MAIN_DB_PASS`), and `--env-file <path>` parsing `VAR=gw://<namespace>/<KEY>` template entries (passing through non-`gw://` literal entries untouched) plus optional `-r <reason>` and `--timeout <duration>`.
- [x] `goatwarden run` requires an explicit target command after `--`, submits a `cli`-mode Access Request containing the exact command argv, prints concise status to `stderr` while long-polling (`?wait=20s`) until decision or timeout, and exits cleanly with exit code `77` on denial and `124` on timeout.
- [x] Once approved, `goatwarden run` redeems the `one_shot` Grant into memory, executes the child process with the injected environment variables (never writing any `.env` or temp file to disk), forwards OS signals (`SIGINT`/`SIGTERM`), preserves the child's exact exit code, and sends a best-effort completion report (`exit_code`, `duration_ms`) to `POST /v1/requests/{id}/complete`.
- [x] All CLI discovery, three-layer mapping, long-poll wait, denial/timeout exit codes, ephemeral memory injection, child exit code passthrough, and completion reporting behaviors are verified end-to-end via the CLI seam against an in-process `httptest.Server` Broker and real subprocesses.

## Comments

- Resolved on branch `feat/goatwarden` via merge `31e0060` (plus `goatwarden admin agents` CLI utilities in `00cde82`).
