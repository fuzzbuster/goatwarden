# 06: Built-in HTMX Web UI (Approver login, live approval review & Audit viewer)

**What to build:** Deliver the Broker's embedded server-rendered HTMX Web interface so Approvers can sign in with their Approver Token, monitor a live-refreshing pending approval queue, inspect an Access Request's exact command/action and approve or deny it safely against IM link-preview crawlers, and browse filtered Audit Events—with zero external CDN dependencies or frontend build toolchain.

**Blocked by:** 04: Human approval Admin REST API, expiry, atomic CAS & long-polling

**Status:** resolved

- [x] All HTML templates, minimal CSS, and the vendored HTMX script are embedded directly in the Go binary via `embed.FS` and served by Echo v4 with no external CDN requests and no Node/npm build step.
- [x] Approver sign-in (`GET /login`, `POST /login`, `POST /logout`) validates the Approver Token, sets an `HttpOnly; SameSite=Lax; Secure` (configurable for local HTTP dev) session cookie, protects all state-changing Web routes with CSRF verification, and preserves redirect-back to `/approvals/{id}` when opening a link from a notification.
- [x] `GET /approvals` renders the pending Access Requests queue and uses HTMX polling/partial swaps to refresh live without full-page reloads.
- [x] `GET /approvals/{id}` displays Agent identity, Secret References, exact command or action, optional reason, client IP, status, and expiry countdown, with explicit CSRF-protected HTMX POST approve/deny controls that swap in the resulting decision fragment (and degrade cleanly to standard form POST); `GET` requests never mutate state (immune to Telegram/Feishu link previews).
- [x] `GET /audit` renders a filterable, paginated Audit Event table using HTMX partial swaps for filter changes and page navigation, displaying zero secret values.
- [x] Login/cookie auth, CSRF rejection on missing/invalid tokens, GET non-mutation, HTMX partial approve/deny flows (including `409` conflict messaging), and audit filtering are verified through the Broker HTTP API seam.

## Comments

- Resolved on branch `feat/goatwarden` via merge `532780e` (with `400` HTMX error partial swap fix in `00cde82`).
