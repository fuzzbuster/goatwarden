# 05: Outbound Notifier adapters (Generic Webhook, Telegram & Feishu)

**What to build:** Alert Approvers immediately whenever an Access Request enters `pending` by dispatching asynchronous notifications across pluggable `Notifier` adapters—Generic JSON Webhook, Telegram Bot, and Feishu custom bot—carrying full request context and the Web approval link without blocking or failing request creation.

**Blocked by:** 04: Human approval Admin REST API, expiry, atomic CAS & long-polling

**Status:** resolved

- [x] A pluggable `Notifier` interface and asynchronous multi-notifier fan-out dispatcher are wired into the Broker so every newly created `pending` Access Request dispatches notifications (while `auto_approve` and `deny` requests do not trigger approval alerts).
- [x] **Generic JSON Webhook adapter** (using `resty`) sends a structured JSON POST containing request ID, Agent name, Secret References, command or action, optional reason, expiry timestamp, and full Web approval URL, with optional HMAC-SHA256 signature header.
- [x] **Telegram Bot adapter** (using `resty`) sends a readable formatted alert with the request summary and Web approval URL to configured chat ID(s) via the Telegram Bot `sendMessage` API.
- [x] **Feishu adapter** (using `resty`) sends a formatted message/card with the request summary and Web approval URL to a configured Feishu custom bot webhook, supporting optional Feishu HMAC timestamp+secret signing.
- [x] Outbound notification failures or slow endpoints are logged via `slog` with bounded timeouts and never block, roll back, or crash the `POST /v1/requests` response.
- [x] Fan-out triggering is verified via the Broker HTTP API seam, and all three adapters' payloads, signatures, headers, and failure handling are verified offline against local `httptest.Server` fakes.

## Comments

- Resolved on branch `feat/goatwarden` via merge `60681c9` (with per-notifier timeout refinements in `00cde82`).
