# 08: Reference Docker Compose + Caddyfile deployment bundle

**What to build:** Package Goatwarden for one-command self-hosted deployment alongside Infisical OSS and Caddy, with strict internal-network isolation and dual-domain Caddy routing so human Infisical management traffic passes through untouched while AI Agent traffic flows exclusively through the Goatwarden Broker.

**Blocked by:** 03: Infisical OSS SecretProvider adapter, 05: Outbound Notifier adapters (Generic Webhook, Telegram & Feishu), 06: Built-in HTMX Web UI (Approver login, live approval review & Audit viewer), 07: goatwarden CLI (list & run with ephemeral memory env injection)

**Status:** resolved

- [x] A multi-stage `Dockerfile` builds a minimal static (`CGO_ENABLED=0`) `goatwarden` image capable of running the Broker with persisted SQLite storage on a mounted volume.
- [x] A reference `docker-compose.yml` wires Caddy, Goatwarden Broker, and Infisical OSS so only Caddy publishes external HTTPS ports while both Goatwarden Broker and Infisical OSS communicate strictly on an internal Docker network.
- [x] A reference `Caddyfile` configures clean dual-domain routing: one domain transparently reverse-proxies non-intercepted human/admin traffic directly to Infisical OSS, and a separate domain terminates HTTPS for Goatwarden Broker (with commented, ready-to-enable examples restricting `/v1/admin/*`, `/v1/approvals/*`, `/approvals/*`, and `/audit` to private LAN or Tailscale CIDRs).
- [x] A commented sample Broker YAML config (Namespaces, Infisical Universal Auth, Policy Rules, Approvers, Generic Webhook/Telegram/Feishu Notifiers) and a concise deployment quickstart guide are included.
- [x] The Broker starts cleanly using the sample configuration and passes a smoke verification check (including static build verification and config parsing validation).

## Comments

- Resolved on branch `feat/goatwarden` via merge `ef87979` (with Go 1.27+ alignment in `00cde82`).
