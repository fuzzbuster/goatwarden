# Self-Hosted Deployment Quickstart

This guide deploys the **Goatwarden Broker**, **Infisical OSS** (Secret Provider), and **Caddy** (automatic HTTPS) using Docker Compose with strict internal-network isolation.

## Architecture & Isolation

- **Single external ingress**: Only `caddy` publishes ports `80` and `443`.
- **Internal-only secret boundary**: `goatwarden`, `infisical`, `postgres`, and `redis` communicate strictly on an isolated `internal: true` Docker network with zero host-exposed ports.
- **Dual-domain routing**:
  - `INFISICAL_DOMAIN` routes human secret management directly to Infisical OSS without interception.
  - `GOATWARDEN_DOMAIN` terminates HTTPS for the Goatwarden Broker (Agent API, Admin REST API, and Approver Web UI).
- **Zero secrets at rest in SQLite**: Goatwarden persists only Agent metadata, Access Requests, Grants, and Audit Events on the `goatwarden_data` volume (`/data/goatwarden.db`). Secret values are fetched just-in-time from Infisical on Grant redemption and never written to SQLite.

## Bundle Files

- `Dockerfile` — multi-stage static (`CGO_ENABLED=0`) Go build producing a minimal non-root runtime image with `/data` volume persistence.
- `docker-compose.yml` — wires `caddy`, `goatwarden`, `infisical`, `postgres`, and `redis` across `edge` and `internal` (`internal: true`) networks.
- `Caddyfile` — dual-domain HTTPS routing with commented private LAN / Tailscale CIDR restrictions for Approver and Admin routes.
- `.env.example` — template for Compose domains and Infisical/PostgreSQL bootstrap secrets.
- `deploy/goatwarden.example.yaml` — commented sample Broker configuration covering Namespaces, Infisical Universal Auth, Policy Rules, Approvers, and Generic Webhook / Telegram / Feishu Notifiers.

## Quickstart

### 1. Configure Environment Variables

Copy `.env.example` to `.env` and populate your two DNS hostnames (pointing at your host) plus freshly generated secrets:

```sh
cp .env.example .env
# Generate values for .env:
#   INFISICAL_ENCRYPTION_KEY=$(openssl rand -hex 16)
#   INFISICAL_AUTH_SECRET=$(openssl rand -base64 32)
#   POSTGRES_PASSWORD=$(openssl rand -hex 24)
```

### 2. Start Caddy and Bootstrap Infisical

```sh
docker compose up -d caddy
```

This starts Caddy, Infisical, PostgreSQL, and Redis without starting the Broker. Open `https://<INFISICAL_DOMAIN>` to finish Infisical setup and create a read-only **Universal Auth** Machine Identity scoped to the secret locations the Broker needs. Restrict Infisical management access to trusted networks before exposing a fresh instance; the reference Caddyfile includes a CIDR example.

### 3. Configure and Start the Goatwarden Broker

Copy the sample Broker YAML config and replace the placeholder credentials and example Policy Rules. The Broker rejects placeholder credentials and unknown YAML keys at startup.

```sh
cp deploy/goatwarden.example.yaml deploy/goatwarden.yaml
```

Key fields to update in `deploy/goatwarden.yaml`:

- `server.external_url`: `https://<GOATWARDEN_DOMAIN>` (used in Notifier approval links).
- `web.session_secret`: 32+ random bytes (`openssl rand -hex 32`).
- `approvers`: strong random Approver token(s) (`openssl rand -hex 32`).
- `provider.infisical`: keep `base_url: "http://infisical:8080"`; set `client_id`, `client_secret`, and `provider.namespaces` after creating a read-only Machine Identity in Infisical.
- `notifiers`: Notifiers are disabled in the sample. Uncomment and configure only the channels you use.

> **Outbound SaaS Notifiers**: By default `goatwarden` attaches solely to the `internal` (`internal: true`) network. If you enable external SaaS Notifiers (Telegram, Feishu, or external Webhooks), uncomment `- edge` under `services.goatwarden.networks` in `docker-compose.yml` so the Broker can initiate outbound HTTPS requests while still exposing zero host ports.

After entering the Machine Identity's `client_id`, `client_secret`, and workspace IDs, build and start the Broker:

```sh
docker compose up -d --build goatwarden
```

### 4. Verify Health & Issue an Agent API Key

Check Broker health through Caddy:

```sh
curl -fsS https://<GOATWARDEN_DOMAIN>/healthz
# {"status":"ok"}
```

Create your first Agent using your configured Approver token (the plaintext `api_key` is returned once):

```sh
curl -fsS -X POST "https://<GOATWARDEN_DOMAIN>/v1/admin/agents" \
  -H "Authorization: Bearer <APPROVER_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"name":"dev-agent","tags":["dev","prod"]}'
```

### 5. Run Commands with the Goatwarden CLI

Build a static local `goatwarden` CLI binary:

```sh
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o goatwarden ./cmd/goatwarden
```

Configure the CLI environment and verify secret discovery and ephemeral execution:

```sh
export GOATWARDEN_URL="https://<GOATWARDEN_DOMAIN>"
export GOATWARDEN_TOKEN="<AGENT_API_KEY>"

./goatwarden list
./goatwarden run -s prod/STRIPE_API_KEY -r "Run billing check" -- ./scripts/billing-check.sh
```

Sign in at `https://<GOATWARDEN_DOMAIN>/login` with your Approver token to review pending Access Requests (`/approvals`) and inspect Audit Events (`/audit`).

`/healthz` only checks that the Broker is serving HTTP. Use `goatwarden list` and a harmless `goatwarden run` against a non-production Secret Reference to verify that Universal Auth, Policy Rules, and redemption work together. A provider fetch failure does not consume the Grant; the Agent can retry before expiry. After the Broker commits a redemption, a lost HTTP response does not restore the Grant; submit a new Access Request if the values were not received.

## Hardening Approver & Admin Routes

In `Caddyfile`, uncomment the `@approver_restricted` block under `{$GOATWARDEN_DOMAIN}` to restrict `/v1/admin/*`, `/v1/approvals/*`, `/v1/audit*`, `/approvals/*`, `/audit`, and `/login` to private LAN (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and/or Tailscale (`100.64.0.0/10`) CIDRs, then reload Caddy:

```sh
docker compose exec caddy caddy reload --config /etc/caddy/Caddyfile
```

## Standalone Local Development (Without Docker)

You can run the Broker directly as a single static binary using `provider.type: "memory"` and `web.cookie_secure: false` in a local YAML config:

```sh
CGO_ENABLED=0 go build -o goatwarden ./cmd/goatwarden
./goatwarden server --config ./local-dev.yaml
```
