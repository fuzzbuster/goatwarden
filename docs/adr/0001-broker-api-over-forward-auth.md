# Broker API instead of Caddy/Traefik ForwardAuth in front of Infisical

Status: accepted

Goatwarden runs as a dedicated Broker behind Caddy rather than a `forward_auth` middleware proxying raw Infisical API requests. Caddy handles TLS and reverse-proxying only, while the Broker exposes its own minimal REST API and talks to an abstracted Secret Provider (starting with Infisical OSS) over an internal network.

## Considered Options

- **Caddy/Traefik ForwardAuth + official `infisical run` CLI**: rejected because human approval latency exceeds official CLI HTTP timeouts, `forward_auth` cannot filter individual keys out of Infisical's response body, Infisical CLI issues multiple auth/metadata requests per run, and the official CLI cannot attach the target command or scrub stdout for AI agents.
- **Dedicated Broker + thin Goatwarden CLI** (chosen): supports asynchronous approval polling, per-key filtering, command visibility on approval cards, single-use grant consumption, and future Secret Provider swaps with zero client changes.
