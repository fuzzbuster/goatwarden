# 02: Deny-first Policy Engine & Agent secret discovery

**What to build:** Enforce declarative YAML Policy Rules on every Access Request—supporting Agent ID/tag matching, Secret Reference wildcards, execution mode (`cli` vs `api`), optional command regular expressions, and deny-first multi-secret aggregation—and expose `GET /v1/secrets` so Agents can discover which Secret References they are allowed to request without ever seeing secret values.

**Blocked by:** 01: Broker tracer bullet — Agent keys, auto-approved One-Shot Grant & JIT redemption

**Status:** ready-for-agent

- [ ] YAML Policy Rules evaluate top-to-bottom on first match per Secret Reference with a strict default-deny fallback when no rule matches.
- [ ] Rules support matching by Agent ID or Agent tag, Secret Reference glob patterns (such as `prod/*`), execution mode (`cli` vs `api`), and optional command regular expressions so high-sensitivity secrets can require CLI mode with an allowlisted command shape.
- [ ] Multi-secret Access Requests aggregate outcomes using deny-first precedence: any `deny` rejects the entire request with `403 Forbidden` (and logs an Audit Event); otherwise any `require_approval` places the entire request into `pending`; only when every requested Secret Reference evaluates to `auto_approve` is the request immediately approved with a `one_shot` Grant.
- [ ] `POST /v1/requests` validates request mode context: `cli` mode requires a non-empty `command` argv array, `api` mode requires a non-empty `action` description, and `reason` is optional in both modes.
- [ ] `GET /v1/secrets` queries configured Namespaces via the `SecretProvider`'s metadata-only listing, filters out denied Secret References for the calling Agent, and returns only permitted Secret References with their effective policy (`auto_approve` or `require_approval`) and zero secret values.
- [ ] All policy matching, multi-secret aggregation, mode enforcement, and secret discovery behaviors are verified through the Broker HTTP API seam.
