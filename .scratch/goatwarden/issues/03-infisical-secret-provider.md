# 03: Infisical OSS SecretProvider adapter

**What to build:** Connect the Broker to a real Infisical OSS instance behind the `SecretProvider` port so Namespaces map cleanly to Infisical projects, environments, and secret paths, enabling live metadata discovery and just-in-time secret retrieval with zero Infisical internals exposed to Agents.

**Blocked by:** 01: Broker tracer bullet — Agent keys, auto-approved One-Shot Grant & JIT redemption

**Status:** ready-for-agent

- [ ] The Infisical `SecretProvider` adapter uses `resty` to authenticate via Infisical Universal Auth (`POST /api/v1/auth/universal-auth/login`), caches the short-lived access token in memory, and refreshes it automatically before expiry or on a `401` response (with concurrency-safe refresh).
- [ ] Each configured Broker `Namespace` maps to an Infisical `workspaceId`, `environment`, and `secretPath`, keeping those upstream identifiers hidden from Agents and Policy Rules.
- [ ] Listing secret names for a Namespace returns only key names from Infisical's raw secrets API without leaking values or failing silently on upstream errors.
- [ ] Fetching secrets for a Namespace retrieves raw secrets from Infisical and strictly filters the result to the exact approved key names requested, returning a clear error if any requested key is missing or Infisical is unreachable.
- [ ] The Broker startup wiring selects the Infisical `SecretProvider` adapter from YAML configuration while keeping the interface clean for a future Bitwarden adapter.
- [ ] All Universal Auth login, token refresh/401 retry, Namespace mapping, key filtering, missing-key, and upstream-error cases are verified offline against a local `httptest.Server` Infisical fake.
