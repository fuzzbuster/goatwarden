# Fetch secrets just-in-time on Grant redemption (zero secrets at rest)

Status: accepted

The Broker never stores or caches plaintext secret values in SQLite—not on request creation and not on approval. Secret values are fetched from the Secret Provider only at the moment an Agent atomically redeems an active Grant, then streamed once over HTTPS and discarded from memory.

## Consequences

- A leaked Goatwarden SQLite database or backup contains only metadata and Audit Events, never secret values.
- The upstream Secret Provider (Infisical) must be reachable at redemption time; if the upstream fetch fails, redemption fails cleanly without consuming a secret value the Agent never received.
