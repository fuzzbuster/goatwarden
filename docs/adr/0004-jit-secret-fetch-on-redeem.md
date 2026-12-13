# Fetch secrets just-in-time on Grant redemption (zero secrets at rest)

Status: accepted

The Broker never stores or caches plaintext secret values in SQLite, including on request creation and approval. Grant redemption fetches values from the Secret Provider, commits consumption and the Audit Event atomically, then returns only approved values over HTTPS.

## Provider read scope

The current Infisical adapter also uses the raw directory endpoint for discovery. It receives plaintext directory values in Broker memory and discards them before returning names. Redemption uses the same directory endpoint and filters the response to approved keys. These upstream reads are wider than the intended just-in-time, per-key boundary, although neither path persists values in SQLite or exposes unapproved values to the Agent.

Changing discovery to request hidden values or redemption to fetch individual keys requires verification against the deployed Infisical version and project storage mode. A supported query parameter alone does not prove that the backend hides values. Keep this compatibility path until the replacement preserves discovery, namespace isolation, missing-key errors, and retry without consuming a Grant.

## Consequences

- A leaked Goatwarden SQLite database or backup contains only metadata and Audit Events, never secret values.
- The upstream Secret Provider (Infisical) must be reachable at redemption time; if the upstream fetch fails, redemption fails cleanly without consuming a secret value the Agent never received.
