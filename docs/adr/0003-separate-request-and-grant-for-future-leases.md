# Separate Access Requests and Grants to support future Leases

Status: accepted

The Broker models `Access Request` and `Grant` as distinct entities from day one, even though MVP only issues single-use (`one_shot`, `max_uses=1`) Grants. Separating approval intent from redemption authorization lets us introduce time-bounded reusable `lease` Grants later without rewriting the schema, audit trail, or core redemption flow.

## Consequences

- MVP approves an Access Request by issuing one `one_shot` Grant with a short redemption TTL (e.g., 60s) and `max_uses = 1`.
- Later, Approvers can choose a `lease` Grant (`ttl = 15m`, scoped to agent + secret refs + optional command pattern), and subsequent matching Access Requests can auto-redeem against an active Grant while still recording every use as an Audit Event.
