# Separate Access Requests and Grants to support future Leases

Status: accepted

The Broker models `Access Request` and `Grant` as distinct entities from day one, even though MVP only issues single-use (`one_shot`, `max_uses=1`) Grants. Separating approval intent from redemption authorization lets us introduce time-bounded reusable `lease` Grants later without rewriting the schema, audit trail, or core redemption flow.

## Consequences

- MVP approves an Access Request by issuing one `one_shot` Grant with a short redemption TTL (e.g., 60s) and `max_uses = 1`.
- Later, Approvers can choose a `lease` Grant (`ttl = 15m`, scoped to agent + secret refs + optional command pattern), and subsequent matching Access Requests can auto-redeem against an active Grant while still recording every use as an Audit Event.

## 中文说明

访问申请（Access Request）记录执行方声明的命令或操作、需要的密钥以及审批结果。授权凭证（Grant）记录批准后可以使用哪些密钥、何时可以兑换以及能用几次。分别保存两项记录，可以让多次申请共用同一份授权凭证，同时保留每次申请和兑换的审计记录。

最初版本只发一次性授权凭证（模式值 `one_shot`）。后来加入的租约（Lease）允许符合条件的后续申请在有效期内复用凭证。例如，十五分钟的租约还会限定执行方、密钥引用和使用次数，也可限定命令或操作。每次成功兑换都扣一次。[中文术语表](../../GLOSSARY.md#中文术语)

## 执行方被吊销后的租约展示

此项决定已采纳，待实现。管理员吊销执行方后，即使其租约尚在有效期内且仍有剩余次数，管理端也应将它移出活跃租约列表。在全部租约中保留原记录，并标明原因“执行方已吊销”。

验收时，先确认一份尚有三次使用机会的租约出现在活跃列表中。吊销所属执行方后再次查询，活跃列表应排除该租约，全部租约列表仍可按原租约编号查到记录和原因。

## 统一查看和撤销已发授权

此项决定已采纳，待实现。审批人可按执行方查看所有已签发且仍可使用的授权，一次性授权凭证和租约都在查询范围内。审批人可单独撤销其中任一份凭证，撤销对该凭证之后的兑换生效，并记入审计。

验收时，为同一执行方准备一份未使用的一次性授权凭证和一份仍有次数的租约。审批人应能在同一授权清单中查到两者。先撤销一次性凭证，验证该凭证的兑换被拒绝，另一份租约仍可使用。再撤销租约，验证它的后续兑换也被拒绝，两条撤销审计事件各自关联正确的凭证编号。
