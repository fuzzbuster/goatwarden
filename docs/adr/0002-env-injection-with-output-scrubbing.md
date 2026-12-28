# Process-memory env injection with output scrubbing for MVP

Status: accepted

The Goatwarden CLI injects redeemed secrets directly into a child process's environment in memory, discards them when the process exits, and scrubs known secret values from stdout/stderr before returning output to the caller. Every Access Request must declare the exact command to be executed so an Approver can reject exfiltration commands (such as `env` or `echo $KEY`).

## Considered Options

- **Local Egress HTTP Proxy with placeholder substitution**: stronger isolation for HTTP APIs because real secrets never enter process memory, but only works for HTTP/HTTPS traffic and breaks non-HTTP CLI tools (`psql`, `ssh`, cloud CLIs, local SDK scripts). Deferred as a future layer.
- **Env injection + command-bound approval + output scrubbing** (chosen): works with any CLI tool or script, leaves nothing on disk, and pairs human command review with accidental-leak redaction.

## 命令行默认返回结构化回执

此项决定已实现，并通过首轮容器验收。运行命令（`goatwarden run`）默认向调用方的标准输出写入一份可由智能体直接解析的回执。目标命令已执行时，回执包含访问申请编号、审批结论、子进程退出码，以及分别脱敏后的标准输出和标准错误。进程退出码继续反映命令的实际执行结果。已受理的申请被拒绝时，回执给出申请编号和拒绝结论，明确目标命令尚未启动。

成功回执还应直接提供代理服务给出的放行依据和凭证类型。例如，人工首次签发租约时显示“人工批准、租约”，后续申请复用时显示“复用已有租约、租约”。智能体凭这一份回执就能区分两次执行。[放行依据与凭证类型](0009-centralized-authorization-decisions.md#成功申请的放行依据与凭证类型)

结构化回执对两个输出流各捕获最多 65,536 字节，并分别标明是否截断。直接连接终端或管道时，显式选择流式模式（`--stream`），将完整的脱敏输出实时送往对应的输出流。两种模式采用同一套审批、兑换和执行逻辑。

包含命令输出的回执交给发起任务的执行方。代理服务按申请编号记录执行方上报的退出码和耗时。[服务端执行回报约定](0011-command-result-tracking.md)

验收时让真实智能体分别用默认模式和显式流式模式发起任务。默认模式检查标准输出能整体解析，回执中的申请编号、审批结论、退出码和脱敏输出与此次调用一致。流式模式用管道读取目标命令的脱敏输出，并核对子进程退出码。
