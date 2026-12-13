# Goatwarden 架构简化执行结果

目标是减少重复规则和审批读取成本，保留现有授权、安全边界和用户行为。

## 已完成

- Bitwarden 字段选择器由 `internal/provider/bitwarden_fields.go` 定义一次。YAML 和直接构造两个边界继续校验，完整错误文案、空白和大小写行为保持。TOTP 算法未改。
- 策略接口只返回完整 `EvalResult`，删除可选 `DetailEvaluator`、Decision-only `Evaluate` 和 Broker 的 Lease 推导回退。所有消费者已迁移，核心评估和发现算法未改。
- CLI 和 MCP 共用兑换后的环境构建、子进程执行和完成上报。CLI 的流式输出、stdin、信号和原始错误保留。MCP 的目录、截断、结构化输出和错误脱敏保留。
- 请求列表按每批最多 500 个 ID 补齐扩展字段。单条和批量共用解码，匹配 Grant 的可读性恢复有独立职责。直接 Grant 优先、撤销、缺失和坏 JSON 的已有行为保留。
- 删除未读取的 `compiledRule.name`、`approvalsPageData.NowUTC` 和 8 行重复源码注释。
- README 和 ADR-0004 说明 Infisical 发现时实际接收目录值的边界。保留现有适配器。

## 保留与后续范围

SSE、三秒队列刷新与长轮询保留。队列事件可以丢弃满缓冲的更新，定时刷新仍承担恢复和倒计时。Request/Grant 分离、CAS 与审计同事务、限流、Provider 边界、CSRF 和输出脱敏保留。没有数据库迁移，没有改变部署依赖，没有删除生成的 Ent API。

Infisical 原始目录读取仍在。官方 V3 有隐藏值和单键接口，但固定官方源码 `ea7b2461f40b32835afaf284dde10e9a9132e9f5` 的 legacy project 路径忽略隐藏值参数。不能仅凭接口参数承诺上游最小读取。本轮真实 E2E 验证现有兼容路径，没有验证替换接口。Lease 目录绑定仍不作为已有安全保证。

## 性能与工作量

测量基线为 `80ae5702209bed78bce546cc18ead0b2c07cc7a1`，候选为 `35de106`。在 macOS arm64 / Apple M3 Pro / Go 1.27.5 上运行 A1,B1,A2,B2 到 A5,B5。每个修订每轮测 9 个工作量，`-benchtime=200ms -benchmem`。测试输入、完整结果和 HTTP JSON 相同。90 个样本均无执行或查询错误。

| 100 条请求的操作 | 原始中位数和范围 | 候选中位数和范围 | SQL/次 | 分配字节/次 |
| --- | --- | --- | --- | --- |
| Store 列表 | 3.084 ms，2.872 至 3.386 | 0.734 ms，0.694 至 0.784 | 269 至 8 | 960043 至 417914 |
| Broker 审批列表 | 3.099 ms，2.968 至 5.134 | 0.750 ms，0.700 至 0.801 | 270 至 9 | 1008472 至 466356 |
| 完整审批 HTTP 处理 | 3.248 ms，3.032 至 3.436 | 0.961 ms，0.859 至 1.399 | 270 至 9 | 1270385 至 630256 |

HTTP 处理包括认证、路由、业务读取和 JSON，完整响应为 57792 字节。它不包含网络往返和 HTML 渲染。该路径的延迟中位数下降 70.4%，分配量约下降 50.4%。原始 CPU 采样中 `database/sql.(*DB).QueryContext` 累计占 54.28%，对应实际重复 SQL 查询。采样单独运行，不计入上述延迟样本。

0 条和 1 条请求的延迟区间重叠，不宣称提速。HTTP 分配量分别增加约 49 和 212 字节/次。详细范围见 [measurements.json](measurements.json)，全部样本见 [samples.tsv](samples.tsv)。

## 复杂度和维护成本

字段判定规则由两份收敛为一份。Lease 资格的兼容回退由一处变为零处。兑换后的执行编排由两份收敛为一份。错误文案仍在两个边界保持各自格式。

手写生产 Go 源码按 `internal/` 下排除 `_test.go` 和 `internal/ent/` 的口径统计，16827 行变为 16905 行，净增加 78 行。列表批处理净增加 108 行，其他生产改动净减少 30 行。新增一个 24 行的共享规则文件。没有为了代码删除比例移除安全校验。

新增行为测试和测量代码需要维护。它们已经用于原始版/候选版等价验证和真实工作量测量。维护收益是减少规则维护位置和授权解释路径，不是已测得的人工工时下降。

## 验证身份与证据

- 原始 `80ae570` 的 `CGO_ENABLED=0 go test -count=1 ./...` 通过。
- 汇总生产代码 `d970b56` 的全仓测试、`go vet ./...` 和 `go test -race -count=1 ./...` 通过。
- `35de106` 的原始/候选同一行为测试和 5 组交错测量通过。该提交相对 `d970b56` 仅增加 HTTP benchmark、测量脚本和修正文档；生产 Go 代码相同。
- 真实 Infisical、Broker 容器、CLI、Web UI、Standard Webhooks 和 MCP 的 16 组 E2E 在 `35de106` 通过。测试脚本已经清理自建容器、数据卷和临时凭据。
- 真实 Vaultwarden 的 8 组 E2E 在 `35de106` 通过，包括 PBKDF2/Argon2id、组织与逐 cipher 密钥、独立 RFC 6238 TOTP、异常 TOTP 的 502 与日志脱敏、SQLite 无明文值。测试脚本已清理自建栈。
- 独立通用审查对 `80ae570..0c5c405` 未发现确证 P0/P1/P2 回归。随后依据独立注释审查提取匹配 Grant 读取职责，删除重复注释。最终增量复核覆盖 `0c5c405..35de106` 和全部测量日志，未发现确定的应用回归。测量脚本重用输出目录的风险已修复并验证，原成功数据未被修改。

首轮列表测试夹具使用自定义时区名直接写入数据库，导致驱动时间解析失败。真实 CAS 持久化会先转 UTC。夹具已按该方式修正，旧新版本同一逻辑瞬间通过；原失败记录保留，没有放宽返回值断言。

决策记录同时归档在 [decisions.tsv](decisions.tsv)。原始执行回执在 `/tmp/goatwarden-refactor-20261213/receipts.json`，保留原始命令、完成状态、退出码和本会话 transcript 来源。原始测量、CPU 采样、审查和 E2E 日志位于 `/tmp/goatwarden-refactor-20261213/`。版本绑定测试报告位于 `/tmp/unit_test/fuzzbuster/goatwarden/` 的本次四个触发目录，均正式收尾。

## 复查与回滚

```sh
python3 -B .scratch/architecture-simplification/compare.py --output /tmp/goatwarden-compare-review
CGO_ENABLED=0 go test -count=1 ./...
go vet ./...
go test -race -count=1 ./...
```

`compare.py` 创建并清理自己拥有的隔离 worktree，使用候选提交的同一测试文件验证两边。默认比较 `80ae570` 和运行时 `HEAD`，日志写入指定的新目录或空目录。非空输出目录会被拒绝，避免失败重跑混用旧结果。它不更新当前分支。

每一项在独立本地提交中。回滚按提交栈逆序执行 `git revert`，不需要回滚数据库、变更 Secret Provider 或恢复凭据。源码提交尚未推送。

## 原则如何改变了选择

- Laziness Protocol 选择现有 Provider 包共享字段规则，没有新增依赖或通用配置框架。
- Boundary Discipline 保留 YAML、构造、CLI 和 MCP 边界各自的诊断与安全行为。
- Migrate Callers Then Delete Legacy APIs 一次迁移完整结果消费者后删除旧接口，没有兼容分支。
- Sequence Work into Verifiable Units 把执行、字段、策略和列表分别归档并验证，再做汇总验证。
- Explain the Number 要求五组交错、完整输出、查询和错误计数，拒绝对小列表宣称提速。
- Prove It Works 要求真实子进程、真实 Provider 容器和已保存日志，拒绝把静态接口参数视为实际安全效果。

## 重构后的遗留清理（2026-12-13）

目标是删除已经失去消费者的遗留代码，保留安全边界和业务行为。本节是上一轮之后的独立清理，不改写上文的性能、真实 Provider E2E 或测试版本。

本轮收尾的分配检查原始输出如下。完整 prepare 输出保存在 `/tmp/goatwarden-legacy-evidence/prepare-final.log`。

```jsonl
{"allocation_check": {"items": 1, "measured": 0, "excluded": [{"id": "allocation-1", "status": "not_applicable", "source": "a9cfebb:internal/cli/run.go:315", "reason": "Deleted function only forwards unchanged arguments with a constant empty workingDir; runChildProcessWithDir body is unchanged and no allocation or capacity expression was edited."}], "pending": 0}}
{"allocation_inputs": "complete", "items": 1}
```

| 删除项 | 调用证据和影响 | 验证与恢复 |
| --- | --- | --- |
| `runChildProcess`，12 行 | 生产已直接调用 `runChildProcessWithDir`。唯一消费者为取消测试；将测试迁移到同一实现，显式传入原包装固定的空目录，其他实参与断言逐字不变。 | 真实子进程取消测试通过，保留 SIGKILL、退出码及退出时限断言。回滚本次提交同时恢复包装和旧测试调用。 |
| `internal/ent/enttest`、`internal/ent/hook`、`internal/ent/runtime`，329 行 | 没有生产或实际测试消费者。第三包只含版本元数据，唯一引用来自一并删除的 enttest。15 个实际程序及测试包的依赖图共 567 项，三个包均不可达。 | 全仓 race、生产构建、vet 通过。回滚本次提交恢复三个文件，无数据库或依赖变更。 |

五个源码与测试文件共删除 342 行、新增 1 行，净减少 341 行；旧包装由 1 个变为 0 个，未使用辅助包由 3 个变为 0 个。没有新增抽象、规则或依赖。本轮未测性能，不能据此宣称延迟、构建速度或二进制体积改善；可靠性证据是既有行为验证通过。维护上减少一个调用层和三个无消费者包。

保留 `internal/ent/runtime.go` 的实际初始化、schema、migrate、CRUD、`BuildServer` 装配测试入口和安全测试辅助函数。独立扫描没有发现其他确证可删的手写函数或内部包。导入证据见 `/tmp/goatwarden-legacy-evidence/imports.txt`，独立静态审查见 `/tmp/goatwarden-legacy-evidence/review.md`，未发现确定回归。

本轮实际执行在隔离工作区 `/tmp/goatwarden-legacy-cleanup-20261213`，身份为基线 `a9cfebb63d65746f7cafaa774a0af1dc0f0ffabf` 加未提交源码差异，源码 diff SHA-256 为 `0e74ab164d06ffb4b53d948653eadb33cbc27865b5ec34a714f87b416ea809e8`。提交前已逐个核对当前源码和测试哈希与执行回执一致，不能把这些执行改写为提交后重新运行。

| 实际检查 | 结果与执行回执 |
| --- | --- |
| `go test -race -count=1 -json -coverprofile=… ./...` | 退出 0，137 个顶层测试、430 个含子测试的 pass 事件，无 fail 或 skip；执行 `ebb007cf-b2e1-4202-bdc3-f738130fe28c`。 |
| `CGO_ENABLED=0 go build -o /tmp/goatwarden-legacy-evidence/goatwarden ./cmd/goatwarden` 与 `go vet ./...` | 均退出 0；执行 `ba659e5c-fcd5-4009-9dde-d5ec764aae4c`。 |
| 取消用例定向复验与分配不适用判定 | 用例通过，实际耗时 2.01 秒；执行 `ffff59e7-d8a8-49a0-9dae-2dc8a8c75dbf`，分配检查 pending 为 0。 |

以上回执位于 `/tmp/unit_test/fuzzbuster/goatwarden/cc8d4c9e-92c9-4b13-810b-c175f9fd6fa1/run/<执行编号>/`。正式单测报告已经 published，只有本轮迁移的 1 个用例计入修改统计，1 pass、0 fail/error/skipped，`internal/cli/run.go` 的全仓 profile 覆盖率为 84.1%。报告位于同一 trigger 的 `artifact/test_report.json` 与 `artifact/ut_test_report.md`。

Ent 默认模板在重新生成时会恢复三个辅助包。本次没有为阻止再生成新增配置或流程；未来实际需要生成时，应重新核对使用范围。回滚仅需 revert 本次清理提交。

Laziness Protocol 将删除限定为有调用证据的最小范围；Migrate Callers Then Delete Legacy APIs 使唯一测试调用与旧包装在同一批迁移；Prove It Works 要求真实取消行为、构建、race、vet 和源码哈希相互对应。
