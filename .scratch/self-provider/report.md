# 本地加密 provider 实现与验收

Status: completed

## 交付目标

Goatwarden 在无需 Infisical 或 Bitwarden 后端时保存密码、AK/Secret 和 TOTP，并继续使用 Broker、审批、Grant 和审计。CLI、Admin API 和现有 HTMX Web 已接通单条管理与增量导入。

## 最终行为

- 正式类型为 `provider.type: local`。独立 SQLite 数据库保存 AES-256-GCM 密文，AAD 绑定引用、类型和版本。
- 启动从独立文件或环境变量读取密钥并校验。错误密钥不会解锁空库或已有库，也不会覆盖已有数据。
- 普通秘密和 TOTP 按需临时解密，无明文条目缓存。TOTP 只返回当前验证码和到期时间。
- 单条更新与删除校验版本。删除后保留版本计数，重建不会接受旧版本写入。
- JSON/.env 增量导入原子执行，新增或更新变化条目，未变化跳过，缺失条目保留。预览不改变秘密。
- 管理操作使用 Approver 权限。Agent 继续走发现、策略、审批和授权兑换。
- 录入、更新、删除、查询、查看、复制用途、TOTP 生成、导入摘要及明细、初始化和锁定，以及失败、拒绝、冲突和未变化结果均进入现有 Audit Event 日志。
- 数据变更与审计 outbox 同事务保存。稳定事件 ID 保证归并重试不重复推进审计哈希链。归并失败明确返回错误。
- Agent 发现记录实际 Agent ID 和 IP，兑换记录条目版本。邮箱与中文 Approver ID 保留。
- 手机 Secrets 列表采用纵向条目，引用与 Edit/Delete 操作直接可见；桌面保留表格布局。

内容和导入源上限为 1 MiB，导入最多 4096 条，整批值总量不超过 1 MiB；HTTP/Web 编码请求上限为 8 MiB。超限 Web 请求不会生成 multipart 明文临时文件。

## 验证与版本绑定

| 验证 | 实际源码或二进制来源 | 结果 |
| --- | --- | --- |
| 全仓 `go test -race -count=1 ./...` | `0abc35509a702622a3500d462aa400a093a08d1a` | PASS |
| `go vet ./...` | `0abc35509a702622a3500d462aa400a093a08d1a` | PASS |
| macOS arm64 `CGO_ENABLED=0` 构建 | `0abc35509a702622a3500d462aa400a093a08d1a` | PASS |
| Linux arm64 `CGO_ENABLED=0` 构建 | `0abc35509a702622a3500d462aa400a093a08d1a` | PASS，ELF 静态链接 |
| 真实 CLI/API/重启/损坏密文/Grant 重试 | `0abc35509a702622a3500d462aa400a093a08d1a` 的 binary | PASS |
| 真实 agent-browser HTMX 流程 | 脚本 `2d4ab3650c2c46c456211ec9c634d0d451036fe3`，binary `0abc35509a702622a3500d462aa400a093a08d1a` | PASS |
| 浏览器操作后审计链与 outbox | 同一 binary | PASS，哈希链有效且无待归并记录 |
| 独立 Compose 静态配置 | `docker-compose.local.yml` | PASS |

`0abc355` 之后只增加浏览器验收用例及本报告相关文档，没有修改功能代码。本报告不把较早执行改写为当前 HEAD 实跑。

真实 CLI/API 验证单条新增、读取元数据、查看、复制用途、更新、CAS 冲突、Namespace 隔离、无权限访问、JSON 和 .env 导入、预览、原子失败、重复导入、TOTP 独立 RFC 6238 计算、人工审批、重启、错误密钥、实际密文损坏，以及同一 Grant 修复后重试。检查 SQLite、WAL、日志、默认输出和审计中的测试秘密。

真实浏览器验证登录、导航、录入、已有秘密默认隐藏、查看、普通秘密与 TOTP 复制反馈、倒计时、更新、冲突提示与输入保留、搜索、导入预览和执行、删除、审计筛选、手机操作可见性和手机编辑入口。浏览器 JavaScript 错误记录为空。

## 原始回执

最终回执目录为 `/private/var/folders/4y/nynfps5j5c59369bz3yr534h0000gn/T/goatwarden-local-e2e-qycrmdef/`。

- `acceptance.json` 保存实际 source SHA、binary SHA256 和 CLI/API 断言结果。
- `browser-acceptance.json` 保存浏览器脚本 SHA、Broker 来源 SHA、binary SHA256 和浏览器断言结果。
- `final-audit-verification.json` 保存审计链、outbox、浏览器错误及导入值未进入审计的检查结果。
- `broker.log`、`cli.log`、`browser.log` 和 `final-audit.json` 保存原始运行证据。所有凭据为合成测试数据，目录受权限保护。
- [桌面截图](/private/var/folders/4y/nynfps5j5c59369bz3yr534h0000gn/T/goatwarden-local-e2e-qycrmdef/secrets-desktop.png)、[手机截图](/private/var/folders/4y/nynfps5j5c59369bz3yr534h0000gn/T/goatwarden-local-e2e-qycrmdef/secrets-mobile.png)、[手机编辑截图](/private/var/folders/4y/nynfps5j5c59369bz3yr534h0000gn/T/goatwarden-local-e2e-qycrmdef/secrets-mobile-edit.png)来自最终 binary。
- 全仓 race 原始日志为 `/tmp/goatwarden-local-final-race-0abc355.log`。

早期 CLI 文档参数失败保留于 `goatwarden-local-e2e-aq82g5ji/`。浏览器工具的 URL 匹配、定位和视口外点击失败及首轮通过结果保留于 `goatwarden-local-e2e-d_7d19zu/`。文档和脚本已修正，最终结果以本节最终回执为准。

## 修复与边界

实现与复测覆盖系统审计 ID、首次初始化中断恢复、邮箱/中文身份、Agent 发现身份、编码大小限制及拒绝上传时不落盘。实际截图发现手机操作隐藏，已调整为纵向布局并通过真实手机编辑验证。

解密密钥在 Broker 运行期间保持可用，秘密明文只用于当前操作。应用清理可控的字节缓冲区和引用，但 Go 字符串、HTTP、浏览器及子进程副本由各自运行时管理，不能保证每份副本即时物理归零。输入文件由用户提供，不属于应用生成的加密存储。

复制审计证明服务器按复制用途发放了值，实际剪贴板结果由浏览器反馈。Bearer 入口记录 `api`，真实 Web 会话记录 `web`；客户端自称 CLI 不构成可信身份来源。

## 工作方法

Foundational Thinking 与 Model the Domain 决定先定义条目、版本、生命周期及操作结果。Separate Before Serializing Shared State 决定按模块分工并由单一 owner 装配。Boundary Discipline 决定在配置、JSON、文件和表单入口校验并脱敏。Make Operations Idempotent 决定审计稳定 ID、重放去重和删除后保留版本。Experience First 决定修复手机操作可见性。Prove It Works 与 Test Behavior, Not Implementation 决定使用实际 HTTP、binary、数据库及浏览器结果验证。

所有实现 worker 已结束，本次测试 Broker 和浏览器已关闭。使用文档见 [本地 provider](../../docs/local-provider.md)与 [Admin API](../../docs/local-provider-api.md)。

## 清理范围错误

主线程最终清理误用了全局 `agent-browser close --all`，额外关闭了 `inkstone-issues-mobile-r2`、`inkstone-issues-mobile`、`inkstone-share-baseline` 和 `inkstone-editor-issue`。检查时前两个会话进程仍在运行；后两个没有保存状态，原页面尚未恢复，已请求用户提供原地址。

已按 Encode Lessons in Structure 增加 `e2e/local_cleanup.py`。它只根据一个验收目录的回执关闭精确配置路径的 Broker PID，以及受限定前缀保护的记录浏览器会话。后续清理不使用全局关闭命令。
