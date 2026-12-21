# 本地 provider 实现契约

Status: ready-for-agent

## 目标

交付无需外部秘密后端的本地加密 provider。保留 Broker、审批和审计，提供完整 CLI、Admin API 和现有 HTMX Web 管理，覆盖新操作的成功与失败审计。

## 已确认行为

- `provider.type: local`，配置 `provider.local.path` 与 `provider.local.key`。key 为 32 字节随机密钥的 64 位十六进制字符串，支持现有 env/file 引用。启动自动解锁，第一版不增加手动主密码流程。
- 独立 SQLite 秘密数据库，不能与审批数据库使用相同路径。按配置的 Namespace 隔离，local Namespace 不要求外部定位字段。
- 每条 `<namespace>/<KEY>` 对应普通秘密 `secret` 或 `totp`。AK/SK 分条保存。
- 磁盘、WAL 只保存密文。按需解密指定条目，无明文缓存。可控明文字节缓冲区及时清理，Go 字符串副本限制写入文档。
- 管理员主动查看或复制普通秘密；TOTP 仅返回当前验证码与到期时间，不提供种子读回。敏感响应 no-store，默认列表与编辑页面不包含已有秘密。
- 增量导入新增或更新变化条目，未变化跳过，不因缺失删除。JSON 与 .env，.env 只导入普通秘密。重复输入引用拒绝，空值规则显式一致。
- 单条更新和删除使用版本校验。JSON 导入允许指定 expected_version，明确校验并发冲突。批量变更原子执行，验证失败不产生部分写入。
- 整批导入既有摘要也有逐条结果，预览无秘密变更。秘密不出现在默认命令输出、错误、日志或审计。

## 数据结构

元数据包含 `secret_ref`、`namespace`、`key`、`kind`、`version`、`updated_at`。写入包含 `secret_ref`、`kind`、`value`、`expected_version`。新增 expected_version 为 0，旧条目更新携带其版本。导入结果包含 operation_id、各条目 result 与前后版本、整批计数。

加密使用标准库 AES-256-GCM 与随机 nonce，AAD 绑定引用、类型与版本。初始化时保存加密校验记录，错误密钥即使数据库无条目也必须拒绝。文件权限 0600，保留 CGO_ENABLED=0。

复用 TOTP 算法，提取为 `internal/totp`，Bitwarden 与 local 同时迁移。保留已有 RFC 6238 行为与错误脱敏，不能复制第二套算法。

## 管理入口建议

下面的路径与字段作为文档和独立验收的共同契约。需要调整时先发消息同步。

- GET `/v1/admin/secrets?namespace=&q=` 列表。
- GET `/v1/admin/secrets/item?ref=` 元数据。
- PUT `/v1/admin/secrets/item` 写入 JSON。
- DELETE `/v1/admin/secrets/item?ref=&expected_version=`。
- POST `/v1/admin/secrets/reveal`，JSON 为 secret_ref 与 purpose=view/copy。TOTP 返回验证码与 valid_until。
- POST `/v1/admin/secrets/import`，JSON 为 entries 与 dry_run。
- CLI `goatwarden admin secrets list|show|set|delete|reveal|import`。set 从 stdin 或文件读取值，禁止以命令行 value 参数传秘密。JSON import 接收 `{ "entries": [...] }`，.env 要求指定 Namespace。
- Web `/secrets` 管理入口及新增、编辑、导入、删除确认、主动查看/复制与 TOTP 倒计时。沿用现有 HTMX、模板、样式、登录与 CSRF。只有 local provider 显示入口，其他 provider 不可写。

## 审计契约

所有本地操作使用共同动作清单。审计包含操作 ID、引用、类型、前后版本、操作者、受校验来源、时间、IP 和结果。新增、更新、删除、元数据查询、查看、复制用途、TOTP 生成、初始化/关闭、导入预览/执行/明细，以及失败、拒绝、冲突、未变化均覆盖。

审计字段采用允许清单，不保存值、密钥、种子、验证码、完整请求体或原始导入内容。非法输入不能进入引用或错误字段。Agent 使用本地 provider 的成功兑换继续进入现有 Grant 审计，同时关联本地条目版本，失败记录固定分类。

变更与本地审计 outbox 同事务持久化。归并到现有 Audit Event 哈希链时使用稳定事件 ID 去重，启动恢复和后续操作均可重试。归并失败不能静默忽略，不能向用户声称完整成功。元数据查询及主动返回秘密的操作也必须有可靠审计。认证与 CSRF 拒绝使用安全的操作者标识与固定错误分类记录。

现有 Audit API、CLI 和 Web 可查询新事件，Web 事件筛选来自完整统一清单。

## 文件所有权与检查点

- Feature owner 拥有 `internal/` 所有功能代码与对应测试、必要依赖修改。可按明确不重叠路径委派子 worker；共享契约和装配文件由 owner 串行修改。
- 主线程拥有 `.scratch/self-provider/`、`docs/`、README、`deploy/` 示例、`PRODUCT.md`、`DESIGN.md` 与 `e2e/local*` 独立验收。不得覆盖其他人的修改。
- Blocking first steps。先固定数据与管理契约，之后才能并行写代码。
- Independent workstreams。provider 和管理内核完成后，CLI 与 HTMX Web 可按不重叠文件分工。
- Shared mutable state。local provider 唯一拥有秘密、版本与 outbox；传输入口共用同一服务操作。
- Smallest safe decomposition。一个 owner 负责贯通 feature，主线程独立审查与验收。先存储及兑换，再接入入口，逐单元验证。

## 验证要求

公开行为测试覆盖重启持久化、错误密钥、密文交换/损坏、隔离、CAS、重复增量、原子失败、TOTP RFC 向量与 60 秒参数、审计失败恢复去重、无秘密泄漏、鉴权/CSRF、全部管理入口。跑全仓 go test -race、go vet 与静态构建。主线程另跑真实 binary、HTTP 和 agent-browser 验收。

不创建 PR、不推送、不部署。提交由主线程完成。完成后报告改动、实际测试、已知限制和准确 CLI/API 契约。
