# GoatWarden performance and regression verification

## Migration structure

Ent defines the ordinary tables and field types under `internal/ent/schema`. The generated code handles CRUD, relations, and queries in the existing SQLite adapter. Migration 1 uses Ent to bootstrap the database. The versioned migration runner applies later schema and data changes.

Migration 5 adds an indexed projection of the Secret References already stored in Audit Events. The migration builds the table, backfills existing events, creates the maintenance triggers, and records the applied version in one SQLite transaction. The exact-reference filter adds a parameterized subquery to the Ent query. SQLite keeps the index in sync when older Broker builds append events. [Migration SQL](../../internal/store/entstore/0005_audit_secret_ref_index.sql)

The Ent Audit Event metadata type reads numeric JSON tokens exactly. This Go type change keeps the same SQLite JSON column. Regenerate the Ent code using the repository's Ent version and a temporary tool module file.

```sh
ent_tool_dir=$(mktemp -d)
cp go.mod go.sum "$ent_tool_dir/"
go run -mod=mod -modfile="$ent_tool_dir/go.mod" entgo.io/ent/cmd/ent generate ./internal/ent/schema
rm -rf "$ent_tool_dir"
```

## Measurements

Medians of five alternating samples on Apple M3 Pro, Go 1.27.5, and `-cpu=4`. The baseline is commit `a27aa93`.

| Workload | Original Ent | Ent with audit index | Change |
| --- | ---: | ---: | --- |
| Exact audit lookup across 20,000 events, 20 matches, 10 returned | 54.974 ms | 124.536 µs | 441× faster |
| Append one Audit Event with two Secret References | 115.381 µs | 151.995 µs | 32% higher latency |

The exact audit lookup allocated 34,409,110 → 49,059 bytes per operation. The append benchmark includes maintenance of two indexed reference pairs per event. Exact lookup times reflect this selectivity and page size.

For comparison, extract `git archive a27aa93` into a temporary directory and copy `internal/store/entstore/audit_query_bench_test.go` from the changed tree to the same path in that directory. Run from each tree.

```sh
go test -run '^$' -bench '^Benchmark(QueryAuditByExactSecretRef|AppendAuditEvent)$' \
  -benchmem -benchtime=250ms -cpu=4 ./internal/store/entstore
```

## Behavior and compatibility

- The MVP migration test uses the original Ent schema to create its legacy fixture. The migration preserves the existing Audit Event and makes its references searchable. The failure test confirms that SQLite rolls back schema changes and the version marker before retry.
- A version 4 database created from `a27aa93` was opened with migration 5. Exact search and hash chain verification produced byte-identical results across the upgrade. The version 4 Broker then appended a second event, and the version 5 Broker returned both through the index with the same verified chain head.
- The complete Go race suite, `go vet ./...`, and 76 live encrypted local-provider checks passed. Audit index parity and exact JSON integer round trips also passed independent fuzz runs after the Ent restoration.
- Z3 checked the initial state, inductive transition preservation, and four consequences for committed Grant and Access Request transitions. The model also produced a counterexample for inferring redemption from a completion event. [Formal model and assumptions](invariants.md)

## Historical coverage

The repository has 70 reachable commits, including merges. Generated properties cover the following fixes and contracts.

| History | Coverage added |
| --- | --- |
| `daf094d`, `8df1f8f`, `aa216f5` | Generated Access Request lifecycle traces exercise late decisions, ownership, completion, failed fetches, and replay. Cross-Broker transactions exercise shared Grant capacity and rollback of audit and use counts. |
| `8e43c04`, `8df1f8f` | Generated case and whitespace variants check policy denial formatting. Generated credential environment names check omission and reservation. |
| `51e167e`, `aa216f5` | Generated output partitions compare streaming scrubbing of raw and encoded values with a whole-input reference. The live MCP suite checks the failed command exit code and associated completion audit. |
| `4282661` | Generated interpreter commands check argument boundaries, including redemption of Access Requests saved under the old matching rule. Existing tests exercise risk escalation and explicit command scopes. |
| `2a64186`, `80ae570` | Generated JSON casing and malformed UTF-8 exercise rejection and safe errors. Generated RFC 6238 periods and instants exercise code stability and RFC 3339 expiry bounds. Live Vaultwarden covers malformed provider data and redacted errors. |
| `0abc355`, `5884aa2`, `71c20bf`, `ac66502`, `2d4ab36` | Real browser checks cover the mobile viewport matrix, scoped generated fixture names, state-based HTMX waits, and TOTP copy. |

Process termination and shutdown timing, CLI Lease display wording, deployment, transport callbacks, and test-runner cleanup still rely on specific test cases or live suites. Complete historical property conversion and a whole-program proof remain open.

## 首批授权与执行回执验收

2026 年 12 月 28 日，在主分支基线（`07130da`）上验证了当时的工作区代码。单实例容器从项目的生产构建文件生成，本地加密密钥库存放合成测试条目。本次编程智能体使用同源命令行程序提交任务，并在独立浏览器会话中实际登录审批页、签发租约。待审批时网页与命令行显示同一申请编号。

| 场景 | 申请编号 | 实际结果 |
| --- | --- | --- |
| 网页人工签发租约 | `abce6e75-ef38-43ca-b1c0-67f5bd520ea6` | 放行依据为人工批准，凭证类型为租约，子进程退出码为 0。 |
| 同一命令再次运行 | `7f53a926-070d-461a-86a1-a0f6ca9a1c00` | 放行依据为复用已有租约，两次指向同一份凭证（`58dff9d8-5bd6-4843-997d-d26ed39ed571`）。 |
| 策略直接拒绝 | `1c46d003-a632-4e4a-8510-04ea6c2520b7` | 命令行退出码为 77，拒绝回执含申请编号。执行方能查到拒绝记录，审计按编号对应，待办为空。 |

两次成功回执、各自的兑换事件和完成事件逐条一致。第三次显式流式调用也通过，租约总计扣减三次。检查两份数据库、服务日志和命令回执，均未发现合成密钥明文。容器重启后，前两次申请的放行依据和已兑换状态仍可查询。

在同一智能体工具会话中同时运行两个测试子进程。主动取消第一项后，该进程处理了停止请求并以 37 退出。第二项独立完成并以 0 退出。两条完成审计均与实际退出码相符。另一个等待审批的调用在取消后收到迟到的批准，其目标命令没有启动，会话随后仍能响应查询。

验证通过了全仓测试和竞态测试（各 30 个包、671 项）、静态检查和静态构建。容器镜像标识为 `sha256:79682c87f77a1c87edf7ef512fc75451500a09e50341ac934d0ae091a4ab82fc`。本轮实测使用内置加密密钥库。
