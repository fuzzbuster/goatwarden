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
