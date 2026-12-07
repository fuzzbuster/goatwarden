# 01: Backend layering, Store abstraction & versioned SQLite migrations (B1)

**What to build:** Decouple Goatwarden's backend into three strict layers—Transport (`internal/api` + `internal/webui`), Domain Service (`internal/broker`), and Persistence (`internal/store` + `internal/store/entstore`)—while introducing explicit versioned SQLite migrations and `BEGIN IMMEDIATE` write transaction support with zero behavioral regressions.

**Blocked by:** None

**Status:** resolved

- [x] `internal/store` defines pure Go domain records (`Agent`, `AccessRequest`, `Grant`, `AuditEvent`, filters, and CAS/tx contracts) and a `Store` interface without exposing `ent` types.
- [x] `internal/store/entstore` implements `store.Store` using `ent` + Pure Go SQLite (`modernc.org/sqlite`), is the sole package importing `internal/ent`, runs versioned SQLite migrations (`schema_migrations`) smoothly on both fresh and legacy MVP databases, and executes `RunInTx` with `BEGIN IMMEDIATE` write transactions.
- [x] `internal/broker` is refactored into a pure domain service (`Service`) depending only on `store.Store`, `provider.SecretProvider`, `policy.Evaluator`, `PendingNotifier`, and `clock.Clock`—importing neither `echo` nor `internal/ent`.
- [x] `internal/api` owns the Echo REST HTTP server, Bearer/session auth middleware, JSON DTOs, and route handlers delegating exclusively to `broker.Service`.
- [x] `internal/webui` and `internal/cli` wire cleanly against `broker.Service` + `api.Server` without importing `internal/ent`.
- [x] All existing HTTP, WebUI, Notifier, CLI, and deploy tests plus new Store/migration tests pass under `CGO_ENABLED=0 go test -count=1 ./...` and `go test -race -count=1 ./...`.

## Comments

- Completed B1 backend layering refactor and verified with `CGO_ENABLED=0 go build ./...`, `go vet ./...`, `CGO_ENABLED=0 go test -count=1 ./...`, `go test -race -count=1 ./...`, and automated AST import boundary test `TestBackendLayerImportBoundaries`.
