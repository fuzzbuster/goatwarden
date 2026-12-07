package entstore_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/goatwarden/goatwarden/internal/ent"
	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/goatwarden/goatwarden/internal/store/entstore"
	_ "modernc.org/sqlite"
)

func TestOpenSQLiteAppliesVersionedMigrationsIdempotently(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "fresh.db")

	st, err := entstore.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite fresh: %v", err)
	}
	applied, err := st.AppliedMigrations(ctx)
	if err != nil {
		t.Fatalf("AppliedMigrations: %v", err)
	}
	if len(applied) != 1 || applied[0].Version != 1 || applied[0].Name != "0001_initial_ent_schema" {
		t.Fatalf("unexpected applied migrations: %+v", applied)
	}
	firstAppliedAt := applied[0].AppliedAt
	if err := st.Close(); err != nil {
		t.Fatalf("close first store: %v", err)
	}

	// Reopening must be idempotent and keep the recorded migration untouched.
	st2, err := entstore.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()

	applied2, err := st2.AppliedMigrations(ctx)
	if err != nil {
		t.Fatalf("AppliedMigrations reopen: %v", err)
	}
	if len(applied2) != 1 || !applied2[0].AppliedAt.Equal(firstAppliedAt) {
		t.Fatalf("expected idempotent migration record, got %+v (orig appliedAt=%v)", applied2, firstAppliedAt)
	}
}

func TestOpenSQLiteAdoptsLegacyMVPDatabaseWithoutDataLoss(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "legacy-mvp.db")

	// Simulate a legacy MVP SQLite database created directly via ent Schema.Create
	// with no schema_migrations table and existing Agent rows.
	rawDB, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatalf("open legacy sqlite: %v", err)
	}
	legacyClient := ent.NewClient(ent.Driver(entsql.OpenDB(dialect.SQLite, rawDB)))
	if err := legacyClient.Schema.Create(ctx); err != nil {
		t.Fatalf("legacy Schema.Create: %v", err)
	}
	createdAt := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	if _, err := legacyClient.Agent.Create().
		SetID("ag-legacy-1").
		SetName("legacy-agent").
		SetTags([]string{"prod"}).
		SetKeyPrefix("gw_ag_legacy12").
		SetKeyHash("hash_legacy_1").
		SetCreatedAt(createdAt).
		Save(ctx); err != nil {
		t.Fatalf("seed legacy agent: %v", err)
	}
	if err := legacyClient.Close(); err != nil {
		t.Fatalf("close legacy client: %v", err)
	}

	// Open with versioned entstore: must adopt seamlessly and preserve existing rows.
	st, err := entstore.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite adopt legacy DB: %v", err)
	}
	defer func() { _ = st.Close() }()

	applied, err := st.AppliedMigrations(ctx)
	if err != nil {
		t.Fatalf("AppliedMigrations: %v", err)
	}
	if len(applied) != 1 || applied[0].Version != 1 {
		t.Fatalf("expected version 1 migration recorded, got %+v", applied)
	}

	ag, err := st.GetAgentByID(ctx, "ag-legacy-1")
	if err != nil {
		t.Fatalf("load legacy agent after migration: %v", err)
	}
	if ag.Name != "legacy-agent" || len(ag.Tags) != 1 || ag.Tags[0] != "prod" {
		t.Fatalf("legacy agent data mutated: %+v", ag)
	}
}

func TestRunInTxRollbackAndConcurrentCASGrantConsumption(t *testing.T) {
	ctx := context.Background()
	st, err := entstore.OpenSQLite(ctx, filepath.Join(t.TempDir(), "tx.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = st.Close() }()

	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// Returning an error from RunInTx must roll back writes atomically.
	boom := errors.New("intentional rollback")
	err = st.RunInTx(ctx, func(ctx context.Context, tx store.Repository) error {
		if _, err := tx.CreateAgent(ctx, store.CreateAgentParams{
			ID:        "ag-rollback",
			Name:      "rollback-agent",
			Tags:      []string{"dev"},
			KeyPrefix: "gw_ag_roll0000",
			KeyHash:   "hash_rollback",
			CreatedAt: now,
		}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("expected boom error, got %v", err)
	}
	if _, err := st.GetAgentByID(ctx, "ag-rollback"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after rollback, got %v", err)
	}

	// Seed active agent, approved request, and one-shot grant, then race 16 concurrent CAS consumers.
	if _, err := st.CreateAgent(ctx, store.CreateAgentParams{
		ID:        "ag-1",
		Name:      "race-agent",
		Tags:      []string{"prod"},
		KeyPrefix: "gw_ag_race0000",
		KeyHash:   "hash_race",
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("create agent: %v", err)
	}
	if _, err := st.CreateAccessRequest(ctx, store.CreateAccessRequestParams{
		ID:         "req-1",
		AgentID:    "ag-1",
		SecretRefs: []string{"prod/KEY"},
		Mode:       store.AccessRequestModeCLI,
		Command:    []string{"./run.sh"},
		Status:     store.AccessRequestStatusApproved,
		ClientIP:   "127.0.0.1",
		ExpiresAt:  now.Add(5 * time.Minute),
		CreatedAt:  now,
	}); err != nil {
		t.Fatalf("create access request: %v", err)
	}
	if _, err := st.CreateGrant(ctx, store.CreateGrantParams{
		ID:              "grant-1",
		RequestID:       "req-1",
		AgentID:         "ag-1",
		Mode:            store.GrantModeOneShot,
		ScopeSecretRefs: []string{"prod/KEY"},
		MaxUses:         1,
		RemainingUses:   1,
		ExpiresAt:       now.Add(time.Minute),
		CreatedAt:       now,
	}); err != nil {
		t.Fatalf("create grant: %v", err)
	}

	const workers = 16
	var winners atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range workers {
		wg.Go(func() {
			<-start
			err := st.RunInTx(ctx, func(ctx context.Context, tx store.Repository) error {
				ok, err := tx.CASConsumeOneShotGrant(ctx, "grant-1", now.Add(5*time.Second))
				if err != nil {
					return err
				}
				if !ok {
					return store.ErrConflict
				}
				okReq, err := tx.CASConsumeAccessRequest(ctx, "req-1")
				if err != nil {
					return err
				}
				if !okReq {
					return store.ErrConflict
				}
				winners.Add(1)
				return nil
			})
			if err != nil && !errors.Is(err, store.ErrConflict) {
				t.Errorf("unexpected tx error: %v", err)
			}
		})
	}
	close(start)
	wg.Wait()

	if winners.Load() != 1 {
		t.Fatalf("expected exactly 1 CAS winner, got %d", winners.Load())
	}
}
