package entstore_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/goatwarden/goatwarden/internal/ent"
	"github.com/goatwarden/goatwarden/internal/ent/auditevent"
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
	if len(applied) != 7 ||
		applied[0].Version != 1 || applied[0].Name != "0001_initial_ent_schema" ||
		applied[1].Version != 2 || applied[1].Name != "0002_audit_hash_chain_and_complete_guard" ||
		applied[2].Version != 3 || applied[2].Name != "0003_lease_grants_and_im_messages" ||
		applied[3].Version != 4 || applied[3].Name != "0004_request_risk_metadata" ||
		applied[4].Version != 5 || applied[4].Name != "0005_audit_secret_ref_index" ||
		applied[5].Version != 6 || applied[5].Name != "0006_request_approval_source" || applied[6].Version != 7 || applied[6].Name != "0007_command_reports" {
		t.Fatalf("unexpected applied migrations: %+v", applied)
	}
	firstAppliedAt := applied[0].AppliedAt
	if err := st.Close(); err != nil {
		t.Fatalf("close first store: %v", err)
	}

	// Reopening must be idempotent and keep the recorded migrations untouched.
	st2, err := entstore.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()

	applied2, err := st2.AppliedMigrations(ctx)
	if err != nil {
		t.Fatalf("AppliedMigrations reopen: %v", err)
	}
	if len(applied2) != 7 || !applied2[0].AppliedAt.Equal(firstAppliedAt) {
		t.Fatalf("expected idempotent migration record, got %+v (orig appliedAt=%v)", applied2, firstAppliedAt)
	}
}

func TestOpenSQLiteAdoptsLegacyMVPDatabaseAndBackfillsAuditChain(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "legacy-mvp.db")

	// Simulate a legacy MVP SQLite database created directly via ent Schema.Create
	// with no schema_migrations table, existing Agent rows, and legacy AuditEvents.
	rawDB, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatalf("open legacy sqlite: %v", err)
	}
	legacyClient := ent.NewClient(ent.Driver(entsql.OpenDB(dialect.SQLite, rawDB)))
	if err := legacyClient.Schema.Create(ctx); err != nil {
		t.Fatalf("legacy Schema.Create: %v", err)
	}
	createdAt := time.Date(2026, 12, 1, 9, 0, 0, 123456789, time.UTC)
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
	if _, err := legacyClient.AuditEvent.Create().
		SetID("ev-legacy-1").
		SetEventType("agent.created").
		SetActorType(auditevent.ActorTypeApprover).
		SetActorID("alice").
		SetSecretRefs([]string{"prod/LEGACY", "prod/LEGACY"}).
		SetMetadata(map[string]any{"agent_id": "ag-legacy-1"}).
		SetCreatedAt(createdAt).
		Save(ctx); err != nil {
		t.Fatalf("seed legacy audit event: %v", err)
	}
	if err := legacyClient.Close(); err != nil {
		t.Fatalf("close legacy client: %v", err)
	}

	// Open with versioned entstore: must adopt seamlessly, preserve existing rows,
	// and backfill a valid audit hash chain across legacy events.
	st, err := entstore.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite adopt legacy DB: %v", err)
	}
	defer func() { _ = st.Close() }()

	applied, err := st.AppliedMigrations(ctx)
	if err != nil {
		t.Fatalf("AppliedMigrations: %v", err)
	}
	if len(applied) != 7 || applied[0].Version != 1 || applied[1].Version != 2 || applied[2].Version != 3 || applied[3].Version != 4 || applied[4].Version != 5 || applied[5].Version != 6 || applied[6].Version != 7 {
		t.Fatalf("expected migrations 1..6 recorded, got %+v", applied)
	}

	ag, err := st.GetAgentByID(ctx, "ag-legacy-1")
	if err != nil {
		t.Fatalf("load legacy agent after migration: %v", err)
	}
	if ag.Name != "legacy-agent" || len(ag.Tags) != 1 || ag.Tags[0] != "prod" {
		t.Fatalf("legacy agent data mutated: %+v", ag)
	}

	legacy, err := st.QueryAuditEvents(ctx, store.AuditQueryFilter{SecretRef: "prod/LEGACY", Limit: 10})
	if err != nil || legacy.Total != 1 || len(legacy.Events) != 1 || legacy.Events[0].ID != "ev-legacy-1" {
		t.Fatalf("legacy Secret Reference index differs: %v, %v", legacy, err)
	}

	// Appending a new Audit Event chains seamlessly onto the backfilled legacy event.
	ev2, err := st.CreateAuditEvent(ctx, store.CreateAuditEventParams{
		ID:        "ev-new-2",
		EventType: "agent.revoked",
		ActorType: store.AuditActorTypeApprover,
		ActorID:   "alice",
		CreatedAt: createdAt.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("CreateAuditEvent after migration: %v", err)
	}
	if ev2.Seq == nil || *ev2.Seq != 2 || ev2.PrevHash == "" || ev2.PrevHash == store.GenesisAuditHash {
		t.Fatalf("expected chained seq=2 audit event, got %+v", ev2)
	}

	ver, err := st.VerifyAuditChain(ctx)
	if err != nil {
		t.Fatalf("VerifyAuditChain: %v", err)
	}
	if !ver.Valid || ver.TotalEvents != 2 || ver.CheckedEvents != 2 || ver.HeadHash != ev2.EventHash {
		t.Fatalf("expected valid 2-event chain, got %+v", ver)
	}
}

func TestAuditHashChainDetectsTamperingAndDeletion(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "audit-chain.db")
	st, err := entstore.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}

	base := time.Date(2026, 12, 7, 10, 0, 0, 500000000, time.UTC)
	decision := "approved"
	for i, id := range []string{"ev-1", "ev-2", "ev-3"} {
		if _, err := st.CreateAuditEvent(ctx, store.CreateAuditEventParams{
			ID:         id,
			EventType:  "request.approved",
			ActorType:  store.AuditActorTypeApprover,
			ActorID:    "alice",
			SecretRefs: []string{"prod/KEY"},
			Decision:   &decision,
			Metadata:   map[string]any{"idx": i},
			CreatedAt:  base.Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatalf("create %s: %v", id, err)
		}
	}

	ver, err := st.VerifyAuditChain(ctx)
	if err != nil || !ver.Valid || ver.CheckedEvents != 3 {
		t.Fatalf("expected valid 3-event chain, got %+v (err=%v)", ver, err)
	}

	// Tamper with ev-2 directly in SQLite -> VerifyAuditChain must flag ev-2.
	rawDB, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = rawDB.Close() }()

	if _, err := rawDB.ExecContext(ctx, `UPDATE audit_events SET decision = 'tampered' WHERE id = 'ev-2'`); err != nil {
		t.Fatalf("tamper ev-2: %v", err)
	}
	ver, err = st.VerifyAuditChain(ctx)
	if err != nil {
		t.Fatalf("VerifyAuditChain after tamper: %v", err)
	}
	if ver.Valid || ver.BrokenEventID != "ev-2" || ver.BrokenSeq != 2 {
		t.Fatalf("expected tamper detected at ev-2 (seq 2), got %+v", ver)
	}

	// Delete ev-2 -> sequence gap must be detected at ev-3.
	if _, err := rawDB.ExecContext(ctx, `DELETE FROM audit_events WHERE id = 'ev-2'`); err != nil {
		t.Fatalf("delete ev-2: %v", err)
	}
	ver, err = st.VerifyAuditChain(ctx)
	if err != nil {
		t.Fatalf("VerifyAuditChain after delete: %v", err)
	}
	if ver.Valid || ver.BrokenEventID != "ev-3" || ver.BrokenSeq != 3 {
		t.Fatalf("expected deletion/gap detected at ev-3 (seq 3), got %+v", ver)
	}
	_ = st.Close()
}

func TestRunInTxRollbackAndConcurrentCASGrantConsumptionAndCompleteGuard(t *testing.T) {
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
				ok, err := tx.CASConsumeGrantUse(ctx, "grant-1", now.Add(5*time.Second))
				if err != nil {
					return err
				}
				if !ok {
					return store.ErrConflict
				}
				okReq, err := tx.CASConsumeAccessRequest(ctx, "req-1", now, time.Hour)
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

	// CASMarkAccessRequestCompleted must succeed exactly once.
	ok1, err := st.CASMarkAccessRequestCompleted(ctx, "req-1", "ag-1", now.Add(10*time.Second), 0, 20)
	if err != nil || !ok1 {
		t.Fatalf("first CASMarkAccessRequestCompleted = (%v, %v), want (true, nil)", ok1, err)
	}
	ok2, err := st.CASMarkAccessRequestCompleted(ctx, "req-1", "ag-1", now.Add(11*time.Second), 0, 20)
	if err != nil || ok2 {
		t.Fatalf("second CASMarkAccessRequestCompleted = (%v, %v), want (false, nil)", ok2, err)
	}
}

func TestSQLiteDatabasesKeepDistinctPaths(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	for _, paths := range [][2]string{
		{filepath.Join(dir, "audit #1?mode=memory.sqlite"), filepath.Join(dir, "audit #2?mode=memory.sqlite")},
		{":memory:", ":memory:"},
	} {
		first, err := entstore.OpenSQLite(ctx, paths[0])
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = first.Close() })
		second, err := entstore.OpenSQLite(ctx, paths[1])
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = second.Close() })
		if _, err := first.CreateAgent(ctx, store.CreateAgentParams{
			ID: "only-in-first", Name: "agent", KeyPrefix: "fixture", KeyHash: "fixture", CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := second.GetAgentByID(ctx, "only-in-first"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("opened databases share state: %v", err)
		}
	}
	for _, name := range []string{"audit #1?mode=memory.sqlite", "audit #2?mode=memory.sqlite"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("path %q was not created literally: %v", name, err)
		}
	}
}
