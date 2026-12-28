package entstore

import (
	"testing"

	"github.com/goatwarden/goatwarden/internal/store"
)

func TestApprovalSourceBackfilledFromRecordedDecisions(t *testing.T) {
	st, _ := newRequestListStore(t)
	ctx := t.Context()
	agent := requestListAgent(t, st.sqlDB)
	requestListExec(t, st.sqlDB, "ALTER TABLE access_requests DROP COLUMN approval_source")
	requestListExec(t, st.sqlDB, "DELETE FROM schema_migrations WHERE version = 6")

	matched := "original-lease"
	for _, tc := range []struct {
		id     string
		status store.AccessRequestStatus
		match  *string
	}{
		{"human-with-reserved-looking-name", store.AccessRequestStatusApproved, nil},
		{"automatic", store.AccessRequestStatusConsumed, nil},
		{"reuse", store.AccessRequestStatusConsumed, &matched},
		{"pending", store.AccessRequestStatusPending, nil},
	} {
		requestListInsert(t, st.sqlDB, agent, tc.id, tc.status, "low", "[]", tc.match)
	}
	requestListExec(t, st.sqlDB, "UPDATE access_requests SET approver_id = 'system:policy' WHERE status <> 'pending'")
	id := "human-with-reserved-looking-name"
	if _, err := st.CreateAuditEvent(ctx, store.CreateAuditEventParams{
		ID: "human-decision", EventType: "request.approved", ActorType: store.AuditActorTypeApprover,
		ActorID: "system:policy", RequestID: &id, CreatedAt: requestListNow,
	}); err != nil {
		t.Fatal(err)
	}
	if err := runMigrations(ctx, st.sqlDB, st.client); err != nil {
		t.Fatal(err)
	}
	want := map[string]store.ApprovalSource{
		id: store.ApprovalHuman, "automatic": store.ApprovalPolicy, "reuse": store.ApprovalLeaseReuse, "pending": "",
	}
	rows, err := st.ListAccessRequests(ctx, nil)
	if err != nil || len(rows) != len(want) {
		t.Fatalf("list after migration: %d rows, %v", len(rows), err)
	}
	for _, row := range rows {
		detail, err := st.GetAccessRequest(ctx, row.ID)
		if err != nil || detail.ApprovalSource != want[row.ID] || row.ApprovalSource != detail.ApprovalSource {
			t.Fatalf("inconsistent migrated source for %s: list=%q detail=%+v err=%v", row.ID, row.ApprovalSource, detail, err)
		}
	}
}

func TestSQLMigrationFailureRollsBackSchemaAndVersion(t *testing.T) {
	st, _ := newRequestListStore(t)
	ctx := t.Context()
	migration := schemaMigration{
		Version: 1000,
		Name:    "fixture",
		SQL:     "CREATE TABLE migration_fixture (id INTEGER); INSERT INTO missing_table VALUES (1);",
	}
	if err := applySQLMigration(ctx, st.sqlDB, migration); err == nil {
		t.Fatal("failing migration succeeded")
	}
	var exists bool
	if err := st.sqlDB.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = 'migration_fixture')").
		Scan(&exists); err != nil || exists {
		t.Fatalf("failed migration left its table behind, query error: %v", err)
	}
	migrations, err := st.AppliedMigrations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, applied := range migrations {
		if applied.Version == migration.Version {
			t.Fatal("failed migration was recorded as applied")
		}
	}
	migration.SQL = "CREATE TABLE migration_fixture (id INTEGER);"
	if err := applySQLMigration(ctx, st.sqlDB, migration); err != nil {
		t.Fatalf("retry migration: %v", err)
	}
	if err := applySQLMigration(ctx, st.sqlDB, migration); err != nil {
		t.Fatalf("reapply migration: %v", err)
	}
}
