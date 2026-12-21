package entstore

import "testing"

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
