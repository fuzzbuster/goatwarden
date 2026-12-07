package entstore

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/goatwarden/goatwarden/internal/ent"
	"github.com/goatwarden/goatwarden/internal/store"
)

type schemaMigration struct {
	Version int
	Name    string
	Up      func(ctx context.Context, db *sql.DB, client *ent.Client) error
}

// schemaMigrations lists all ordered, versioned schema migrations.
// Version 1 adopts both fresh databases and legacy MVP databases previously
// bootstrapped by ent's Schema.Create; subsequent schema changes must append
// explicit versioned steps here rather than relying on implicit auto-migration.
var schemaMigrations = []schemaMigration{
	{
		Version: 1,
		Name:    "0001_initial_ent_schema",
		Up: func(ctx context.Context, _ *sql.DB, client *ent.Client) error {
			return client.Schema.Create(ctx)
		},
	},
}

func runMigrations(ctx context.Context, db *sql.DB, client *ent.Client) error {
	const createTableSQL = `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version    INTEGER PRIMARY KEY,
	name       TEXT NOT NULL,
	applied_at TEXT NOT NULL
);`
	if _, err := db.ExecContext(ctx, createTableSQL); err != nil {
		return fmt.Errorf("ensure schema_migrations table: %w", err)
	}

	applied, err := loadAppliedVersionSet(ctx, db)
	if err != nil {
		return err
	}

	for _, m := range schemaMigrations {
		if applied[m.Version] {
			continue
		}
		if err := m.Up(ctx, db, client); err != nil {
			return fmt.Errorf("migration %d (%s): %w", m.Version, m.Name, err)
		}
		now := time.Now().UTC().Format(time.RFC3339Nano)
		if _, err := db.ExecContext(
			ctx,
			`INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
			m.Version, m.Name, now,
		); err != nil {
			return fmt.Errorf("record migration %d (%s): %w", m.Version, m.Name, err)
		}
	}
	return nil
}

func loadAppliedVersionSet(ctx context.Context, db *sql.DB) (map[int]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("query applied migrations: %w", err)
	}
	defer rows.Close()

	applied := make(map[int]bool)
	for rows.Next() {
		var version int
		if err := rows.Scan(&version); err != nil {
			return nil, fmt.Errorf("scan migration version: %w", err)
		}
		applied[version] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate applied migrations: %w", err)
	}
	return applied, nil
}

func listAppliedMigrations(ctx context.Context, db *sql.DB) ([]store.MigrationRecord, error) {
	rows, err := db.QueryContext(
		ctx,
		`SELECT version, name, applied_at FROM schema_migrations ORDER BY version ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("list applied migrations: %w", err)
	}
	defer rows.Close()

	var out []store.MigrationRecord
	for rows.Next() {
		var (
			rec        store.MigrationRecord
			appliedRaw string
		)
		if err := rows.Scan(&rec.Version, &rec.Name, &appliedRaw); err != nil {
			return nil, fmt.Errorf("scan migration record: %w", err)
		}
		if ts, parseErr := time.Parse(time.RFC3339Nano, appliedRaw); parseErr == nil {
			rec.AppliedAt = ts.UTC()
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate migration records: %w", err)
	}
	return out, nil
}
