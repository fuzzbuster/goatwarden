package entstore

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"
	"time"

	"github.com/goatwarden/goatwarden/internal/ent"
	"github.com/goatwarden/goatwarden/internal/store"
)

type schemaMigration struct {
	Version int
	Name    string
	Up      func(ctx context.Context, db *sql.DB, client *ent.Client) error
	SQL     string
}

//go:embed 0005_audit_secret_ref_index.sql
var auditSecretRefIndexSQL string

//go:embed 0006_request_approval_source.sql
var requestApprovalSourceSQL string

//go:embed 0007_command_reports.sql
var commandReportsSQL string

// schemaMigrations lists all ordered, versioned schema migrations.
// Version 1 adopts both fresh databases and legacy MVP databases previously
// bootstrapped by ent's Schema.Create; subsequent schema changes append
// explicit versioned steps here rather than relying on implicit auto-migration.
var schemaMigrations = []schemaMigration{
	{
		Version: 1,
		Name:    "0001_initial_ent_schema",
		Up: func(ctx context.Context, _ *sql.DB, client *ent.Client) error {
			return client.Schema.Create(ctx)
		},
	},
	{
		Version: 2,
		Name:    "0002_audit_hash_chain_and_complete_guard",
		Up:      migrateV2AuditHashChainAndCompleteGuard,
	},
	{
		Version: 3,
		Name:    "0003_lease_grants_and_im_messages",
		Up:      migrateV3LeaseGrantsAndIMMessages,
	},
	{
		Version: 4,
		Name:    "0004_request_risk_metadata",
		Up:      migrateV4RequestRiskMetadata,
	},
	{
		Version: 5,
		Name:    "0005_audit_secret_ref_index",
		SQL:     auditSecretRefIndexSQL,
	},
	{
		Version: 6,
		Name:    "0006_request_approval_source",
		SQL:     requestApprovalSourceSQL,
	},
	{Version: 7, Name: "0007_command_reports", SQL: commandReportsSQL},
}

func migrateV4RequestRiskMetadata(ctx context.Context, db *sql.DB, _ *ent.Client) error {
	columns := []struct {
		table string
		col   string
		ddl   string
	}{
		{"access_requests", "risk_level", "ALTER TABLE access_requests ADD COLUMN risk_level text NOT NULL DEFAULT 'low'"},
		{"access_requests", "risk_reasons", "ALTER TABLE access_requests ADD COLUMN risk_reasons text NOT NULL DEFAULT '[]'"},
	}

	for _, c := range columns {
		exists, err := columnExists(ctx, db, c.table, c.col)
		if err != nil {
			return err
		}
		if !exists {
			if _, err := db.ExecContext(ctx, c.ddl); err != nil {
				return fmt.Errorf("add column %s.%s: %w", c.table, c.col, err)
			}
		}
	}
	return nil
}

func migrateV3LeaseGrantsAndIMMessages(ctx context.Context, db *sql.DB, _ *ent.Client) error {
	columns := []struct {
		table string
		col   string
		ddl   string
	}{
		{"grants", "revoked_at", "ALTER TABLE grants ADD COLUMN revoked_at datetime NULL"},
		{"access_requests", "matched_grant_id", "ALTER TABLE access_requests ADD COLUMN matched_grant_id text NULL"},
	}

	for _, c := range columns {
		exists, err := columnExists(ctx, db, c.table, c.col)
		if err != nil {
			return err
		}
		if !exists {
			if _, err := db.ExecContext(ctx, c.ddl); err != nil {
				return fmt.Errorf("add column %s.%s: %w", c.table, c.col, err)
			}
		}
	}

	const createNotifTableSQL = `
CREATE TABLE IF NOT EXISTS notification_messages (
	id         TEXT PRIMARY KEY,
	request_id TEXT NOT NULL,
	channel    TEXT NOT NULL,
	target_id  TEXT NOT NULL,
	message_id TEXT NOT NULL,
	created_at DATETIME NOT NULL
);`
	if _, err := db.ExecContext(ctx, createNotifTableSQL); err != nil {
		return fmt.Errorf("create notification_messages table: %w", err)
	}
	if _, err := db.ExecContext(
		ctx,
		`CREATE INDEX IF NOT EXISTS notification_messages_request_id_idx ON notification_messages(request_id)`,
	); err != nil {
		return fmt.Errorf("create notification_messages_request_id_idx: %w", err)
	}
	return nil
}

func migrateV2AuditHashChainAndCompleteGuard(ctx context.Context, db *sql.DB, client *ent.Client) error {
	columns := []struct {
		table string
		col   string
		ddl   string
	}{
		{"access_requests", "completed_at", "ALTER TABLE access_requests ADD COLUMN completed_at datetime NULL"},
		{"audit_events", "seq", "ALTER TABLE audit_events ADD COLUMN seq integer NULL"},
		{"audit_events", "prev_hash", "ALTER TABLE audit_events ADD COLUMN prev_hash text NOT NULL DEFAULT ''"},
		{"audit_events", "event_hash", "ALTER TABLE audit_events ADD COLUMN event_hash text NOT NULL DEFAULT ''"},
	}

	for _, c := range columns {
		exists, err := columnExists(ctx, db, c.table, c.col)
		if err != nil {
			return err
		}
		if !exists {
			if _, err := db.ExecContext(ctx, c.ddl); err != nil {
				return fmt.Errorf("add column %s.%s: %w", c.table, c.col, err)
			}
		}
	}

	if _, err := db.ExecContext(
		ctx,
		`CREATE UNIQUE INDEX IF NOT EXISTS audit_events_seq_idx ON audit_events(seq) WHERE seq IS NOT NULL`,
	); err != nil {
		return fmt.Errorf("create audit_events_seq_idx: %w", err)
	}

	// Backfill any pre-existing unchained Audit Events in insertion (rowid) order
	// so upgraded MVP databases start with a continuous, verifiable hash chain.
	return backfillAuditHashChain(ctx, db, client)
}

func columnExists(ctx context.Context, db *sql.DB, table, column string) (bool, error) {
	rows, err := db.QueryContext(ctx, fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return false, fmt.Errorf("pragma table_info(%s): %w", table, err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			cid       int
			name      string
			colType   string
			notNull   int
			dfltValue any
			pk        int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dfltValue, &pk); err != nil {
			return false, fmt.Errorf("scan table_info(%s): %w", table, err)
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

func backfillAuditHashChain(ctx context.Context, db *sql.DB, client *ent.Client) error {
	rows, err := db.QueryContext(ctx, `SELECT id FROM audit_events ORDER BY rowid ASC`)
	if err != nil {
		return fmt.Errorf("list legacy audit events for backfill: %w", err)
	}
	var orderedIDs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan audit event id: %w", err)
		}
		orderedIDs = append(orderedIDs, id)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(orderedIDs) == 0 {
		return nil
	}

	allEntRows, err := client.AuditEvent.Query().All(ctx)
	if err != nil {
		return fmt.Errorf("load audit events for backfill: %w", err)
	}
	byID := make(map[string]*ent.AuditEvent, len(allEntRows))
	for _, r := range allEntRows {
		byID[r.ID] = r
	}

	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelDefault})
	if err != nil {
		return fmt.Errorf("begin backfill tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	prevHash := store.GenesisAuditHash
	for i, id := range orderedIDs {
		entRow, ok := byID[id]
		if !ok {
			continue
		}
		seq := int64(i + 1)
		ev := toStoreAuditEvent(entRow)
		ev.Seq = &seq
		ev.PrevHash = prevHash
		hash, err := store.ComputeAuditEventHash(ev)
		if err != nil {
			return fmt.Errorf("compute backfill hash for %s: %w", id, err)
		}
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE audit_events SET seq = ?, prev_hash = ?, event_hash = ? WHERE id = ?`,
			seq, prevHash, hash, id,
		); err != nil {
			return fmt.Errorf("update backfill hash for %s: %w", id, err)
		}
		prevHash = hash
	}

	return tx.Commit()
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
		if m.SQL != "" {
			if err := applySQLMigration(ctx, db, m); err != nil {
				return fmt.Errorf("migration %d (%s): %w", m.Version, m.Name, err)
			}
			continue
		}
		if err := m.Up(ctx, db, client); err != nil {
			return fmt.Errorf("migration %d (%s): %w", m.Version, m.Name, err)
		}
		if err := recordMigration(ctx, db, m); err != nil {
			return fmt.Errorf("record migration %d (%s): %w", m.Version, m.Name, err)
		}
	}
	return nil
}

func applySQLMigration(ctx context.Context, db *sql.DB, m schemaMigration) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Recheck under the write lock in case another Broker migrated the file.
	var applied bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = ?)", m.Version).
		Scan(&applied); err != nil || applied {
		return err
	}
	if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
		return err
	}
	if err := recordMigration(ctx, tx, m); err != nil {
		return err
	}
	return tx.Commit()
}

func recordMigration(ctx context.Context, db sqlExecer, m schemaMigration) error {
	_, err := db.ExecContext(ctx, `INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
		m.Version, m.Name, time.Now().UTC().Format(time.RFC3339Nano))
	return err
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
