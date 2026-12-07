package entstore

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"strings"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/goatwarden/goatwarden/internal/ent"
	"github.com/goatwarden/goatwarden/internal/store"
	_ "modernc.org/sqlite"
)

// Store implements store.Store backed by ent and Pure Go SQLite.
// It is the sole persistence adapter importing internal/ent.
type Store struct {
	sqlDB  *sql.DB
	client *ent.Client
	repo
}

var _ store.Store = (*Store)(nil)

// OpenSQLite opens a Pure Go SQLite database configured with foreign keys,
// WAL mode (for file-backed DBs), busy_timeout, and _txlock=immediate so write
// transactions acquire SQLite's RESERVED write lock up front (BEGIN IMMEDIATE).
// It then applies all pending versioned schema migrations.
func OpenSQLite(ctx context.Context, path string) (*Store, error) {
	dsn := buildSQLiteDSN(path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite database: %w", err)
	}
	// Serialize SQLite writes within a single Go process while conditional SQL
	// WHERE predicates enforce atomic CAS semantics.
	db.SetMaxOpenConns(1)

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite database: %w", err)
	}

	// Enforce pragmas explicitly in case the driver DSN skips any pragma on memory DBs.
	for _, pragma := range []string{
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
	} {
		if _, err := db.ExecContext(ctx, pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %s: %w", pragma, err)
		}
	}
	if !isMemoryPath(path) {
		if _, err := db.ExecContext(ctx, "PRAGMA journal_mode = WAL;"); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("enable WAL mode: %w", err)
		}
	}

	drv := entsql.OpenDB(dialect.SQLite, db)
	client := ent.NewClient(ent.Driver(drv))
	if err := runMigrations(ctx, db, client); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("apply sqlite migrations: %w", err)
	}

	return &Store{
		sqlDB:  db,
		client: client,
		repo:   newRepoFromClient(client),
	}, nil
}

// RunInTx executes fn inside an atomic SQLite write transaction (BEGIN IMMEDIATE
// via _txlock=immediate). Returning an error rolls back the transaction.
func (s *Store) RunInTx(ctx context.Context, fn func(ctx context.Context, tx store.Repository) error) error {
	tx, err := s.client.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelDefault})
	if err != nil {
		return fmt.Errorf("begin sqlite transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := fn(ctx, newRepoFromTx(tx)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit sqlite transaction: %w", err)
	}
	return nil
}

// AppliedMigrations returns all versioned migrations recorded in schema_migrations.
func (s *Store) AppliedMigrations(ctx context.Context) ([]store.MigrationRecord, error) {
	return listAppliedMigrations(ctx, s.sqlDB)
}

// Close closes the underlying ent client and SQLite database handle.
func (s *Store) Close() error {
	return s.client.Close()
}

func buildSQLiteDSN(path string) string {
	if strings.HasPrefix(path, "file:") {
		if strings.Contains(path, "_txlock=") {
			return path
		}
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		return path + sep + "_txlock=immediate"
	}
	if isMemoryPath(path) {
		return "file:memdb?mode=memory&cache=shared&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_txlock=immediate"
	}
	q := url.Values{}
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Set("_txlock", "immediate")
	return "file:" + path + "?" + q.Encode()
}

func isMemoryPath(path string) bool {
	return path == ":memory:" || strings.Contains(path, "mode=memory")
}
