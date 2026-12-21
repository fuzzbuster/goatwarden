package local

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

type lifecycle uint8

const (
	unattached lifecycle = iota
	ready
	closing
	closed
)

const schemaVersion = 1
const verifierMarker = "goatwarden.local.key-verifier.v1"
const auditTimeout = 2 * time.Second

// Provider owns encrypted local entries and their durable audit delivery queue.
type Provider struct {
	mu         sync.Mutex
	db         *sql.DB
	path       string
	key        []byte
	namespaces map[string]struct{}
	clock      clock.Clock
	sink       AuditSink
	state      lifecycle
	closeErr   error
}

var _ provider.SecretProvider = (*Provider)(nil)

const schema = `
CREATE TABLE meta (
 singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
 schema_version INTEGER NOT NULL,
 database_uuid TEXT NOT NULL,
 verifier_nonce BLOB NOT NULL,
 verifier_ciphertext BLOB NOT NULL
);
CREATE TABLE revisions (
 secret_ref TEXT PRIMARY KEY,
 last_version INTEGER NOT NULL CHECK(last_version > 0)
);
CREATE TABLE entries (
 secret_ref TEXT PRIMARY KEY REFERENCES revisions(secret_ref),
 namespace TEXT NOT NULL,
 key TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('secret', 'totp')),
 version INTEGER NOT NULL CHECK(version > 0),
 updated_at TEXT NOT NULL,
 nonce BLOB NOT NULL,
 ciphertext BLOB NOT NULL,
 UNIQUE(namespace, key)
);
CREATE TABLE outbox (
 seq INTEGER PRIMARY KEY AUTOINCREMENT,
 event_id TEXT NOT NULL UNIQUE,
 operation_id TEXT NOT NULL,
 payload BLOB NOT NULL
);`

// Open authenticates the encryption key before admitting any operation. The
// caller attaches the Broker's idempotent audit sink with AttachAudit.
func Open(ctx context.Context, opts Options) (*Provider, error) {
	if len(opts.Key) != 32 || !safePath(opts.Path) {
		return nil, ErrInvalidInput
	}
	namespaces := make(map[string]struct{}, len(opts.Namespaces))
	for _, namespace := range opts.Namespaces {
		if !safeNamespace(namespace) {
			return nil, ErrInvalidInput
		}
		if _, exists := namespaces[namespace]; exists {
			return nil, ErrInvalidInput
		}
		namespaces[namespace] = struct{}{}
	}
	path, err := filepath.Abs(opts.Path)
	if err != nil {
		return nil, ErrInvalidInput
	}
	fresh, err := prepareFile(path)
	if err != nil {
		return nil, ErrStorage
	}
	q := url.Values{"_txlock": {"immediate"}}
	dsn := (&url.URL{Scheme: "file", Path: path, RawQuery: q.Encode()}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, ErrStorage
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	p := &Provider{db: db, path: path, key: append([]byte(nil), opts.Key...), namespaces: namespaces, clock: opts.Clock}
	if p.clock == nil {
		p.clock = clock.RealClock{}
	}
	defer func() {
		if err != nil {
			_ = db.Close()
			clear(p.key)
			p.key = nil
		}
	}()
	for _, pragma := range []string{
		"PRAGMA busy_timeout = 2000", "PRAGMA foreign_keys = ON",
		"PRAGMA journal_mode = WAL", "PRAGMA synchronous = FULL",
	} {
		if _, err = db.ExecContext(ctx, pragma); err != nil {
			return nil, ErrStorage
		}
	}
	var tables int
	err = db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").Scan(&tables)
	if err != nil {
		return nil, ErrStorage
	}
	if fresh || tables == 0 {
		err = p.initialize(ctx)
	} else {
		err = p.verify(ctx)
	}
	if err != nil {
		return nil, err
	}
	if err = p.secureFiles(); err != nil {
		return nil, ErrStorage
	}
	return p, nil
}

func safePath(path string) bool {
	return path != "" && !strings.ContainsAny(path, "\x00?\r\n") &&
		!strings.Contains(path, ":") && !strings.HasSuffix(path, string(os.PathSeparator))
}

func prepareFile(path string) (bool, error) {
	parent := filepath.Dir(path)
	if err := makePrivateDirs(parent); err != nil {
		return false, err
	}
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() {
			return false, ErrInvalidInput
		}
		return false, os.Chmod(path, 0600)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return false, err
	}
	return true, f.Close()
}

func makePrivateDirs(path string) error {
	info, err := os.Lstat(path)
	if err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return ErrInvalidInput
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := makePrivateDirs(filepath.Dir(path)); err != nil {
		return err
	}
	return os.Mkdir(path, 0700)
}

func (p *Provider) secureFiles() error {
	for _, suffix := range []string{"", "-wal", "-shm"} {
		path := p.path + suffix
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() {
			return ErrStorage
		}
		if err := os.Chmod(path, 0600); err != nil {
			return ErrStorage
		}
	}
	return nil
}

func (p *Provider) initialize(ctx context.Context) error {
	id := uuid.NewString()
	nonce, ciphertext, err := p.encrypt([]byte(verifierMarker), aad("verifier", id, schemaVersion))
	if err != nil {
		return err
	}
	return p.transact(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, schema); err != nil {
			return ErrStorage
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO meta VALUES(1, ?, ?, ?, ?)", schemaVersion, id, nonce, ciphertext); err != nil {
			return ErrStorage
		}
		return p.enqueue(ctx, tx, p.event(systemActor(), uuid.NewString(), 0, "secret.initialized", "", "", "success", 0, 0, nil))
	})
}

func (p *Provider) verify(ctx context.Context) error {
	var version int64
	var id string
	var nonce, ciphertext []byte
	if err := p.db.QueryRowContext(ctx, "SELECT schema_version, database_uuid, verifier_nonce, verifier_ciphertext FROM meta WHERE singleton = 1").Scan(&version, &id, &nonce, &ciphertext); err != nil {
		return ErrCorrupt
	}
	if version != schemaVersion || id == "" || len(nonce) != 12 || len(ciphertext) != len(verifierMarker)+16 {
		return ErrCorrupt
	}
	plain, err := p.decrypt(nonce, ciphertext, aad("verifier", id, version))
	if err != nil {
		return ErrLocked
	}
	defer clear(plain)
	if string(plain) != verifierMarker {
		return ErrCorrupt
	}
	return nil
}

func aad(ref, kind string, version int64) []byte {
	var out []byte
	for _, field := range []string{"goatwarden.local.v1", ref, kind} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(field)))
		out = append(out, field...)
	}
	return binary.BigEndian.AppendUint64(out, uint64(version))
}

func (p *Provider) aead() (cipher.AEAD, error) {
	block, err := aes.NewCipher(p.key)
	if err != nil {
		return nil, ErrLocked
	}
	return cipher.NewGCM(block)
}

func (p *Provider) encrypt(plain, associated []byte) ([]byte, []byte, error) {
	aead, err := p.aead()
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, ErrStorage
	}
	return nonce, aead.Seal(nil, nonce, plain, associated), nil
}

func (p *Provider) decrypt(nonce, ciphertext, associated []byte) ([]byte, error) {
	aead, err := p.aead()
	if err != nil {
		return nil, err
	}
	if len(nonce) != aead.NonceSize() {
		return nil, ErrCorrupt
	}
	plain, err := aead.Open(nil, nonce, ciphertext, associated)
	if err != nil {
		clear(plain)
		return nil, ErrCorrupt
	}
	return plain, nil
}

func (p *Provider) transact(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return ErrStorage
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return ErrStorage
	}
	return nil
}

func (p *Provider) admit(ctx context.Context) error {
	if p.state != ready {
		return ErrLocked
	}
	return p.drain(ctx)
}

// Close closes admission, records locking, attempts bounded recovery, and
// always releases SQLite and clears the provider-owned encryption key.
func (p *Provider) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state == closed {
		return p.closeErr
	}
	p.state = closing
	ctx, cancel := context.WithTimeout(context.Background(), auditTimeout)
	defer cancel()
	err := p.transact(ctx, func(tx *sql.Tx) error {
		return p.enqueue(ctx, tx, p.event(systemActor(), uuid.NewString(), 0, "secret.locked", "", "", "success", 0, 0, nil))
	})
	err = errors.Join(err, p.drain(ctx))
	closeErr := p.db.Close()
	clear(p.key)
	p.key = nil
	p.sink = nil
	p.state = closed
	if closeErr != nil {
		err = errors.Join(err, ErrStorage)
	}
	p.closeErr = err
	return err
}
