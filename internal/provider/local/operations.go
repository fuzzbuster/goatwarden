package local

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"math"
	"strings"
	"time"

	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/totp"
	"github.com/google/uuid"
)

type row struct {
	metadata   Metadata
	nonce      []byte
	ciphertext []byte
}

const maxValueBytes = 1 << 20
const maxImportEntries = 4096

func readRow(ctx context.Context, tx *sql.Tx, ref string) (row, bool, error) {
	var entry row
	var updated string
	err := tx.QueryRowContext(ctx, `SELECT secret_ref, namespace, key, kind, version, updated_at, nonce, ciphertext
FROM entries WHERE secret_ref = ?`, ref).Scan(
		&entry.metadata.SecretRef, &entry.metadata.Namespace, &entry.metadata.Key,
		&entry.metadata.Kind, &entry.metadata.Version, &updated, &entry.nonce, &entry.ciphertext,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return row{}, false, nil
	}
	if err != nil {
		return row{}, false, ErrStorage
	}
	entry.metadata.UpdatedAt, err = time.Parse(time.RFC3339Nano, updated)
	if err != nil || entry.metadata.Version <= 0 || !SafeRef(entry.metadata.SecretRef) ||
		entry.metadata.SecretRef != entry.metadata.Namespace+"/"+entry.metadata.Key ||
		entry.metadata.Kind != KindSecret && entry.metadata.Kind != KindTOTP {
		return row{}, false, ErrCorrupt
	}
	return entry, true, nil
}

func revision(ctx context.Context, tx *sql.Tx, ref string) (int64, error) {
	var version int64
	err := tx.QueryRowContext(ctx, "SELECT last_version FROM revisions WHERE secret_ref = ?", ref).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, ErrStorage
	}
	if version <= 0 {
		return 0, ErrCorrupt
	}
	return version, nil
}

func (p *Provider) plain(entry row) ([]byte, error) {
	return p.decrypt(entry.nonce, entry.ciphertext, aad(entry.metadata.SecretRef, entry.metadata.Kind, entry.metadata.Version))
}

// List returns only metadata. Search text never enters the durable audit payload.
func (p *Provider) List(ctx context.Context, actor Actor, namespace, query string) ([]Metadata, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	op := uuid.NewString()
	if err := p.admit(ctx); err != nil {
		return nil, p.fail(ctx, actor, op, "secret.listed", "", err)
	}
	if namespace != "" {
		if err := p.checkNamespace(namespace); err != nil {
			return nil, p.fail(ctx, actor, op, "secret.listed", "", err)
		}
	}
	if len(query) > 384 || strings.ContainsAny(query, "\x00\r\n") {
		return nil, p.fail(ctx, actor, op, "secret.listed", "", ErrInvalidInput)
	}
	entries := make([]Metadata, 0)
	err := p.transact(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT secret_ref, namespace, key, kind, version, updated_at FROM entries ORDER BY secret_ref")
		if err != nil {
			return ErrStorage
		}
		defer rows.Close()
		for rows.Next() {
			var m Metadata
			var updated string
			if err := rows.Scan(&m.SecretRef, &m.Namespace, &m.Key, &m.Kind, &m.Version, &updated); err != nil {
				return ErrStorage
			}
			if _, configured := p.namespaces[m.Namespace]; !configured || namespace != "" && m.Namespace != namespace {
				continue
			}
			m.UpdatedAt, err = time.Parse(time.RFC3339Nano, updated)
			if err != nil || !SafeRef(m.SecretRef) || m.SecretRef != m.Namespace+"/"+m.Key || m.Version <= 0 || m.Kind != KindSecret && m.Kind != KindTOTP {
				return ErrCorrupt
			}
			if query == "" || strings.Contains(strings.ToLower(m.SecretRef), strings.ToLower(query)) || strings.Contains(m.Kind, strings.ToLower(query)) {
				entries = append(entries, m)
			}
		}
		if err := rows.Err(); err != nil {
			return ErrStorage
		}
		extra := map[string]any{"count": len(entries)}
		if namespace != "" {
			extra["namespace"] = namespace
		}
		return p.enqueue(ctx, tx, p.event(actor, op, 0, "secret.listed", "", "", "success", 0, 0, extra))
	})
	if err != nil {
		return nil, p.fail(ctx, actor, op, "secret.listed", "", err)
	}
	if err := p.drain(ctx); err != nil {
		return nil, err
	}
	return entries, nil
}

func (p *Provider) Get(ctx context.Context, actor Actor, ref string) (Metadata, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	op := uuid.NewString()
	if err := p.admit(ctx); err != nil {
		return Metadata{}, p.fail(ctx, actor, op, "secret.metadata", ref, err)
	}
	if err := p.checkRef(ref); err != nil {
		return Metadata{}, p.fail(ctx, actor, op, "secret.metadata", ref, err)
	}
	var metadata Metadata
	err := p.transact(ctx, func(tx *sql.Tx) error {
		entry, exists, err := readRow(ctx, tx, ref)
		if err != nil {
			return err
		}
		if !exists {
			return provider.ErrSecretNotFound
		}
		metadata = entry.metadata
		return p.enqueue(ctx, tx, p.event(actor, op, 0, "secret.metadata", ref, metadata.Kind, "success", metadata.Version, metadata.Version, nil))
	})
	if err != nil {
		return Metadata{}, p.fail(ctx, actor, op, "secret.metadata", ref, err)
	}
	if err := p.drain(ctx); err != nil {
		return Metadata{}, err
	}
	return metadata, nil
}

func (p *Provider) validate(entry Entry, requireCAS bool) error {
	if err := p.checkRef(entry.SecretRef); err != nil {
		return err
	}
	if entry.Kind != KindSecret && entry.Kind != KindTOTP || len(entry.Value) == 0 || len(entry.Value) > maxValueBytes ||
		requireCAS && entry.ExpectedVersion == nil || entry.ExpectedVersion != nil && *entry.ExpectedVersion < 0 {
		return ErrInvalidInput
	}
	if entry.Kind == KindTOTP {
		if err := totp.Validate(entry.Value, p.clock.Now()); err != nil {
			return ErrInvalidInput
		}
	}
	return nil
}

func (p *Provider) plan(ctx context.Context, tx *sql.Tx, op string, entry Entry) (Result, error) {
	current, exists, err := readRow(ctx, tx, entry.SecretRef)
	if err != nil {
		return Result{}, err
	}
	last, err := revision(ctx, tx, entry.SecretRef)
	if err != nil {
		return Result{}, err
	}
	if exists && last != current.metadata.Version {
		return Result{}, ErrCorrupt
	}
	result := Result{OperationID: op, SecretRef: entry.SecretRef, Kind: entry.Kind, PreviousVersion: last}
	if entry.ExpectedVersion != nil {
		expected := *entry.ExpectedVersion
		if exists && expected != current.metadata.Version || !exists && expected != 0 {
			return result, ErrConflict
		}
	}
	if exists {
		plain, err := p.plain(current)
		if err != nil {
			return result, err
		}
		value := []byte(entry.Value)
		same := current.metadata.Kind == entry.Kind && bytes.Equal(plain, value)
		clear(plain)
		clear(value)
		if same {
			result.Result = "unchanged"
			result.Version = last
			return result, nil
		}
		result.Result = "updated"
	} else {
		result.Result = "created"
	}
	if last == math.MaxInt64 {
		return result, ErrConflict
	}
	result.Version = last + 1
	return result, nil
}

func (p *Provider) write(ctx context.Context, tx *sql.Tx, entry Entry, result Result) error {
	if result.Result == "unchanged" {
		return nil
	}
	plain := []byte(entry.Value)
	defer clear(plain)
	nonce, ciphertext, err := p.encrypt(plain, aad(entry.SecretRef, entry.Kind, result.Version))
	if err != nil {
		return err
	}
	namespace, key, _ := splitRef(entry.SecretRef)
	if _, err := tx.ExecContext(ctx, `INSERT INTO revisions(secret_ref, last_version) VALUES(?, ?)
ON CONFLICT(secret_ref) DO UPDATE SET last_version = excluded.last_version`, entry.SecretRef, result.Version); err != nil {
		return ErrStorage
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO entries(secret_ref, namespace, key, kind, version, updated_at, nonce, ciphertext)
VALUES(?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(secret_ref) DO UPDATE SET kind = excluded.kind, version = excluded.version,
updated_at = excluded.updated_at, nonce = excluded.nonce, ciphertext = excluded.ciphertext`,
		entry.SecretRef, namespace, key, entry.Kind, result.Version, p.clock.Now().UTC().Format(time.RFC3339Nano), nonce, ciphertext)
	if err != nil {
		return ErrStorage
	}
	return nil
}

func (p *Provider) Set(ctx context.Context, actor Actor, entry Entry) (Result, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	op := uuid.NewString()
	if err := p.admit(ctx); err != nil {
		return Result{}, p.fail(ctx, actor, op, "secret.operation_failed", entry.SecretRef, err)
	}
	if err := p.validate(entry, true); err != nil {
		return Result{}, p.fail(ctx, actor, op, "secret.operation_failed", entry.SecretRef, err)
	}
	var result Result
	err := p.transact(ctx, func(tx *sql.Tx) error {
		var err error
		result, err = p.plan(ctx, tx, op, entry)
		if err != nil {
			return err
		}
		if err := p.write(ctx, tx, entry, result); err != nil {
			return err
		}
		return p.enqueue(ctx, tx, p.event(actor, op, 0, "secret."+result.Result, entry.SecretRef, entry.Kind, result.Result, result.PreviousVersion, result.Version, nil))
	})
	if err != nil {
		return Result{}, p.fail(ctx, actor, op, "secret.operation_failed", entry.SecretRef, err)
	}
	return result, p.drain(ctx)
}

func (p *Provider) Delete(ctx context.Context, actor Actor, ref string, expected int64) (Result, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	op := uuid.NewString()
	if err := p.admit(ctx); err != nil {
		return Result{}, p.fail(ctx, actor, op, "secret.deleted", ref, err)
	}
	if err := p.checkRef(ref); err != nil {
		return Result{}, p.fail(ctx, actor, op, "secret.deleted", ref, err)
	}
	if expected <= 0 {
		return Result{}, p.fail(ctx, actor, op, "secret.deleted", ref, ErrInvalidInput)
	}
	var result Result
	err := p.transact(ctx, func(tx *sql.Tx) error {
		current, exists, err := readRow(ctx, tx, ref)
		if err != nil {
			return err
		}
		if !exists {
			return provider.ErrSecretNotFound
		}
		if current.metadata.Version != expected {
			return ErrConflict
		}
		last, err := revision(ctx, tx, ref)
		if err != nil {
			return err
		}
		if last != expected {
			return ErrCorrupt
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM entries WHERE secret_ref = ? AND version = ?", ref, expected); err != nil {
			return ErrStorage
		}
		result = Result{OperationID: op, SecretRef: ref, Kind: current.metadata.Kind, Result: "deleted", PreviousVersion: expected, Version: expected}
		return p.enqueue(ctx, tx, p.event(actor, op, 0, "secret.deleted", ref, result.Kind, "deleted", expected, expected, nil))
	})
	if err != nil {
		return Result{}, p.fail(ctx, actor, op, "secret.deleted", ref, err)
	}
	return result, p.drain(ctx)
}

func (p *Provider) Import(ctx context.Context, actor Actor, entries []Entry, dry bool) (BatchResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	op := uuid.NewString()
	if err := p.admit(ctx); err != nil {
		return BatchResult{}, p.failImport(ctx, actor, op, entries, dry, err)
	}
	if len(entries) == 0 || len(entries) > maxImportEntries {
		return BatchResult{}, p.failImport(ctx, actor, op, entries, dry, ErrInvalidInput)
	}
	seen := make(map[string]struct{}, len(entries))
	var totalBytes int
	for _, entry := range entries {
		if err := p.validate(entry, false); err != nil {
			return BatchResult{}, p.failImport(ctx, actor, op, entries, dry, err)
		}
		totalBytes += len(entry.Value)
		if totalBytes > maxValueBytes {
			return BatchResult{}, p.failImport(ctx, actor, op, entries, dry, ErrInvalidInput)
		}
		if _, duplicate := seen[entry.SecretRef]; duplicate {
			return BatchResult{}, p.failImport(ctx, actor, op, entries, dry, ErrInvalidInput)
		}
		seen[entry.SecretRef] = struct{}{}
	}
	result := BatchResult{OperationID: op, DryRun: dry, Entries: make([]Result, 0, len(entries))}
	err := p.transact(ctx, func(tx *sql.Tx) error {
		for _, entry := range entries {
			planned, err := p.plan(ctx, tx, op, entry)
			if err != nil {
				return err
			}
			result.Entries = append(result.Entries, planned)
			switch planned.Result {
			case "created":
				result.Created++
			case "updated":
				result.Updated++
			case "unchanged":
				result.Unchanged++
			}
		}
		for i, entry := range entries {
			planned := result.Entries[i]
			if !dry {
				if err := p.write(ctx, tx, entry, planned); err != nil {
					return err
				}
			}
			if err := p.enqueue(ctx, tx, p.event(actor, op, i+1, "secret.import_entry", entry.SecretRef, entry.Kind, planned.Result, planned.PreviousVersion, planned.Version, map[string]any{"dry_run": dry})); err != nil {
				return err
			}
		}
		action := "secret.imported"
		if dry {
			action = "secret.import_preview"
		}
		return p.enqueue(ctx, tx, p.event(actor, op, 0, action, "", "", "success", 0, 0, map[string]any{
			"dry_run": dry, "count": len(entries), "created": result.Created, "updated": result.Updated, "unchanged": result.Unchanged,
		}))
	})
	if err != nil {
		return BatchResult{}, p.failImport(ctx, actor, op, entries, dry, err)
	}
	return result, p.drain(ctx)
}

func (p *Provider) failImport(ctx context.Context, actor Actor, op string, entries []Entry, dry bool, cause error) error {
	if p.state == closed || p.state == closing {
		return cause
	}
	bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	action := "secret.imported"
	if dry {
		action = "secret.import_preview"
	}
	err := p.transact(bounded, func(tx *sql.Tx) error {
		if err := p.enqueue(bounded, tx, p.event(actor, op, 0, action, "", "", classification(cause), 0, 0, map[string]any{"dry_run": dry, "count": len(entries)})); err != nil {
			return err
		}
		for i, entry := range entries {
			if i == maxImportEntries {
				break
			}
			if err := p.enqueue(bounded, tx, p.failureEvent(bounded, tx, actor, op, i+1, "secret.import_entry", entry.SecretRef, cause, map[string]any{"dry_run": dry})); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return errors.Join(cause, err, ErrAuditUnavailable)
	}
	return errors.Join(cause, p.drain(bounded))
}

func (p *Provider) Reveal(ctx context.Context, actor Actor, ref, purpose string) (RevealResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	op := uuid.NewString()
	action := "secret.revealed"
	if purpose == "copy" {
		action = "secret.copy_requested"
	}
	if err := p.admit(ctx); err != nil {
		return RevealResult{}, p.fail(ctx, actor, op, action, ref, err)
	}
	if err := p.checkRef(ref); err != nil {
		return RevealResult{}, p.fail(ctx, actor, op, action, ref, err)
	}
	if purpose != "view" && purpose != "copy" {
		return RevealResult{}, p.fail(ctx, actor, op, action, ref, ErrInvalidInput)
	}
	var plain []byte
	defer func() { clear(plain) }()
	var result RevealResult
	err := p.transact(ctx, func(tx *sql.Tx) error {
		current, exists, err := readRow(ctx, tx, ref)
		if err != nil {
			return err
		}
		if !exists {
			return provider.ErrSecretNotFound
		}
		plain, err = p.plain(current)
		if err != nil {
			return err
		}
		result = RevealResult{OperationID: op, SecretRef: ref, Kind: current.metadata.Kind, Version: current.metadata.Version}
		if result.Kind == KindTOTP {
			params, err := totp.Parse(string(plain))
			if err != nil {
				return ErrCorrupt
			}
			defer params.Clear()
			now := p.clock.Now()
			until := params.ValidUntil(now)
			if until.IsZero() {
				return ErrTOTPExpiry
			}
			result.Code, err = totp.Generate(params, now)
			if err != nil {
				return ErrCorrupt
			}
			result.ValidUntil = &until
			action = "secret.totp_generated"
		}
		return p.enqueue(ctx, tx, p.event(actor, op, 0, action, ref, result.Kind, "success", result.Version, result.Version, map[string]any{"purpose": purpose}))
	})
	if err != nil {
		return RevealResult{}, p.fail(ctx, actor, op, action, ref, err)
	}
	if err := p.drain(ctx); err != nil {
		return RevealResult{}, err
	}
	if result.Kind == KindSecret {
		result.Value = string(plain)
	}
	return result, nil
}

// FetchVersioned returns exact references and their versions from one snapshot.
// The Broker owns the Grant audit for redemption, including provider failures.
func (p *Provider) FetchVersioned(ctx context.Context, refs []string) (map[string]string, map[string]int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.admit(ctx); err != nil {
		return nil, nil, err
	}
	for _, ref := range refs {
		if err := p.checkRef(ref); err != nil {
			return nil, nil, err
		}
	}
	values := make(map[string]string, len(refs))
	versions := make(map[string]int64, len(refs))
	err := p.transact(ctx, func(tx *sql.Tx) error {
		now := p.clock.Now()
		for _, ref := range refs {
			current, exists, err := readRow(ctx, tx, ref)
			if err != nil {
				return err
			}
			if !exists {
				return provider.ErrSecretNotFound
			}
			plain, err := p.plain(current)
			if err != nil {
				return err
			}
			if current.metadata.Kind == KindTOTP {
				params, parseErr := totp.Parse(string(plain))
				clear(plain)
				if parseErr != nil {
					return ErrCorrupt
				}
				if params.ValidUntil(now).IsZero() {
					params.Clear()
					return ErrTOTPExpiry
				}
				code, generateErr := totp.Generate(params, now)
				params.Clear()
				if generateErr != nil {
					return ErrCorrupt
				}
				values[ref] = code
			} else {
				values[ref] = string(plain)
				clear(plain)
			}
			versions[ref] = current.metadata.Version
		}
		return nil
	})
	if err != nil {
		clear(values)
		clear(versions)
		return nil, nil, err
	}
	return values, versions, nil
}

func (p *Provider) ListSecrets(ctx context.Context, namespace string) ([]string, error) {
	if namespace == "" {
		err := p.Audit(ctx, systemActor(), "secret.listed", "", "invalid_input")
		return nil, errors.Join(ErrInvalidInput, err)
	}
	entries, err := p.List(ctx, systemActor(), namespace, "")
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(entries))
	for _, metadata := range entries {
		keys = append(keys, metadata.Key)
	}
	return keys, nil
}

func (p *Provider) FetchSecrets(ctx context.Context, namespace string, keys []string) (map[string]string, error) {
	if err := p.checkNamespace(namespace); err != nil {
		return nil, err
	}
	refs := make([]string, len(keys))
	for i, key := range keys {
		if !safeToken(key, 128) {
			return nil, ErrInvalidInput
		}
		refs[i] = namespace + "/" + key
	}
	values, _, err := p.FetchVersioned(ctx, refs)
	if err != nil {
		return nil, err
	}
	result := make(map[string]string, len(values))
	for _, key := range keys {
		result[key] = values[namespace+"/"+key]
	}
	return result, nil
}
