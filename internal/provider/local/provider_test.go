package local_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/provider/local"
	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/goatwarden/goatwarden/internal/store/entstore"
)

var ctx = context.Background()
var actor = local.Actor{Type: store.AuditActorTypeApprover, ID: "admin", Source: "api", ClientIP: "127.0.0.1"}

func version(v int64) *int64 { return &v }

func secret(ref, value string, v int64) local.Entry {
	return local.Entry{SecretRef: ref, Kind: local.KindSecret, Value: value, ExpectedVersion: version(v)}
}

type auditRecorder struct {
	mu      sync.Mutex
	events  []store.CreateAuditEventParams
	byID    map[string][]byte
	fail    bool
	lostAck bool
}

func (r *auditRecorder) sink(_ context.Context, event store.CreateAuditEventParams) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail {
		return errors.New("delivery unavailable")
	}
	payload, _ := json.Marshal(event)
	if r.byID == nil {
		r.byID = make(map[string][]byte)
	}
	if prior, exists := r.byID[event.ID]; exists {
		if !bytes.Equal(prior, payload) {
			return errors.New("event id collision")
		}
	} else {
		r.byID[event.ID] = payload
		r.events = append(r.events, event)
	}
	if r.lostAck {
		r.lostAck = false
		return errors.New("committed but acknowledgment lost")
	}
	return nil
}

func (r *auditRecorder) snapshot() []store.CreateAuditEventParams {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]store.CreateAuditEventParams(nil), r.events...)
}

func fixture(t *testing.T) (*local.Provider, local.Options, *auditRecorder) {
	t.Helper()
	opts := local.Options{
		Path: filepath.Join(t.TempDir(), "private", "secrets.db"),
		Key:  bytes.Repeat([]byte{0x4c}, 32), Namespaces: []string{"prod", "prod/billing", "dev"},
		Clock: clock.NewFake(time.Unix(59, 0)),
	}
	r := &auditRecorder{}
	p := open(t, opts, r.sink)
	return p, opts, r
}

func open(t *testing.T, opts local.Options, sink local.AuditSink) *local.Provider {
	t.Helper()
	p, err := local.Open(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AttachAudit(ctx, sink); err != nil {
		_ = p.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func mustSet(t *testing.T, p *local.Provider, entry local.Entry) local.Result {
	t.Helper()
	result, err := p.Set(ctx, actor, entry)
	if err != nil {
		t.Fatal(err)
	}
	if result.OperationID == "" || result.SecretRef != entry.SecretRef || result.Version <= 0 {
		t.Fatalf("incomplete mutation result: %+v", result)
	}
	return result
}

func TestCASRestartAndABA(t *testing.T) {
	p, opts, audit := fixture(t)
	created := mustSet(t, p, secret("prod/PASSWORD", "  exact secret value \n", 0))
	if created.Result != "created" || created.Version != 1 || created.PreviousVersion != 0 {
		t.Fatalf("create: %+v", created)
	}
	unchanged := mustSet(t, p, secret("prod/PASSWORD", "  exact secret value \n", 1))
	if unchanged.Result != "unchanged" || unchanged.Version != 1 {
		t.Fatalf("unchanged: %+v", unchanged)
	}
	if _, err := p.Set(ctx, actor, secret("prod/PASSWORD", "  exact secret value \n", 0)); !errors.Is(err, local.ErrConflict) {
		t.Fatalf("stale equality bypassed CAS: %v", err)
	}
	updated := mustSet(t, p, secret("prod/PASSWORD", "replacement", 1))
	if updated.Version != 2 || updated.Result != "updated" {
		t.Fatalf("update: %+v", updated)
	}
	if _, err := p.Delete(ctx, actor, "prod/PASSWORD", 1); !errors.Is(err, local.ErrConflict) {
		t.Fatalf("stale delete: %v", err)
	}
	deleted, err := p.Delete(ctx, actor, "prod/PASSWORD", 2)
	if err != nil || deleted.Result != "deleted" || deleted.PreviousVersion != 2 {
		t.Fatalf("delete: %+v, %v", deleted, err)
	}
	if _, err := p.Get(ctx, actor, "prod/PASSWORD"); !errors.Is(err, provider.ErrSecretNotFound) {
		t.Fatalf("deleted entry present: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opts.Key, bytes.Repeat([]byte{0x4c}, 32)) {
		t.Fatal("Close modified caller-owned encryption key")
	}
	p = open(t, opts, audit.sink)
	recreated := mustSet(t, p, secret("prod/PASSWORD", "new value", 0))
	if recreated.Version != 3 || recreated.PreviousVersion != 2 {
		t.Fatalf("lost tombstone version at restart: %+v", recreated)
	}
	if _, err := p.Set(ctx, actor, secret("prod/PASSWORD", "new value", 2)); !errors.Is(err, local.ErrConflict) {
		t.Fatalf("ABA stale write accepted: %v", err)
	}
	revealed, err := p.Reveal(ctx, actor, "prod/PASSWORD", "copy")
	if err != nil || revealed.Value != "new value" || revealed.Code != "" || revealed.Version != 3 {
		t.Fatalf("reveal after restart: %+v, %v", revealed, err)
	}
}

func TestImportAtomicPreviewDuplicateAndVersion(t *testing.T) {
	p, _, audit := fixture(t)
	if _, err := p.Import(ctx, actor, nil, false); !errors.Is(err, local.ErrInvalidInput) {
		t.Fatalf("empty import accepted: %v", err)
	}
	mustSet(t, p, secret("prod/A", "before", 0))
	entries := []local.Entry{
		{SecretRef: "prod/A", Kind: local.KindSecret, Value: "after"},
		{SecretRef: "prod/B", Kind: local.KindSecret, Value: "second"},
		{SecretRef: "prod/billing/C", Kind: local.KindSecret, Value: "third"},
	}
	preview, err := p.Import(ctx, actor, entries, true)
	if err != nil || !preview.DryRun || preview.Created != 2 || preview.Updated != 1 || preview.Entries[0].Version != 2 {
		t.Fatalf("preview: %+v, %v", preview, err)
	}
	before, err := p.Reveal(ctx, actor, "prod/A", "view")
	if err != nil || before.Value != "before" {
		t.Fatalf("preview changed value: %+v, %v", before, err)
	}
	if _, err := p.Get(ctx, actor, "prod/B"); !errors.Is(err, provider.ErrSecretNotFound) {
		t.Fatalf("preview created entry: %v", err)
	}
	imported, err := p.Import(ctx, actor, entries, false)
	if err != nil || imported.Created != 2 || imported.Updated != 1 || len(imported.Entries) != 3 {
		t.Fatalf("import: %+v, %v", imported, err)
	}
	again, err := p.Import(ctx, actor, entries, false)
	if err != nil || again.Unchanged != 3 || again.Created != 0 || again.Updated != 0 {
		t.Fatalf("repeated import: %+v, %v", again, err)
	}
	entries[0].ExpectedVersion = version(1)
	if _, err := p.Import(ctx, actor, entries, false); !errors.Is(err, local.ErrConflict) {
		t.Fatalf("supplied stale version bypassed equality: %v", err)
	}
	conflicting := []local.Entry{secret("dev/NEW", "must not commit", 0), secret("prod/A", "stale", 1)}
	if _, err := p.Import(ctx, actor, conflicting, false); !errors.Is(err, local.ErrConflict) {
		t.Fatalf("batch conflict: %v", err)
	}
	if _, err := p.Get(ctx, actor, "dev/NEW"); !errors.Is(err, provider.ErrSecretNotFound) {
		t.Fatalf("partial import committed: %v", err)
	}
	if _, err := p.Import(ctx, actor, []local.Entry{secret("dev/DUP", "one", 0), secret("dev/DUP", "two", 0)}, false); !errors.Is(err, local.ErrInvalidInput) {
		t.Fatalf("duplicate batch: %v", err)
	}
	if _, err := p.Get(ctx, actor, "dev/DUP"); !errors.Is(err, provider.ErrSecretNotFound) {
		t.Fatalf("duplicate batch wrote entry: %v", err)
	}
	var summary, detail int
	for _, event := range audit.snapshot() {
		if event.Metadata["operation_id"] != imported.OperationID {
			continue
		}
		switch event.EventType {
		case "secret.imported":
			summary++
		case "secret.import_entry":
			detail++
		}
	}
	if summary != 1 || detail != 3 {
		t.Fatalf("missing grouped import audit summary/detail: %d/%d", summary, detail)
	}
}

func TestValueAndImportBoundary(t *testing.T) {
	p, _, _ := fixture(t)
	value := strings.Repeat("x", 1<<20)
	mustSet(t, p, secret("prod/LIMIT", value, 0))
	revealed, err := p.Reveal(ctx, actor, "prod/LIMIT", "view")
	if err != nil || revealed.Value != value {
		t.Fatalf("exact limit rejected or changed: %v", err)
	}
	if _, err := p.Set(ctx, actor, secret("prod/TOO_BIG", value+"x", 0)); !errors.Is(err, local.ErrInvalidInput) {
		t.Fatalf("oversized value accepted: %v", err)
	}
	if _, err := p.Import(ctx, actor, []local.Entry{secret("prod/ONE", value, 0), secret("prod/TWO", "x", 0)}, false); !errors.Is(err, local.ErrInvalidInput) {
		t.Fatalf("oversized batch accepted: %v", err)
	}
	if _, err := p.Get(ctx, actor, "prod/ONE"); !errors.Is(err, provider.ErrSecretNotFound) {
		t.Fatalf("oversized batch partially committed: %v", err)
	}
	if _, err := p.Import(ctx, actor, make([]local.Entry, 4097), false); !errors.Is(err, local.ErrInvalidInput) {
		t.Fatalf("oversized entry count accepted: %v", err)
	}
}

func TestValidationNamespacesAndSanitizedAudit(t *testing.T) {
	p, _, audit := fixture(t)
	for _, entry := range []local.Entry{
		secret("prod/EMPTY", "", 0), secret("prod/../PASSWORD", "raw secret", 0),
		secret("prod/KEY raw-value", "raw secret", 0), secret(strings.Repeat("a", 400)+"/KEY", "raw secret", 0),
		{SecretRef: "prod/NO_CAS", Kind: local.KindSecret, Value: "raw secret"},
		{SecretRef: "prod/NO_KIND", Value: "raw secret", ExpectedVersion: version(0)},
		{SecretRef: "prod/BAD_KIND", Kind: "raw-secret-kind", Value: "raw secret", ExpectedVersion: version(0)},
		{SecretRef: "prod/TOTP", Kind: local.KindTOTP, Value: "invalid TOTP material!", ExpectedVersion: version(0)},
		secret("prod/NEGATIVE", "raw secret", -1),
	} {
		if _, err := p.Set(ctx, actor, entry); !errors.Is(err, local.ErrInvalidInput) {
			t.Fatalf("accepted invalid entry %+v: %v", entry, err)
		}
	}
	if _, err := p.Set(ctx, actor, secret("unconfigured/RAW_SECRET_REFERENCE", "raw secret", 0)); !errors.Is(err, provider.ErrNamespaceNotFound) {
		t.Fatalf("unknown namespace: %v", err)
	}
	mustSet(t, p, secret("prod/WHITESPACE", " \t\n", 0))
	revealed, err := p.Reveal(ctx, actor, "prod/WHITESPACE", "view")
	if err != nil || revealed.Value != " \t\n" {
		t.Fatalf("whitespace lost: %+v, %v", revealed, err)
	}
	if _, err := p.Reveal(ctx, actor, "prod/WHITESPACE", "raw-secret-purpose"); !errors.Is(err, local.ErrInvalidInput) {
		t.Fatalf("accepted invalid purpose: %v", err)
	}
	if _, err := p.List(ctx, actor, "unknown-raw-namespace", ""); !errors.Is(err, provider.ErrNamespaceNotFound) {
		t.Fatalf("list unknown namespace: %v", err)
	}
	if _, err := p.List(ctx, actor, "prod", "raw-secret-search"); err != nil {
		t.Fatal(err)
	}
	badActor := local.Actor{Type: "raw-secret-actor", ID: "raw secret actor id\n", Source: "raw-secret-source", ClientIP: "raw-secret-ip"}
	if err := p.Audit(ctx, badActor, "secret.access_rejected", "bad ref raw secret", "unauthorized"); !errors.Is(err, local.ErrInvalidInput) {
		t.Fatalf("invalid audit ref: %v", err)
	}
	if err := p.Audit(ctx, badActor, "secret.access_rejected", "", "unsupported_provider"); err != nil {
		t.Fatal(err)
	}
	if err := p.Audit(ctx, actor, "raw-secret-action", "", "raw-secret-outcome"); !errors.Is(err, local.ErrInvalidInput) {
		t.Fatalf("accepted unsafe action/outcome: %v", err)
	}
	payload, _ := json.Marshal(audit.snapshot())
	for _, forbidden := range []string{"raw secret", "raw-secret", "RAW_SECRET_REFERENCE", "unknown-raw-namespace", "invalid TOTP material"} {
		if bytes.Contains(payload, []byte(forbidden)) {
			t.Fatalf("audit leaked %q: %s", forbidden, payload)
		}
	}
	for _, event := range audit.snapshot() {
		if event.ActorID == "" {
			t.Fatalf("audit actor missing: %+v", event)
		}
	}
}

func TestAuditFailureAfterCommitAndReplayAfterRestart(t *testing.T) {
	p, opts, audit := fixture(t)
	audit.fail = true
	committed, err := p.Set(ctx, actor, secret("prod/A", "hidden", 0))
	if !errors.Is(err, local.ErrAuditUnavailable) || committed.OperationID == "" || committed.Result != "created" || committed.Version != 1 {
		t.Fatalf("committed mutation status missing: %+v, %v", committed, err)
	}
	if result, err := p.Reveal(ctx, actor, "prod/A", "view"); !errors.Is(err, local.ErrAuditUnavailable) || result.Value != "" || result.Code != "" {
		t.Fatalf("audit failure disclosed plaintext: %+v, %v", result, err)
	}
	if err := p.Close(); !errors.Is(err, local.ErrAuditUnavailable) {
		t.Fatalf("pending audit close silently succeeded: %v", err)
	}
	if err := p.Close(); !errors.Is(err, local.ErrAuditUnavailable) {
		t.Fatalf("repeated close lost outcome: %v", err)
	}
	if _, err := p.FetchSecrets(ctx, "prod", []string{"A"}); !errors.Is(err, local.ErrLocked) {
		t.Fatalf("closed provider read: %v", err)
	}
	audit.fail = false
	p = open(t, opts, audit.sink)
	result, err := p.Reveal(ctx, actor, "prod/A", "view")
	if err != nil || result.Value != "hidden" || result.Version != 1 {
		t.Fatalf("committed mutation lost: %+v, %v", result, err)
	}
	var count int
	for _, event := range audit.snapshot() {
		if event.Metadata["operation_id"] == committed.OperationID {
			count++
			if event.EventType != "secret.created" {
				t.Fatalf("wrong recovered mutation event: %+v", event)
			}
		}
	}
	if count != 1 {
		t.Fatalf("mutation audit count after recovery: %d", count)
	}
}

func TestAuditSinkCommitBeforeAckAndReadDisclosure(t *testing.T) {
	p, _, audit := fixture(t)
	audit.lostAck = true
	result, err := p.Set(ctx, actor, secret("prod/A", "value", 0))
	if !errors.Is(err, local.ErrAuditUnavailable) || result.Result != "created" {
		t.Fatalf("lost ack response: %+v, %v", result, err)
	}
	if _, err := p.Get(ctx, actor, "prod/A"); err != nil {
		t.Fatalf("replayed sink-committed event failed: %v", err)
	}
	var count int
	for _, event := range audit.snapshot() {
		if event.Metadata["operation_id"] == result.OperationID {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("sink-committed event duplicated: %d", count)
	}
	for _, operation := range []string{"get", "list", "reveal", "totp", "preview"} {
		t.Run(operation, func(t *testing.T) {
			if operation == "totp" {
				mustSet(t, p, local.Entry{SecretRef: "prod/TOTP", Kind: local.KindTOTP, Value: "JBSWY3DPEHPK3PXP", ExpectedVersion: version(0)})
			}
			audit.lostAck = true
			switch operation {
			case "get":
				metadata, err := p.Get(ctx, actor, "prod/A")
				if !errors.Is(err, local.ErrAuditUnavailable) || metadata.SecretRef != "" {
					t.Fatalf("metadata audit failure: %+v, %v", metadata, err)
				}
			case "list":
				entries, err := p.List(ctx, actor, "prod", "")
				if !errors.Is(err, local.ErrAuditUnavailable) || len(entries) != 0 {
					t.Fatalf("list audit failure: %+v, %v", entries, err)
				}
			case "reveal", "totp":
				ref := "prod/A"
				if operation == "totp" {
					ref = "prod/TOTP"
				}
				revealed, err := p.Reveal(ctx, actor, ref, "copy")
				if !errors.Is(err, local.ErrAuditUnavailable) || revealed.Value != "" || revealed.Code != "" {
					t.Fatalf("reveal audit failure disclosed: %+v, %v", revealed, err)
				}
			case "preview":
				result, err := p.Import(ctx, actor, []local.Entry{secret("dev/PREVIEW", "hidden", 0)}, true)
				if !errors.Is(err, local.ErrAuditUnavailable) || result.OperationID == "" || result.Created != 1 {
					t.Fatalf("preview result: %+v, %v", result, err)
				}
			}
			if _, err := p.Get(ctx, actor, "prod/A"); err != nil {
				t.Fatalf("read recovery: %v", err)
			}
		})
	}
}

func TestWrongKeyVerifierAndInterruptedInitialization(t *testing.T) {
	for _, populated := range []bool{false, true} {
		t.Run(map[bool]string{false: "empty", true: "full"}[populated], func(t *testing.T) {
			p, opts, _ := fixture(t)
			if populated {
				mustSet(t, p, secret("prod/A", "intact", 0))
			}
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
			wrong := opts
			wrong.Key = bytes.Repeat([]byte{0xa1}, 32)
			if rejected, err := local.Open(ctx, wrong); !errors.Is(err, local.ErrLocked) || rejected != nil {
				t.Fatalf("wrong key accepted: %v, %v", rejected, err)
			}
			p = open(t, opts, (&auditRecorder{}).sink)
			if populated {
				revealed, err := p.Reveal(ctx, actor, "prod/A", "view")
				if err != nil || revealed.Value != "intact" {
					t.Fatalf("wrong key changed data: %+v, %v", revealed, err)
				}
			}
		})
	}
	t.Run("cancelled initialization", func(t *testing.T) {
		opts := local.Options{Path: filepath.Join(t.TempDir(), "secrets.db"), Key: bytes.Repeat([]byte{1}, 32), Namespaces: []string{"prod"}}
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if p, err := local.Open(cancelled, opts); err == nil || p != nil {
			t.Fatal("cancelled open succeeded")
		}
		p := open(t, opts, (&auditRecorder{}).sink)
		mustSet(t, p, secret("prod/RECOVERED", "value", 0))
	})
	for _, damage := range []string{"missing", "malformed", "changed"} {
		t.Run("verifier "+damage, func(t *testing.T) {
			p, opts, _ := fixture(t)
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
			db := directDB(t, opts.Path)
			query := map[string]string{
				"missing": "DELETE FROM meta", "malformed": "UPDATE meta SET verifier_nonce = x'00'",
				"changed": "UPDATE meta SET verifier_ciphertext = zeroblob(length(verifier_ciphertext))",
			}[damage]
			if _, err := db.Exec(query); err != nil {
				t.Fatal(err)
			}
			_ = db.Close()
			if p, err := local.Open(ctx, opts); err == nil || p != nil {
				t.Fatal("corrupt verifier accepted")
			}
		})
	}
}

func directDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestCiphertextCorruptionAndAADSwap(t *testing.T) {
	for _, damage := range []string{"ciphertext", "nonce", "reference", "kind", "version"} {
		t.Run(damage, func(t *testing.T) {
			p, opts, audit := fixture(t)
			mustSet(t, p, secret("prod/A", "original-A", 0))
			mustSet(t, p, secret("prod/B", "original-B", 0))
			db := directDB(t, opts.Path)
			queries := map[string]string{
				"ciphertext": "UPDATE entries SET ciphertext = zeroblob(length(ciphertext)) WHERE secret_ref = 'prod/A'",
				"nonce":      "UPDATE entries SET nonce = x'00' WHERE secret_ref = 'prod/A'",
				"reference":  "UPDATE entries SET ciphertext = (SELECT ciphertext FROM entries WHERE secret_ref = 'prod/B'), nonce = (SELECT nonce FROM entries WHERE secret_ref = 'prod/B') WHERE secret_ref = 'prod/A'",
				"kind":       "UPDATE entries SET kind = 'totp' WHERE secret_ref = 'prod/A'",
				"version":    "UPDATE entries SET version = 2 WHERE secret_ref = 'prod/A'",
			}
			if _, err := db.Exec(queries[damage]); err != nil {
				t.Fatal(err)
			}
			if result, err := p.Reveal(ctx, actor, "prod/A", "view"); !errors.Is(err, local.ErrCorrupt) || result.Value != "" || result.Code != "" {
				t.Fatalf("tampered entry disclosed: %+v, %v", result, err)
			}
			if values, _, err := p.FetchVersioned(ctx, []string{"prod/B", "prod/A"}); !errors.Is(err, local.ErrCorrupt) || values != nil {
				t.Fatalf("partial corrupt fetch: %+v, %v", values, err)
			}
			var corrupt bool
			for _, event := range audit.snapshot() {
				if event.Metadata["result"] == "corrupt" {
					corrupt = true
				}
			}
			if !corrupt {
				t.Fatal("corruption omitted from Audit Events")
			}
		})
	}
}

func TestPlaintextAbsentFromDiskAuditAndDefaultResults(t *testing.T) {
	p, opts, audit := fixture(t)
	password := "unique-plaintext-password-184902"
	seed := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	created := mustSet(t, p, secret("prod/PASSWORD", password, 0))
	mustSet(t, p, local.Entry{SecretRef: "prod/TOTP", Kind: local.KindTOTP, Value: seed, ExpectedVersion: version(0)})
	metadata, err := p.Get(ctx, actor, "prod/PASSWORD")
	if err != nil {
		t.Fatal(err)
	}
	list, err := p.List(ctx, actor, "prod", "")
	if err != nil || len(list) != 2 {
		t.Fatalf("list: %+v, %v", list, err)
	}
	defaults, _ := json.Marshal([]any{created, metadata, list, audit.snapshot()})
	for _, forbidden := range []string{password, seed} {
		if bytes.Contains(defaults, []byte(forbidden)) {
			t.Fatalf("default response/audit leaked %q", forbidden)
		}
		for _, suffix := range []string{"", "-wal", "-shm"} {
			contents, err := os.ReadFile(opts.Path + suffix)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(contents, []byte(forbidden)) {
				t.Fatalf("plaintext on disk in %q", suffix)
			}
		}
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		info, err := os.Stat(opts.Path + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("database permissions %q: %v, %v", suffix, info, err)
		}
	}
	parent, err := os.Stat(filepath.Dir(opts.Path))
	if err != nil || parent.Mode().Perm() != 0700 {
		t.Fatalf("created directory permissions: %v, %v", parent, err)
	}
}

func TestTOTPRFC6238AndExactVersionedFetch(t *testing.T) {
	p, opts, audit := fixture(t)
	seed := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	mustSet(t, p, local.Entry{SecretRef: "prod/TOTP", Kind: local.KindTOTP, Value: seed + "?digits=8", ExpectedVersion: version(0)})
	mustSet(t, p, secret("prod/A", "only-approved", 0))
	mustSet(t, p, secret("prod/OTHER", "not-approved", 0))
	for _, purpose := range []string{"view", "copy"} {
		result, err := p.Reveal(ctx, actor, "prod/TOTP", purpose)
		if err != nil || result.Value != "" || result.Code != "94287082" || result.ValidUntil == nil || result.ValidUntil.Unix() != 60 {
			t.Fatalf("RFC 6238 %s: %+v, %v", purpose, result, err)
		}
	}
	values, versions, err := p.FetchVersioned(ctx, []string{"prod/A", "prod/TOTP"})
	if err != nil || len(values) != 2 || len(versions) != 2 || values["prod/A"] != "only-approved" || values["prod/TOTP"] != "94287082" || versions["prod/A"] != 1 || versions["prod/TOTP"] != 1 {
		t.Fatalf("versioned exact snapshot: %+v, %+v, %v", values, versions, err)
	}
	if _, exists := values["prod/OTHER"]; exists {
		t.Fatal("fetched unrequested secret")
	}
	fetched, err := p.FetchSecrets(ctx, "prod", []string{"A", "TOTP"})
	if err != nil || fetched["A"] != "only-approved" || fetched["TOTP"] != "94287082" || len(fetched) != 2 {
		t.Fatalf("SecretProvider compatibility: %+v, %v", fetched, err)
	}
	keys, err := p.ListSecrets(ctx, "prod")
	if err != nil || strings.Join(keys, ",") != "A,OTHER,TOTP" {
		t.Fatalf("metadata discovery: %+v, %v", keys, err)
	}
	if keys, err := p.ListSecrets(ctx, ""); !errors.Is(err, local.ErrInvalidInput) || len(keys) != 0 {
		t.Fatalf("empty namespace discovery leaked keys: %+v, %v", keys, err)
	}
	if values, versions, err := p.FetchVersioned(ctx, []string{"prod/A", "prod/MISSING"}); !errors.Is(err, provider.ErrSecretNotFound) || values != nil || versions != nil {
		t.Fatalf("partial missing-key disclosure: %+v, %+v, %v", values, versions, err)
	}
	if _, err := p.FetchSecrets(ctx, "dev", []string{"A"}); !errors.Is(err, provider.ErrSecretNotFound) {
		t.Fatalf("cross-namespace lookup: %v", err)
	}
	mustSet(t, p, local.Entry{SecretRef: "prod/TOTP", Kind: local.KindTOTP, Value: seed + "?digits=8&period=60", ExpectedVersion: version(1)})
	opts.Clock.(*clock.FakeClock).Set(time.Unix(60, 0))
	result, err := p.Reveal(ctx, actor, "prod/TOTP", "view")
	if err != nil || result.Code != "94287082" || result.ValidUntil.Unix() != 120 {
		t.Fatalf("60-second boundary: %+v, %v", result, err)
	}
	payload, _ := json.Marshal(audit.snapshot())
	if bytes.Contains(payload, []byte(seed)) || bytes.Contains(payload, []byte("94287082")) {
		t.Fatal("TOTP material or code appeared in Audit Events")
	}
}

func TestRejectTOTPWithoutRepresentableExpiry(t *testing.T) {
	p, _, _ := fixture(t)
	entry := local.Entry{
		SecretRef:       "dev/TOTP",
		Kind:            local.KindTOTP,
		Value:           "JBSWY3DPEHPK3PXP?period=300000000000",
		ExpectedVersion: version(0),
	}
	if _, err := p.Set(ctx, actor, entry); !errors.Is(err, local.ErrInvalidInput) {
		t.Errorf("Set error = %v, want invalid input", err)
	}
	if _, err := p.Get(ctx, actor, entry.SecretRef); !errors.Is(err, provider.ErrSecretNotFound) {
		t.Errorf("Set persisted the rejected entry: Get error = %v, want not found", err)
	}

	entry.SecretRef = "dev/IMPORT_TOTP"
	entries := []local.Entry{secret("dev/ORDINARY", "synthetic value", 0), entry}
	for _, preview := range []bool{true, false} {
		if _, err := p.Import(ctx, actor, entries, preview); !errors.Is(err, local.ErrInvalidInput) {
			t.Errorf("Import with dry_run=%v: error = %v, want invalid input", preview, err)
		}
	}
	for _, input := range entries {
		if _, err := p.Get(ctx, actor, input.SecretRef); !errors.Is(err, provider.ErrSecretNotFound) {
			t.Errorf("%s was persisted: Get error = %v, want not found", input.SecretRef, err)
		}
	}
}

func TestConcurrentCASAndRealAuditChain(t *testing.T) {
	p, opts, _ := fixture(t)
	mustSet(t, p, secret("prod/A", "initial", 0))
	second := open(t, opts, (&auditRecorder{}).sink)
	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	for i, candidate := range []*local.Provider{p, second} {
		wg.Go(func() {
			_, err := candidate.Set(ctx, actor, secret("prod/A", []string{"one", "two"}[i], 1))
			errCh <- err
		})
	}
	wg.Wait()
	close(errCh)
	var successes, conflicts int
	for err := range errCh {
		if err == nil {
			successes++
		} else if errors.Is(err, local.ErrConflict) {
			conflicts++
		} else {
			t.Fatal(err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("concurrent CAS outcomes: %d successful, %d conflicts", successes, conflicts)
	}
	metadata, err := p.Get(ctx, actor, "prod/A")
	if err != nil || metadata.Version != 2 {
		t.Fatalf("concurrent version: %+v, %v", metadata, err)
	}
	t.Run("real sink restart lost ack", func(t *testing.T) {
		path := t.TempDir()
		st, err := entstore.OpenSQLite(ctx, filepath.Join(path, "approval.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		lost := false
		sink := func(ctx context.Context, params store.CreateAuditEventParams) error {
			if _, err := st.CreateAuditEvent(ctx, params); err != nil {
				return err
			}
			if lost {
				lost = false
				return errors.New("ack lost")
			}
			return nil
		}
		opts := local.Options{Path: filepath.Join(path, "local.db"), Key: bytes.Repeat([]byte{2}, 32), Namespaces: []string{"prod"}}
		p := open(t, opts, sink)
		lost = true
		result, err := p.Set(ctx, actor, secret("prod/A", "secret-not-in-chain", 0))
		if !errors.Is(err, local.ErrAuditUnavailable) || result.OperationID == "" {
			t.Fatalf("lost ack: %+v, %v", result, err)
		}
		if _, err := p.Get(ctx, actor, "prod/A"); err != nil {
			t.Fatalf("real audit sink duplicate: %v", err)
		}
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
		p = open(t, opts, sink)
		if _, err := p.Reveal(ctx, actor, "prod/A", "copy"); err != nil {
			t.Fatal(err)
		}
		verification, err := st.VerifyAuditChain(ctx)
		if err != nil || !verification.Valid {
			t.Fatalf("audit chain: %+v, %v", verification, err)
		}
	})
}

func TestAuthenticatedApproverIdentityPreservedWithRealAuditSink(t *testing.T) {
	path := t.TempDir()
	st, err := entstore.OpenSQLite(ctx, filepath.Join(path, "approval.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sink := func(ctx context.Context, params store.CreateAuditEventParams) error {
		_, err := st.CreateAuditEvent(ctx, params)
		return err
	}
	p := open(t, local.Options{Path: filepath.Join(path, "local.db"), Key: bytes.Repeat([]byte{3}, 32), Namespaces: []string{"prod"}}, sink)
	for i, id := range []string{"alice@example.com", "审批管理员"} {
		a := actor
		a.ID = id
		ref := []string{"prod/EMAIL", "prod/CHINESE"}[i]
		if _, err := p.Set(ctx, a, secret(ref, "value", 0)); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"", "actor\ncontrol", "\xff", strings.Repeat("x", 257)} {
		a := actor
		a.ID = id
		if err := p.Audit(ctx, a, "secret.access_rejected", "", "unauthorized"); err != nil {
			t.Fatal(err)
		}
	}
	events, err := st.QueryAuditEvents(ctx, store.AuditQueryFilter{EventTypes: []string{"secret.created", "secret.access_rejected"}, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	identities := make(map[string]string)
	var anonymous int
	for _, event := range events.Events {
		if event.EventType == "secret.created" {
			identities[event.SecretRefs[0]] = event.ActorID
		} else if event.ActorID == "anonymous" {
			anonymous++
		}
	}
	if identities["prod/EMAIL"] != "alice@example.com" || identities["prod/CHINESE"] != "审批管理员" || anonymous != 4 {
		t.Fatalf("authenticated identities changed or invalid identities escaped: %+v, anonymous %d", identities, anonymous)
	}
}

func TestLocalPathAndLifecycleRestrictions(t *testing.T) {
	for _, path := range []string{"", ":memory:", "file:/tmp/local.db", "local.db?mode=memory", "local.db\n", "local.db\x00"} {
		if p, err := local.Open(ctx, local.Options{Path: path, Key: make([]byte, 32)}); !errors.Is(err, local.ErrInvalidInput) || p != nil {
			t.Fatalf("accepted non-file path %q: %v", path, err)
		}
	}
	p, _, _ := fixture(t)
	if err := p.AttachAudit(ctx, (&auditRecorder{}).sink); !errors.Is(err, local.ErrInvalidInput) {
		t.Fatalf("replaced audit sink: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := p.List(ctx, actor, "prod", ""); !errors.Is(err, local.ErrLocked) {
		t.Fatalf("closed admission: %v", err)
	}
	for _, namespaces := range [][]string{{"prod", "prod"}, {"../prod"}, {"prod/"}, {"raw secret namespace"}} {
		if p, err := local.Open(ctx, local.Options{Path: filepath.Join(t.TempDir(), "local.db"), Key: make([]byte, 32), Namespaces: namespaces}); !errors.Is(err, local.ErrInvalidInput) || p != nil {
			t.Fatalf("accepted invalid namespaces: %v", err)
		}
	}
}
