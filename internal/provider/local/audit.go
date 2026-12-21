package local

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/google/uuid"
)

func systemActor() Actor {
	return Actor{Type: store.AuditActorTypeSystem, ID: "broker", Source: "system"}
}

func safeActor(actor Actor) Actor {
	switch actor.Type {
	case store.AuditActorTypeAgent, store.AuditActorTypeApprover, store.AuditActorTypeSystem:
	default:
		actor.Type = store.AuditActorTypeSystem
		actor.ID = ""
	}
	if !safeIdentity(actor.ID) {
		actor.ID = "anonymous"
	}
	switch actor.Source {
	case "api", "web", "system":
	default:
		actor.Source = "system"
	}
	if ip, err := netip.ParseAddr(actor.ClientIP); err == nil {
		actor.ClientIP = ip.Unmap().String()
	} else {
		actor.ClientIP = ""
	}
	return actor
}

func safeIdentity(id string) bool {
	return id != "" && len(id) <= 256 && utf8.ValidString(id) && strings.IndexFunc(id, unicode.IsControl) < 0
}

func safeToken(value string, max int) bool {
	if len(value) == 0 || len(value) > max || value == "." || value == ".." {
		return false
	}
	for i := range len(value) {
		c := value[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func safeNamespace(namespace string) bool {
	if len(namespace) == 0 || len(namespace) > 255 {
		return false
	}
	for _, part := range strings.Split(namespace, "/") {
		if !safeToken(part, 128) {
			return false
		}
	}
	return true
}

// SafeRef reports whether a reference is safe to include in Audit Events.
// Configured Namespace membership is checked separately by each operation.
func SafeRef(ref string) bool {
	if len(ref) > 384 {
		return false
	}
	namespace, key, ok := splitRef(ref)
	return ok && safeNamespace(namespace) && safeToken(key, 128)
}

func splitRef(ref string) (string, string, bool) {
	idx := strings.LastIndexByte(ref, '/')
	if idx <= 0 || idx == len(ref)-1 {
		return "", "", false
	}
	return ref[:idx], ref[idx+1:], true
}

func (p *Provider) checkRef(ref string) error {
	if !SafeRef(ref) {
		return ErrInvalidInput
	}
	namespace, _, _ := splitRef(ref)
	return p.checkNamespace(namespace)
}

func (p *Provider) checkNamespace(namespace string) error {
	if !safeNamespace(namespace) {
		return ErrInvalidInput
	}
	if _, exists := p.namespaces[namespace]; !exists {
		return provider.ErrNamespaceNotFound
	}
	return nil
}

func safeResult(result string) bool {
	switch result {
	case "success", "created", "updated", "unchanged", "deleted", "preview", "failed",
		"unauthorized", "csrf", "invalid_input", "invalid_json", "forbidden", "invalid_request",
		"provider_failed", "unsupported_provider", "storage", "corrupt", "conflict", "not_found", "locked", "audit_unavailable":
		return true
	default:
		return false
	}
}

func classification(err error) string {
	switch {
	case errors.Is(err, ErrInvalidInput):
		return "invalid_input"
	case errors.Is(err, ErrConflict):
		return "conflict"
	case errors.Is(err, provider.ErrNamespaceNotFound):
		return "forbidden"
	case errors.Is(err, provider.ErrSecretNotFound):
		return "not_found"
	case errors.Is(err, ErrCorrupt):
		return "corrupt"
	case errors.Is(err, ErrLocked):
		return "locked"
	case errors.Is(err, ErrAuditUnavailable):
		return "audit_unavailable"
	default:
		return "storage"
	}
}

func (p *Provider) event(actor Actor, operationID string, ordinal int, action, ref, kind, result string, previous, version int64, extra map[string]any) store.CreateAuditEventParams {
	actor = safeActor(actor)
	metadata := map[string]any{"operation_id": operationID, "source": actor.Source, "result": result}
	var refs []string
	if p.checkRef(ref) == nil {
		refs = []string{ref}
		metadata["secret_ref"] = ref
	}
	if kind == KindSecret || kind == KindTOTP {
		metadata["kind"] = kind
	}
	if previous > 0 || version > 0 {
		metadata["previous_version"] = previous
		metadata["version"] = version
	}
	for k, v := range extra {
		metadata[k] = v
	}
	params := store.CreateAuditEventParams{
		ID: operationID + "/" + strconv.Itoa(ordinal), EventType: action,
		ActorType: actor.Type, ActorID: actor.ID, SecretRefs: refs,
		Decision: &result, Metadata: metadata, CreatedAt: p.clock.Now().UTC(),
	}
	if actor.ClientIP != "" {
		params.ClientIP = &actor.ClientIP
	}
	return params
}

func (p *Provider) enqueue(ctx context.Context, tx *sql.Tx, event store.CreateAuditEventParams) error {
	payload, err := json.Marshal(event)
	if err != nil {
		return ErrStorage
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO outbox(event_id, operation_id, payload) VALUES(?, ?, ?)", event.ID, event.Metadata["operation_id"], payload); err != nil {
		return ErrStorage
	}
	return nil
}

func (p *Provider) drain(ctx context.Context) error {
	if p.sink == nil {
		return ErrAuditUnavailable
	}
	for {
		var seq int64
		var payload []byte
		err := p.db.QueryRowContext(ctx, "SELECT seq, payload FROM outbox ORDER BY seq LIMIT 1").Scan(&seq, &payload)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return ErrAuditUnavailable
		}
		var event store.CreateAuditEventParams
		if err := json.Unmarshal(payload, &event); err != nil {
			return ErrAuditUnavailable
		}
		if err := p.sink(ctx, event); err != nil {
			return ErrAuditUnavailable
		}
		if _, err := p.db.ExecContext(ctx, "DELETE FROM outbox WHERE seq = ?", seq); err != nil {
			return ErrAuditUnavailable
		}
	}
}

// AttachAudit installs the idempotent Broker sink and recovers queued events.
// A failed delivery keeps the sink attached so later operations can retry.
func (p *Provider) AttachAudit(ctx context.Context, sink AuditSink) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state == closed || p.state == closing {
		return ErrLocked
	}
	if sink == nil || p.sink != nil {
		return ErrInvalidInput
	}
	p.sink = sink
	err := p.transact(ctx, func(tx *sql.Tx) error {
		return p.enqueue(ctx, tx, p.event(systemActor(), uuid.NewString(), 0, "secret.unlocked", "", "", "success", 0, 0, nil))
	})
	if err != nil {
		p.sink = nil
		return err
	}
	p.state = ready
	return p.drain(ctx)
}

// Audit durably records a rejected request or another explicitly allowed action.
func (p *Provider) Audit(ctx context.Context, actor Actor, action, ref, result string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	op := uuid.NewString()
	if err := p.admit(ctx); err != nil {
		return p.fail(ctx, actor, op, "secret.operation_failed", ref, err)
	}
	if !slices.Contains(EventTypes, action) || !safeResult(result) || ref != "" && !SafeRef(ref) {
		return p.fail(ctx, actor, op, "secret.operation_failed", "", ErrInvalidInput)
	}
	err := p.transact(ctx, func(tx *sql.Tx) error {
		return p.enqueue(ctx, tx, p.event(actor, op, 0, action, ref, "", result, 0, 0, nil))
	})
	if err != nil {
		return p.fail(ctx, actor, op, action, ref, err)
	}
	return p.drain(ctx)
}

func (p *Provider) fail(ctx context.Context, actor Actor, op, action, ref string, cause error) error {
	if p.state == closed || p.state == closing {
		return cause
	}
	bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	err := p.transact(bounded, func(tx *sql.Tx) error {
		return p.enqueue(bounded, tx, p.failureEvent(bounded, tx, actor, op, 0, action, ref, cause, nil))
	})
	if err != nil {
		return errors.Join(cause, err, ErrAuditUnavailable)
	}
	return errors.Join(cause, p.drain(bounded))
}

func (p *Provider) failureEvent(ctx context.Context, tx *sql.Tx, actor Actor, op string, ordinal int, action, ref string, cause error, extra map[string]any) store.CreateAuditEventParams {
	var kind string
	var version int64
	if p.checkRef(ref) == nil {
		if current, exists, err := readRow(ctx, tx, ref); err == nil && exists {
			kind = current.metadata.Kind
			version = current.metadata.Version
		}
	}
	return p.event(actor, op, ordinal, action, ref, kind, classification(cause), version, version, extra)
}
