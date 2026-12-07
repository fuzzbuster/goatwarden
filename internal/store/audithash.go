package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// GenesisAuditHash is the prev_hash value for the first Audit Event in a chain.
const GenesisAuditHash = "GENESIS"

type canonicalAuditPayload struct {
	Seq             int64          `json:"seq"`
	PrevHash        string         `json:"prev_hash"`
	ID              string         `json:"id"`
	EventType       string         `json:"event_type"`
	ActorType       string         `json:"actor_type"`
	ActorID         string         `json:"actor_id"`
	RequestID       *string        `json:"request_id"`
	GrantID         *string        `json:"grant_id"`
	SecretRefs      []string       `json:"secret_refs"`
	CommandOrAction *string        `json:"command_or_action"`
	Reason          *string        `json:"reason"`
	Decision        *string        `json:"decision"`
	ExitCode        *int           `json:"exit_code"`
	DurationMS      *int64         `json:"duration_ms"`
	ClientIP        *string        `json:"client_ip"`
	Metadata        map[string]any `json:"metadata"`
	CreatedAt       string         `json:"created_at"`
}

// ComputeAuditEventHash computes the deterministic SHA-256 hex digest over all
// immutable fields of an AuditEvent, chaining it to PrevHash and Seq.
func ComputeAuditEventHash(ev *AuditEvent) (string, error) {
	if ev == nil {
		return "", fmt.Errorf("audit event is nil")
	}
	var seq int64
	if ev.Seq != nil {
		seq = *ev.Seq
	}
	secretRefs := ev.SecretRefs
	if len(secretRefs) == 0 {
		secretRefs = nil
	}
	meta := ev.Metadata
	if len(meta) == 0 {
		meta = nil
	}
	var clientIP *string
	if ev.ClientIP != nil && *ev.ClientIP != "" {
		v := *ev.ClientIP
		clientIP = &v
	}

	payload := canonicalAuditPayload{
		Seq:             seq,
		PrevHash:        ev.PrevHash,
		ID:              ev.ID,
		EventType:       ev.EventType,
		ActorType:       string(ev.ActorType),
		ActorID:         ev.ActorID,
		RequestID:       ev.RequestID,
		GrantID:         ev.GrantID,
		SecretRefs:      secretRefs,
		CommandOrAction: ev.CommandOrAction,
		Reason:          ev.Reason,
		Decision:        ev.Decision,
		ExitCode:        ev.ExitCode,
		DurationMS:      ev.DurationMS,
		ClientIP:        clientIP,
		Metadata:        meta,
		CreatedAt:       ev.CreatedAt.UTC().Format(time.RFC3339Nano),
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal canonical audit event: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
