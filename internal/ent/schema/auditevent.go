package schema

import (
	"bytes"
	"encoding/json"

	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// AuditMetadata preserves numeric JSON tokens used to compute the audit hash.
type AuditMetadata map[string]any

func (m *AuditMetadata) UnmarshalJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	return decoder.Decode((*map[string]any)(m))
}

// AuditEvent holds the schema definition for an immutable Broker Audit Event.
type AuditEvent struct {
	ent.Schema
}

func (AuditEvent) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Unique().Immutable(),
		field.String("event_type").NotEmpty().Immutable(),
		field.Enum("actor_type").Values("agent", "approver", "system").Immutable(),
		field.String("actor_id").NotEmpty().Immutable(),
		field.String("request_id").Optional().Nillable().Immutable(),
		field.String("grant_id").Optional().Nillable().Immutable(),
		field.Strings("secret_refs").Optional().Immutable(),
		field.String("command_or_action").Optional().Nillable().Immutable(),
		field.String("reason").Optional().Nillable().Immutable(),
		field.String("decision").Optional().Nillable().Immutable(),
		field.Int("exit_code").Optional().Nillable().Immutable(),
		field.Int64("duration_ms").Optional().Nillable().Immutable(),
		field.String("client_ip").Optional().Nillable().Immutable(),
		field.JSON("metadata", AuditMetadata{}).Optional().Immutable(),
		field.Time("created_at").Immutable(),
	}
}

func (AuditEvent) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("event_type", "created_at"),
		index.Fields("actor_id", "created_at"),
		index.Fields("request_id"),
	}
}
