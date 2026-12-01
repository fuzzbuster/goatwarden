package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
)

// Agent holds the schema definition for an authenticated Broker Agent.
type Agent struct {
	ent.Schema
}

func (Agent) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Unique().Immutable(),
		field.String("name").Unique().NotEmpty(),
		field.Strings("tags").Optional(),
		field.String("key_prefix").NotEmpty(),
		field.String("key_hash").Unique().NotEmpty().Sensitive(),
		field.Time("revoked_at").Optional().Nillable(),
		field.Time("created_at").Immutable(),
	}
}

func (Agent) Edges() []ent.Edge {
	return []ent.Edge{
		edge.To("access_requests", AccessRequest.Type),
		edge.To("grants", Grant.Type),
	}
}
