package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// Grant holds the schema definition for an authorization Grant issued upon approval.
// Shaped per ADR-0003 to support single-use one_shot Grants now and reusable lease Grants later.
type Grant struct {
	ent.Schema
}

func (Grant) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Unique().Immutable(),
		field.String("request_id").NotEmpty().Immutable(),
		field.String("agent_id").NotEmpty().Immutable(),
		field.Enum("mode").Values("one_shot", "lease").Default("one_shot"),
		field.Strings("scope_secret_refs"),
		field.String("scope_command_pattern").Optional().Nillable(),
		field.Int("max_uses").Positive(),
		field.Int("remaining_uses").NonNegative(),
		field.Time("expires_at"),
		field.Time("consumed_at").Optional().Nillable(),
		field.Time("created_at").Immutable(),
	}
}

func (Grant) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("access_request", AccessRequest.Type).
			Ref("grants").
			Field("request_id").
			Unique().
			Required().
			Immutable(),
		edge.From("agent", Agent.Type).
			Ref("grants").
			Field("agent_id").
			Unique().
			Required().
			Immutable(),
	}
}

func (Grant) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("request_id"),
		index.Fields("agent_id", "expires_at"),
	}
}
