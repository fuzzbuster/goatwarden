package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// AccessRequest holds the schema definition for an Agent's Access Request.
type AccessRequest struct {
	ent.Schema
}

func (AccessRequest) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Unique().Immutable(),
		field.String("agent_id").NotEmpty().Immutable(),
		field.Strings("secret_refs"),
		field.Enum("mode").Values("cli", "api"),
		field.Strings("command").Optional(),
		field.String("action").Optional().Nillable(),
		field.String("reason").Optional().Nillable(),
		field.Enum("status").
			Values("pending", "approved", "denied", "expired", "consumed").
			Default("pending"),
		field.String("approver_id").Optional().Nillable(),
		field.String("decision_note").Optional().Nillable(),
		field.String("client_ip").Default(""),
		field.Time("expires_at"),
		field.Time("decided_at").Optional().Nillable(),
		field.Time("created_at").Immutable(),
	}
}

func (AccessRequest) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("agent", Agent.Type).
			Ref("access_requests").
			Field("agent_id").
			Unique().
			Required().
			Immutable(),
		edge.To("grants", Grant.Type),
	}
}

func (AccessRequest) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("agent_id", "status"),
		index.Fields("status", "expires_at"),
	}
}
