package broker

import (
	"context"
	"time"

	"github.com/goatwarden/goatwarden/internal/ent"
	"github.com/goatwarden/goatwarden/internal/ent/auditevent"
	"github.com/google/uuid"
)

const (
	AuditEventAgentCreated        = "agent.created"
	AuditEventAgentRevoked        = "agent.revoked"
	AuditEventRequestCreated      = "request.created"
	AuditEventRequestAutoApproved = "request.auto_approved"
	AuditEventRequestApproved     = "request.approved"
	AuditEventRequestDenied       = "request.denied"
	AuditEventRequestExpired      = "request.expired"
	AuditEventGrantRedeemed       = "grant.redeemed"
	AuditEventCommandCompleted    = "command.completed"
)

type auditRecord struct {
	EventType       string
	ActorType       auditevent.ActorType
	ActorID         string
	RequestID       *string
	GrantID         *string
	SecretRefs      []string
	CommandOrAction *string
	Reason          *string
	Decision        *string
	ExitCode        *int
	DurationMS      *int64
	ClientIP        *string
	Metadata        map[string]any
	CreatedAt       time.Time
}

func createAuditEvent(ctx context.Context, client *ent.AuditEventClient, rec auditRecord) error {
	builder := client.Create().
		SetID(uuid.NewString()).
		SetEventType(rec.EventType).
		SetActorType(rec.ActorType).
		SetActorID(rec.ActorID).
		SetCreatedAt(rec.CreatedAt)

	if rec.RequestID != nil {
		builder.SetRequestID(*rec.RequestID)
	}
	if rec.GrantID != nil {
		builder.SetGrantID(*rec.GrantID)
	}
	if len(rec.SecretRefs) > 0 {
		builder.SetSecretRefs(rec.SecretRefs)
	}
	if rec.CommandOrAction != nil {
		builder.SetCommandOrAction(*rec.CommandOrAction)
	}
	if rec.Reason != nil {
		builder.SetReason(*rec.Reason)
	}
	if rec.Decision != nil {
		builder.SetDecision(*rec.Decision)
	}
	if rec.ExitCode != nil {
		builder.SetExitCode(*rec.ExitCode)
	}
	if rec.DurationMS != nil {
		builder.SetDurationMs(*rec.DurationMS)
	}
	if rec.ClientIP != nil && *rec.ClientIP != "" {
		builder.SetClientIP(*rec.ClientIP)
	}
	if len(rec.Metadata) > 0 {
		builder.SetMetadata(rec.Metadata)
	}
	_, err := builder.Save(ctx)
	return err
}
