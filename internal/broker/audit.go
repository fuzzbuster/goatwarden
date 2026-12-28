package broker

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/goatwarden/goatwarden/internal/store"
)

const (
	AuditEventAgentCreated         = "agent.created"
	AuditEventAgentRevoked         = "agent.revoked"
	AuditEventRequestCreated       = "request.created"
	AuditEventRequestAutoApproved  = "request.auto_approved"
	AuditEventRequestLeaseApproved = "request.lease_approved"
	AuditEventRequestApproved      = "request.approved"
	AuditEventRequestDenied        = "request.denied"
	AuditEventRequestExpired       = "request.expired"
	AuditEventReapprovalRequired   = "request.reapproval_required"
	AuditEventRedemptionDenied     = "grant.redemption_denied"
	AuditEventGrantRedeemed        = "grant.redeemed"
	AuditEventGrantRevoked         = "grant.revoked"
	AuditEventCommandCompleted     = "command.completed"

	defaultAuditPageLimit = 50
	maxAuditPageLimit     = 200
)

// AuditFilter controls filtering and pagination when querying Audit Events.
type AuditFilter struct {
	Agent     string
	SecretRef string
	EventType string
	RequestID string
	From      *time.Time
	To        *time.Time
	Limit     int
	Offset    int
}

// AuditEventView is the immutable public representation of an Audit Event.
type AuditEventView struct {
	ID              string         `json:"id"`
	EventType       string         `json:"event_type"`
	ActorType       string         `json:"actor_type"`
	ActorID         string         `json:"actor_id"`
	RequestID       *string        `json:"request_id,omitempty"`
	GrantID         *string        `json:"grant_id,omitempty"`
	SecretRefs      []string       `json:"secret_refs,omitempty"`
	CommandOrAction *string        `json:"command_or_action,omitempty"`
	Reason          *string        `json:"reason,omitempty"`
	Decision        *string        `json:"decision,omitempty"`
	ExitCode        *int           `json:"exit_code,omitempty"`
	DurationMS      *int64         `json:"duration_ms,omitempty"`
	ClientIP        *string        `json:"client_ip,omitempty"`
	Metadata        map[string]any `json:"metadata,omitempty"`
	Seq             *int64         `json:"seq,omitempty"`
	PrevHash        string         `json:"prev_hash,omitempty"`
	EventHash       string         `json:"event_hash,omitempty"`
	CreatedAt       time.Time      `json:"created_at"`
}

// AuditListResponse holds a paginated slice of Audit Events and pagination metadata.
type AuditListResponse struct {
	Events  []AuditEventView `json:"events"`
	Total   int              `json:"total"`
	Limit   int              `json:"limit"`
	Offset  int              `json:"offset"`
	HasMore bool             `json:"has_more"`
}

// QueryAuditEvents returns paginated, filterable immutable Audit Events ordered
// newest first. Any due pending Access Requests are expired first so audit trails
// accurately include request.expired transitions.
func (s *Service) QueryAuditEvents(ctx context.Context, filter AuditFilter) (*AuditListResponse, error) {
	if _, err := s.ExpirePending(ctx); err != nil {
		return nil, err
	}

	if filter.Limit < 0 {
		return nil, fmt.Errorf("%w: limit must not be negative", ErrInvalidInput)
	}
	if filter.Offset < 0 {
		return nil, fmt.Errorf("%w: offset must not be negative", ErrInvalidInput)
	}
	limit := filter.Limit
	if limit == 0 {
		limit = defaultAuditPageLimit
	}
	if limit > maxAuditPageLimit {
		limit = maxAuditPageLimit
	}
	offset := filter.Offset

	var eventTypes []string
	if rawTypes := strings.TrimSpace(filter.EventType); rawTypes != "" {
		for _, p := range strings.Split(rawTypes, ",") {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				eventTypes = append(eventTypes, trimmed)
			}
		}
	}

	res, err := s.store.QueryAuditEvents(ctx, store.AuditQueryFilter{
		Agent:      strings.TrimSpace(filter.Agent),
		SecretRef:  strings.TrimSpace(filter.SecretRef),
		EventTypes: eventTypes,
		RequestID:  strings.TrimSpace(filter.RequestID),
		From:       filter.From,
		To:         filter.To,
		Limit:      limit,
		Offset:     offset,
	})
	if err != nil {
		return nil, err
	}

	views := make([]AuditEventView, 0, len(res.Events))
	for _, ev := range res.Events {
		views = append(views, toAuditEventView(ev))
	}

	return &AuditListResponse{
		Events:  views,
		Total:   res.Total,
		Limit:   limit,
		Offset:  offset,
		HasMore: offset+len(views) < res.Total,
	}, nil
}

// VerifyAuditChain checks the cryptographic integrity of every persisted Audit Event.
func (s *Service) VerifyAuditChain(ctx context.Context) (*store.AuditChainVerification, error) {
	return s.store.VerifyAuditChain(ctx)
}

func toAuditEventView(ev *store.AuditEvent) AuditEventView {
	return AuditEventView{
		ID:              ev.ID,
		EventType:       ev.EventType,
		ActorType:       string(ev.ActorType),
		ActorID:         ev.ActorID,
		RequestID:       ev.RequestID,
		GrantID:         ev.GrantID,
		SecretRefs:      ev.SecretRefs,
		CommandOrAction: ev.CommandOrAction,
		Reason:          ev.Reason,
		Decision:        ev.Decision,
		ExitCode:        ev.ExitCode,
		DurationMS:      ev.DurationMS,
		ClientIP:        ev.ClientIP,
		Metadata:        ev.Metadata,
		Seq:             ev.Seq,
		PrevHash:        ev.PrevHash,
		EventHash:       ev.EventHash,
		CreatedAt:       ev.CreatedAt,
	}
}
