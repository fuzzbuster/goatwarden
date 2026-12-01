package broker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/goatwarden/goatwarden/internal/ent"
	"github.com/goatwarden/goatwarden/internal/ent/agent"
	"github.com/goatwarden/goatwarden/internal/ent/auditevent"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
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

// QueryAuditEvents returns paginated, filterable immutable Audit Events ordered
// newest first. Any due pending Access Requests are expired first so audit trails
// accurately include request.expired transitions.
func (b *Broker) QueryAuditEvents(ctx context.Context, filter AuditFilter) (*AuditListResponse, error) {
	if _, err := b.ExpirePending(ctx); err != nil {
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

	q := b.db.AuditEvent.Query()
	if rawTypes := strings.TrimSpace(filter.EventType); rawTypes != "" {
		parts := strings.Split(rawTypes, ",")
		types := make([]string, 0, len(parts))
		for _, p := range parts {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				types = append(types, trimmed)
			}
		}
		if len(types) == 1 {
			q = q.Where(auditevent.EventTypeEQ(types[0]))
		} else if len(types) > 1 {
			q = q.Where(auditevent.EventTypeIn(types...))
		}
	}
	if reqID := strings.TrimSpace(filter.RequestID); reqID != "" {
		q = q.Where(auditevent.RequestIDEQ(reqID))
	}
	if filter.From != nil {
		q = q.Where(auditevent.CreatedAtGTE(filter.From.UTC()))
	}
	if filter.To != nil {
		q = q.Where(auditevent.CreatedAtLTE(filter.To.UTC()))
	}

	agentFilter := strings.TrimSpace(filter.Agent)
	secretRefFilter := strings.TrimSpace(filter.SecretRef)

	if agentFilter == "" && secretRefFilter == "" {
		total, err := q.Clone().Count(ctx)
		if err != nil {
			return nil, fmt.Errorf("count audit events: %w", err)
		}
		rows, err := q.
			Order(ent.Desc(auditevent.FieldCreatedAt), ent.Desc(auditevent.FieldID)).
			Limit(limit).
			Offset(offset).
			All(ctx)
		if err != nil {
			return nil, fmt.Errorf("query audit events: %w", err)
		}
		views := make([]AuditEventView, 0, len(rows))
		for _, row := range rows {
			views = append(views, toAuditEventView(row))
		}
		return &AuditListResponse{
			Events:  views,
			Total:   total,
			Limit:   limit,
			Offset:  offset,
			HasMore: offset+len(views) < total,
		}, nil
	}

	// Resolve Agent ID / Name aliases so filtering by either ID or name matches all related events.
	agentAliases := make(map[string]struct{})
	if agentFilter != "" {
		agentAliases[agentFilter] = struct{}{}
		matchedAgents, err := b.db.Agent.Query().
			Where(agent.Or(agent.IDEQ(agentFilter), agent.NameEQ(agentFilter))).
			All(ctx)
		if err != nil {
			return nil, fmt.Errorf("resolve agent filter %q: %w", agentFilter, err)
		}
		for _, ag := range matchedAgents {
			agentAliases[ag.ID] = struct{}{}
			agentAliases[ag.Name] = struct{}{}
		}
	}

	allRows, err := q.
		Order(ent.Desc(auditevent.FieldCreatedAt), ent.Desc(auditevent.FieldID)).
		All(ctx)
	if err != nil {
		return nil, fmt.Errorf("query audit events: %w", err)
	}

	matched := make([]*ent.AuditEvent, 0, len(allRows))
	for _, row := range allRows {
		if len(agentAliases) > 0 && !auditEventMatchesAgent(row, agentAliases) {
			continue
		}
		if secretRefFilter != "" && !auditEventMatchesSecretRef(row, secretRefFilter) {
			continue
		}
		matched = append(matched, row)
	}

	total := len(matched)
	start := offset
	if start > total {
		start = total
	}
	end := start + limit
	if end > total {
		end = total
	}

	pageRows := matched[start:end]
	views := make([]AuditEventView, 0, len(pageRows))
	for _, row := range pageRows {
		views = append(views, toAuditEventView(row))
	}

	return &AuditListResponse{
		Events:  views,
		Total:   total,
		Limit:   limit,
		Offset:  offset,
		HasMore: end < total,
	}, nil
}

func auditEventMatchesAgent(ev *ent.AuditEvent, aliases map[string]struct{}) bool {
	if ev.ActorType == auditevent.ActorTypeAgent {
		if _, ok := aliases[ev.ActorID]; ok {
			return true
		}
	}
	if ev.Metadata != nil {
		if idVal, ok := ev.Metadata["agent_id"].(string); ok {
			if _, hit := aliases[idVal]; hit {
				return true
			}
		}
		if nameVal, ok := ev.Metadata["agent_name"].(string); ok {
			if _, hit := aliases[nameVal]; hit {
				return true
			}
		}
	}
	return false
}

func auditEventMatchesSecretRef(ev *ent.AuditEvent, filter string) bool {
	if !strings.Contains(filter, "*") {
		return slices.Contains(ev.SecretRefs, filter)
	}
	for _, ref := range ev.SecretRefs {
		if matched, err := doublestar.Match(filter, ref); err == nil && matched {
			return true
		}
	}
	return false
}

func (b *Broker) handleQueryAudit(c echo.Context) error {
	filter, err := parseAuditQueryParams(c)
	if err != nil {
		return writeError(c, http.StatusBadRequest, "invalid_request", err.Error())
	}

	resp, err := b.QueryAuditEvents(c.Request().Context(), filter)
	if err != nil {
		if errors.Is(err, ErrInvalidInput) {
			return writeError(c, http.StatusBadRequest, "invalid_request", err.Error())
		}
		b.logger.Error("query audit events failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to query audit events")
	}
	return c.JSON(http.StatusOK, resp)
}

func parseAuditQueryParams(c echo.Context) (AuditFilter, error) {
	agentParam := strings.TrimSpace(c.QueryParam("agent"))
	if agentParam == "" {
		agentParam = strings.TrimSpace(c.QueryParam("agent_id"))
	}

	filter := AuditFilter{
		Agent:     agentParam,
		SecretRef: strings.TrimSpace(c.QueryParam("secret_ref")),
		EventType: strings.TrimSpace(c.QueryParam("event_type")),
		RequestID: strings.TrimSpace(c.QueryParam("request_id")),
	}

	fromRaw := strings.TrimSpace(c.QueryParam("from"))
	if fromRaw == "" {
		fromRaw = strings.TrimSpace(c.QueryParam("since"))
	}
	if fromRaw != "" {
		ts, err := parseRFC3339Time(fromRaw)
		if err != nil {
			return filter, fmt.Errorf("invalid from timestamp %q (expected RFC3339)", fromRaw)
		}
		filter.From = &ts
	}

	toRaw := strings.TrimSpace(c.QueryParam("to"))
	if toRaw == "" {
		toRaw = strings.TrimSpace(c.QueryParam("until"))
	}
	if toRaw != "" {
		ts, err := parseRFC3339Time(toRaw)
		if err != nil {
			return filter, fmt.Errorf("invalid to timestamp %q (expected RFC3339)", toRaw)
		}
		filter.To = &ts
	}

	if limitRaw := strings.TrimSpace(c.QueryParam("limit")); limitRaw != "" {
		v, err := strconv.Atoi(limitRaw)
		if err != nil || v < 0 {
			return filter, fmt.Errorf("invalid limit %q", limitRaw)
		}
		filter.Limit = v
	}

	if offsetRaw := strings.TrimSpace(c.QueryParam("offset")); offsetRaw != "" {
		v, err := strconv.Atoi(offsetRaw)
		if err != nil || v < 0 {
			return filter, fmt.Errorf("invalid offset %q", offsetRaw)
		}
		filter.Offset = v
	}

	return filter, nil
}

func parseRFC3339Time(raw string) (time.Time, error) {
	if ts, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return ts.UTC(), nil
	}
	ts, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, err
	}
	return ts.UTC(), nil
}

func toAuditEventView(ev *ent.AuditEvent) AuditEventView {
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
		DurationMS:      ev.DurationMs,
		ClientIP:        ev.ClientIP,
		Metadata:        ev.Metadata,
		CreatedAt:       ev.CreatedAt,
	}
}
