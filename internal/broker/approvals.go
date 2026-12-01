package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/goatwarden/goatwarden/internal/ent"
	"github.com/goatwarden/goatwarden/internal/ent/accessrequest"
	"github.com/goatwarden/goatwarden/internal/ent/auditevent"
	"github.com/goatwarden/goatwarden/internal/ent/grant"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
)

type decisionBody struct {
	Note string `json:"note"`
}

type listApprovalsResponse struct {
	Approvals []AccessRequestView `json:"approvals"`
}

// StartExpiryLoop periodically calls ExpirePending until ctx is cancelled.
func (b *Broker) StartExpiryLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if _, err := b.ExpirePending(ctx); err != nil && !errors.Is(err, context.Canceled) {
					b.logger.Error("periodic pending request expiry failed", "error", err)
				}
			}
		}
	}()
}

// ExpirePending sweeps all pending Access Requests whose expires_at is at or before
// the current Broker Clock time, transitioning each atomically via CAS to expired,
// recording a single request.expired Audit Event, and waking long-polling Agents.
func (b *Broker) ExpirePending(ctx context.Context) (int, error) {
	now := b.clock.Now().UTC()
	dueIDs, err := b.db.AccessRequest.Query().
		Where(
			accessrequest.StatusEQ(accessrequest.StatusPending),
			accessrequest.ExpiresAtLTE(now),
		).
		IDs(ctx)
	if err != nil {
		return 0, fmt.Errorf("query due pending access requests: %w", err)
	}

	expiredCount := 0
	for _, id := range dueIDs {
		expired, err := b.expireRequestIfDue(ctx, id, now)
		if err != nil {
			return expiredCount, err
		}
		if expired {
			expiredCount++
		}
	}
	return expiredCount, nil
}

func (b *Broker) expireRequestIfDue(ctx context.Context, reqID string, now time.Time) (bool, error) {
	tx, err := b.db.Tx(ctx)
	if err != nil {
		return false, fmt.Errorf("begin expire transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	affected, err := tx.AccessRequest.Update().
		Where(
			accessrequest.IDEQ(reqID),
			accessrequest.StatusEQ(accessrequest.StatusPending),
			accessrequest.ExpiresAtLTE(now),
		).
		SetStatus(accessrequest.StatusExpired).
		SetDecidedAt(now).
		Save(ctx)
	if err != nil {
		return false, fmt.Errorf("cas expire access request %s: %w", reqID, err)
	}
	if affected == 0 {
		return false, nil
	}

	ar, err := tx.AccessRequest.Query().
		Where(accessrequest.IDEQ(reqID)).
		WithAgent().
		Only(ctx)
	if err != nil {
		return false, fmt.Errorf("load expired access request %s: %w", reqID, err)
	}

	cmdOrAction := formatCommandOrAction(string(ar.Mode), ar.Command, derefString(ar.Action))
	decisionStr := string(accessrequest.StatusExpired)
	agentName := ""
	if ar.Edges.Agent != nil {
		agentName = ar.Edges.Agent.Name
	}

	if err := createAuditEvent(ctx, tx.AuditEvent, auditRecord{
		EventType:       AuditEventRequestExpired,
		ActorType:       auditevent.ActorTypeSystem,
		ActorID:         "expiry",
		RequestID:       &ar.ID,
		SecretRefs:      ar.SecretRefs,
		CommandOrAction: &cmdOrAction,
		Reason:          ar.Reason,
		Decision:        &decisionStr,
		ClientIP:        &ar.ClientIP,
		Metadata: map[string]any{
			"agent_id":   ar.AgentID,
			"agent_name": agentName,
		},
		CreatedAt: now,
	}); err != nil {
		return false, fmt.Errorf("record request.expired audit event: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit expire access request %s: %w", reqID, err)
	}

	b.waiters.Broadcast(ar.ID)
	return true, nil
}

// ListApprovals returns Access Requests filtered by status (defaulting to "pending";
// "all" returns every status). Due pending requests are expired before querying.
func (b *Broker) ListApprovals(ctx context.Context, status string) ([]AccessRequestView, error) {
	if _, err := b.ExpirePending(ctx); err != nil {
		return nil, err
	}

	normalized := strings.ToLower(strings.TrimSpace(status))
	if normalized == "" {
		normalized = string(accessrequest.StatusPending)
	}

	q := b.db.AccessRequest.Query().
		WithAgent().
		WithGrants(func(gq *ent.GrantQuery) {
			gq.Order(ent.Desc(grant.FieldCreatedAt))
		})

	if normalized != "all" {
		st, err := parseAccessRequestStatus(normalized)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		q = q.Where(accessrequest.StatusEQ(st))
	}

	rows, err := q.
		Order(ent.Desc(accessrequest.FieldCreatedAt), ent.Desc(accessrequest.FieldID)).
		All(ctx)
	if err != nil {
		return nil, fmt.Errorf("list approvals: %w", err)
	}

	out := make([]AccessRequestView, 0, len(rows))
	for _, ar := range rows {
		out = append(out, toAccessRequestViewFromEdges(ar))
	}
	return out, nil
}

// GetApproval returns full details of a single Access Request by ID, applying lazy expiry first.
func (b *Broker) GetApproval(ctx context.Context, requestID string) (*AccessRequestView, error) {
	requestID = strings.TrimSpace(requestID)
	if requestID == "" {
		return nil, fmt.Errorf("%w: request id is required", ErrInvalidInput)
	}

	now := b.clock.Now().UTC()
	if _, err := b.expireRequestIfDue(ctx, requestID, now); err != nil {
		return nil, err
	}

	ar, err := b.db.AccessRequest.Query().
		Where(accessrequest.IDEQ(requestID)).
		WithAgent().
		WithGrants(func(gq *ent.GrantQuery) {
			gq.Order(ent.Desc(grant.FieldCreatedAt))
		}).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("get approval %s: %w", requestID, err)
	}

	view := toAccessRequestViewFromEdges(ar)
	return &view, nil
}

// ApproveRequest atomically transitions a pending, non-expired Access Request to approved,
// issues a single-use one_shot Grant, records a request.approved Audit Event, and wakes
// any long-polling Agents waiting on the request.
func (b *Broker) ApproveRequest(ctx context.Context, requestID, approverID, note, clientIP string) (*AccessRequestView, error) {
	requestID = strings.TrimSpace(requestID)
	if requestID == "" {
		return nil, fmt.Errorf("%w: request id is required", ErrInvalidInput)
	}

	now := b.clock.Now().UTC()
	trimmedNote := strings.TrimSpace(note)

	// Lazily expire if due so late approvals record request.expired once and return ErrConflict.
	expired, err := b.expireRequestIfDue(ctx, requestID, now)
	if err != nil {
		return nil, err
	}
	if expired {
		return nil, fmt.Errorf("%w: access request has expired", ErrConflict)
	}

	tx, err := b.db.Tx(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin approve transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	upd := tx.AccessRequest.Update().
		Where(
			accessrequest.IDEQ(requestID),
			accessrequest.StatusEQ(accessrequest.StatusPending),
			accessrequest.ExpiresAtGT(now),
		).
		SetStatus(accessrequest.StatusApproved).
		SetApproverID(approverID).
		SetDecidedAt(now)
	if trimmedNote != "" {
		upd.SetDecisionNote(trimmedNote)
	}

	affected, err := upd.Save(ctx)
	if err != nil {
		return nil, fmt.Errorf("cas approve access request %s: %w", requestID, err)
	}
	if affected == 0 {
		_ = tx.Rollback()
		return nil, b.classifyDecisionConflict(ctx, requestID, now)
	}

	ar, err := tx.AccessRequest.Query().
		Where(accessrequest.IDEQ(requestID)).
		WithAgent().
		Only(ctx)
	if err != nil {
		return nil, fmt.Errorf("load approved access request %s: %w", requestID, err)
	}

	createdGrant, err := tx.Grant.Create().
		SetID(uuid.NewString()).
		SetRequestID(ar.ID).
		SetAgentID(ar.AgentID).
		SetMode(grant.ModeOneShot).
		SetScopeSecretRefs(ar.SecretRefs).
		SetMaxUses(1).
		SetRemainingUses(1).
		SetExpiresAt(now.Add(b.grantTTL)).
		SetCreatedAt(now).
		Save(ctx)
	if err != nil {
		return nil, fmt.Errorf("create one_shot grant: %w", err)
	}

	cmdOrAction := formatCommandOrAction(string(ar.Mode), ar.Command, derefString(ar.Action))
	decisionStr := string(accessrequest.StatusApproved)
	meta := map[string]any{
		"agent_id": ar.AgentID,
	}
	if ar.Edges.Agent != nil {
		meta["agent_name"] = ar.Edges.Agent.Name
	}
	if trimmedNote != "" {
		meta["decision_note"] = trimmedNote
	}

	if err := createAuditEvent(ctx, tx.AuditEvent, auditRecord{
		EventType:       AuditEventRequestApproved,
		ActorType:       auditevent.ActorTypeApprover,
		ActorID:         approverID,
		RequestID:       &ar.ID,
		GrantID:         &createdGrant.ID,
		SecretRefs:      ar.SecretRefs,
		CommandOrAction: &cmdOrAction,
		Reason:          ar.Reason,
		Decision:        &decisionStr,
		ClientIP:        &clientIP,
		Metadata:        meta,
		CreatedAt:       now,
	}); err != nil {
		return nil, fmt.Errorf("record request.approved audit event: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit approval for %s: %w", requestID, err)
	}

	b.waiters.Broadcast(ar.ID)
	view := toAccessRequestView(ar, ar.Edges.Agent, createdGrant)
	return &view, nil
}

// DenyRequest atomically transitions a pending, non-expired Access Request to denied,
// records a request.denied Audit Event, and wakes any long-polling Agents waiting on it.
func (b *Broker) DenyRequest(ctx context.Context, requestID, approverID, note, clientIP string) (*AccessRequestView, error) {
	requestID = strings.TrimSpace(requestID)
	if requestID == "" {
		return nil, fmt.Errorf("%w: request id is required", ErrInvalidInput)
	}

	now := b.clock.Now().UTC()
	trimmedNote := strings.TrimSpace(note)

	expired, err := b.expireRequestIfDue(ctx, requestID, now)
	if err != nil {
		return nil, err
	}
	if expired {
		return nil, fmt.Errorf("%w: access request has expired", ErrConflict)
	}

	tx, err := b.db.Tx(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin deny transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	upd := tx.AccessRequest.Update().
		Where(
			accessrequest.IDEQ(requestID),
			accessrequest.StatusEQ(accessrequest.StatusPending),
			accessrequest.ExpiresAtGT(now),
		).
		SetStatus(accessrequest.StatusDenied).
		SetApproverID(approverID).
		SetDecidedAt(now)
	if trimmedNote != "" {
		upd.SetDecisionNote(trimmedNote)
	}

	affected, err := upd.Save(ctx)
	if err != nil {
		return nil, fmt.Errorf("cas deny access request %s: %w", requestID, err)
	}
	if affected == 0 {
		_ = tx.Rollback()
		return nil, b.classifyDecisionConflict(ctx, requestID, now)
	}

	ar, err := tx.AccessRequest.Query().
		Where(accessrequest.IDEQ(requestID)).
		WithAgent().
		Only(ctx)
	if err != nil {
		return nil, fmt.Errorf("load denied access request %s: %w", requestID, err)
	}

	cmdOrAction := formatCommandOrAction(string(ar.Mode), ar.Command, derefString(ar.Action))
	decisionStr := string(accessrequest.StatusDenied)
	meta := map[string]any{
		"agent_id": ar.AgentID,
	}
	if ar.Edges.Agent != nil {
		meta["agent_name"] = ar.Edges.Agent.Name
	}
	if trimmedNote != "" {
		meta["decision_note"] = trimmedNote
	}

	if err := createAuditEvent(ctx, tx.AuditEvent, auditRecord{
		EventType:       AuditEventRequestDenied,
		ActorType:       auditevent.ActorTypeApprover,
		ActorID:         approverID,
		RequestID:       &ar.ID,
		SecretRefs:      ar.SecretRefs,
		CommandOrAction: &cmdOrAction,
		Reason:          ar.Reason,
		Decision:        &decisionStr,
		ClientIP:        &clientIP,
		Metadata:        meta,
		CreatedAt:       now,
	}); err != nil {
		return nil, fmt.Errorf("record request.denied audit event: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit denial for %s: %w", requestID, err)
	}

	b.waiters.Broadcast(ar.ID)
	view := toAccessRequestView(ar, ar.Edges.Agent, nil)
	return &view, nil
}

func (b *Broker) classifyDecisionConflict(ctx context.Context, requestID string, now time.Time) error {
	ar, err := b.db.AccessRequest.Get(ctx, requestID)
	if err != nil {
		if ent.IsNotFound(err) {
			return ErrNotFound
		}
		return fmt.Errorf("lookup access request %s: %w", requestID, err)
	}
	if ar.Status == accessrequest.StatusPending && !ar.ExpiresAt.After(now) {
		_, _ = b.expireRequestIfDue(ctx, requestID, now)
		return fmt.Errorf("%w: access request has expired", ErrConflict)
	}
	return fmt.Errorf("%w: access request is already %s", ErrConflict, ar.Status)
}

func (b *Broker) handleListApprovals(c echo.Context) error {
	status := c.QueryParam("status")
	views, err := b.ListApprovals(c.Request().Context(), status)
	if err != nil {
		if errors.Is(err, ErrInvalidInput) {
			return writeError(c, http.StatusBadRequest, "invalid_request", err.Error())
		}
		b.logger.Error("list approvals failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to list approvals")
	}
	return c.JSON(http.StatusOK, listApprovalsResponse{Approvals: views})
}

func (b *Broker) handleGetApproval(c echo.Context) error {
	reqID := c.Param("id")
	view, err := b.GetApproval(c.Request().Context(), reqID)
	if err != nil {
		if errors.Is(err, ErrInvalidInput) {
			return writeError(c, http.StatusBadRequest, "invalid_request", err.Error())
		}
		if errors.Is(err, ErrNotFound) {
			return writeError(c, http.StatusNotFound, "not_found", "access request not found")
		}
		b.logger.Error("get approval failed", "request_id", reqID, "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to load access request")
	}
	return c.JSON(http.StatusOK, view)
}

func (b *Broker) handleApproveRequest(c echo.Context) error {
	body, err := decodeOptionalDecisionBody(c.Request())
	if err != nil {
		return writeError(c, http.StatusBadRequest, "invalid_request", "invalid json payload")
	}

	reqID := c.Param("id")
	approverID := approverIDFromContext(c)
	clientIP := c.RealIP()

	view, err := b.ApproveRequest(c.Request().Context(), reqID, approverID, body.Note, clientIP)
	if err != nil {
		return b.writeDecisionError(c, reqID, "approve", err)
	}
	return c.JSON(http.StatusOK, view)
}

func (b *Broker) handleDenyRequest(c echo.Context) error {
	body, err := decodeOptionalDecisionBody(c.Request())
	if err != nil {
		return writeError(c, http.StatusBadRequest, "invalid_request", "invalid json payload")
	}

	reqID := c.Param("id")
	approverID := approverIDFromContext(c)
	clientIP := c.RealIP()

	view, err := b.DenyRequest(c.Request().Context(), reqID, approverID, body.Note, clientIP)
	if err != nil {
		return b.writeDecisionError(c, reqID, "deny", err)
	}
	return c.JSON(http.StatusOK, view)
}

func (b *Broker) writeDecisionError(c echo.Context, reqID, action string, err error) error {
	switch {
	case errors.Is(err, ErrInvalidInput):
		return writeError(c, http.StatusBadRequest, "invalid_request", err.Error())
	case errors.Is(err, ErrNotFound):
		return writeError(c, http.StatusNotFound, "not_found", "access request not found")
	case errors.Is(err, ErrConflict):
		return writeError(c, http.StatusConflict, "conflict", err.Error())
	default:
		b.logger.Error("decision failed", "action", action, "request_id", reqID, "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to process approval decision")
	}
}

func decodeOptionalDecisionBody(r *http.Request) (decisionBody, error) {
	var body decisionBody
	if r == nil || r.Body == nil || r.ContentLength == 0 {
		return body, nil
	}
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&body); err != nil {
		if errors.Is(err, io.EOF) {
			return body, nil
		}
		return body, err
	}
	return body, nil
}

func parseAccessRequestStatus(raw string) (accessrequest.Status, error) {
	switch accessrequest.Status(raw) {
	case accessrequest.StatusPending,
		accessrequest.StatusApproved,
		accessrequest.StatusDenied,
		accessrequest.StatusExpired,
		accessrequest.StatusConsumed:
		return accessrequest.Status(raw), nil
	default:
		return "", fmt.Errorf("invalid status %q (expected pending, approved, denied, expired, consumed, or all)", raw)
	}
}

func toAccessRequestViewFromEdges(ar *ent.AccessRequest) AccessRequestView {
	var latestGrant *ent.Grant
	if len(ar.Edges.Grants) > 0 {
		latestGrant = ar.Edges.Grants[0]
	}
	return toAccessRequestView(ar, ar.Edges.Agent, latestGrant)
}
