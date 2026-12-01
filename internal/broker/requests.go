package broker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/goatwarden/goatwarden/internal/ent"
	"github.com/goatwarden/goatwarden/internal/ent/accessrequest"
	"github.com/goatwarden/goatwarden/internal/ent/auditevent"
	"github.com/goatwarden/goatwarden/internal/ent/grant"
	"github.com/goatwarden/goatwarden/internal/policy"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
)

type createAccessRequestBody struct {
	SecretRefs []string `json:"secret_refs"`
	Mode       string   `json:"mode"`
	Command    []string `json:"command"`
	Action     string   `json:"action"`
	Reason     string   `json:"reason"`
	TTLSeconds int      `json:"ttl_seconds"`
}

// GrantSummary is the non-secret public view of a Grant attached to an Access Request.
type GrantSummary struct {
	ID                  string     `json:"id"`
	Mode                string     `json:"mode"`
	ScopeSecretRefs     []string   `json:"scope_secret_refs"`
	ScopeCommandPattern *string    `json:"scope_command_pattern,omitempty"`
	MaxUses             int        `json:"max_uses"`
	RemainingUses       int        `json:"remaining_uses"`
	ExpiresAt           time.Time  `json:"expires_at"`
	ConsumedAt          *time.Time `json:"consumed_at"`
	CreatedAt           time.Time  `json:"created_at"`
}

// AccessRequestView is the public JSON and domain view of an Access Request.
type AccessRequestView struct {
	ID           string        `json:"id"`
	AgentID      string        `json:"agent_id"`
	AgentName    string        `json:"agent_name,omitempty"`
	AgentTags    []string      `json:"agent_tags,omitempty"`
	SecretRefs   []string      `json:"secret_refs"`
	Mode         string        `json:"mode"`
	Command      []string      `json:"command,omitempty"`
	Action       *string       `json:"action,omitempty"`
	Reason       *string       `json:"reason,omitempty"`
	Status       string        `json:"status"`
	ApproverID   *string       `json:"approver_id,omitempty"`
	DecisionNote *string       `json:"decision_note,omitempty"`
	ClientIP     string        `json:"client_ip"`
	ExpiresAt    time.Time     `json:"expires_at"`
	DecidedAt    *time.Time    `json:"decided_at,omitempty"`
	CreatedAt    time.Time     `json:"created_at"`
	Grant        *GrantSummary `json:"grant,omitempty"`
}

func (b *Broker) handleCreateRequest(c echo.Context) error {
	ag := agentFromContext(c)
	var req createAccessRequestBody
	if err := c.Bind(&req); err != nil {
		return writeError(c, http.StatusBadRequest, "invalid_request", "invalid json payload")
	}

	if err := validateCreateAccessRequest(&req); err != nil {
		return writeError(c, http.StatusBadRequest, "invalid_request", err.Error())
	}

	ctx := c.Request().Context()
	now := b.clock.Now().UTC()
	clientIP := c.RealIP()

	ttl := b.requestDefaultTTL
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
		if ttl > b.requestMaxTTL {
			ttl = b.requestMaxTTL
		}
	}
	expiresAt := now.Add(ttl)

	decision := b.policy.Evaluate(policy.EvalInput{
		Agent: policy.AgentContext{
			ID:   ag.ID,
			Name: ag.Name,
			Tags: ag.Tags,
		},
		SecretRefs: req.SecretRefs,
		Mode:       req.Mode,
		Command:    req.Command,
		Action:     req.Action,
	})

	cmdOrAction := formatCommandOrAction(req.Mode, req.Command, req.Action)
	var reasonPtr *string
	if r := strings.TrimSpace(req.Reason); r != "" {
		reasonPtr = &r
	}

	if decision == policy.DecisionDeny {
		decisionStr := string(policy.DecisionDeny)
		if err := createAuditEvent(ctx, b.db.AuditEvent, auditRecord{
			EventType:       AuditEventRequestDenied,
			ActorType:       auditevent.ActorTypeSystem,
			ActorID:         "policy",
			SecretRefs:      req.SecretRefs,
			CommandOrAction: &cmdOrAction,
			Reason:          reasonPtr,
			Decision:        &decisionStr,
			ClientIP:        &clientIP,
			Metadata: map[string]any{
				"agent_id":   ag.ID,
				"agent_name": ag.Name,
			},
			CreatedAt: now,
		}); err != nil {
			b.logger.Error("record request.denied audit event failed", "error", err)
		}
		return writeError(c, http.StatusForbidden, "policy_denied", "access request denied by policy")
	}

	tx, err := b.db.Tx(ctx)
	if err != nil {
		b.logger.Error("begin transaction failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "database error")
	}
	defer func() { _ = tx.Rollback() }()

	reqID := uuid.NewString()
	arBuilder := tx.AccessRequest.Create().
		SetID(reqID).
		SetAgentID(ag.ID).
		SetSecretRefs(req.SecretRefs).
		SetMode(accessrequest.Mode(req.Mode)).
		SetClientIP(clientIP).
		SetExpiresAt(expiresAt).
		SetCreatedAt(now)

	if len(req.Command) > 0 {
		arBuilder.SetCommand(req.Command)
	}
	if req.Action != "" {
		arBuilder.SetAction(req.Action)
	}
	if reasonPtr != nil {
		arBuilder.SetReason(*reasonPtr)
	}

	if decision == policy.DecisionAutoApprove {
		arBuilder.
			SetStatus(accessrequest.StatusApproved).
			SetApproverID("system:policy").
			SetDecidedAt(now)
	} else {
		arBuilder.SetStatus(accessrequest.StatusPending)
	}

	ar, err := arBuilder.Save(ctx)
	if err != nil {
		b.logger.Error("create access request failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to create access request")
	}

	if err := createAuditEvent(ctx, tx.AuditEvent, auditRecord{
		EventType:       AuditEventRequestCreated,
		ActorType:       auditevent.ActorTypeAgent,
		ActorID:         ag.ID,
		RequestID:       &ar.ID,
		SecretRefs:      ar.SecretRefs,
		CommandOrAction: &cmdOrAction,
		Reason:          reasonPtr,
		ClientIP:        &clientIP,
		Metadata: map[string]any{
			"agent_id":   ag.ID,
			"agent_name": ag.Name,
		},
		CreatedAt: now,
	}); err != nil {
		b.logger.Error("record request.created audit event failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to write audit event")
	}

	var createdGrant *ent.Grant
	if decision == policy.DecisionAutoApprove {
		grantID := uuid.NewString()
		createdGrant, err = tx.Grant.Create().
			SetID(grantID).
			SetRequestID(ar.ID).
			SetAgentID(ag.ID).
			SetMode(grant.ModeOneShot).
			SetScopeSecretRefs(ar.SecretRefs).
			SetMaxUses(1).
			SetRemainingUses(1).
			SetExpiresAt(now.Add(b.grantTTL)).
			SetCreatedAt(now).
			Save(ctx)
		if err != nil {
			b.logger.Error("create one_shot grant failed", "error", err)
			return writeError(c, http.StatusInternalServerError, "internal_error", "failed to issue grant")
		}

		decisionStr := string(policy.DecisionAutoApprove)
		if err := createAuditEvent(ctx, tx.AuditEvent, auditRecord{
			EventType:       AuditEventRequestAutoApproved,
			ActorType:       auditevent.ActorTypeSystem,
			ActorID:         "policy",
			RequestID:       &ar.ID,
			GrantID:         &createdGrant.ID,
			SecretRefs:      ar.SecretRefs,
			CommandOrAction: &cmdOrAction,
			Reason:          reasonPtr,
			Decision:        &decisionStr,
			ClientIP:        &clientIP,
			Metadata: map[string]any{
				"agent_id":   ag.ID,
				"agent_name": ag.Name,
			},
			CreatedAt: now,
		}); err != nil {
			b.logger.Error("record request.auto_approved audit event failed", "error", err)
			return writeError(c, http.StatusInternalServerError, "internal_error", "failed to write audit event")
		}
	}

	if err := tx.Commit(); err != nil {
		b.logger.Error("commit access request failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to commit access request")
	}

	if ar.Status == accessrequest.StatusPending && b.notifier != nil {
		b.dispatchPendingNotification(PendingRequestEvent{
			RequestID:  ar.ID,
			AgentID:    ag.ID,
			AgentName:  ag.Name,
			AgentTags:  append([]string(nil), ag.Tags...),
			SecretRefs: append([]string(nil), ar.SecretRefs...),
			Mode:       string(ar.Mode),
			Command:    append([]string(nil), ar.Command...),
			Action:     derefString(ar.Action),
			Reason:     derefString(ar.Reason),
			ClientIP:   ar.ClientIP,
			ExpiresAt:  ar.ExpiresAt,
			CreatedAt:  ar.CreatedAt,
		})
	}

	return c.JSON(http.StatusCreated, toAccessRequestView(ar, ag, createdGrant))
}

func (b *Broker) handleGetRequest(c echo.Context) error {
	ag := agentFromContext(c)
	reqID := strings.TrimSpace(c.Param("id"))
	if reqID == "" {
		return writeError(c, http.StatusBadRequest, "invalid_request", "request id is required")
	}

	waitDuration, err := parseWaitParam(c.QueryParam("wait"), b.maxPollWait)
	if err != nil {
		return writeError(c, http.StatusBadRequest, "invalid_request", err.Error())
	}

	ctx := c.Request().Context()

	var notifyCh chan struct{}
	if waitDuration > 0 {
		notifyCh = b.waiters.Subscribe(reqID)
		defer b.waiters.Unsubscribe(reqID, notifyCh)
	}

	view, status, expiresAt, err := b.loadOwnedAccessRequest(ctx, reqID, ag)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return writeError(c, http.StatusNotFound, "not_found", "access request not found")
		}
		b.logger.Error("load access request failed", "request_id", reqID, "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to load access request")
	}

	if status != accessrequest.StatusPending || waitDuration == 0 {
		return c.JSON(http.StatusOK, view)
	}

	pollWindow := waitDuration
	if untilExpiry := expiresAt.Sub(b.clock.Now().UTC()); untilExpiry > 0 && untilExpiry < pollWindow {
		pollWindow = untilExpiry
	}

	timer := time.NewTimer(pollWindow)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-notifyCh:
			view, status, _, err = b.loadOwnedAccessRequest(ctx, reqID, ag)
			if err != nil {
				if errors.Is(err, ErrNotFound) {
					return writeError(c, http.StatusNotFound, "not_found", "access request not found")
				}
				b.logger.Error("reload access request after wakeup failed", "request_id", reqID, "error", err)
				return writeError(c, http.StatusInternalServerError, "internal_error", "failed to load access request")
			}
			if status != accessrequest.StatusPending {
				return c.JSON(http.StatusOK, view)
			}
		case <-timer.C:
			view, _, _, err = b.loadOwnedAccessRequest(ctx, reqID, ag)
			if err != nil {
				if errors.Is(err, ErrNotFound) {
					return writeError(c, http.StatusNotFound, "not_found", "access request not found")
				}
				b.logger.Error("reload access request after poll timeout failed", "request_id", reqID, "error", err)
				return writeError(c, http.StatusInternalServerError, "internal_error", "failed to load access request")
			}
			return c.JSON(http.StatusOK, view)
		}
	}
}

func (b *Broker) loadOwnedAccessRequest(ctx context.Context, reqID string, ag *ent.Agent) (AccessRequestView, accessrequest.Status, time.Time, error) {
	ar, err := b.db.AccessRequest.Query().
		Where(
			accessrequest.IDEQ(reqID),
			accessrequest.AgentIDEQ(ag.ID),
		).
		WithGrants(func(gq *ent.GrantQuery) {
			gq.Order(ent.Desc(grant.FieldCreatedAt))
		}).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return AccessRequestView{}, "", time.Time{}, ErrNotFound
		}
		return AccessRequestView{}, "", time.Time{}, err
	}

	now := b.clock.Now().UTC()
	if ar.Status == accessrequest.StatusPending && !ar.ExpiresAt.After(now) {
		expired, err := b.expireRequestIfDue(ctx, ar.ID, now)
		if err != nil {
			return AccessRequestView{}, "", time.Time{}, err
		}
		if expired {
			ar, err = b.db.AccessRequest.Query().
				Where(
					accessrequest.IDEQ(reqID),
					accessrequest.AgentIDEQ(ag.ID),
				).
				WithGrants(func(gq *ent.GrantQuery) {
					gq.Order(ent.Desc(grant.FieldCreatedAt))
				}).
				Only(ctx)
			if err != nil {
				return AccessRequestView{}, "", time.Time{}, err
			}
		}
	}

	var latestGrant *ent.Grant
	if len(ar.Edges.Grants) > 0 {
		latestGrant = ar.Edges.Grants[0]
	}
	return toAccessRequestView(ar, ag, latestGrant), ar.Status, ar.ExpiresAt, nil
}

type completeAccessRequestBody struct {
	ExitCode   *int   `json:"exit_code"`
	DurationMS *int64 `json:"duration_ms"`
}

type completeAccessRequestResponse struct {
	Status     string `json:"status"`
	RequestID  string `json:"request_id"`
	ExitCode   int    `json:"exit_code"`
	DurationMS int64  `json:"duration_ms"`
}

func (b *Broker) handleCompleteRequest(c echo.Context) error {
	ag := agentFromContext(c)
	reqID := strings.TrimSpace(c.Param("id"))
	if reqID == "" {
		return writeError(c, http.StatusBadRequest, "invalid_request", "request id is required")
	}

	var req completeAccessRequestBody
	if err := c.Bind(&req); err != nil {
		return writeError(c, http.StatusBadRequest, "invalid_request", "invalid json payload")
	}
	if req.ExitCode == nil {
		return writeError(c, http.StatusBadRequest, "invalid_request", "exit_code is required")
	}
	if req.DurationMS == nil || *req.DurationMS < 0 {
		return writeError(c, http.StatusBadRequest, "invalid_request", "duration_ms is required and must not be negative")
	}

	ctx := c.Request().Context()
	now := b.clock.Now().UTC()
	clientIP := c.RealIP()

	ar, err := b.db.AccessRequest.Query().
		Where(
			accessrequest.IDEQ(reqID),
			accessrequest.AgentIDEQ(ag.ID),
		).
		WithGrants(func(gq *ent.GrantQuery) {
			gq.Order(ent.Desc(grant.FieldCreatedAt))
		}).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return writeError(c, http.StatusNotFound, "not_found", "access request not found")
		}
		b.logger.Error("load access request for completion failed", "request_id", reqID, "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to load access request")
	}

	if ar.Status == accessrequest.StatusPending && !ar.ExpiresAt.After(now) {
		_, _ = b.expireRequestIfDue(ctx, ar.ID, now)
		return writeError(c, http.StatusConflict, "invalid_state", "access request has expired")
	}
	if ar.Status != accessrequest.StatusConsumed && ar.Status != accessrequest.StatusApproved {
		return writeError(c, http.StatusConflict, "invalid_state", "completion can only be reported for approved or consumed requests")
	}

	var grantID *string
	if len(ar.Edges.Grants) > 0 {
		gid := ar.Edges.Grants[0].ID
		grantID = &gid
	}

	cmdOrAction := formatCommandOrAction(string(ar.Mode), ar.Command, derefString(ar.Action))
	if err := createAuditEvent(ctx, b.db.AuditEvent, auditRecord{
		EventType:       AuditEventCommandCompleted,
		ActorType:       auditevent.ActorTypeAgent,
		ActorID:         ag.ID,
		RequestID:       &ar.ID,
		GrantID:         grantID,
		SecretRefs:      ar.SecretRefs,
		CommandOrAction: &cmdOrAction,
		Reason:          ar.Reason,
		ExitCode:        req.ExitCode,
		DurationMS:      req.DurationMS,
		ClientIP:        &clientIP,
		Metadata: map[string]any{
			"agent_id":   ag.ID,
			"agent_name": ag.Name,
		},
		CreatedAt: now,
	}); err != nil {
		b.logger.Error("record command.completed audit event failed", "request_id", ar.ID, "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to write audit event")
	}

	return c.JSON(http.StatusOK, completeAccessRequestResponse{
		Status:     "recorded",
		RequestID:  ar.ID,
		ExitCode:   *req.ExitCode,
		DurationMS: *req.DurationMS,
	})
}

func parseWaitParam(raw string, maxWait time.Duration) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		if secs, intErr := strconv.Atoi(trimmed); intErr == nil {
			d = time.Duration(secs) * time.Second
		} else {
			return 0, fmt.Errorf("invalid wait duration %q", raw)
		}
	}
	if d < 0 {
		return 0, fmt.Errorf("wait duration must not be negative")
	}
	if d > maxWait {
		d = maxWait
	}
	return d, nil
}

const defaultAsyncNotifyTimeout = 30 * time.Second

type dispatchTimeoutProvider interface {
	DispatchTimeout() time.Duration
}

func (b *Broker) dispatchPendingNotification(event PendingRequestEvent) {
	notifier := b.notifier
	logger := b.logger
	timeout := defaultAsyncNotifyTimeout
	if tp, ok := notifier.(dispatchTimeoutProvider); ok {
		if d := tp.DispatchTimeout(); d > 0 {
			timeout = d
		}
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				logger.Error("pending notifier panicked", "request_id", event.RequestID, "panic", r)
			}
		}()
		notifyCtx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		if err := notifier.NotifyPending(notifyCtx, event); err != nil {
			logger.Error("pending notification failed", "request_id", event.RequestID, "error", err)
		}
	}()
}

func validateCreateAccessRequest(req *createAccessRequestBody) error {
	if len(req.SecretRefs) == 0 {
		return fmt.Errorf("secret_refs must contain at least one Secret Reference")
	}
	seen := make(map[string]struct{}, len(req.SecretRefs))
	deduped := make([]string, 0, len(req.SecretRefs))
	for _, raw := range req.SecretRefs {
		ref := strings.TrimSpace(raw)
		if _, _, err := provider.ParseSecretRef(ref); err != nil {
			return err
		}
		if _, ok := seen[ref]; !ok {
			seen[ref] = struct{}{}
			deduped = append(deduped, ref)
		}
	}
	req.SecretRefs = deduped

	req.Mode = strings.TrimSpace(req.Mode)
	switch req.Mode {
	case string(accessrequest.ModeCli):
		if len(req.Command) == 0 || strings.TrimSpace(req.Command[0]) == "" {
			return fmt.Errorf("cli mode requires a non-empty command argv array")
		}
		req.Action = ""
	case string(accessrequest.ModeAPI):
		req.Action = strings.TrimSpace(req.Action)
		if req.Action == "" {
			return fmt.Errorf("api mode requires a non-empty action description")
		}
		req.Command = nil
	default:
		return fmt.Errorf("mode must be 'cli' or 'api'")
	}
	if req.TTLSeconds < 0 {
		return fmt.Errorf("ttl_seconds must not be negative")
	}
	return nil
}

func formatCommandOrAction(mode string, command []string, action string) string {
	if mode == string(accessrequest.ModeCli) {
		return strings.Join(command, " ")
	}
	return action
}

func toAccessRequestView(ar *ent.AccessRequest, ag *ent.Agent, g *ent.Grant) AccessRequestView {
	resp := AccessRequestView{
		ID:           ar.ID,
		AgentID:      ar.AgentID,
		SecretRefs:   ar.SecretRefs,
		Mode:         string(ar.Mode),
		Command:      ar.Command,
		Action:       ar.Action,
		Reason:       ar.Reason,
		Status:       string(ar.Status),
		ApproverID:   ar.ApproverID,
		DecisionNote: ar.DecisionNote,
		ClientIP:     ar.ClientIP,
		ExpiresAt:    ar.ExpiresAt,
		DecidedAt:    ar.DecidedAt,
		CreatedAt:    ar.CreatedAt,
	}
	if ag != nil {
		resp.AgentName = ag.Name
		if len(ag.Tags) > 0 {
			resp.AgentTags = ag.Tags
		}
	}
	if g != nil {
		resp.Grant = &GrantSummary{
			ID:                  g.ID,
			Mode:                string(g.Mode),
			ScopeSecretRefs:     g.ScopeSecretRefs,
			ScopeCommandPattern: g.ScopeCommandPattern,
			MaxUses:             g.MaxUses,
			RemainingUses:       g.RemainingUses,
			ExpiresAt:           g.ExpiresAt,
			ConsumedAt:          g.ConsumedAt,
			CreatedAt:           g.CreatedAt,
		}
	}
	return resp
}
