package broker

import (
	"fmt"
	"net/http"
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

type grantSummaryResponse struct {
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

type accessRequestResponse struct {
	ID           string                `json:"id"`
	AgentID      string                `json:"agent_id"`
	SecretRefs   []string              `json:"secret_refs"`
	Mode         string                `json:"mode"`
	Command      []string              `json:"command,omitempty"`
	Action       *string               `json:"action,omitempty"`
	Reason       *string               `json:"reason,omitempty"`
	Status       string                `json:"status"`
	ApproverID   *string               `json:"approver_id,omitempty"`
	DecisionNote *string               `json:"decision_note,omitempty"`
	ClientIP     string                `json:"client_ip"`
	ExpiresAt    time.Time             `json:"expires_at"`
	DecidedAt    *time.Time            `json:"decided_at,omitempty"`
	CreatedAt    time.Time             `json:"created_at"`
	Grant        *grantSummaryResponse `json:"grant,omitempty"`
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
		CreatedAt:       now,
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
			CreatedAt:       now,
		}); err != nil {
			b.logger.Error("record request.auto_approved audit event failed", "error", err)
			return writeError(c, http.StatusInternalServerError, "internal_error", "failed to write audit event")
		}
	}

	if err := tx.Commit(); err != nil {
		b.logger.Error("commit access request failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to commit access request")
	}

	return c.JSON(http.StatusCreated, toAccessRequestResponse(ar, createdGrant))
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

func toAccessRequestResponse(ar *ent.AccessRequest, g *ent.Grant) accessRequestResponse {
	resp := accessRequestResponse{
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
	if g != nil {
		resp.Grant = &grantSummaryResponse{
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
