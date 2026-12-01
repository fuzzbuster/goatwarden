package broker

import (
	"net/http"
	"strings"
	"time"

	"github.com/goatwarden/goatwarden/internal/ent"
	"github.com/goatwarden/goatwarden/internal/ent/agent"
	"github.com/goatwarden/goatwarden/internal/ent/auditevent"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
)

type createAgentRequest struct {
	Name string   `json:"name"`
	Tags []string `json:"tags"`
}

type agentResponse struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Tags      []string   `json:"tags"`
	KeyPrefix string     `json:"key_prefix"`
	APIKey    string     `json:"api_key,omitempty"`
	RevokedAt *time.Time `json:"revoked_at"`
	CreatedAt time.Time  `json:"created_at"`
}

type listAgentsResponse struct {
	Agents []agentResponse `json:"agents"`
}

func (b *Broker) handleCreateAgent(c echo.Context) error {
	var req createAgentRequest
	if err := c.Bind(&req); err != nil {
		return writeError(c, http.StatusBadRequest, "invalid_request", "invalid json payload")
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		return writeError(c, http.StatusBadRequest, "invalid_request", "agent name is required")
	}

	plaintextKey, keyPrefix, keyHash, err := generateAgentKey()
	if err != nil {
		b.logger.Error("generate agent key failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to generate agent key")
	}

	ctx := c.Request().Context()
	now := b.clock.Now().UTC()
	approverID := approverIDFromContext(c)
	clientIP := c.RealIP()

	tx, err := b.db.Tx(ctx)
	if err != nil {
		b.logger.Error("begin transaction failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "database error")
	}
	defer func() { _ = tx.Rollback() }()

	tags := req.Tags
	if tags == nil {
		tags = []string{}
	}

	created, err := tx.Agent.Create().
		SetID(uuid.NewString()).
		SetName(req.Name).
		SetTags(tags).
		SetKeyPrefix(keyPrefix).
		SetKeyHash(keyHash).
		SetCreatedAt(now).
		Save(ctx)
	if err != nil {
		if ent.IsConstraintError(err) {
			return writeError(c, http.StatusConflict, "conflict", "agent with this name already exists")
		}
		b.logger.Error("create agent failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to create agent")
	}

	if err := createAuditEvent(ctx, tx.AuditEvent, auditRecord{
		EventType: AuditEventAgentCreated,
		ActorType: auditevent.ActorTypeApprover,
		ActorID:   approverID,
		ClientIP:  &clientIP,
		Metadata: map[string]any{
			"agent_id":   created.ID,
			"agent_name": created.Name,
			"key_prefix": created.KeyPrefix,
		},
		CreatedAt: now,
	}); err != nil {
		b.logger.Error("record agent.created audit event failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to write audit event")
	}

	if err := tx.Commit(); err != nil {
		b.logger.Error("commit agent creation failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to commit agent creation")
	}

	b.logger.Info("agent created", "agent_id", created.ID, "agent_name", created.Name, "approver_id", approverID)

	resp := toAgentResponse(created)
	resp.APIKey = plaintextKey
	c.Response().Header().Set("Cache-Control", "no-store")
	return c.JSON(http.StatusCreated, resp)
}

func (b *Broker) handleListAgents(c echo.Context) error {
	agents, err := b.db.Agent.Query().
		Order(ent.Asc(agent.FieldCreatedAt)).
		All(c.Request().Context())
	if err != nil {
		b.logger.Error("list agents failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to list agents")
	}
	out := make([]agentResponse, 0, len(agents))
	for _, a := range agents {
		out = append(out, toAgentResponse(a))
	}
	return c.JSON(http.StatusOK, listAgentsResponse{Agents: out})
}

func (b *Broker) handleRevokeAgent(c echo.Context) error {
	id := strings.TrimSpace(c.Param("id"))
	if id == "" {
		return writeError(c, http.StatusBadRequest, "invalid_request", "agent id is required")
	}

	ctx := c.Request().Context()
	now := b.clock.Now().UTC()
	approverID := approverIDFromContext(c)
	clientIP := c.RealIP()

	tx, err := b.db.Tx(ctx)
	if err != nil {
		b.logger.Error("begin transaction failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "database error")
	}
	defer func() { _ = tx.Rollback() }()

	ag, err := tx.Agent.Get(ctx, id)
	if err != nil {
		if ent.IsNotFound(err) {
			return writeError(c, http.StatusNotFound, "not_found", "agent not found")
		}
		b.logger.Error("get agent failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to load agent")
	}

	if ag.RevokedAt == nil {
		ag, err = tx.Agent.UpdateOne(ag).SetRevokedAt(now).Save(ctx)
		if err != nil {
			b.logger.Error("revoke agent failed", "error", err)
			return writeError(c, http.StatusInternalServerError, "internal_error", "failed to revoke agent")
		}
		if err := createAuditEvent(ctx, tx.AuditEvent, auditRecord{
			EventType: AuditEventAgentRevoked,
			ActorType: auditevent.ActorTypeApprover,
			ActorID:   approverID,
			ClientIP:  &clientIP,
			Metadata: map[string]any{
				"agent_id":   ag.ID,
				"agent_name": ag.Name,
			},
			CreatedAt: now,
		}); err != nil {
			b.logger.Error("record agent.revoked audit event failed", "error", err)
			return writeError(c, http.StatusInternalServerError, "internal_error", "failed to write audit event")
		}
	}

	if err := tx.Commit(); err != nil {
		b.logger.Error("commit agent revocation failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to commit revocation")
	}

	b.logger.Info("agent revoked", "agent_id", ag.ID, "agent_name", ag.Name, "approver_id", approverID)
	return c.JSON(http.StatusOK, toAgentResponse(ag))
}

func toAgentResponse(a *ent.Agent) agentResponse {
	tags := a.Tags
	if tags == nil {
		tags = []string{}
	}
	return agentResponse{
		ID:        a.ID,
		Name:      a.Name,
		Tags:      tags,
		KeyPrefix: a.KeyPrefix,
		RevokedAt: a.RevokedAt,
		CreatedAt: a.CreatedAt,
	}
}
