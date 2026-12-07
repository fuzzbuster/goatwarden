package broker

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/google/uuid"
)

// CreateAgentInput specifies inputs to register a new Agent.
type CreateAgentInput struct {
	Name       string
	Tags       []string
	ApproverID string
	ClientIP   string
}

// AgentView is the public representation of a registered Agent.
// APIKey is populated once on creation only.
type AgentView struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Tags      []string   `json:"tags"`
	KeyPrefix string     `json:"key_prefix"`
	APIKey    string     `json:"api_key,omitempty"`
	RevokedAt *time.Time `json:"revoked_at"`
	CreatedAt time.Time  `json:"created_at"`
}

// CreateAgent registers a new Agent, stores only its SHA-256 key hash, records
// an agent.created Audit Event, and returns the plaintext API key once.
func (s *Service) CreateAgent(ctx context.Context, input CreateAgentInput) (*AgentView, error) {
	name := strings.TrimSpace(input.Name)
	if name == "" {
		return nil, fmt.Errorf("%w: agent name is required", ErrInvalidInput)
	}

	plaintextKey, keyPrefix, keyHash, err := generateAgentKey()
	if err != nil {
		return nil, fmt.Errorf("generate agent key: %w", err)
	}

	now := s.clock.Now().UTC()
	tags := input.Tags
	if tags == nil {
		tags = []string{}
	}

	var created *store.Agent
	err = s.store.RunInTx(ctx, func(ctx context.Context, tx store.Repository) error {
		var createErr error
		created, createErr = tx.CreateAgent(ctx, store.CreateAgentParams{
			ID:        uuid.NewString(),
			Name:      name,
			Tags:      tags,
			KeyPrefix: keyPrefix,
			KeyHash:   keyHash,
			CreatedAt: now,
		})
		if createErr != nil {
			if errors.Is(createErr, store.ErrConflict) {
				return fmt.Errorf("%w: agent with this name already exists", ErrConflict)
			}
			return fmt.Errorf("create agent: %w", createErr)
		}

		clientIP := input.ClientIP
		if _, err := tx.CreateAuditEvent(ctx, store.CreateAuditEventParams{
			ID:        uuid.NewString(),
			EventType: AuditEventAgentCreated,
			ActorType: store.AuditActorTypeApprover,
			ActorID:   input.ApproverID,
			ClientIP:  &clientIP,
			Metadata: map[string]any{
				"agent_id":   created.ID,
				"agent_name": created.Name,
				"key_prefix": created.KeyPrefix,
			},
			CreatedAt: now,
		}); err != nil {
			return fmt.Errorf("record agent.created audit event: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	s.logger.Info("agent created", "agent_id", created.ID, "agent_name", created.Name, "approver_id", input.ApproverID)

	view := toAgentView(created)
	view.APIKey = plaintextKey
	return &view, nil
}

// ListAgents returns all registered Agents ordered oldest first without API keys.
func (s *Service) ListAgents(ctx context.Context) ([]AgentView, error) {
	agents, err := s.store.ListAgents(ctx)
	if err != nil {
		return nil, fmt.Errorf("list agents: %w", err)
	}
	out := make([]AgentView, 0, len(agents))
	for _, a := range agents {
		out = append(out, toAgentView(a))
	}
	return out, nil
}

// RevokeAgent immediately revokes an Agent API key and records an agent.revoked
// Audit Event when transitioning from active to revoked.
func (s *Service) RevokeAgent(ctx context.Context, id, approverID, clientIP string) (*AgentView, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("%w: agent id is required", ErrInvalidInput)
	}

	now := s.clock.Now().UTC()
	var revoked *store.Agent
	err := s.store.RunInTx(ctx, func(ctx context.Context, tx store.Repository) error {
		ag, newlyRevoked, revokeErr := tx.RevokeAgent(ctx, id, now)
		if revokeErr != nil {
			if errors.Is(revokeErr, store.ErrNotFound) {
				return ErrNotFound
			}
			return fmt.Errorf("revoke agent: %w", revokeErr)
		}
		revoked = ag
		if newlyRevoked {
			if _, err := tx.CreateAuditEvent(ctx, store.CreateAuditEventParams{
				ID:        uuid.NewString(),
				EventType: AuditEventAgentRevoked,
				ActorType: store.AuditActorTypeApprover,
				ActorID:   approverID,
				ClientIP:  &clientIP,
				Metadata: map[string]any{
					"agent_id":   ag.ID,
					"agent_name": ag.Name,
				},
				CreatedAt: now,
			}); err != nil {
				return fmt.Errorf("record agent.revoked audit event: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	s.logger.Info("agent revoked", "agent_id", revoked.ID, "agent_name", revoked.Name, "approver_id", approverID)
	view := toAgentView(revoked)
	return &view, nil
}

func toAgentView(a *store.Agent) AgentView {
	tags := a.Tags
	if tags == nil {
		tags = []string{}
	}
	return AgentView{
		ID:        a.ID,
		Name:      a.Name,
		Tags:      tags,
		KeyPrefix: a.KeyPrefix,
		RevokedAt: a.RevokedAt,
		CreatedAt: a.CreatedAt,
	}
}
