package broker

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/goatwarden/goatwarden/internal/policy"
	"github.com/goatwarden/goatwarden/internal/risk"
	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/google/uuid"
)

// ApproveOptions configures optional Grant issuance parameters when approving
// a pending Access Request (defaulting to a single-use one_shot Grant).
type ApproveOptions struct {
	GrantMode           string
	LeaseTTL            time.Duration
	MaxUses             int
	ScopeCommandPattern string
	Channel             string
	IMUserID            string
}

// DenyOptions records optional channel attribution when denying an Access Request.
type DenyOptions struct {
	Channel  string
	IMUserID string
}

// LeaseView is the public JSON and Web UI representation of a Lease Grant.
type LeaseView struct {
	ID                  string     `json:"id"`
	RequestID           string     `json:"request_id"`
	AgentID             string     `json:"agent_id"`
	AgentName           string     `json:"agent_name,omitempty"`
	Mode                string     `json:"mode"`
	ScopeSecretRefs     []string   `json:"scope_secret_refs"`
	ScopeCommandPattern *string    `json:"scope_command_pattern,omitempty"`
	MaxUses             int        `json:"max_uses"`
	RemainingUses       int        `json:"remaining_uses"`
	Active              bool       `json:"active"`
	ExpiresAt           time.Time  `json:"expires_at"`
	ConsumedAt          *time.Time `json:"consumed_at,omitempty"`
	RevokedAt           *time.Time `json:"revoked_at,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
}

// ListLeases returns Lease Grants optionally filtered by Agent ID/name and active status.
func (s *Service) ListLeases(ctx context.Context, agentFilter string, activeOnly bool) ([]LeaseView, error) {
	now := s.clock.Now().UTC()
	grants, err := s.store.ListLeaseGrants(ctx, store.LeaseFilter{
		Agent:      strings.TrimSpace(agentFilter),
		ActiveOnly: activeOnly,
		Now:        now,
	})
	if err != nil {
		return nil, fmt.Errorf("list leases: %w", err)
	}
	out := make([]LeaseView, 0, len(grants))
	for _, g := range grants {
		out = append(out, toLeaseView(g, now))
	}
	return out, nil
}

// ListAgentLeases returns only the currently active Lease Grants owned by the
// authenticated Agent (strictly isolated to ag.ID, non-secret metadata only).
func (s *Service) ListAgentLeases(ctx context.Context, ag *store.Agent) ([]LeaseView, error) {
	if ag == nil {
		return nil, ErrUnauthorized
	}
	now := s.clock.Now().UTC()
	grants, err := s.store.ListActiveLeaseGrantsByAgent(ctx, ag.ID, now)
	if err != nil {
		return nil, fmt.Errorf("list active leases for agent %s: %w", ag.ID, err)
	}
	out := make([]LeaseView, 0, len(grants))
	for _, g := range grants {
		v := toLeaseView(g, now)
		if v.AgentName == "" {
			v.AgentName = ag.Name
		}
		out = append(out, v)
	}
	return out, nil
}

// RevokeLease immediately revokes a Grant (typically an active Lease) so no further
// requests can match or redeem against it, and records a grant.revoked Audit Event.
func (s *Service) RevokeLease(ctx context.Context, grantID, approverID, clientIP string) (*LeaseView, error) {
	grantID = strings.TrimSpace(grantID)
	if grantID == "" {
		return nil, fmt.Errorf("%w: lease id is required", ErrInvalidInput)
	}

	now := s.clock.Now().UTC()
	var revoked *store.Grant
	err := s.store.RunInTx(ctx, func(ctx context.Context, tx store.Repository) error {
		g, newlyRevoked, err := tx.CASRevokeGrant(ctx, grantID, now)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return ErrNotFound
			}
			return fmt.Errorf("revoke grant %s: %w", grantID, err)
		}
		revoked = g
		if newlyRevoked {
			meta := map[string]any{
				"agent_id":   g.AgentID,
				"grant_mode": string(g.Mode),
			}
			if g.AgentName != "" {
				meta["agent_name"] = g.AgentName
			}
			if _, err := tx.CreateAuditEvent(ctx, store.CreateAuditEventParams{
				ID:         uuid.NewString(),
				EventType:  AuditEventGrantRevoked,
				ActorType:  store.AuditActorTypeApprover,
				ActorID:    approverID,
				RequestID:  &g.RequestID,
				GrantID:    &g.ID,
				SecretRefs: g.ScopeSecretRefs,
				ClientIP:   &clientIP,
				Metadata:   meta,
				CreatedAt:  now,
			}); err != nil {
				return fmt.Errorf("record grant.revoked audit event: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	view := toLeaseView(revoked, now)
	return &view, nil
}

func (s *Service) evaluateStoredRequest(ar *store.AccessRequest) policy.EvalResult {
	agCtx := policy.AgentContext{ID: ar.AgentID}
	if ar.Agent != nil {
		agCtx.Name = ar.Agent.Name
		agCtx.Tags = ar.Agent.Tags
	}
	return s.policy.EvaluateDetail(policy.EvalInput{
		Agent:      agCtx,
		SecretRefs: ar.SecretRefs,
		Mode:       string(ar.Mode),
		Command:    ar.Command,
		Action:     derefString(ar.Action),
		RiskLevel:  ar.RiskLevel,
	})
}

func (s *Service) leaseEligibility(res policy.EvalResult) (bool, time.Duration) {
	if !res.AllowLease {
		return false, 0
	}
	capTTL := s.leaseMaxTTL
	if res.MaxLeaseTTL > 0 && (capTTL == 0 || res.MaxLeaseTTL < capTTL) {
		capTTL = res.MaxLeaseTTL
	}
	return true, capTTL
}

func deriveDefaultLeaseCommandScope(mode string, command []string, action string) string {
	if mode == string(store.AccessRequestModeCLI) && len(command) > 0 {
		if risk.IsInterpreterExecutable(command[0]) {
			return "exact:" + strings.Join(command, " ")
		}
		return "cmd:" + strings.TrimSpace(command[0])
	}
	if act := strings.TrimSpace(action); act != "" {
		return "api:" + act
	}
	return "*"
}

func validateLeaseCommandScope(pattern string) error {
	p := strings.TrimSpace(pattern)
	if p == "" || p == "*" {
		return nil
	}
	switch {
	case strings.HasPrefix(p, "cmd:"):
		if strings.TrimSpace(strings.TrimPrefix(p, "cmd:")) == "" {
			return fmt.Errorf("scope_command_pattern cmd: prefix requires an executable name")
		}
		return nil
	case strings.HasPrefix(p, "exact:"):
		if strings.TrimSpace(strings.TrimPrefix(p, "exact:")) == "" {
			return fmt.Errorf("scope_command_pattern exact: prefix requires a command")
		}
		return nil
	case strings.HasPrefix(p, "api:"):
		if strings.TrimSpace(strings.TrimPrefix(p, "api:")) == "" {
			return fmt.Errorf("scope_command_pattern api: prefix requires an action")
		}
		return nil
	case strings.HasPrefix(p, "regex:"):
		raw := strings.TrimPrefix(p, "regex:")
		if strings.TrimSpace(raw) == "" {
			return fmt.Errorf("scope_command_pattern regex: prefix requires a pattern")
		}
		if _, err := regexp.Compile(raw); err != nil {
			return fmt.Errorf("invalid scope_command_pattern regex %q: %w", raw, err)
		}
		return nil
	default:
		return fmt.Errorf("unsupported scope_command_pattern %q (use *, cmd:<exec>, exact:<cmd>, api:<action>, or regex:<expr>)", p)
	}
}

func leaseCoversRequest(g *store.Grant, origin *store.AccessRequest, reqSecretRefs []string, mode string, command []string, action string) bool {
	if g == nil || g.Mode != store.GrantModeLease || g.RevokedAt != nil || g.RemainingUses <= 0 {
		return false
	}
	for _, ref := range reqSecretRefs {
		if !slices.Contains(g.ScopeSecretRefs, ref) {
			return false
		}
	}
	pattern := ""
	if g.ScopeCommandPattern != nil {
		pattern = strings.TrimSpace(*g.ScopeCommandPattern)
	}
	if pattern == "" || pattern == "*" {
		return true
	}
	switch {
	case strings.HasPrefix(pattern, "cmd:"):
		wantExec := strings.TrimSpace(strings.TrimPrefix(pattern, "cmd:"))
		return mode == string(store.AccessRequestModeCLI) && len(command) > 0 && strings.TrimSpace(command[0]) == wantExec
	case strings.HasPrefix(pattern, "exact:"):
		if mode != string(store.AccessRequestModeCLI) {
			return false
		}
		// An exact scope derived from an interpreter must match the original argv.
		// The stored display string also exists on older Grants and can be ambiguous.
		if origin != nil && pattern == strings.TrimSpace(deriveDefaultLeaseCommandScope(string(origin.Mode), origin.Command, derefString(origin.Action))) {
			return slices.Equal(origin.Command, command)
		}
		return strings.Join(command, " ") == strings.TrimSpace(strings.TrimPrefix(pattern, "exact:"))
	case strings.HasPrefix(pattern, "api:"):
		wantAct := strings.TrimSpace(strings.TrimPrefix(pattern, "api:"))
		return mode == string(store.AccessRequestModeAPI) && strings.TrimSpace(action) == wantAct
	case strings.HasPrefix(pattern, "regex:"):
		if mode != string(store.AccessRequestModeCLI) || len(command) == 0 {
			return false
		}
		re, err := regexp.Compile(strings.TrimPrefix(pattern, "regex:"))
		if err != nil {
			return false
		}
		return re.MatchString(strings.Join(command, " "))
	default:
		return false
	}
}

func toLeaseView(g *store.Grant, now time.Time) LeaseView {
	active := g.RevokedAt == nil && g.RemainingUses > 0 && g.ExpiresAt.After(now)
	return LeaseView{
		ID:                  g.ID,
		RequestID:           g.RequestID,
		AgentID:             g.AgentID,
		AgentName:           g.AgentName,
		Mode:                string(g.Mode),
		ScopeSecretRefs:     append([]string(nil), g.ScopeSecretRefs...),
		ScopeCommandPattern: g.ScopeCommandPattern,
		MaxUses:             g.MaxUses,
		RemainingUses:       g.RemainingUses,
		Active:              active,
		ExpiresAt:           g.ExpiresAt,
		ConsumedAt:          g.ConsumedAt,
		RevokedAt:           g.RevokedAt,
		CreatedAt:           g.CreatedAt,
	}
}
