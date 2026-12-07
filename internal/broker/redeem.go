package broker

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/google/uuid"
)

// RedeemRequest validates Agent ownership and active Grant eligibility, fetches
// the approved secrets just-in-time from the Secret Provider, atomically consumes
// the one_shot Grant and records a grant.redeemed Audit Event, and returns the
// fetched secret values once. Callers should clear the returned map after use.
func (s *Service) RedeemRequest(ctx context.Context, ag *store.Agent, reqID, clientIP string) (map[string]string, error) {
	reqID = strings.TrimSpace(reqID)
	if reqID == "" {
		return nil, fmt.Errorf("%w: request id is required", ErrInvalidInput)
	}

	ar, err := s.store.GetOwnedAccessRequest(ctx, reqID, ag.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("load access request: %w", err)
	}

	now := s.clock.Now().UTC()
	if ar.Status == store.AccessRequestStatusPending && !ar.ExpiresAt.After(now) {
		_, _ = s.expireRequestIfDue(ctx, ar.ID, now)
	}
	if ar.Status != store.AccessRequestStatusApproved {
		return nil, fmt.Errorf("%w: access request is not in approved state", ErrGrantNotRedeemable)
	}

	// Keep duplicate calls from fetching in parallel on this Broker. Only the
	// atomic database transaction below decides who can receive secrets.
	if _, inFlight := s.redeeming.LoadOrStore(ar.ID, struct{}{}); inFlight {
		return nil, fmt.Errorf("%w: grant redemption is already in progress", ErrGrantNotRedeemable)
	}
	defer s.redeeming.Delete(ar.ID)

	var g *store.Grant
	if ar.MatchedGrantID != nil && *ar.MatchedGrantID != "" {
		g, err = s.store.GetGrantByID(ctx, *ar.MatchedGrantID)
	} else {
		g, err = s.store.GetLatestGrantForRequest(ctx, ar.ID, ag.ID)
	}
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: no grant available for access request", ErrGrantNotRedeemable)
		}
		return nil, fmt.Errorf("load grant: %w", err)
	}
	if g.AgentID != ag.ID || g.RevokedAt != nil || g.RemainingUses <= 0 || !g.ExpiresAt.After(s.clock.Now().UTC()) {
		return nil, fmt.Errorf("%w: grant is not active", ErrGrantNotRedeemable)
	}
	for _, ref := range ar.SecretRefs {
		if !slices.Contains(g.ScopeSecretRefs, ref) {
			return nil, fmt.Errorf("%w: grant does not cover secret %q", ErrGrantNotRedeemable, ref)
		}
	}

	// Fetch without holding a database transaction or persistently reserving a
	// use. A failed fetch or Broker restart here leaves the Grant untouched.
	// Always fetch strictly ar.SecretRefs (least privilege even under a wider Lease).
	secrets, err := s.fetchApprovedSecrets(ctx, ar.SecretRefs)
	if err != nil {
		s.logger.Warn("secret provider fetch failed during redemption", "request_id", ar.ID, "grant_id", g.ID, "error", err)
		return nil, fmt.Errorf("%w: %v", ErrProviderFailed, err)
	}

	if err := s.finalizeRedemption(ctx, ar, g, ag, clientIP); err != nil {
		clear(secrets)
		return nil, err
	}

	s.approvalEvents.Broadcast(ApprovalQueueEvent{
		Event:     AuditEventGrantRedeemed,
		RequestID: ar.ID,
		Status:    string(store.AccessRequestStatusConsumed),
		Timestamp: s.clock.Now().UTC(),
	})

	return secrets, nil
}

func (s *Service) fetchApprovedSecrets(ctx context.Context, secretRefs []string) (map[string]string, error) {
	byNamespace := make(map[string][]string)
	nsOrder := make([]string, 0)
	for _, ref := range secretRefs {
		ns, key, err := provider.ParseSecretRef(ref)
		if err != nil {
			return nil, err
		}
		if _, exists := byNamespace[ns]; !exists {
			nsOrder = append(nsOrder, ns)
		}
		byNamespace[ns] = append(byNamespace[ns], key)
	}

	result := make(map[string]string, len(secretRefs))
	for _, ns := range nsOrder {
		keys := byNamespace[ns]
		fetched, err := s.provider.FetchSecrets(ctx, ns, keys)
		if err != nil {
			return nil, fmt.Errorf("fetch namespace %q: %w", ns, err)
		}
		for _, k := range keys {
			val, ok := fetched[k]
			if !ok {
				return nil, fmt.Errorf("%w: %s", provider.ErrSecretNotFound, provider.FormatSecretRef(ns, k))
			}
			result[provider.FormatSecretRef(ns, k)] = val
		}
	}
	return result, nil
}

func (s *Service) finalizeRedemption(
	ctx context.Context,
	ar *store.AccessRequest,
	g *store.Grant,
	ag *store.Agent,
	clientIP string,
) error {
	return s.store.RunInTx(ctx, func(ctx context.Context, tx store.Repository) error {
		// Recheck expiration and revocation after the provider call. Commit the
		// grant use decrement, request status and audit together, before returning secrets.
		now := s.clock.Now().UTC()
		consumedGrant, err := tx.CASConsumeGrantUse(ctx, g.ID, now)
		if err != nil {
			return err
		}
		if !consumedGrant {
			return fmt.Errorf("%w: grant is no longer redeemable", ErrGrantNotRedeemable)
		}

		consumedReq, err := tx.CASConsumeAccessRequest(ctx, ar.ID)
		if err != nil {
			return err
		}
		if !consumedReq {
			return fmt.Errorf("%w: grant is no longer redeemable", ErrGrantNotRedeemable)
		}

		cmdOrAction := formatCommandOrAction(string(ar.Mode), ar.Command, derefString(ar.Action))
		if _, err := tx.CreateAuditEvent(ctx, store.CreateAuditEventParams{
			ID:              uuid.NewString(),
			EventType:       AuditEventGrantRedeemed,
			ActorType:       store.AuditActorTypeAgent,
			ActorID:         ag.ID,
			RequestID:       &ar.ID,
			GrantID:         &g.ID,
			SecretRefs:      ar.SecretRefs,
			CommandOrAction: &cmdOrAction,
			Reason:          ar.Reason,
			ClientIP:        &clientIP,
			Metadata: map[string]any{
				"agent_id":   ag.ID,
				"agent_name": ag.Name,
				"grant_mode": string(g.Mode),
			},
			CreatedAt: now,
		}); err != nil {
			return err
		}
		return nil
	})
}
