package broker

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/goatwarden/goatwarden/internal/policy"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/provider/local"
	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/google/uuid"
)

// RedeemRequest validates Agent ownership and active Grant eligibility, fetches
// the approved secrets just-in-time from the Secret Provider, atomically consumes
// the one_shot Grant and records a grant.redeemed Audit Event, and returns the
// fetched secret values once. Callers should clear the returned map after use.
func (s *Service) RedeemRequest(ctx context.Context, ag *store.Agent, reqID, clientIP string) (map[string]string, error) {
	secrets, err := s.redeemRequest(ctx, ag, reqID, clientIP)
	if err != nil && s.LocalSecretsEnabled() {
		var ar *store.AccessRequest
		if _, parseErr := uuid.Parse(strings.TrimSpace(reqID)); parseErr == nil {
			ar, _ = s.store.GetOwnedAccessRequest(ctx, strings.TrimSpace(reqID), ag.ID)
		}
		if auditErr := s.auditLocalRedemptionFailure(ctx, ar, ag, clientIP, err); auditErr != nil {
			return nil, auditErr
		}
	}
	return secrets, err
}

func (s *Service) redeemRequest(ctx context.Context, ag *store.Agent, reqID, clientIP string) (map[string]string, error) {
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
	if ar.Status == store.AccessRequestStatusPending && ar.ExpiresAt.After(now) && ar.LatestGrant != nil {
		return nil, ErrReapprovalRequired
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

	g := ar.LatestGrant
	if g == nil {
		return nil, fmt.Errorf("%w: no grant available for access request", ErrGrantNotRedeemable)
	}
	if g.AgentID != ag.ID || g.RevokedAt != nil || g.RemainingUses <= 0 || !g.ExpiresAt.After(s.clock.Now().UTC()) {
		return nil, fmt.Errorf("%w: grant is not active", ErrGrantNotRedeemable)
	}
	for _, ref := range ar.SecretRefs {
		if !slices.Contains(g.ScopeSecretRefs, ref) {
			return nil, fmt.Errorf("%w: grant does not cover secret %q", ErrGrantNotRedeemable, ref)
		}
	}

	// Recheck exact scopes on reuse, including Access Requests approved before
	// interpreter scopes were bound to their original argument lists.
	if ar.MatchedGrantID != nil && g.Mode == store.GrantModeLease &&
		strings.HasPrefix(strings.TrimSpace(derefString(g.ScopeCommandPattern)), "exact:") {
		origin, err := s.store.GetAccessRequest(ctx, g.RequestID)
		if err != nil {
			return nil, fmt.Errorf("load Lease source Access Request: %w", err)
		}
		if !leaseCoversRequest(g, origin, ar.SecretRefs, string(ar.Mode), ar.Command, derefString(ar.Action)) {
			return nil, fmt.Errorf("%w: lease does not cover the command", ErrGrantNotRedeemable)
		}
	}

	evaluation := s.evaluateStoredRequest(ar)
	if evaluation.Decision == policy.DecisionDeny || (evaluation.Decision == policy.DecisionRequireApproval && ar.ApprovalSource == store.ApprovalPolicy) {
		return nil, s.blockRedemption(ctx, ar, g, evaluation, clientIP)
	}

	// Fetch without holding a database transaction or persistently reserving a
	// use. A failed fetch or Broker restart here leaves the Grant untouched.
	// Always fetch strictly ar.SecretRefs (least privilege even under a wider Lease).
	secrets, versions, err := s.fetchApprovedSecrets(ctx, ar.SecretRefs)
	if err != nil {
		s.logger.Warn("secret provider fetch failed during redemption", "request_id", ar.ID, "grant_id", g.ID, "error", err)
		return nil, fmt.Errorf("%w: %w", ErrProviderFailed, err)
	}

	if err := s.finalizeRedemption(ctx, ar, g, ag, clientIP, versions); err != nil {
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

// A blocked redemption never reads the provider or spends a use. Reopening the
// original request retires its automatic grant in the same transaction as the audit.
func (s *Service) blockRedemption(ctx context.Context, ar *store.AccessRequest, g *store.Grant, evaluation policy.EvalResult, clientIP string) error {
	now := s.clock.Now().UTC()
	reopen := evaluation.Decision == policy.DecisionRequireApproval
	err := s.store.RunInTx(ctx, func(ctx context.Context, tx store.Repository) error {
		event := AuditEventRedemptionDenied
		if reopen {
			changed, err := tx.CASReopenPolicyApproval(ctx, ar.ID)
			if err != nil {
				return err
			}
			if !changed {
				return ErrReapprovalRequired // Caller reads the current decision under the same ID.
			}
			if _, _, err := tx.CASRevokeGrant(ctx, g.ID, now); err != nil {
				return err
			}
			event = AuditEventReapprovalRequired
		}
		action := formatCommandOrAction(string(ar.Mode), ar.Command, derefString(ar.Action))
		decision := string(evaluation.Decision)
		_, err := tx.CreateAuditEvent(ctx, store.CreateAuditEventParams{
			ID: uuid.NewString(), EventType: event, ActorType: store.AuditActorTypeSystem, ActorID: "policy",
			RequestID: &ar.ID, GrantID: &g.ID, SecretRefs: ar.SecretRefs, CommandOrAction: &action,
			Reason: ar.Reason, Decision: &decision, ClientIP: &clientIP, CreatedAt: now,
			Metadata: map[string]any{"agent_id": ar.AgentID, "approval_source": string(ar.ApprovalSource)},
		})
		return err
	})
	if err != nil {
		return err
	}
	if !reopen {
		return ErrPolicyDenied
	}
	if !ar.ExpiresAt.After(now) {
		if _, err := s.expireRequestIfDue(ctx, ar.ID, now); err != nil {
			return err
		}
	} else {
		ar.Status = store.AccessRequestStatusPending
		s.notifyPending(ar, evaluation, AuditEventReapprovalRequired)
	}
	return ErrReapprovalRequired
}

func (s *Service) fetchApprovedSecrets(ctx context.Context, secretRefs []string) (map[string]string, map[string]int64, error) {
	if p, ok := s.provider.(*local.Provider); ok {
		return p.FetchVersioned(ctx, secretRefs)
	}
	byNamespace := make(map[string][]string)
	nsOrder := make([]string, 0)
	for _, ref := range secretRefs {
		ns, key, err := provider.ParseSecretRef(ref)
		if err != nil {
			return nil, nil, err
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
			clear(result)
			return nil, nil, fmt.Errorf("fetch namespace %q: %w", ns, err)
		}
		for _, k := range keys {
			val, ok := fetched[k]
			if !ok {
				clear(result)
				return nil, nil, fmt.Errorf("%w: %s", provider.ErrSecretNotFound, provider.FormatSecretRef(ns, k))
			}
			result[provider.FormatSecretRef(ns, k)] = val
		}
	}
	return result, nil, nil
}

func (s *Service) finalizeRedemption(
	ctx context.Context,
	ar *store.AccessRequest,
	g *store.Grant,
	ag *store.Agent,
	clientIP string,
	versions map[string]int64,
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

		consumedReq, err := tx.CASConsumeAccessRequest(ctx, ar.ID, now, s.commandReportWait)
		if err != nil {
			return err
		}
		if !consumedReq {
			return fmt.Errorf("%w: grant is no longer redeemable", ErrGrantNotRedeemable)
		}

		cmdOrAction := formatCommandOrAction(string(ar.Mode), ar.Command, derefString(ar.Action))
		metadata := map[string]any{
			"agent_id": ag.ID, "agent_name": ag.Name, "grant_mode": string(g.Mode),
		}
		if len(versions) > 0 {
			metadata["local_versions"] = versions
			metadata["provider_type"] = "local"
		}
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
			Metadata:        metadata,
			CreatedAt:       now,
		}); err != nil {
			return err
		}
		return nil
	})
}

func (s *Service) auditLocalRedemptionFailure(ctx context.Context, ar *store.AccessRequest, ag *store.Agent, clientIP string, failure error) error {
	if !s.LocalSecretsEnabled() {
		return nil
	}
	result := "provider_failed"
	switch {
	case errors.Is(failure, provider.ErrSecretNotFound):
		result = "not_found"
	case errors.Is(failure, local.ErrCorrupt):
		result = "corrupt"
	case errors.Is(failure, local.ErrLocked):
		result = "locked"
	case errors.Is(failure, local.ErrAuditUnavailable):
		result = "audit_unavailable"
	case errors.Is(failure, ErrPolicyDenied):
		result = "policy_denied"
	case errors.Is(failure, ErrReapprovalRequired):
		result = "reapproval_required"
	case errors.Is(failure, ErrGrantNotRedeemable):
		result = "conflict"
	}
	var refs []string
	var requestID, grantID *string
	if ar != nil {
		requestID = &ar.ID
		grantID = ar.MatchedGrantID
		for _, ref := range ar.SecretRefs {
			if local.SafeRef(ref) {
				refs = append(refs, ref)
			}
		}
	}
	actor := normalizeLocalActor(local.Actor{ClientIP: clientIP, Source: "api"})
	_, err := s.store.CreateAuditEvent(ctx, store.CreateAuditEventParams{
		ID: uuid.NewString(), EventType: "secret.redemption_failed", ActorType: store.AuditActorTypeAgent,
		ActorID: ag.ID, RequestID: requestID, GrantID: grantID, SecretRefs: refs, ClientIP: &actor.ClientIP,
		Metadata: map[string]any{"source": actor.Source, "result": result}, CreatedAt: s.clock.Now().UTC(),
	})
	if err != nil {
		return local.ErrAuditUnavailable
	}
	return nil
}
