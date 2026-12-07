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

// StartExpiryLoop periodically calls ExpirePending until ctx is cancelled.
func (s *Service) StartExpiryLoop(ctx context.Context, interval time.Duration) {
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
				if _, err := s.ExpirePending(ctx); err != nil && !errors.Is(err, context.Canceled) {
					s.logger.Error("periodic pending request expiry failed", "error", err)
				}
			}
		}
	}()
}

// ExpirePending sweeps all pending Access Requests whose expires_at is at or before
// the current Broker Clock time, transitioning each atomically via CAS to expired,
// recording a single request.expired Audit Event, and waking long-polling Agents.
func (s *Service) ExpirePending(ctx context.Context) (int, error) {
	now := s.clock.Now().UTC()
	dueIDs, err := s.store.ListDuePendingRequestIDs(ctx, now)
	if err != nil {
		return 0, fmt.Errorf("query due pending access requests: %w", err)
	}

	expiredCount := 0
	for _, id := range dueIDs {
		expired, err := s.expireRequestIfDue(ctx, id, now)
		if err != nil {
			return expiredCount, err
		}
		if expired {
			expiredCount++
		}
	}
	return expiredCount, nil
}

func (s *Service) expireRequestIfDue(ctx context.Context, reqID string, now time.Time) (bool, error) {
	var expiredView *AccessRequestView
	err := s.store.RunInTx(ctx, func(ctx context.Context, tx store.Repository) error {
		ok, err := tx.CASExpireAccessRequest(ctx, reqID, now)
		if err != nil {
			return fmt.Errorf("cas expire access request %s: %w", reqID, err)
		}
		if !ok {
			return nil
		}

		ar, err := tx.GetAccessRequest(ctx, reqID)
		if err != nil {
			return fmt.Errorf("load expired access request %s: %w", reqID, err)
		}

		cmdOrAction := formatCommandOrAction(string(ar.Mode), ar.Command, derefString(ar.Action))
		decisionStr := string(store.AccessRequestStatusExpired)
		agentName := ""
		if ar.Agent != nil {
			agentName = ar.Agent.Name
		}

		if _, err := tx.CreateAuditEvent(ctx, store.CreateAuditEventParams{
			ID:              uuid.NewString(),
			EventType:       AuditEventRequestExpired,
			ActorType:       store.AuditActorTypeSystem,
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
			return fmt.Errorf("record request.expired audit event: %w", err)
		}
		v := toAccessRequestView(ar, ar.Agent, ar.LatestGrant)
		expiredView = &v
		return nil
	})
	if err != nil {
		return false, err
	}
	if expiredView != nil {
		s.waiters.Broadcast(reqID)
		s.approvalEvents.Broadcast(ApprovalQueueEvent{
			Event:     AuditEventRequestExpired,
			RequestID: reqID,
			Status:    string(store.AccessRequestStatusExpired),
			Timestamp: now,
		})
		s.dispatchTerminalHooks(*expiredView)
		return true, nil
	}
	return false, nil
}

// SubscribeApprovalEvents returns a channel receiving real-time Access Request
// lifecycle updates until ctx is canceled.
func (s *Service) SubscribeApprovalEvents(ctx context.Context) <-chan ApprovalQueueEvent {
	return s.approvalEvents.Subscribe(ctx)
}

// ListApprovals returns Access Requests filtered by status (defaulting to "pending";
// "all" returns every status). Due pending requests are expired before querying.
func (s *Service) ListApprovals(ctx context.Context, status string) ([]AccessRequestView, error) {
	if _, err := s.ExpirePending(ctx); err != nil {
		return nil, err
	}

	normalized := strings.ToLower(strings.TrimSpace(status))
	if normalized == "" {
		normalized = string(store.AccessRequestStatusPending)
	}

	var statusFilter *store.AccessRequestStatus
	if normalized != "all" {
		st, err := parseAccessRequestStatus(normalized)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		statusFilter = &st
	}

	rows, err := s.store.ListAccessRequests(ctx, statusFilter)
	if err != nil {
		return nil, fmt.Errorf("list approvals: %w", err)
	}

	out := make([]AccessRequestView, 0, len(rows))
	for _, ar := range rows {
		view := toAccessRequestView(ar, ar.Agent, ar.LatestGrant)
		if ar.Status == store.AccessRequestStatusPending {
			allowLease, maxLeaseTTL := s.evaluateRequestLeasePolicy(ar)
			view.AllowLease = allowLease
			if allowLease && maxLeaseTTL > 0 {
				view.MaxLeaseTTLSeconds = int(maxLeaseTTL.Seconds())
			}
		}
		out = append(out, view)
	}
	return out, nil
}

// GetApproval returns full details of a single Access Request by ID, applying lazy expiry first.
func (s *Service) GetApproval(ctx context.Context, requestID string) (*AccessRequestView, error) {
	requestID = strings.TrimSpace(requestID)
	if requestID == "" {
		return nil, fmt.Errorf("%w: request id is required", ErrInvalidInput)
	}

	now := s.clock.Now().UTC()
	if _, err := s.expireRequestIfDue(ctx, requestID, now); err != nil {
		return nil, err
	}

	ar, err := s.store.GetAccessRequest(ctx, requestID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("get approval %s: %w", requestID, err)
	}

	view := toAccessRequestView(ar, ar.Agent, ar.LatestGrant)
	if ar.Status == store.AccessRequestStatusPending {
		allowLease, maxLeaseTTL := s.evaluateRequestLeasePolicy(ar)
		view.AllowLease = allowLease
		if allowLease && maxLeaseTTL > 0 {
			view.MaxLeaseTTLSeconds = int(maxLeaseTTL.Seconds())
		}
	}
	return &view, nil
}

// ApproveRequest atomically transitions a pending, non-expired Access Request to approved,
// issues a single-use one_shot Grant, records a request.approved Audit Event, and wakes
// any long-polling Agents waiting on the request.
func (s *Service) ApproveRequest(ctx context.Context, requestID, approverID, note, clientIP string) (*AccessRequestView, error) {
	return s.ApproveRequestWithOptions(ctx, requestID, approverID, note, clientIP, ApproveOptions{})
}

// ApproveRequestWithOptions atomically approves a pending Access Request and issues
// either a one_shot Grant (default) or a scoped, time-bounded Lease Grant.
func (s *Service) ApproveRequestWithOptions(ctx context.Context, requestID, approverID, note, clientIP string, opts ApproveOptions) (*AccessRequestView, error) {
	return s.decideRequest(ctx, requestID, approverID, note, clientIP, true, opts)
}

// DenyRequest atomically transitions a pending, non-expired Access Request to denied,
// records a request.denied Audit Event, and wakes any long-polling Agents waiting on it.
func (s *Service) DenyRequest(ctx context.Context, requestID, approverID, note, clientIP string) (*AccessRequestView, error) {
	return s.DenyRequestWithOptions(ctx, requestID, approverID, note, clientIP, DenyOptions{})
}

// DenyRequestWithOptions denies a pending Access Request while recording optional channel attribution.
func (s *Service) DenyRequestWithOptions(ctx context.Context, requestID, approverID, note, clientIP string, opts DenyOptions) (*AccessRequestView, error) {
	return s.decideRequest(ctx, requestID, approverID, note, clientIP, false, ApproveOptions{
		Channel:  opts.Channel,
		IMUserID: opts.IMUserID,
	})
}

func (s *Service) decideRequest(ctx context.Context, requestID, approverID, note, clientIP string, approve bool, opts ApproveOptions) (*AccessRequestView, error) {
	requestID = strings.TrimSpace(requestID)
	if requestID == "" {
		return nil, fmt.Errorf("%w: request id is required", ErrInvalidInput)
	}

	grantMode := strings.ToLower(strings.TrimSpace(opts.GrantMode))
	if grantMode == "" {
		grantMode = string(store.GrantModeOneShot)
	}
	if approve {
		if grantMode != string(store.GrantModeOneShot) && grantMode != string(store.GrantModeLease) {
			return nil, fmt.Errorf("%w: grant_mode must be 'one_shot' or 'lease'", ErrInvalidInput)
		}
		if grantMode == string(store.GrantModeLease) {
			if opts.LeaseTTL < 0 {
				return nil, fmt.Errorf("%w: lease_ttl must not be negative", ErrInvalidInput)
			}
			if opts.MaxUses < 0 {
				return nil, fmt.Errorf("%w: max_uses must not be negative", ErrInvalidInput)
			}
			if err := validateLeaseCommandScope(opts.ScopeCommandPattern); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
			}
		}
	}

	targetStatus := store.AccessRequestStatusDenied
	auditEventType := AuditEventRequestDenied
	actionName := "deny"
	if approve {
		targetStatus = store.AccessRequestStatusApproved
		auditEventType = AuditEventRequestApproved
		actionName = "approve"
	}

	now := s.clock.Now().UTC()
	trimmedNote := strings.TrimSpace(note)
	var notePtr *string
	if trimmedNote != "" {
		notePtr = &trimmedNote
	}

	// Lazily expire if due so late decisions record request.expired once and return ErrConflict.
	expired, err := s.expireRequestIfDue(ctx, requestID, now)
	if err != nil {
		return nil, err
	}
	if expired {
		return nil, fmt.Errorf("%w: access request has expired", ErrConflict)
	}

	var (
		decidedAR    *store.AccessRequest
		createdGrant *store.Grant
		casMissed    bool
	)
	err = s.store.RunInTx(ctx, func(ctx context.Context, tx store.Repository) error {
		ok, err := tx.CASDecideAccessRequest(ctx, requestID, targetStatus, approverID, notePtr, now)
		if err != nil {
			return fmt.Errorf("cas %s access request %s: %w", actionName, requestID, err)
		}
		if !ok {
			casMissed = true
			return errCASMiss
		}

		ar, err := tx.GetAccessRequest(ctx, requestID)
		if err != nil {
			return fmt.Errorf("load %s access request %s: %w", targetStatus, requestID, err)
		}
		decidedAR = ar

		var grantID *string
		if approve {
			grantParams := store.CreateGrantParams{
				ID:              uuid.NewString(),
				RequestID:       ar.ID,
				AgentID:         ar.AgentID,
				Mode:            store.GrantModeOneShot,
				ScopeSecretRefs: ar.SecretRefs,
				MaxUses:         1,
				RemainingUses:   1,
				ExpiresAt:       now.Add(s.grantTTL),
				CreatedAt:       now,
			}

			if grantMode == string(store.GrantModeLease) {
				allowLease, capTTL := s.evaluateRequestLeasePolicy(ar)
				if !allowLease {
					return fmt.Errorf("%w: policy forbids lease grants for this access request", ErrInvalidInput)
				}
				ttl := opts.LeaseTTL
				if ttl <= 0 {
					ttl = s.leaseDefaultTTL
				}
				if capTTL > 0 && ttl > capTTL {
					ttl = capTTL
				}
				maxUses := opts.MaxUses
				if maxUses <= 0 {
					maxUses = s.leaseDefaultMaxUses
				}
				scopePattern := strings.TrimSpace(opts.ScopeCommandPattern)
				if scopePattern == "" {
					scopePattern = deriveDefaultLeaseCommandScope(string(ar.Mode), ar.Command, derefString(ar.Action))
				}
				grantParams.Mode = store.GrantModeLease
				grantParams.ScopeCommandPattern = &scopePattern
				grantParams.MaxUses = maxUses
				grantParams.RemainingUses = maxUses
				grantParams.ExpiresAt = now.Add(ttl)
			}

			g, err := tx.CreateGrant(ctx, grantParams)
			if err != nil {
				return fmt.Errorf("create %s grant: %w", grantParams.Mode, err)
			}
			createdGrant = g
			grantID = &g.ID
		}

		cmdOrAction := formatCommandOrAction(string(ar.Mode), ar.Command, derefString(ar.Action))
		decisionStr := string(targetStatus)
		meta := map[string]any{
			"agent_id": ar.AgentID,
		}
		if ar.Agent != nil {
			meta["agent_name"] = ar.Agent.Name
		}
		if trimmedNote != "" {
			meta["decision_note"] = trimmedNote
		}
		if approve {
			meta["grant_mode"] = grantMode
		}
		if ch := strings.TrimSpace(opts.Channel); ch != "" {
			meta["channel"] = ch
		}
		if uid := strings.TrimSpace(opts.IMUserID); uid != "" {
			meta["im_user_id"] = uid
		}

		if _, err := tx.CreateAuditEvent(ctx, store.CreateAuditEventParams{
			ID:              uuid.NewString(),
			EventType:       auditEventType,
			ActorType:       store.AuditActorTypeApprover,
			ActorID:         approverID,
			RequestID:       &ar.ID,
			GrantID:         grantID,
			SecretRefs:      ar.SecretRefs,
			CommandOrAction: &cmdOrAction,
			Reason:          ar.Reason,
			Decision:        &decisionStr,
			ClientIP:        &clientIP,
			Metadata:        meta,
			CreatedAt:       now,
		}); err != nil {
			return fmt.Errorf("record %s audit event: %w", auditEventType, err)
		}
		return nil
	})
	if err != nil {
		if casMissed && errors.Is(err, errCASMiss) {
			return nil, s.classifyDecisionConflict(ctx, requestID, now)
		}
		return nil, err
	}

	s.waiters.Broadcast(decidedAR.ID)
	s.approvalEvents.Broadcast(ApprovalQueueEvent{
		Event:     auditEventType,
		RequestID: decidedAR.ID,
		Status:    string(targetStatus),
		Timestamp: now,
	})
	view := toAccessRequestView(decidedAR, decidedAR.Agent, createdGrant)
	s.dispatchTerminalHooks(view)
	return &view, nil
}

var errCASMiss = errors.New("cas miss")

func (s *Service) classifyDecisionConflict(ctx context.Context, requestID string, now time.Time) error {
	ar, err := s.store.GetAccessRequest(ctx, requestID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrNotFound
		}
		return fmt.Errorf("lookup access request %s: %w", requestID, err)
	}
	if ar.Status == store.AccessRequestStatusPending && !ar.ExpiresAt.After(now) {
		_, _ = s.expireRequestIfDue(ctx, requestID, now)
		return fmt.Errorf("%w: access request has expired", ErrConflict)
	}
	return fmt.Errorf("%w: access request is already %s", ErrConflict, ar.Status)
}

func parseAccessRequestStatus(raw string) (store.AccessRequestStatus, error) {
	switch store.AccessRequestStatus(raw) {
	case store.AccessRequestStatusPending,
		store.AccessRequestStatusApproved,
		store.AccessRequestStatusDenied,
		store.AccessRequestStatusExpired,
		store.AccessRequestStatusConsumed:
		return store.AccessRequestStatus(raw), nil
	default:
		return "", fmt.Errorf("invalid status %q (expected pending, approved, denied, expired, consumed, or all)", raw)
	}
}
