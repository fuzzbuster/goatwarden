package broker

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/goatwarden/goatwarden/internal/policy"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/provider/local"
	"github.com/goatwarden/goatwarden/internal/risk"
	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/google/uuid"
)

// CreateRequestInput holds validated or raw inputs for submitting a new Access Request.
type CreateRequestInput struct {
	SecretRefs []string
	Mode       string
	Command    []string
	Action     string
	Reason     string
	TTLSeconds int
	ClientIP   string
}

// CompleteRequestInput reports execution outcome for an approved or consumed Access Request.
type CompleteRequestInput struct {
	ExitCode   *int
	DurationMS *int64
	ClientIP   string
}

// CompleteRequestResult confirms recording of a command.completed Audit Event.
type CompleteRequestResult struct {
	Status     string `json:"status"`
	RequestID  string `json:"request_id"`
	ExitCode   int    `json:"exit_code"`
	DurationMS int64  `json:"duration_ms"`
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
	RevokedAt           *time.Time `json:"revoked_at,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
}

// AccessRequestView is the public JSON and domain view of an Access Request.
type AccessRequestView struct {
	ID                 string               `json:"id"`
	AgentID            string               `json:"agent_id"`
	AgentName          string               `json:"agent_name,omitempty"`
	AgentTags          []string             `json:"agent_tags,omitempty"`
	SecretRefs         []string             `json:"secret_refs"`
	Mode               string               `json:"mode"`
	Command            []string             `json:"command,omitempty"`
	Action             *string              `json:"action,omitempty"`
	Reason             *string              `json:"reason,omitempty"`
	Status             string               `json:"status"`
	ApprovalSource     store.ApprovalSource `json:"approval_source,omitempty"`
	ApproverID         *string              `json:"approver_id,omitempty"`
	DecisionNote       *string              `json:"decision_note,omitempty"`
	ClientIP           string               `json:"client_ip"`
	RiskLevel          string               `json:"risk_level,omitempty"`
	RiskReasons        []string             `json:"risk_reasons,omitempty"`
	AllowLease         bool                 `json:"allow_lease,omitempty"`
	MaxLeaseTTLSeconds int                  `json:"max_lease_ttl_seconds,omitempty"`
	ExpiresAt          time.Time            `json:"expires_at"`
	DecidedAt          *time.Time           `json:"decided_at,omitempty"`
	CreatedAt          time.Time            `json:"created_at"`
	Grant              *GrantSummary        `json:"grant,omitempty"`
	// ExecutionReport describes whether the Agent has reported the command
	// outcome after redemption: pending (still waiting), reported (event
	// recorded), or unknown (the wait window expired without a report).
	ExecutionReport  string     `json:"execution_report,omitempty"`
	ReportedExitCode *int       `json:"reported_exit_code,omitempty"`
	ReportedDuration *int64     `json:"reported_duration_ms,omitempty"`
	ReportedAt       *time.Time `json:"reported_at,omitempty"`
	ReportDeadline   *time.Time `json:"report_deadline,omitempty"`
}

// CreateRequest evaluates Policy Rules for an Agent's Access Request, persists
// the request (and an immediate one_shot Grant if auto-approved), writes Audit
// Events, and triggers asynchronous pending notifications when approval is needed.
func (s *Service) CreateRequest(ctx context.Context, ag *store.Agent, input CreateRequestInput) (*AccessRequestView, error) {
	if s.LocalSecretsEnabled() {
		for _, ref := range input.SecretRefs {
			ns, _, err := provider.ParseSecretRef(ref)
			if err != nil || !local.SafeRef(ref) || !slices.Contains(s.namespaces, ns) {
				actor := normalizeLocalActor(local.Actor{Source: "api", ClientIP: input.ClientIP})
				_, auditErr := s.store.CreateAuditEvent(ctx, store.CreateAuditEventParams{
					ID: uuid.NewString(), EventType: "secret.access_rejected", ActorType: store.AuditActorTypeAgent,
					ActorID: ag.ID, ClientIP: &actor.ClientIP, Metadata: map[string]any{"source": "api", "result": "invalid_input"}, CreatedAt: s.clock.Now().UTC(),
				})
				if auditErr != nil {
					return nil, local.ErrAuditUnavailable
				}
				return nil, ErrInvalidInput
			}
		}
	}
	if allowed, retryAfter := s.requestLimiter.Allow(ag.ID); !allowed {
		return nil, &RateLimitError{RetryAfter: retryAfter}
	}
	if err := validateCreateRequestInput(&input); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	now := s.clock.Now().UTC()
	ttl := s.requestDefaultTTL
	if input.TTLSeconds > 0 {
		ttl = time.Duration(input.TTLSeconds) * time.Second
		if ttl > s.requestMaxTTL {
			ttl = s.requestMaxTTL
		}
	}
	expiresAt := now.Add(ttl)

	assessment := risk.Analyze(input.Mode, input.Command, input.Action)
	riskLevelStr := string(assessment.Level)

	evalRes := s.policy.EvaluateDetail(policy.EvalInput{
		Agent: policy.AgentContext{
			ID:   ag.ID,
			Name: ag.Name,
			Tags: ag.Tags,
		},
		SecretRefs: input.SecretRefs,
		Mode:       input.Mode,
		Command:    input.Command,
		Action:     input.Action,
		RiskLevel:  riskLevelStr,
	})
	decision := evalRes.Decision

	cmdOrAction := formatCommandOrAction(input.Mode, input.Command, input.Action)
	var reasonPtr *string
	if r := strings.TrimSpace(input.Reason); r != "" {
		reasonPtr = &r
	}
	clientIP := input.ClientIP

	var (
		createdAR    *store.AccessRequest
		createdGrant *store.Grant
		matchedLease *store.Grant
	)
	err := s.store.RunInTx(ctx, func(ctx context.Context, tx store.Repository) error {
		if decision == policy.DecisionRequireApproval && evalRes.AllowLease {
			activeLeases, err := tx.ListActiveLeaseGrantsByAgent(ctx, ag.ID, now)
			if err != nil {
				return fmt.Errorf("list active leases: %w", err)
			}
			for _, candidate := range activeLeases {
				var origin *store.AccessRequest
				scope := strings.TrimSpace(derefString(candidate.ScopeCommandPattern))
				if assessment.Level.Exceeds(risk.LevelLow) || strings.HasPrefix(scope, "exact:") {
					origin, err = tx.GetAccessRequest(ctx, candidate.RequestID)
					if err != nil {
						continue
					}
					originRisk, _ := risk.ParseLevel(origin.RiskLevel)
					if assessment.Level.Exceeds(originRisk) {
						continue
					}
				}
				if !leaseCoversRequest(candidate, origin, input.SecretRefs, input.Mode, input.Command, input.Action) {
					continue
				}
				matchedLease = candidate
				break
			}
		}

		if decision == policy.DecisionRequireApproval && matchedLease == nil && s.maxPendingPerAgent > 0 {
			pendingCount, err := tx.CountPendingAccessRequestsByAgent(ctx, ag.ID, now)
			if err != nil {
				return fmt.Errorf("count pending access requests: %w", err)
			}
			if pendingCount >= s.maxPendingPerAgent {
				return fmt.Errorf("%w: agent %q reached max pending quota (%d)", ErrTooManyPending, ag.Name, s.maxPendingPerAgent)
			}
		}

		reqID := uuid.NewString()
		params := store.CreateAccessRequestParams{
			ID:          reqID,
			AgentID:     ag.ID,
			SecretRefs:  input.SecretRefs,
			Mode:        store.AccessRequestMode(input.Mode),
			Command:     input.Command,
			Reason:      reasonPtr,
			ClientIP:    clientIP,
			RiskLevel:   riskLevelStr,
			RiskReasons: assessment.Reasons,
			ExpiresAt:   expiresAt,
			CreatedAt:   now,
		}
		if input.Action != "" {
			act := input.Action
			params.Action = &act
		}
		switch {
		case decision == policy.DecisionDeny:
			sysApprover := "system:policy"
			params.Status = store.AccessRequestStatusDenied
			params.ApproverID = &sysApprover
			params.DecidedAt = &now
		case decision == policy.DecisionAutoApprove:
			sysApprover := "system:policy"
			decidedAt := now
			params.Status = store.AccessRequestStatusApproved
			params.ApprovalSource = store.ApprovalPolicy
			params.ApproverID = &sysApprover
			params.DecidedAt = &decidedAt
		case matchedLease != nil:
			leaseApprover := "lease:" + matchedLease.ID
			decidedAt := now
			leaseID := matchedLease.ID
			params.Status = store.AccessRequestStatusApproved
			params.ApproverID = &leaseApprover
			params.DecidedAt = &decidedAt
			params.MatchedGrantID = &leaseID
			params.ApprovalSource = store.ApprovalLeaseReuse
		default:
			params.Status = store.AccessRequestStatusPending
		}

		ar, err := tx.CreateAccessRequest(ctx, params)
		if err != nil {
			return fmt.Errorf("create access request: %w", err)
		}
		createdAR = ar

		createdMeta := map[string]any{
			"agent_id":   ag.ID,
			"agent_name": ag.Name,
			"risk_level": riskLevelStr,
		}
		if len(assessment.Reasons) > 0 {
			createdMeta["risk_reasons"] = assessment.Reasons
		}
		event := store.CreateAuditEventParams{
			ID:              uuid.NewString(),
			EventType:       AuditEventRequestCreated,
			ActorType:       store.AuditActorTypeAgent,
			ActorID:         ag.ID,
			RequestID:       &ar.ID,
			SecretRefs:      ar.SecretRefs,
			CommandOrAction: &cmdOrAction,
			Reason:          reasonPtr,
			ClientIP:        &clientIP,
			Metadata:        createdMeta,
			CreatedAt:       now,
		}
		if decision == policy.DecisionDeny {
			denied := string(decision)
			event.EventType = AuditEventRequestDenied
			event.ActorType = store.AuditActorTypeSystem
			event.ActorID = "policy"
			event.Decision = &denied
		}
		if _, err := tx.CreateAuditEvent(ctx, event); err != nil {
			return fmt.Errorf("record %s audit event: %w", event.EventType, err)
		}

		if matchedLease != nil {
			createdGrant = matchedLease
			decisionStr := "lease_approved"
			if _, err := tx.CreateAuditEvent(ctx, store.CreateAuditEventParams{
				ID:              uuid.NewString(),
				EventType:       AuditEventRequestLeaseApproved,
				ActorType:       store.AuditActorTypeSystem,
				ActorID:         "lease:" + matchedLease.ID,
				RequestID:       &ar.ID,
				GrantID:         &matchedLease.ID,
				SecretRefs:      ar.SecretRefs,
				CommandOrAction: &cmdOrAction,
				Reason:          reasonPtr,
				Decision:        &decisionStr,
				ClientIP:        &clientIP,
				Metadata: map[string]any{
					"agent_id":   ag.ID,
					"agent_name": ag.Name,
					"grant_mode": string(store.GrantModeLease),
				},
				CreatedAt: now,
			}); err != nil {
				return fmt.Errorf("record request.lease_approved audit event: %w", err)
			}
		} else if decision == policy.DecisionAutoApprove {
			g, err := tx.CreateGrant(ctx, store.CreateGrantParams{
				ID:              uuid.NewString(),
				RequestID:       ar.ID,
				AgentID:         ag.ID,
				Mode:            store.GrantModeOneShot,
				ScopeSecretRefs: ar.SecretRefs,
				MaxUses:         1,
				RemainingUses:   1,
				ExpiresAt:       now.Add(s.grantTTL),
				CreatedAt:       now,
			})
			if err != nil {
				return fmt.Errorf("create one_shot grant: %w", err)
			}
			createdGrant = g

			decisionStr := string(policy.DecisionAutoApprove)
			if _, err := tx.CreateAuditEvent(ctx, store.CreateAuditEventParams{
				ID:              uuid.NewString(),
				EventType:       AuditEventRequestAutoApproved,
				ActorType:       store.AuditActorTypeSystem,
				ActorID:         "policy",
				RequestID:       &ar.ID,
				GrantID:         &g.ID,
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
				return fmt.Errorf("record request.auto_approved audit event: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	createdAR.Agent = ag
	createdAR.LatestGrant = createdGrant
	if createdAR.Status == store.AccessRequestStatusPending {
		s.notifyPending(createdAR, evalRes, AuditEventRequestCreated)
	}
	view := s.requestView(createdAR, &evalRes)
	if decision == policy.DecisionDeny {
		return &view, ErrPolicyDenied
	}
	return &view, nil
}

func (s *Service) notifyPending(ar *store.AccessRequest, evaluation policy.EvalResult, event string) {
	s.approvalEvents.Broadcast(ApprovalQueueEvent{
		Event: event, RequestID: ar.ID, Status: string(ar.Status), Timestamp: s.clock.Now().UTC(),
	})
	if s.notifier != nil {
		allow, ttl := s.leaseEligibility(evaluation)
		s.dispatchPendingNotification(PendingRequestEvent{
			RequestID: ar.ID, AgentID: ar.AgentID, AgentName: ar.Agent.Name, AgentTags: slices.Clone(ar.Agent.Tags),
			SecretRefs: slices.Clone(ar.SecretRefs), Mode: string(ar.Mode), Command: slices.Clone(ar.Command),
			Action: derefString(ar.Action), Reason: derefString(ar.Reason), ClientIP: ar.ClientIP,
			RiskLevel: ar.RiskLevel, RiskReasons: slices.Clone(ar.RiskReasons), AllowLease: allow,
			MaxLeaseTTL: ttl, ExpiresAt: ar.ExpiresAt, CreatedAt: ar.CreatedAt,
		})
	}
}

// GetRequest returns the current state of an Agent-owned Access Request,
// optionally long-polling up to wait (capped at MaxPollWait) until it leaves pending.
func (s *Service) GetRequest(ctx context.Context, ag *store.Agent, reqID string, wait time.Duration) (*AccessRequestView, error) {
	reqID = strings.TrimSpace(reqID)
	if reqID == "" {
		return nil, fmt.Errorf("%w: request id is required", ErrInvalidInput)
	}
	if wait < 0 {
		return nil, fmt.Errorf("%w: wait duration must not be negative", ErrInvalidInput)
	}
	if wait > s.maxPollWait {
		wait = s.maxPollWait
	}

	var notifyCh chan struct{}
	if wait > 0 {
		notifyCh = s.waiters.Subscribe(reqID)
		defer s.waiters.Unsubscribe(reqID, notifyCh)
	}

	view, status, expiresAt, err := s.loadOwnedAccessRequest(ctx, reqID, ag)
	if err != nil {
		return nil, err
	}

	if status != store.AccessRequestStatusPending || wait == 0 {
		return &view, nil
	}

	pollWindow := wait
	if untilExpiry := expiresAt.Sub(s.clock.Now().UTC()); untilExpiry > 0 && untilExpiry < pollWindow {
		pollWindow = untilExpiry
	}

	timer := time.NewTimer(pollWindow)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-notifyCh:
			view, status, _, err = s.loadOwnedAccessRequest(ctx, reqID, ag)
			if err != nil {
				return nil, err
			}
			if status != store.AccessRequestStatusPending {
				return &view, nil
			}
		case <-timer.C:
			view, _, _, err = s.loadOwnedAccessRequest(ctx, reqID, ag)
			if err != nil {
				return nil, err
			}
			return &view, nil
		}
	}
}

func (s *Service) loadOwnedAccessRequest(ctx context.Context, reqID string, ag *store.Agent) (AccessRequestView, store.AccessRequestStatus, time.Time, error) {
	ar, err := s.store.GetOwnedAccessRequest(ctx, reqID, ag.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return AccessRequestView{}, "", time.Time{}, ErrNotFound
		}
		return AccessRequestView{}, "", time.Time{}, err
	}

	now := s.clock.Now().UTC()
	if ar.Status == store.AccessRequestStatusPending && !ar.ExpiresAt.After(now) {
		expired, err := s.expireRequestIfDue(ctx, ar.ID, now)
		if err != nil {
			return AccessRequestView{}, "", time.Time{}, err
		}
		if expired {
			ar, err = s.store.GetOwnedAccessRequest(ctx, reqID, ag.ID)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return AccessRequestView{}, "", time.Time{}, ErrNotFound
				}
				return AccessRequestView{}, "", time.Time{}, err
			}
		}
	}

	if ar.Agent == nil {
		ar.Agent = ag
	}
	return s.requestView(ar, nil), ar.Status, ar.ExpiresAt, nil
}

// WatchRequest streams the initial AccessRequestView snapshot and subsequent
// terminal status transition for an Agent-owned Access Request until it leaves
// pending or ctx is canceled. Used by the Agent SSE endpoint.
func (s *Service) WatchRequest(ctx context.Context, ag *store.Agent, reqID string) (<-chan AccessRequestView, error) {
	reqID = strings.TrimSpace(reqID)
	if reqID == "" {
		return nil, fmt.Errorf("%w: request id is required", ErrInvalidInput)
	}

	notifyCh := s.waiters.Subscribe(reqID)
	initial, status, expiresAt, err := s.loadOwnedAccessRequest(ctx, reqID, ag)
	if err != nil {
		s.waiters.Unsubscribe(reqID, notifyCh)
		return nil, err
	}

	out := make(chan AccessRequestView, 2)
	out <- initial
	if status != store.AccessRequestStatusPending {
		s.waiters.Unsubscribe(reqID, notifyCh)
		close(out)
		return out, nil
	}

	go func() {
		defer s.waiters.Unsubscribe(reqID, notifyCh)
		defer close(out)

		untilExpiry := expiresAt.Sub(s.clock.Now().UTC())
		if untilExpiry < 0 {
			untilExpiry = 0
		}
		expiryTimer := time.NewTimer(untilExpiry)
		defer expiryTimer.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-notifyCh:
				view, st, _, loadErr := s.loadOwnedAccessRequest(ctx, reqID, ag)
				if loadErr != nil {
					return
				}
				if st != store.AccessRequestStatusPending {
					select {
					case out <- view:
					case <-ctx.Done():
					}
					return
				}
			case <-expiryTimer.C:
				view, st, _, loadErr := s.loadOwnedAccessRequest(ctx, reqID, ag)
				if loadErr != nil {
					return
				}
				if st != store.AccessRequestStatusPending {
					select {
					case out <- view:
					case <-ctx.Done():
					}
					return
				}
				// Fake clocks in tests may not advance at wall-clock rate; keep
				// waiting on waiter wakeups once the initial wall timer fires.
				expiryTimer.Reset(time.Hour)
			}
		}
	}()

	return out, nil
}

// CompleteRequest records a single idempotent command.completed Audit Event for an
// approved or consumed Access Request owned by the calling Agent.
func (s *Service) CompleteRequest(ctx context.Context, ag *store.Agent, reqID string, input CompleteRequestInput) (*CompleteRequestResult, error) {
	reqID = strings.TrimSpace(reqID)
	if reqID == "" {
		return nil, fmt.Errorf("%w: request id is required", ErrInvalidInput)
	}
	if input.ExitCode == nil {
		return nil, fmt.Errorf("%w: exit_code is required", ErrInvalidInput)
	}
	if input.DurationMS == nil || *input.DurationMS < 0 {
		return nil, fmt.Errorf("%w: duration_ms is required and must not be negative", ErrInvalidInput)
	}

	now := s.clock.Now().UTC()
	var result *CompleteRequestResult
	err := s.store.RunInTx(ctx, func(ctx context.Context, tx store.Repository) error {
		ar, err := tx.GetOwnedAccessRequest(ctx, reqID, ag.ID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return ErrNotFound
			}
			return fmt.Errorf("load access request for completion: %w", err)
		}

		if ar.Status == store.AccessRequestStatusPending && !ar.ExpiresAt.After(now) {
			return fmt.Errorf("%w: access request has expired", ErrConflict)
		}
		if ar.Status != store.AccessRequestStatusConsumed && ar.Status != store.AccessRequestStatusApproved {
			return fmt.Errorf("%w: completion can only be reported for approved or consumed requests", ErrConflict)
		}

		marked, err := tx.CASMarkAccessRequestCompleted(ctx, ar.ID, ag.ID, now, *input.ExitCode, *input.DurationMS)
		if err != nil {
			return fmt.Errorf("mark access request completed: %w", err)
		}
		if !marked {
			return fmt.Errorf("%w: completion has already been recorded for request %s", ErrAlreadyCompleted, ar.ID)
		}

		var grantID *string
		if ar.LatestGrant != nil {
			gid := ar.LatestGrant.ID
			grantID = &gid
		}

		clientIP := input.ClientIP
		cmdOrAction := formatCommandOrAction(string(ar.Mode), ar.Command, derefString(ar.Action))
		if _, err := tx.CreateAuditEvent(ctx, store.CreateAuditEventParams{
			ID:              uuid.NewString(),
			EventType:       AuditEventCommandCompleted,
			ActorType:       store.AuditActorTypeAgent,
			ActorID:         ag.ID,
			RequestID:       &ar.ID,
			GrantID:         grantID,
			SecretRefs:      ar.SecretRefs,
			CommandOrAction: &cmdOrAction,
			Reason:          ar.Reason,
			ExitCode:        input.ExitCode,
			DurationMS:      input.DurationMS,
			ClientIP:        &clientIP,
			Metadata: map[string]any{
				"agent_id":   ag.ID,
				"agent_name": ag.Name,
			},
			CreatedAt: now,
		}); err != nil {
			return fmt.Errorf("record command.completed audit event: %w", err)
		}

		result = &CompleteRequestResult{
			Status:     "recorded",
			RequestID:  ar.ID,
			ExitCode:   *input.ExitCode,
			DurationMS: *input.DurationMS,
		}
		return nil
	})
	if err != nil {
		// If completion failed because a pending request was already past expires_at,
		// trigger lazy expiry outside the rolled-back tx so audit reflects request.expired.
		if errors.Is(err, ErrConflict) {
			_, _ = s.expireRequestIfDue(ctx, reqID, now)
		}
		return nil, err
	}
	return result, nil
}

const defaultAsyncNotifyTimeout = 30 * time.Second

type dispatchTimeoutProvider interface {
	DispatchTimeout() time.Duration
}

func (s *Service) dispatchPendingNotification(event PendingRequestEvent) {
	notifier := s.notifier
	logger := s.logger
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

func validateCreateRequestInput(req *CreateRequestInput) error {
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
	case string(store.AccessRequestModeCLI):
		if len(req.Command) == 0 || strings.TrimSpace(req.Command[0]) == "" {
			return fmt.Errorf("cli mode requires a non-empty command argv array")
		}
		req.Action = ""
	case string(store.AccessRequestModeAPI):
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
	if mode == string(store.AccessRequestModeCLI) {
		return strings.Join(command, " ")
	}
	return action
}

// requestView builds every Agent and Approver representation, including SSE.
// On creation we already have the policy decision for this exact request.
func (s *Service) requestView(ar *store.AccessRequest, evaluated *policy.EvalResult) AccessRequestView {
	resp := AccessRequestView{
		ID:             ar.ID,
		AgentID:        ar.AgentID,
		SecretRefs:     ar.SecretRefs,
		Mode:           string(ar.Mode),
		Command:        ar.Command,
		Action:         ar.Action,
		Reason:         ar.Reason,
		Status:         string(ar.Status),
		ApprovalSource: ar.ApprovalSource,
		ApproverID:     ar.ApproverID,
		DecisionNote:   ar.DecisionNote,
		ClientIP:       ar.ClientIP,
		RiskLevel:      ar.RiskLevel,
		RiskReasons:    append([]string(nil), ar.RiskReasons...),
		ExpiresAt:      ar.ExpiresAt,
		DecidedAt:      ar.DecidedAt,
		CreatedAt:      ar.CreatedAt,
	}
	if ar.Status == store.AccessRequestStatusPending {
		if evaluated == nil {
			result := s.evaluateStoredRequest(ar)
			evaluated = &result
		}
		allow, maxTTL := s.leaseEligibility(*evaluated)
		resp.AllowLease = allow
		resp.MaxLeaseTTLSeconds = int(maxTTL.Seconds())
	}
	if ag := ar.Agent; ag != nil {
		resp.AgentName = ag.Name
		if len(ag.Tags) > 0 {
			resp.AgentTags = ag.Tags
		}
	}
	if g := ar.LatestGrant; g != nil && (ar.Status == store.AccessRequestStatusApproved || ar.Status == store.AccessRequestStatusConsumed) {
		resp.Grant = &GrantSummary{
			ID:                  g.ID,
			Mode:                string(g.Mode),
			ScopeSecretRefs:     g.ScopeSecretRefs,
			ScopeCommandPattern: g.ScopeCommandPattern,
			MaxUses:             g.MaxUses,
			RemainingUses:       g.RemainingUses,
			ExpiresAt:           g.ExpiresAt,
			ConsumedAt:          g.ConsumedAt,
			RevokedAt:           g.RevokedAt,
			CreatedAt:           g.CreatedAt,
		}
	}
	s.fillExecutionReport(&resp, ar)
	return resp
}

// fillExecutionReport derives the approver-facing command report state from
// redeemed_at, the per-request report wait window, and the recorded outcome.
// A report is never deleted; late reports after the deadline stay "reported".
func (s *Service) fillExecutionReport(resp *AccessRequestView, ar *store.AccessRequest) {
	if ar.RedeemedAt == nil {
		return
	}
	deadline := ar.RedeemedAt.Add(ar.ReportWait)
	resp.ReportDeadline = &deadline
	if ar.CompletedAt != nil {
		resp.ExecutionReport = "reported"
		at := *ar.CompletedAt
		resp.ReportedAt = &at
		resp.ReportedExitCode = ar.ExitCode
		resp.ReportedDuration = ar.DurationMS
		return
	}
	if !s.clock.Now().UTC().Before(deadline) {
		resp.ExecutionReport = "unknown"
		return
	}
	resp.ExecutionReport = "pending"
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
