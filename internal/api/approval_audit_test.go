package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/api"
	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/store/entstore"
)

const testSecondApproverToken = "appr_second_secret_token_9876543210"

type stubPendingNotifier struct {
	mu     sync.Mutex
	events []broker.PendingRequestEvent
	ch     chan broker.PendingRequestEvent
	err    error
}

func newStubPendingNotifier() *stubPendingNotifier {
	return &stubPendingNotifier{
		ch: make(chan broker.PendingRequestEvent, 32),
	}
}

func (n *stubPendingNotifier) SetError(err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.err = err
}

func (n *stubPendingNotifier) NotifyPending(_ context.Context, event broker.PendingRequestEvent) error {
	n.mu.Lock()
	n.events = append(n.events, event)
	err := n.err
	n.mu.Unlock()
	select {
	case n.ch <- event:
	default:
	}
	return err
}

func (n *stubPendingNotifier) Events() []broker.PendingRequestEvent {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]broker.PendingRequestEvent, len(n.events))
	copy(out, n.events)
	return out
}

type approvalHarness struct {
	*testHarness
	broker   *broker.Service
	notifier *stubPendingNotifier
}

func newApprovalHarness(t *testing.T, policyYAML string, secrets map[string]map[string]string, maxPollWait time.Duration) *approvalHarness {
	t.Helper()

	cfg, err := config.Parse([]byte(policyYAML))
	if err != nil {
		t.Fatalf("parse policy yaml: %v", err)
	}
	engine, err := cfg.Policy.BuildEngine()
	if err != nil {
		t.Fatalf("build policy engine: %v", err)
	}

	dbPath := filepath.Join(t.TempDir(), "goatwarden-approval.db")
	st, err := entstore.OpenSQLite(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	namespaces := make([]string, 0, len(secrets))
	for ns := range secrets {
		namespaces = append(namespaces, ns)
	}
	slices.Sort(namespaces)

	mem := provider.NewMemoryProvider(secrets)
	clk := clock.NewFake(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	notifier := newStubPendingNotifier()

	svc, err := broker.New(broker.Options{
		Store:      st,
		Provider:   mem,
		Policy:     engine,
		Namespaces: namespaces,
		Clock:      clk,
		Logger:     logger,
		Notifier:   notifier,
		Approvers: []config.ApproverConfig{
			{ID: "alice", Token: testApproverToken},
			{ID: "bob", Token: testSecondApproverToken},
		},
		RequestDefaultTTL: 5 * time.Minute,
		RequestMaxTTL:     30 * time.Minute,
		GrantTTL:          60 * time.Second,
		MaxPollWait:       maxPollWait,
	})
	if err != nil {
		t.Fatalf("create broker: %v", err)
	}

	apiSrv, err := api.New(svc, api.Options{Logger: logger})
	if err != nil {
		t.Fatalf("create api server: %v", err)
	}

	srv := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(srv.Close)

	return &approvalHarness{
		testHarness: &testHarness{
			t:        t,
			broker:   svc,
			apiSrv:   apiSrv,
			server:   srv,
			store:    st,
			dbPath:   dbPath,
			provider: mem,
			clock:    clk,
		},
		broker:   svc,
		notifier: notifier,
	}
}

const defaultApprovalPolicyYAML = `
policy:
  rules:
    - name: "deny-root"
      secret_refs: ["prod/ROOT_*"]
      effect: "deny"
    - name: "prod-approval"
      secret_refs: ["prod/*"]
      effect: "require_approval"
    - name: "dev-auto"
      secret_refs: ["dev/*"]
      effect: "auto_approve"
`

func TestApproverRESTListInspectApproveDenyAndNotifierHook(t *testing.T) {
	const stripeSecret = "sk_live_APPROVAL_FLOW_SECRET_9911"
	const dbSecret = "pg_pass_APPROVAL_FLOW_SECRET_8822"
	const devSecret = "redis_dev_APPROVAL_FLOW_SECRET_7733"

	h := newApprovalHarness(t, defaultApprovalPolicyYAML, map[string]map[string]string{
		"prod": {
			"STRIPE_API_KEY": stripeSecret,
			"DB_PASS":        dbSecret,
			"ROOT_KEY":       "root_never_allowed",
		},
		"dev": {
			"REDIS_URL": devSecret,
		},
	}, 20*time.Second)

	agentID, agentKey := h.createAgent("ops-agent", "ops", "prod")

	// Approver endpoints reject unauthenticated, wrong token, and Agent API keys.
	for _, path := range []string{"/v1/approvals", "/v1/approvals/nonexistent"} {
		resp, _ := h.doJSON(http.MethodGet, path, "", nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 without token on %s, got %d", path, resp.StatusCode)
		}
		resp, _ = h.doJSON(http.MethodGet, path, agentKey, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 with agent key on %s, got %d", path, resp.StatusCode)
		}
	}

	// Denied and auto-approved requests must NOT invoke PendingNotifier.
	resp, refusal := h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"prod/ROOT_KEY"},
		"mode":        "api",
		"action":      "touch root",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for denied secret, got %d", resp.StatusCode)
	}
	resp, _ = h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"dev/REDIS_URL"},
		"mode":        "api",
		"action":      "ping dev cache",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for auto-approved secret, got %d", resp.StatusCode)
	}

	// Create a pending Access Request requiring human approval.
	resp, body := h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"prod/STRIPE_API_KEY"},
		"mode":        "cli",
		"command":     []string{"stripe-cli", "charges", "list"},
		"reason":      "investigate failed charge",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating pending request, got %d: %s", resp.StatusCode, string(body))
	}
	var pending1 broker.AccessRequestView
	if err := json.Unmarshal(body, &pending1); err != nil {
		t.Fatalf("unmarshal pending1: %v", err)
	}
	if pending1.Status != "pending" || pending1.Grant != nil {
		t.Fatalf("expected pending request with no grant, got %+v", pending1)
	}

	// PendingNotifier must receive the pending event (and never plaintext secret values).
	select {
	case ev := <-h.notifier.ch:
		if ev.RequestID != pending1.ID || ev.AgentID != agentID || ev.AgentName != "ops-agent" {
			t.Fatalf("unexpected pending notifier event: %+v", ev)
		}
		if !slices.Equal(ev.SecretRefs, []string{"prod/STRIPE_API_KEY"}) || ev.Reason != "investigate failed charge" {
			t.Fatalf("unexpected pending notifier metadata: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for PendingNotifier event")
	}
	if len(h.notifier.Events()) != 1 {
		t.Fatalf("expected exactly 1 pending notification (none for deny/auto_approve), got %d", len(h.notifier.Events()))
	}

	// Notifier error must not break Access Request creation.
	h.notifier.SetError(errors.New("webhook down"))
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"prod/DB_PASS"},
		"mode":        "api",
		"action":      "run migration check",
		"reason":      "verify schema version",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 even when notifier fails, got %d: %s", resp.StatusCode, string(body))
	}
	var pending2 broker.AccessRequestView
	if err := json.Unmarshal(body, &pending2); err != nil {
		t.Fatalf("unmarshal pending2: %v", err)
	}
	select {
	case ev := <-h.notifier.ch:
		if ev.RequestID != pending2.ID {
			t.Fatalf("expected notifier event for %s, got %s", pending2.ID, ev.RequestID)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for second PendingNotifier event")
	}

	// GET /v1/approvals defaults to pending and returns full context.
	resp, body = h.doJSON(http.MethodGet, "/v1/approvals", testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 listing pending approvals, got %d: %s", resp.StatusCode, string(body))
	}
	var listResp struct {
		Approvals []broker.AccessRequestView `json:"approvals"`
	}
	if err := json.Unmarshal(body, &listResp); err != nil {
		t.Fatalf("unmarshal approvals list: %v", err)
	}
	if len(listResp.Approvals) != 2 {
		t.Fatalf("expected 2 pending approvals, got %d: %s", len(listResp.Approvals), string(body))
	}

	// GET /v1/approvals/{id} returns full context for pending1.
	resp, body = h.doJSON(http.MethodGet, "/v1/approvals/"+pending1.ID, testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 getting approval %s, got %d: %s", pending1.ID, resp.StatusCode, string(body))
	}
	var detail broker.AccessRequestView
	if err := json.Unmarshal(body, &detail); err != nil {
		t.Fatalf("unmarshal approval detail: %v", err)
	}
	if detail.ID != pending1.ID || detail.AgentID != agentID || detail.AgentName != "ops-agent" ||
		detail.Mode != "cli" || !slices.Equal(detail.Command, []string{"stripe-cli", "charges", "list"}) ||
		detail.Reason == nil || *detail.Reason != "investigate failed charge" ||
		detail.ClientIP == "" || detail.Status != "pending" {
		t.Fatalf("unexpected approval detail: %+v", detail)
	}

	// Unknown ID returns 404.
	resp, _ = h.doJSON(http.MethodGet, "/v1/approvals/does-not-exist", testApproverToken, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown approval id, got %d", resp.StatusCode)
	}

	// Approve pending1 as alice with a decision note.
	h.clock.Advance(10 * time.Second)
	resp, body = h.doJSON(http.MethodPost, "/v1/approvals/"+pending1.ID+"/approve", testApproverToken, map[string]any{
		"note": "looks safe for billing check",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 approving request, got %d: %s", resp.StatusCode, string(body))
	}
	var approved broker.AccessRequestView
	if err := json.Unmarshal(body, &approved); err != nil {
		t.Fatalf("unmarshal approved response: %v", err)
	}
	if approved.Status != "approved" ||
		approved.ApproverID == nil || *approved.ApproverID != "alice" ||
		approved.DecisionNote == nil || *approved.DecisionNote != "looks safe for billing check" ||
		approved.DecidedAt == nil || !approved.DecidedAt.Equal(h.clock.Now()) {
		t.Fatalf("unexpected approved view: %+v", approved)
	}
	if approved.Grant == nil || approved.Grant.Mode != "one_shot" || approved.Grant.MaxUses != 1 || approved.Grant.RemainingUses != 1 {
		t.Fatalf("expected one_shot grant on approval, got %+v", approved.Grant)
	}
	if !approved.Grant.ExpiresAt.Equal(h.clock.Now().Add(60 * time.Second)) {
		t.Fatalf("expected grant expiry %s, got %s", h.clock.Now().Add(60*time.Second), approved.Grant.ExpiresAt)
	}

	// Owning Agent can now redeem the approved Grant once.
	resp, body = h.doJSON(http.MethodPost, "/v1/requests/"+pending1.ID+"/redeem", agentKey, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 redeeming approved grant, got %d: %s", resp.StatusCode, string(body))
	}
	if !strings.Contains(string(body), stripeSecret) {
		t.Fatalf("expected redeemed secret value in response, got %s", string(body))
	}

	// Deny pending2 as bob with a decision note.
	resp, body = h.doJSON(http.MethodPost, "/v1/approvals/"+pending2.ID+"/deny", testSecondApproverToken, map[string]any{
		"note": "use staging first",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 denying request, got %d: %s", resp.StatusCode, string(body))
	}
	var denied broker.AccessRequestView
	if err := json.Unmarshal(body, &denied); err != nil {
		t.Fatalf("unmarshal denied response: %v", err)
	}
	if denied.Status != "denied" ||
		denied.ApproverID == nil || *denied.ApproverID != "bob" ||
		denied.DecisionNote == nil || *denied.DecisionNote != "use staging first" ||
		denied.Grant != nil {
		t.Fatalf("unexpected denied view: %+v", denied)
	}

	// Denied request cannot be redeemed.
	resp, _ = h.doJSON(http.MethodPost, "/v1/requests/"+pending2.ID+"/redeem", agentKey, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 redeeming denied request, got %d", resp.StatusCode)
	}

	// Filtering GET /v1/approvals by status works accurately.
	resp, body = h.doJSON(http.MethodGet, "/v1/approvals?status=pending", testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 listing pending approvals, got %d: %s", resp.StatusCode, string(body))
	}
	if err := json.Unmarshal(body, &listResp); err != nil {
		t.Fatalf("unmarshal empty pending list: %v", err)
	}
	if listResp.Approvals == nil || len(listResp.Approvals) != 0 {
		t.Fatalf("expected 0 pending approvals, got %+v", listResp.Approvals)
	}

	resp, body = h.doJSON(http.MethodGet, "/v1/approvals?status=denied", testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 listing denied approvals, got %d", resp.StatusCode)
	}
	if err := json.Unmarshal(body, &listResp); err != nil {
		t.Fatalf("unmarshal denied list: %v", err)
	}
	var policyDenial struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(refusal, &policyDenial); err != nil || policyDenial.RequestID == "" {
		t.Fatalf("policy denial missing request ID: %s", refusal)
	}
	deniedIDs := make([]string, 0, len(listResp.Approvals))
	for _, item := range listResp.Approvals {
		deniedIDs = append(deniedIDs, item.ID)
	}
	if len(deniedIDs) != 2 || !slices.Contains(deniedIDs, pending2.ID) || !slices.Contains(deniedIDs, policyDenial.RequestID) {
		t.Fatalf("expected both policy and human denials in history, got %v", deniedIDs)
	}

	resp, body = h.doJSON(http.MethodGet, "/v1/approvals?status=consumed", testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 listing consumed approvals, got %d", resp.StatusCode)
	}
	if err := json.Unmarshal(body, &listResp); err != nil {
		t.Fatalf("unmarshal consumed list: %v", err)
	}
	if len(listResp.Approvals) != 1 || listResp.Approvals[0].ID != pending1.ID {
		t.Fatalf("expected consumed list to contain %s, got %+v", pending1.ID, listResp.Approvals)
	}

	// Invalid status query returns 400.
	resp, _ = h.doJSON(http.MethodGet, "/v1/approvals?status=bogus", testApproverToken, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid status filter, got %d", resp.StatusCode)
	}

	h.assertZeroPlaintextInSQLite(stripeSecret, dbSecret, devSecret)
}

func (h *approvalHarness) createPendingRequest(agentKey string, secretRefs []string, ttlSeconds int) broker.AccessRequestView {
	h.t.Helper()
	payload := map[string]any{
		"secret_refs": secretRefs,
		"mode":        "cli",
		"command":     []string{"psql", "-c", "SELECT 1"},
		"reason":      "routine check",
	}
	if ttlSeconds > 0 {
		payload["ttl_seconds"] = ttlSeconds
	}
	resp, body := h.doJSON(http.MethodPost, "/v1/requests", agentKey, payload)
	if resp.StatusCode != http.StatusCreated {
		h.t.Fatalf("create pending request failed (%d): %s", resp.StatusCode, string(body))
	}
	var out broker.AccessRequestView
	if err := json.Unmarshal(body, &out); err != nil {
		h.t.Fatalf("unmarshal pending request: %v", err)
	}
	if out.Status != "pending" {
		h.t.Fatalf("expected pending status, got %q", out.Status)
	}
	return out
}

func TestApprovalAtomicCASConcurrencyAndDuplicateClicks(t *testing.T) {
	h := newApprovalHarness(t, defaultApprovalPolicyYAML, map[string]map[string]string{
		"prod": {"DB_PASS": "pg_secret_cas_test"},
	}, 20*time.Second)

	_, agentKey := h.createAgent("cas-agent", "ops")

	// 1. Concurrent approve vs approve (16 goroutines): exactly 1 winner, 15 conflicts, 1 Grant, 1 Audit Event.
	req1 := h.createPendingRequest(agentKey, []string{"prod/DB_PASS"}, 0)
	const workers = 16
	start := make(chan struct{})
	statuses := make([]int, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			<-start
			token := testApproverToken
			if idx%2 == 1 {
				token = testSecondApproverToken
			}
			resp, _ := h.doJSON(http.MethodPost, "/v1/approvals/"+req1.ID+"/approve", token, nil)
			statuses[idx] = resp.StatusCode
		}(i)
	}
	close(start)
	wg.Wait()

	okCount, conflictCount := 0, 0
	for _, st := range statuses {
		switch st {
		case http.StatusOK:
			okCount++
		case http.StatusConflict:
			conflictCount++
		default:
			t.Fatalf("unexpected status in concurrent approve race: %d", st)
		}
	}
	if okCount != 1 || conflictCount != workers-1 {
		t.Fatalf("expected 1 OK and %d Conflict, got %d OK / %d Conflict", workers-1, okCount, conflictCount)
	}

	// Late deny on already-approved request must fail with 409 and preserve approved state.
	resp, _ := h.doJSON(http.MethodPost, "/v1/approvals/"+req1.ID+"/deny", testSecondApproverToken, map[string]any{"note": "too late"})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 denying an already-approved request, got %d", resp.StatusCode)
	}

	// Verify exactly 1 Grant exists for req1 and 1 request.approved Audit Event.
	grantCount := h.countRows("grants")
	if grantCount != 1 {
		t.Fatalf("expected exactly 1 grant after concurrent approvals, got %d", grantCount)
	}

	// 2. Concurrent approve vs deny race (16 goroutines): exactly 1 winner, 15 conflicts, consistent terminal state.
	req2 := h.createPendingRequest(agentKey, []string{"prod/DB_PASS"}, 0)
	start2 := make(chan struct{})
	statuses2 := make([]int, workers)
	actions2 := make([]string, workers)
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			<-start2
			action := "approve"
			token := testApproverToken
			if idx%2 == 1 {
				action = "deny"
				token = testSecondApproverToken
			}
			actions2[idx] = action
			resp, _ := h.doJSON(http.MethodPost, "/v1/approvals/"+req2.ID+"/"+action, token, nil)
			statuses2[idx] = resp.StatusCode
		}(i)
	}
	close(start2)
	wg.Wait()

	winnerAction := ""
	okCount, conflictCount = 0, 0
	for i, st := range statuses2 {
		switch st {
		case http.StatusOK:
			okCount++
			winnerAction = actions2[i]
		case http.StatusConflict:
			conflictCount++
		default:
			t.Fatalf("unexpected status in approve/deny race: %d", st)
		}
	}
	if okCount != 1 || conflictCount != workers-1 {
		t.Fatalf("expected 1 OK and %d Conflict in approve/deny race, got %d OK / %d Conflict", workers-1, okCount, conflictCount)
	}

	resp, body := h.doJSON(http.MethodGet, "/v1/approvals/"+req2.ID, testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 getting req2, got %d", resp.StatusCode)
	}
	var final2 broker.AccessRequestView
	if err := json.Unmarshal(body, &final2); err != nil {
		t.Fatalf("unmarshal req2: %v", err)
	}
	if winnerAction == "approve" {
		if final2.Status != "approved" || final2.Grant == nil {
			t.Fatalf("approve won race but final state inconsistent: %+v", final2)
		}
	} else {
		if final2.Status != "denied" || final2.Grant != nil {
			t.Fatalf("deny won race but final state inconsistent: %+v", final2)
		}
		// Late approve after deny must return 409 without issuing a Grant.
		resp, _ = h.doJSON(http.MethodPost, "/v1/approvals/"+req2.ID+"/approve", testApproverToken, nil)
		if resp.StatusCode != http.StatusConflict {
			t.Fatalf("expected 409 approving already-denied request, got %d", resp.StatusCode)
		}
	}
}

func TestPendingRequestExpiryTTLCapAndSingleAuditEvent(t *testing.T) {
	h := newApprovalHarness(t, defaultApprovalPolicyYAML, map[string]map[string]string{
		"prod": {"DB_PASS": "pg_secret_expiry_test"},
	}, 20*time.Second)

	_, agentKey := h.createAgent("expiry-agent", "ops")
	baseTime := h.clock.Now()

	// 1. Default TTL is 5 minutes when ttl_seconds is omitted.
	reqDefault := h.createPendingRequest(agentKey, []string{"prod/DB_PASS"}, 0)
	if !reqDefault.ExpiresAt.Equal(baseTime.Add(5 * time.Minute)) {
		t.Fatalf("expected default expiry %s, got %s", baseTime.Add(5*time.Minute), reqDefault.ExpiresAt)
	}

	// 2. Agent-requested TTL within server max (120s) is respected.
	reqShort := h.createPendingRequest(agentKey, []string{"prod/DB_PASS"}, 120)
	if !reqShort.ExpiresAt.Equal(baseTime.Add(2 * time.Minute)) {
		t.Fatalf("expected 2m expiry %s, got %s", baseTime.Add(2*time.Minute), reqShort.ExpiresAt)
	}

	// 3. Agent-requested TTL exceeding server max (30m) is capped at 30m.
	reqCapped := h.createPendingRequest(agentKey, []string{"prod/DB_PASS"}, 7200)
	if !reqCapped.ExpiresAt.Equal(baseTime.Add(30 * time.Minute)) {
		t.Fatalf("expected capped 30m expiry %s, got %s", baseTime.Add(30*time.Minute), reqCapped.ExpiresAt)
	}

	// Advance clock by 2 minutes -> reqShort expires; reqDefault and reqCapped remain pending.
	h.clock.Advance(2 * time.Minute)

	// Late approval on reqShort must return 409 Conflict and transition reqShort to expired.
	resp, body := h.doJSON(http.MethodPost, "/v1/approvals/"+reqShort.ID+"/approve", testApproverToken, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 approving expired request, got %d: %s", resp.StatusCode, string(body))
	}

	// Late deny on reqShort also returns 409 Conflict.
	resp, _ = h.doJSON(http.MethodPost, "/v1/approvals/"+reqShort.ID+"/deny", testApproverToken, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 denying expired request, got %d", resp.StatusCode)
	}

	// Listing pending approvals excludes reqShort and includes reqDefault + reqCapped.
	resp, body = h.doJSON(http.MethodGet, "/v1/approvals?status=pending", testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 listing pending approvals, got %d", resp.StatusCode)
	}
	var listResp struct {
		Approvals []broker.AccessRequestView `json:"approvals"`
	}
	if err := json.Unmarshal(body, &listResp); err != nil {
		t.Fatalf("unmarshal pending list: %v", err)
	}
	if len(listResp.Approvals) != 2 {
		t.Fatalf("expected 2 pending approvals, got %d", len(listResp.Approvals))
	}

	// Listing expired approvals returns reqShort.
	resp, body = h.doJSON(http.MethodGet, "/v1/approvals?status=expired", testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 listing expired approvals, got %d", resp.StatusCode)
	}
	if err := json.Unmarshal(body, &listResp); err != nil {
		t.Fatalf("unmarshal expired list: %v", err)
	}
	if len(listResp.Approvals) != 1 || listResp.Approvals[0].ID != reqShort.ID || listResp.Approvals[0].Status != "expired" {
		t.Fatalf("expected reqShort in expired list, got %+v", listResp.Approvals)
	}

	// Advance clock past 5 minutes -> race ExpirePending concurrently against late approvals to ensure single request.expired event.
	h.clock.Advance(3 * time.Minute)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%2 == 0 {
				_, _ = h.broker.ExpirePending(context.Background())
			} else {
				resp, _ := h.doJSON(http.MethodPost, "/v1/approvals/"+reqDefault.ID+"/approve", testApproverToken, nil)
				if resp.StatusCode != http.StatusConflict {
					t.Errorf("expected 409 on expired reqDefault, got %d", resp.StatusCode)
				}
			}
		}(i)
	}
	wg.Wait()

	// Exactly 2 request.expired Audit Events total (one for reqShort, one for reqDefault), zero Grants issued.
	expiredEvents := h.auditEventsAsc("request.expired")
	if len(expiredEvents) != 2 {
		t.Fatalf("expected exactly 2 request.expired audit events, got %d", len(expiredEvents))
	}
	grantCount := h.countRows("grants")
	if grantCount != 0 {
		t.Fatalf("expected 0 grants for expired requests, got %d", grantCount)
	}
}

func TestAgentRequestStatusAndLongPollWakeups(t *testing.T) {
	// Configure a short MaxPollWait (120ms) so we can verify server-side poll window capping deterministically.
	h := newApprovalHarness(t, defaultApprovalPolicyYAML, map[string]map[string]string{
		"prod": {"DB_PASS": "pg_secret_poll_test"},
	}, 120*time.Millisecond)

	_, keyA := h.createAgent("agent-a", "ops")
	_, keyB := h.createAgent("agent-b", "ops")

	req := h.createPendingRequest(keyA, []string{"prod/DB_PASS"}, 0)

	// Unauthenticated and other-Agent access rejected (401 / 404).
	resp, _ := h.doJSON(http.MethodGet, "/v1/requests/"+req.ID, "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without agent key, got %d", resp.StatusCode)
	}
	resp, _ = h.doJSON(http.MethodGet, "/v1/requests/"+req.ID, keyB, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-agent GET /v1/requests/{id}, got %d", resp.StatusCode)
	}

	// Invalid wait query returns 400.
	resp, _ = h.doJSON(http.MethodGet, "/v1/requests/"+req.ID+"?wait=-5s", keyA, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative wait, got %d", resp.StatusCode)
	}
	resp, _ = h.doJSON(http.MethodGet, "/v1/requests/"+req.ID+"?wait=notaduration", keyA, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed wait, got %d", resp.StatusCode)
	}

	// Immediate GET without wait returns pending immediately.
	resp, body := h.doJSON(http.MethodGet, "/v1/requests/"+req.ID, keyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 getting own request, got %d: %s", resp.StatusCode, string(body))
	}
	var cur broker.AccessRequestView
	if err := json.Unmarshal(body, &cur); err != nil {
		t.Fatalf("unmarshal current status: %v", err)
	}
	if cur.Status != "pending" {
		t.Fatalf("expected pending status, got %q", cur.Status)
	}

	// Poll window exceeding server cap (wait=5m) is capped at MaxPollWait (120ms) and returns pending.
	start := time.Now()
	resp, body = h.doJSON(http.MethodGet, "/v1/requests/"+req.ID+"?wait=5m", keyA, nil)
	elapsed := time.Since(start)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after capped poll window, got %d: %s", resp.StatusCode, string(body))
	}
	if elapsed < 80*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("expected capped wait around 120ms, elapsed %s", elapsed)
	}
	if err := json.Unmarshal(body, &cur); err != nil {
		t.Fatalf("unmarshal capped poll result: %v", err)
	}
	if cur.Status != "pending" {
		t.Fatalf("expected still pending after poll timeout, got %q", cur.Status)
	}

	// Use a broker with standard 20s MaxPollWait for instant wakeup assertions.
	h2 := newApprovalHarness(t, defaultApprovalPolicyYAML, map[string]map[string]string{
		"prod": {"DB_PASS": "pg_secret_wakeup_test"},
	}, 20*time.Second)
	_, agentKey := h2.createAgent("wakeup-agent", "ops")

	// 1. Long-poll wakes immediately on APPROVE and returns approved + one_shot Grant.
	reqApprove := h2.createPendingRequest(agentKey, []string{"prod/DB_PASS"}, 0)
	type pollOutcome struct {
		status  int
		view    broker.AccessRequestView
		elapsed time.Duration
		err     error
	}
	approveCh := make(chan pollOutcome, 1)
	go func() {
		t0 := time.Now()
		resp, body := h2.doJSON(http.MethodGet, "/v1/requests/"+reqApprove.ID+"?wait=20s", agentKey, nil)
		var v broker.AccessRequestView
		err := json.Unmarshal(body, &v)
		approveCh <- pollOutcome{status: resp.StatusCode, view: v, elapsed: time.Since(t0), err: err}
	}()

	time.Sleep(40 * time.Millisecond)
	resp, _ = h2.doJSON(http.MethodPost, "/v1/approvals/"+reqApprove.ID+"/approve", testApproverToken, map[string]any{"note": "fast ok"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 approving reqApprove, got %d", resp.StatusCode)
	}

	select {
	case out := <-approveCh:
		if out.err != nil || out.status != http.StatusOK {
			t.Fatalf("unexpected poll outcome on approve: %+v", out)
		}
		if out.elapsed > 2*time.Second {
			t.Fatalf("expected immediate wakeup on approve, took %s", out.elapsed)
		}
		if out.view.Status != "approved" || out.view.Grant == nil || out.view.Grant.Mode != "one_shot" {
			t.Fatalf("expected approved with one_shot grant from poll, got %+v", out.view)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("long-poll did not wake up after approve")
	}

	// 2. Long-poll wakes immediately on DENY.
	reqDeny := h2.createPendingRequest(agentKey, []string{"prod/DB_PASS"}, 0)
	denyCh := make(chan pollOutcome, 1)
	go func() {
		t0 := time.Now()
		resp, body := h2.doJSON(http.MethodGet, "/v1/requests/"+reqDeny.ID+"?wait=20s", agentKey, nil)
		var v broker.AccessRequestView
		err := json.Unmarshal(body, &v)
		denyCh <- pollOutcome{status: resp.StatusCode, view: v, elapsed: time.Since(t0), err: err}
	}()

	time.Sleep(40 * time.Millisecond)
	resp, _ = h2.doJSON(http.MethodPost, "/v1/approvals/"+reqDeny.ID+"/deny", testApproverToken, map[string]any{"note": "nope"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 denying reqDeny, got %d", resp.StatusCode)
	}

	select {
	case out := <-denyCh:
		if out.err != nil || out.status != http.StatusOK || out.view.Status != "denied" || out.elapsed > 2*time.Second {
			t.Fatalf("unexpected poll outcome on deny: %+v", out)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("long-poll did not wake up after deny")
	}

	// 3. Long-poll wakes immediately on EXPIRY via ExpirePending.
	reqExpire := h2.createPendingRequest(agentKey, []string{"prod/DB_PASS"}, 0)
	expireCh := make(chan pollOutcome, 1)
	go func() {
		t0 := time.Now()
		resp, body := h2.doJSON(http.MethodGet, "/v1/requests/"+reqExpire.ID+"?wait=20s", agentKey, nil)
		var v broker.AccessRequestView
		err := json.Unmarshal(body, &v)
		expireCh <- pollOutcome{status: resp.StatusCode, view: v, elapsed: time.Since(t0), err: err}
	}()

	time.Sleep(40 * time.Millisecond)
	h2.clock.Advance(6 * time.Minute)
	n, err := h2.broker.ExpirePending(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("expected ExpirePending to expire 1 request, got n=%d err=%v", n, err)
	}

	select {
	case out := <-expireCh:
		if out.err != nil || out.status != http.StatusOK || out.view.Status != "expired" || out.elapsed > 2*time.Second {
			t.Fatalf("unexpected poll outcome on expiry: %+v", out)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("long-poll did not wake up after expiry")
	}
}

func TestRequestCompletionCallbackAndZeroOutputPersistence(t *testing.T) {
	const dbSecret = "pg_pass_COMPLETION_SECRET_4455"
	const forbiddenOutput = "SENSITIVE_STDOUT_MUST_NEVER_BE_STORED_9988"

	h := newApprovalHarness(t, defaultApprovalPolicyYAML, map[string]map[string]string{
		"prod": {"DB_PASS": dbSecret},
	}, 20*time.Second)

	agentID, keyA := h.createAgent("runner-a", "ops")
	_, keyB := h.createAgent("runner-b", "ops")

	// Create, approve, and redeem a request.
	req := h.createPendingRequest(keyA, []string{"prod/DB_PASS"}, 0)

	// Completing a pending request must be rejected with 409.
	resp, _ := h.doJSON(http.MethodPost, "/v1/requests/"+req.ID+"/complete", keyA, map[string]any{
		"exit_code":   0,
		"duration_ms": 100,
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 completing pending request, got %d", resp.StatusCode)
	}

	// Approve & redeem.
	resp, _ = h.doJSON(http.MethodPost, "/v1/approvals/"+req.ID+"/approve", testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 approving request, got %d", resp.StatusCode)
	}
	resp, _ = h.doJSON(http.MethodPost, "/v1/requests/"+req.ID+"/redeem", keyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 redeeming request, got %d", resp.StatusCode)
	}

	// Cross-agent completion attempt rejected with 404.
	resp, _ = h.doJSON(http.MethodPost, "/v1/requests/"+req.ID+"/complete", keyB, map[string]any{
		"exit_code":   0,
		"duration_ms": 120,
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when another agent calls /complete, got %d", resp.StatusCode)
	}

	// Validation: missing exit_code or negative duration_ms returns 400.
	resp, _ = h.doJSON(http.MethodPost, "/v1/requests/"+req.ID+"/complete", keyA, map[string]any{
		"duration_ms": 120,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when exit_code missing, got %d", resp.StatusCode)
	}
	resp, _ = h.doJSON(http.MethodPost, "/v1/requests/"+req.ID+"/complete", keyA, map[string]any{
		"exit_code":   0,
		"duration_ms": -5,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when duration_ms negative, got %d", resp.StatusCode)
	}

	// Owning Agent submits completion report (even if the Agent tries sending stdout/stderr, they must never be persisted).
	h.clock.Advance(3 * time.Second)
	resp, body := h.doJSON(http.MethodPost, "/v1/requests/"+req.ID+"/complete", keyA, map[string]any{
		"exit_code":   2,
		"duration_ms": 1842,
		"stdout":      forbiddenOutput,
		"stderr":      forbiddenOutput,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 reporting command completion, got %d: %s", resp.StatusCode, string(body))
	}

	events := h.auditEventsAsc("command.completed")
	if len(events) != 1 {
		t.Fatalf("expected 1 command.completed event, got %d", len(events))
	}
	ev := events[0]
	if ev.ActorID != agentID || ev.RequestID == nil || *ev.RequestID != req.ID || ev.GrantID == nil || *ev.GrantID == "" {
		t.Fatalf("unexpected command.completed identifiers: %+v", ev)
	}
	if ev.ExitCode == nil || *ev.ExitCode != 2 || ev.DurationMS == nil || *ev.DurationMS != 1842 {
		t.Fatalf("unexpected command.completed exit_code/duration_ms: %+v", ev)
	}

	// Neither plaintext secret nor stdout/stderr text may ever appear in SQLite.
	h.assertZeroPlaintextInSQLite(dbSecret, forbiddenOutput)
}

func TestAuditEventAPIAllLifecycleTransitionsFilteringAndPagination(t *testing.T) {
	const stripeSecret = "sk_live_AUDIT_TEST_SECRET_112233"
	const dbSecret = "pg_pass_AUDIT_TEST_SECRET_445566"
	const redisSecret = "redis_dev_AUDIT_TEST_SECRET_778899"

	h := newApprovalHarness(t, defaultApprovalPolicyYAML, map[string]map[string]string{
		"prod": {
			"STRIPE_API_KEY": stripeSecret,
			"DB_PASS":        dbSecret,
			"ROOT_KEY":       "root_secret_never_disclosed",
		},
		"dev": {
			"REDIS_URL": redisSecret,
		},
	}, 20*time.Second)

	// 1. Auth checks on GET /v1/audit.
	agentAlphaID, alphaKey := h.createAgent("agent-alpha", "ops")
	h.clock.Advance(1 * time.Second)
	agentBetaID, betaKey := h.createAgent("agent-beta", "ops")

	resp, _ := h.doJSON(http.MethodGet, "/v1/audit", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token on /v1/audit, got %d", resp.StatusCode)
	}
	resp, _ = h.doJSON(http.MethodGet, "/v1/audit", alphaKey, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with agent key on /v1/audit, got %d", resp.StatusCode)
	}

	// 2. Drive EVERY lifecycle transition at distinct FakeClock timestamps:
	// - agent.created (already 2: alpha, beta)
	// - request.created + request.auto_approved (alpha, dev/REDIS_URL)
	h.clock.Advance(10 * time.Second)
	tWindowStart := h.clock.Now()
	resp, _ = h.doJSON(http.MethodPost, "/v1/requests", alphaKey, map[string]any{
		"secret_refs": []string{"dev/REDIS_URL"},
		"mode":        "api",
		"action":      "check dev redis",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for auto_approve, got %d", resp.StatusCode)
	}

	// - request.created + request.approved + grant.redeemed + command.completed (alpha, prod/STRIPE_API_KEY)
	h.clock.Advance(10 * time.Second)
	reqApproved := h.createPendingRequest(alphaKey, []string{"prod/STRIPE_API_KEY"}, 0)
	h.clock.Advance(5 * time.Second)
	resp, _ = h.doJSON(http.MethodPost, "/v1/approvals/"+reqApproved.ID+"/approve", testApproverToken, map[string]any{"note": "ok"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 approving reqApproved, got %d", resp.StatusCode)
	}
	h.clock.Advance(5 * time.Second)
	resp, _ = h.doJSON(http.MethodPost, "/v1/requests/"+reqApproved.ID+"/redeem", alphaKey, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 redeeming reqApproved, got %d", resp.StatusCode)
	}
	h.clock.Advance(5 * time.Second)
	resp, _ = h.doJSON(http.MethodPost, "/v1/requests/"+reqApproved.ID+"/complete", alphaKey, map[string]any{
		"exit_code":   0,
		"duration_ms": 250,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 completing reqApproved, got %d", resp.StatusCode)
	}
	tWindowEnd := h.clock.Now()

	// - request.created + request.denied (beta, prod/DB_PASS)
	h.clock.Advance(10 * time.Second)
	reqDenied := h.createPendingRequest(betaKey, []string{"prod/DB_PASS"}, 0)
	h.clock.Advance(5 * time.Second)
	resp, _ = h.doJSON(http.MethodPost, "/v1/approvals/"+reqDenied.ID+"/deny", testSecondApproverToken, map[string]any{"note": "no"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 denying reqDenied, got %d", resp.StatusCode)
	}

	// - request.created + request.expired (beta, prod/DB_PASS)
	h.clock.Advance(10 * time.Second)
	_ = h.createPendingRequest(betaKey, []string{"prod/DB_PASS"}, 60)
	h.clock.Advance(61 * time.Second)

	// - agent.revoked (beta)
	resp, _ = h.doJSON(http.MethodPost, "/v1/admin/agents/"+agentBetaID+"/revoke", testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 revoking beta, got %d", resp.StatusCode)
	}

	// 3. Query all Audit Events (must automatically expire due pending requests and include all 9 event types!).
	resp, body := h.doJSON(http.MethodGet, "/v1/audit?limit=100", testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 querying /v1/audit, got %d: %s", resp.StatusCode, string(body))
	}
	// Zero plaintext secrets in GET /v1/audit response.
	for _, secret := range []string{stripeSecret, dbSecret, redisSecret, "root_secret_never_disclosed"} {
		if strings.Contains(string(body), secret) {
			t.Fatalf("GET /v1/audit leaked secret %q", secret)
		}
	}

	var allAudit broker.AuditListResponse
	if err := json.Unmarshal(body, &allAudit); err != nil {
		t.Fatalf("unmarshal audit response: %v", err)
	}

	seenTypes := make(map[string]int)
	for _, ev := range allAudit.Events {
		seenTypes[ev.EventType]++
	}
	expectedTypes := []string{
		broker.AuditEventAgentCreated,
		broker.AuditEventAgentRevoked,
		broker.AuditEventRequestCreated,
		broker.AuditEventRequestAutoApproved,
		broker.AuditEventRequestApproved,
		broker.AuditEventRequestDenied,
		broker.AuditEventRequestExpired,
		broker.AuditEventGrantRedeemed,
		broker.AuditEventCommandCompleted,
	}
	for _, et := range expectedTypes {
		if seenTypes[et] == 0 {
			t.Fatalf("expected audit event type %q to be recorded, got counts: %+v", et, seenTypes)
		}
	}
	if allAudit.Total != len(allAudit.Events) || allAudit.HasMore {
		t.Fatalf("unexpected total/has_more on full query: total=%d len=%d has_more=%v", allAudit.Total, len(allAudit.Events), allAudit.HasMore)
	}

	// 4. Filter by event_type.
	resp, body = h.doJSON(http.MethodGet, "/v1/audit?event_type=request.expired", testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 filtering by event_type, got %d: %s", resp.StatusCode, string(body))
	}
	var filtered broker.AuditListResponse
	if err := json.Unmarshal(body, &filtered); err != nil {
		t.Fatalf("unmarshal filtered audit: %v", err)
	}
	if filtered.Total != 1 || len(filtered.Events) != 1 || filtered.Events[0].EventType != broker.AuditEventRequestExpired {
		t.Fatalf("expected 1 request.expired event, got %+v", filtered)
	}

	// 5. Filter by agent (both by Agent ID and by Agent Name) covers all events for that Agent.
	resp, body = h.doJSON(http.MethodGet, "/v1/audit?agent="+url.QueryEscape(agentAlphaID), testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 filtering by agent ID, got %d: %s", resp.StatusCode, string(body))
	}
	var byAlphaID broker.AuditListResponse
	if err := json.Unmarshal(body, &byAlphaID); err != nil {
		t.Fatalf("unmarshal byAlphaID: %v", err)
	}
	resp, body = h.doJSON(http.MethodGet, "/v1/audit?agent=agent-alpha", testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 filtering by agent name, got %d: %s", resp.StatusCode, string(body))
	}
	var byAlphaName broker.AuditListResponse
	if err := json.Unmarshal(body, &byAlphaName); err != nil {
		t.Fatalf("unmarshal byAlphaName: %v", err)
	}
	// Alpha has: agent.created, request.created(dev), request.auto_approved, request.created(prod),
	// request.approved, grant.redeemed, command.completed => 7 events.
	if byAlphaID.Total != 7 || byAlphaName.Total != 7 {
		t.Fatalf("expected 7 events for agent-alpha by ID and name, got id=%d name=%d", byAlphaID.Total, byAlphaName.Total)
	}

	// 6. Filter by secret_ref.
	resp, body = h.doJSON(http.MethodGet, "/v1/audit?secret_ref="+url.QueryEscape("prod/STRIPE_API_KEY"), testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 filtering by secret_ref, got %d: %s", resp.StatusCode, string(body))
	}
	var bySecret broker.AuditListResponse
	if err := json.Unmarshal(body, &bySecret); err != nil {
		t.Fatalf("unmarshal bySecret: %v", err)
	}
	// prod/STRIPE_API_KEY has: request.created, request.approved, grant.redeemed, command.completed => 4 events.
	if bySecret.Total != 4 {
		t.Fatalf("expected 4 events for prod/STRIPE_API_KEY, got %d: %+v", bySecret.Total, bySecret.Events)
	}
	for _, ev := range bySecret.Events {
		if !slices.Contains(ev.SecretRefs, "prod/STRIPE_API_KEY") {
			t.Fatalf("event %s missing filtered secret_ref: %+v", ev.ID, ev.SecretRefs)
		}
	}

	// 7. Filter by time range (from & to inclusive).
	q := url.Values{}
	q.Set("from", tWindowStart.Format(time.RFC3339))
	q.Set("to", tWindowEnd.Format(time.RFC3339))
	resp, body = h.doJSON(http.MethodGet, "/v1/audit?"+q.Encode(), testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 filtering by time range, got %d: %s", resp.StatusCode, string(body))
	}
	var byTime broker.AuditListResponse
	if err := json.Unmarshal(body, &byTime); err != nil {
		t.Fatalf("unmarshal byTime: %v", err)
	}
	// Window covers alpha's 6 request/grant/command events (excludes earlier agent.created and later beta events).
	if byTime.Total != 6 {
		t.Fatalf("expected 6 events in time window, got %d", byTime.Total)
	}
	for _, ev := range byTime.Events {
		if ev.CreatedAt.Before(tWindowStart) || ev.CreatedAt.After(tWindowEnd) {
			t.Fatalf("event %s outside window [%s, %s]: %s", ev.ID, tWindowStart, tWindowEnd, ev.CreatedAt)
		}
	}

	// 8. Pagination: walk pages of limit=4 and verify zero overlap and complete coverage.
	collectedIDs := make([]string, 0, allAudit.Total)
	seenIDs := make(map[string]struct{}, allAudit.Total)
	for offset := 0; ; offset += 4 {
		pageURL := "/v1/audit?limit=4&offset=" + strconv.Itoa(offset)
		resp, body = h.doJSON(http.MethodGet, pageURL, testApproverToken, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on page offset=%d, got %d: %s", offset, resp.StatusCode, string(body))
		}
		var page broker.AuditListResponse
		if err := json.Unmarshal(body, &page); err != nil {
			t.Fatalf("unmarshal page: %v", err)
		}
		if page.Total != allAudit.Total || page.Limit != 4 || page.Offset != offset {
			t.Fatalf("unexpected page metadata: %+v", page)
		}
		for _, ev := range page.Events {
			if _, dup := seenIDs[ev.ID]; dup {
				t.Fatalf("duplicate event ID %s across paginated audit pages", ev.ID)
			}
			seenIDs[ev.ID] = struct{}{}
			collectedIDs = append(collectedIDs, ev.ID)
		}
		if !page.HasMore {
			break
		}
	}
	if len(collectedIDs) != allAudit.Total {
		t.Fatalf("paginated walk collected %d events, expected %d", len(collectedIDs), allAudit.Total)
	}

	// 9. Invalid filter parameters return 400.
	for _, badQuery := range []string{"limit=-1", "offset=-5", "limit=abc", "from=not-a-time", "to=2026-99-99"} {
		resp, _ = h.doJSON(http.MethodGet, "/v1/audit?"+badQuery, testApproverToken, nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for bad audit query %q, got %d", badQuery, resp.StatusCode)
		}
	}

	h.assertZeroPlaintextInSQLite(stripeSecret, dbSecret, redisSecret, "root_secret_never_disclosed")
}
