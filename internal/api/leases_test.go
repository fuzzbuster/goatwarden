package api_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/api"
	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/store/entstore"
)

func newLeaseHarness(t *testing.T, policyYAML string) (*approvalHarness, *clock.FakeClock) {
	t.Helper()
	cfg, err := config.Parse([]byte(policyYAML))
	if err != nil {
		t.Fatalf("parse policy yaml: %v", err)
	}
	engine, err := cfg.Policy.BuildEngine()
	if err != nil {
		t.Fatalf("build engine: %v", err)
	}

	dbPath := filepath.Join(t.TempDir(), "leases.db")
	st, err := entstore.OpenSQLite(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	mem := provider.NewMemoryProvider(map[string]map[string]string{
		"prod": {
			"DB_PASS":        "pg_lease_secret_11111",
			"STRIPE_API_KEY": "sk_lease_secret_22222",
			"ROOT_TOKEN":     "root_no_lease_secret_33333",
		},
	})
	clk := clock.NewFake(time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	notifier := newStubPendingNotifier()

	svc, err := broker.New(broker.Options{
		Store:                     st,
		Provider:                  mem,
		Policy:                    engine,
		Namespaces:                []string{"prod"},
		Clock:                     clk,
		Logger:                    logger,
		Notifier:                  notifier,
		Approvers:                 []config.ApproverConfig{{ID: "alice", Token: testApproverToken}},
		RequestDefaultTTL:         5 * time.Minute,
		RequestMaxTTL:             30 * time.Minute,
		GrantTTL:                  60 * time.Second,
		LeaseDefaultTTL:           15 * time.Minute,
		LeaseMaxTTL:               4 * time.Hour,
		LeaseDefaultMaxUses:       10,
		RequestRateLimitPerMinute: -1,
	})
	if err != nil {
		t.Fatalf("broker.New: %v", err)
	}
	apiSrv, err := api.New(svc, api.Options{Logger: logger})
	if err != nil {
		t.Fatalf("api.New: %v", err)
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
	}, clk
}

func TestLeaseGrantAutoMatchCommandScopeAndRevocation(t *testing.T) {
	const leasePolicy = `
policy:
  rules:
    - name: "no-lease-root"
      secret_refs: ["prod/ROOT_TOKEN"]
      effect: "require_approval"
      allow_lease: false
    - name: "capped-stripe"
      secret_refs: ["prod/STRIPE_API_KEY"]
      effect: "require_approval"
      max_lease_ttl: 10m
    - name: "prod-approval"
      secret_refs: ["prod/*"]
      effect: "require_approval"
`
	h, clk := newLeaseHarness(t, leasePolicy)
	_, agentKey := h.createAgent("ops-agent", "ops")

	// 1. Submit pending CLI request for [prod/DB_PASS, prod/STRIPE_API_KEY] running psql.
	resp, body := h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"prod/DB_PASS", "prod/STRIPE_API_KEY"},
		"mode":        "cli",
		"command":     []string{"psql", "-h", "db.internal", "-c", "SELECT 1"},
		"reason":      "debug billing",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create req1: %d %s", resp.StatusCode, string(body))
	}
	var req1 broker.AccessRequestView
	_ = json.Unmarshal(body, &req1)
	if req1.Status != "pending" || !req1.AllowLease || req1.MaxLeaseTTLSeconds != 600 {
		t.Fatalf("expected pending with allow_lease=true max_lease_ttl_seconds=600, got %+v", req1)
	}
	for _, check := range []struct{ path, token string }{
		{"/v1/requests/", agentKey},
		{"/v1/approvals/", testApproverToken},
	} {
		res, raw := h.doJSON(http.MethodGet, check.path+req1.ID, check.token, nil)
		var view broker.AccessRequestView
		if err := json.Unmarshal(raw, &view); err != nil || res.StatusCode != http.StatusOK ||
			view.Status != req1.Status || view.AllowLease != req1.AllowLease || view.MaxLeaseTTLSeconds != req1.MaxLeaseTTLSeconds {
			t.Fatalf("%s lost lease eligibility: %s", check.path, raw)
		}
	}

	// 2. Approve as Lease requesting 1h TTL -> must be capped to 10m by capped-stripe rule,
	//    and default command scope bound to cmd:psql!
	resp, body = h.doJSON(http.MethodPost, "/v1/approvals/"+req1.ID+"/approve", testApproverToken, map[string]any{
		"grant_mode": "lease",
		"lease_ttl":  "1h",
		"max_uses":   3,
		"note":       "10m lease for psql debugging",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve lease: %d %s", resp.StatusCode, string(body))
	}
	var approved1 broker.AccessRequestView
	_ = json.Unmarshal(body, &approved1)
	if approved1.Grant == nil || approved1.Grant.Mode != "lease" || approved1.Grant.MaxUses != 3 || approved1.Grant.RemainingUses != 3 {
		t.Fatalf("unexpected lease grant: %+v", approved1.Grant)
	}
	if !approved1.Grant.ExpiresAt.Equal(clk.Now().Add(10 * time.Minute)) {
		t.Fatalf("expected lease capped at 10m (%s), got %s", clk.Now().Add(10*time.Minute), approved1.Grant.ExpiresAt)
	}
	if approved1.Grant.ScopeCommandPattern == nil || *approved1.Grant.ScopeCommandPattern != "cmd:psql" {
		t.Fatalf("expected default command scope cmd:psql, got %v", approved1.Grant.ScopeCommandPattern)
	}
	leaseID := approved1.Grant.ID
	if approved1.ApprovalSource != "human" || approved1.Grant.Mode != "lease" {
		t.Fatalf("expected human-issued lease: %+v", approved1)
	}

	// 3. Redeem 1st request -> remaining_uses drops 3 -> 2.
	resp, body = h.doJSON(http.MethodPost, "/v1/requests/"+req1.ID+"/redeem", agentKey, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("redeem req1: %d %s", resp.StatusCode, string(body))
	}

	// 4. Submit 2nd request with subset [prod/DB_PASS] and another psql command -> auto-approved by Lease!
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"prod/DB_PASS"},
		"mode":        "cli",
		"command":     []string{"psql", "-h", "db.internal", "-c", "SELECT 2"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create req2: %d %s", resp.StatusCode, string(body))
	}
	var req2 broker.AccessRequestView
	_ = json.Unmarshal(body, &req2)
	if req2.Status != "approved" || req2.ApproverID == nil || *req2.ApproverID != "lease:"+leaseID {
		t.Fatalf("expected req2 auto-approved by lease %s, got %+v", leaseID, req2)
	}
	if req2.ApprovalSource != "lease_reuse" || req2.Grant == nil || req2.Grant.Mode != "lease" {
		t.Fatalf("expected reuse of the same lease: %+v", req2)
	}

	// Redeem req2 -> receives ONLY prod/DB_PASS (least privilege, not STRIPE_API_KEY!).
	resp, body = h.doJSON(http.MethodPost, "/v1/requests/"+req2.ID+"/redeem", agentKey, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("redeem req2: %d %s", resp.StatusCode, string(body))
	}
	var redeemed2 struct {
		Secrets map[string]string `json:"secrets"`
	}
	_ = json.Unmarshal(body, &redeemed2)
	if len(redeemed2.Secrets) != 1 || redeemed2.Secrets["prod/DB_PASS"] != "pg_lease_secret_11111" {
		t.Fatalf("expected only prod/DB_PASS on subset lease redeem, got %+v", redeemed2.Secrets)
	}

	// 5. Different executable (env) must NOT match cmd:psql lease -> enters pending!
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"prod/DB_PASS"},
		"mode":        "cli",
		"command":     []string{"env"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create req3: %d %s", resp.StatusCode, string(body))
	}
	var req3 broker.AccessRequestView
	_ = json.Unmarshal(body, &req3)
	if req3.Status != "pending" {
		t.Fatalf("expected different command (env) to require approval (pending), got %+v", req3)
	}

	// 6. List active leases via GET /v1/leases?active_only=true -> remaining_uses == 1.
	resp, body = h.doJSON(http.MethodGet, "/v1/leases?active_only=true", testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/leases: %d %s", resp.StatusCode, string(body))
	}
	var listResp struct {
		Leases []broker.LeaseView `json:"leases"`
	}
	_ = json.Unmarshal(body, &listResp)
	if len(listResp.Leases) != 1 || listResp.Leases[0].ID != leaseID || listResp.Leases[0].RemainingUses != 1 || !listResp.Leases[0].Active {
		t.Fatalf("unexpected active leases: %+v", listResp.Leases)
	}

	// 7. Revoke lease immediately via POST /v1/leases/:id/revoke.
	resp, body = h.doJSON(http.MethodPost, "/v1/leases/"+leaseID+"/revoke", testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke lease: %d %s", resp.StatusCode, string(body))
	}
	var revokedLease broker.LeaseView
	_ = json.Unmarshal(body, &revokedLease)
	if revokedLease.Active || revokedLease.RevokedAt == nil {
		t.Fatalf("expected inactive revoked lease, got %+v", revokedLease)
	}

	// Subsequent psql request must no longer match the revoked lease.
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"prod/DB_PASS"},
		"mode":        "cli",
		"command":     []string{"psql", "-c", "SELECT 3"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create req4: %d %s", resp.StatusCode, string(body))
	}
	var req4 broker.AccessRequestView
	_ = json.Unmarshal(body, &req4)
	if req4.Status != "pending" {
		t.Fatalf("expected req4 pending after lease revocation, got %+v", req4)
	}

	// 8. Policy allow_lease: false forbids issuing a Lease Grant on prod/ROOT_TOKEN.
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"prod/ROOT_TOKEN"},
		"mode":        "cli",
		"command":     []string{"psql", "-c", "SELECT 1"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create root req: %d %s", resp.StatusCode, string(body))
	}
	var rootReq broker.AccessRequestView
	_ = json.Unmarshal(body, &rootReq)
	if rootReq.AllowLease {
		t.Fatalf("expected allow_lease=false for prod/ROOT_TOKEN")
	}
	resp, body = h.doJSON(http.MethodPost, "/v1/approvals/"+rootReq.ID+"/approve", testApproverToken, map[string]any{
		"grant_mode": "lease",
		"lease_ttl":  "5m",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting lease on allow_lease=false rule, got %d: %s", resp.StatusCode, string(body))
	}

	// Verify audit trail includes request.lease_approved and grant.revoked.
	if got := len(h.auditEventsAsc(broker.AuditEventRequestLeaseApproved)); got != 1 {
		t.Fatalf("expected 1 request.lease_approved audit event, got %d", got)
	}
	if got := len(h.auditEventsAsc(broker.AuditEventGrantRevoked)); got != 1 {
		t.Fatalf("expected 1 grant.revoked audit event, got %d", got)
	}
}

func TestAgentLeasesEndpointStrictlyIsolatedPerAgent(t *testing.T) {
	const leasePolicy = `
policy:
  rules:
    - name: "prod-approval"
      secret_refs: ["prod/*"]
      effect: "require_approval"
`
	h, _ := newLeaseHarness(t, leasePolicy)
	_, keyA := h.createAgent("agent-a", "ops")
	_, keyB := h.createAgent("agent-b", "ops")

	// Issue an active Lease for agent-a.
	resp, body := h.doJSON(http.MethodPost, "/v1/requests", keyA, map[string]any{
		"secret_refs": []string{"prod/DB_PASS"},
		"mode":        "cli",
		"command":     []string{"psql", "-c", "SELECT 1"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create req A: %d %s", resp.StatusCode, string(body))
	}
	var reqA broker.AccessRequestView
	_ = json.Unmarshal(body, &reqA)
	resp, body = h.doJSON(http.MethodPost, "/v1/approvals/"+reqA.ID+"/approve", testApproverToken, map[string]any{
		"grant_mode": "lease",
		"lease_ttl":  "15m",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve req A lease: %d %s", resp.StatusCode, string(body))
	}

	// Agent A sees its own active Lease.
	resp, body = h.doJSON(http.MethodGet, "/v1/agent/leases", keyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/agent/leases A: %d %s", resp.StatusCode, string(body))
	}
	var listA struct {
		Leases []broker.LeaseView `json:"leases"`
	}
	_ = json.Unmarshal(body, &listA)
	if len(listA.Leases) != 1 || listA.Leases[0].AgentName != "agent-a" {
		t.Fatalf("expected 1 lease for agent-a, got %+v", listA.Leases)
	}

	// Agent B must see zero leases (strict cross-agent isolation).
	resp, body = h.doJSON(http.MethodGet, "/v1/agent/leases", keyB, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/agent/leases B: %d %s", resp.StatusCode, string(body))
	}
	var listB struct {
		Leases []broker.LeaseView `json:"leases"`
	}
	_ = json.Unmarshal(body, &listB)
	if len(listB.Leases) != 0 {
		t.Fatalf("expected 0 leases for agent-b, got %+v", listB.Leases)
	}
}

func TestLeaseInterpreterDefaultExactScopeAndNoRiskEscalation(t *testing.T) {
	const leasePolicy = `
policy:
  rules:
    - name: "prod-approval"
      secret_refs: ["prod/*"]
      allow_lease: true
      effect: "require_approval"
`
	h, _ := newLeaseHarness(t, leasePolicy)
	_, agentKey := h.createAgent("interp-agent", "ops")

	// 1. Low-risk interpreter script command gets default exact: scope (not broad cmd:python3).
	resp, body := h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"prod/DB_PASS"},
		"mode":        "cli",
		"command":     []string{"python3", "scripts/sync.py"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create python3 script req: %d %s", resp.StatusCode, string(body))
	}
	var req1 broker.AccessRequestView
	_ = json.Unmarshal(body, &req1)

	resp, body = h.doJSON(http.MethodPost, "/v1/approvals/"+req1.ID+"/approve", testApproverToken, map[string]any{
		"grant_mode": "lease",
		"lease_ttl":  "10m",
		"max_uses":   5,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve lease: %d %s", resp.StatusCode, string(body))
	}
	var approved1 broker.AccessRequestView
	_ = json.Unmarshal(body, &approved1)
	if approved1.Grant == nil || approved1.Grant.ScopeCommandPattern == nil || *approved1.Grant.ScopeCommandPattern != "exact:python3 scripts/sync.py" {
		t.Fatalf("expected exact:python3 scripts/sync.py default scope for interpreter, got %+v", approved1.Grant)
	}

	// Same exact script reuses the lease.
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"prod/DB_PASS"},
		"mode":        "cli",
		"command":     []string{"python3", "scripts/sync.py"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create repeat req: %d %s", resp.StatusCode, string(body))
	}
	var reqRepeat broker.AccessRequestView
	_ = json.Unmarshal(body, &reqRepeat)
	if reqRepeat.Status != "approved" || reqRepeat.ApproverID == nil || *reqRepeat.ApproverID != "lease:"+approved1.Grant.ID {
		t.Fatalf("expected exact repeat to reuse lease, got %+v", reqRepeat)
	}

	// Different python3 script must NOT reuse the exact: lease.
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"prod/DB_PASS"},
		"mode":        "cli",
		"command":     []string{"python3", "scripts/other.py"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create other script req: %d %s", resp.StatusCode, string(body))
	}
	var reqOther broker.AccessRequestView
	_ = json.Unmarshal(body, &reqOther)
	if reqOther.Status != "pending" {
		t.Fatalf("expected different python3 script to stay pending, got %+v", reqOther)
	}

	// 2. Even if an Approver explicitly sets broad cmd:python3 on a low-risk request,
	//    a medium-risk inline python3 -c request must NOT escalate risk by reusing that lease.
	resp, body = h.doJSON(http.MethodPost, "/v1/approvals/"+reqOther.ID+"/approve", testApproverToken, map[string]any{
		"grant_mode":            "lease",
		"lease_ttl":             "10m",
		"max_uses":              5,
		"scope_command_pattern": "cmd:python3",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve broad cmd:python3 lease: %d %s", resp.StatusCode, string(body))
	}

	resp, body = h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"prod/DB_PASS"},
		"mode":        "cli",
		"command":     []string{"python3", "-c", "print('inline')"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create medium-risk inline req: %d %s", resp.StatusCode, string(body))
	}
	var reqMed broker.AccessRequestView
	_ = json.Unmarshal(body, &reqMed)
	if reqMed.Status != "pending" || reqMed.RiskLevel != "medium" {
		t.Fatalf("expected medium-risk inline command not to reuse low-risk lease (must stay pending), got status=%q risk=%q", reqMed.Status, reqMed.RiskLevel)
	}
}
