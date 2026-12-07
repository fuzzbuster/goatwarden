package api_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/api"
	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/policy"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/goatwarden/goatwarden/internal/store/entstore"
	_ "modernc.org/sqlite"
)

const testApproverToken = "appr_super_secret_token_0123456789"

type testHarness struct {
	t        *testing.T
	broker   *broker.Service
	apiSrv   *api.Server
	server   *httptest.Server
	store    store.Store
	dbPath   string
	provider *provider.MemoryProvider
	clock    *clock.FakeClock
}

func newTestHarness(t *testing.T, secrets map[string]map[string]string) *testHarness {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "goatwarden.db")
	st, err := entstore.OpenSQLite(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	mem := provider.NewMemoryProvider(secrets)
	clk := clock.NewFake(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	autoEngine, err := policy.NewEngine([]policy.Rule{
		{Name: "test-auto-all", SecretRefs: []string{"**"}, Effect: policy.DecisionAutoApprove},
	})
	if err != nil {
		t.Fatalf("build auto policy engine: %v", err)
	}

	svc, err := broker.New(broker.Options{
		Store:    st,
		Provider: mem,
		Policy:   autoEngine,
		Clock:    clk,
		Logger:   logger,
		Approvers: []config.ApproverConfig{
			{ID: "alice", Token: testApproverToken},
		},
		RequestDefaultTTL: 5 * time.Minute,
		RequestMaxTTL:     30 * time.Minute,
		GrantTTL:          60 * time.Second,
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

	return &testHarness{
		t:        t,
		broker:   svc,
		apiSrv:   apiSrv,
		server:   srv,
		store:    st,
		dbPath:   dbPath,
		provider: mem,
		clock:    clk,
	}
}

func (h *testHarness) auditEventsAsc(eventTypes ...string) []*store.AuditEvent {
	h.t.Helper()
	res, err := h.store.QueryAuditEvents(context.Background(), store.AuditQueryFilter{
		EventTypes: eventTypes,
		Limit:      200,
	})
	if err != nil {
		h.t.Fatalf("query audit events: %v", err)
	}
	events := append([]*store.AuditEvent(nil), res.Events...)
	slices.Reverse(events)
	return events
}

type insertedAuditRow struct {
	EventType string
	ActorID   string
}

func (h *testHarness) auditRowsInInsertOrder() []insertedAuditRow {
	h.t.Helper()
	db, err := sql.Open("sqlite", "file:"+h.dbPath+"?mode=ro")
	if err != nil {
		h.t.Fatalf("open sqlite for audit rows: %v", err)
	}
	defer func() { _ = db.Close() }()
	rows, err := db.Query("SELECT event_type, actor_id FROM audit_events ORDER BY rowid ASC")
	if err != nil {
		h.t.Fatalf("query audit_events: %v", err)
	}
	defer rows.Close()
	var out []insertedAuditRow
	for rows.Next() {
		var r insertedAuditRow
		if err := rows.Scan(&r.EventType, &r.ActorID); err != nil {
			h.t.Fatalf("scan audit_events row: %v", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		h.t.Fatalf("iterate audit_events rows: %v", err)
	}
	return out
}

func (h *testHarness) countRows(table string) int {
	h.t.Helper()
	db, err := sql.Open("sqlite", "file:"+h.dbPath+"?mode=ro")
	if err != nil {
		h.t.Fatalf("open sqlite for count: %v", err)
	}
	defer func() { _ = db.Close() }()
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&count); err != nil {
		h.t.Fatalf("count rows in %s: %v", table, err)
	}
	return count
}

func (h *testHarness) doJSON(method, path, bearer string, body any) (*http.Response, []byte) {
	h.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			h.t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, h.server.URL+path, reader)
	if err != nil {
		h.t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("do request %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatalf("read response: %v", err)
	}
	return resp, respBody
}

func TestAdminAgentLifecycleAndAuth(t *testing.T) {
	h := newTestHarness(t, nil)

	// Unauthenticated and invalid Approver tokens must be rejected.
	resp, _ := h.doJSON(http.MethodGet, "/v1/admin/agents", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}
	resp, _ = h.doJSON(http.MethodGet, "/v1/admin/agents", "wrong-token", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", resp.StatusCode)
	}

	// Approver creates an Agent and receives its plaintext API key once.
	resp, body := h.doJSON(http.MethodPost, "/v1/admin/agents", testApproverToken, map[string]any{
		"name": "coding-agent",
		"tags": []string{"dev", "ci"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating agent, got %d: %s", resp.StatusCode, string(body))
	}
	var created struct {
		ID        string   `json:"id"`
		Name      string   `json:"name"`
		Tags      []string `json:"tags"`
		KeyPrefix string   `json:"key_prefix"`
		APIKey    string   `json:"api_key"`
	}
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("unmarshal created agent: %v", err)
	}
	if created.ID == "" || created.Name != "coding-agent" || created.APIKey == "" || created.KeyPrefix == "" {
		t.Fatalf("unexpected created agent payload: %+v", created)
	}
	if !strings.HasPrefix(created.APIKey, created.KeyPrefix) {
		t.Fatalf("expected api_key %q to start with key_prefix %q", created.APIKey, created.KeyPrefix)
	}

	// Listing Agents never exposes the plaintext API key or key hash.
	resp, body = h.doJSON(http.MethodGet, "/v1/admin/agents", testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 listing agents, got %d: %s", resp.StatusCode, string(body))
	}
	if strings.Contains(string(body), created.APIKey) {
		t.Fatalf("list agents leaked plaintext api_key")
	}

	// Plaintext API key must never be stored in the SQLite database file.
	rawDB, err := os.ReadFile(h.dbPath)
	if err != nil {
		t.Fatalf("read sqlite file: %v", err)
	}
	if bytes.Contains(rawDB, []byte(created.APIKey)) {
		t.Fatalf("sqlite file contains plaintext agent api_key")
	}

	// Revoking the Agent succeeds and records an immutable Audit Event.
	resp, body = h.doJSON(http.MethodPost, "/v1/admin/agents/"+created.ID+"/revoke", testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 revoking agent, got %d: %s", resp.StatusCode, string(body))
	}

	events := h.auditRowsInInsertOrder()
	if len(events) != 2 || events[0].EventType != "agent.created" || events[1].EventType != "agent.revoked" {
		t.Fatalf("expected [agent.created, agent.revoked], got %+v", events)
	}
	if events[0].ActorID != "alice" || events[1].ActorID != "alice" {
		t.Fatalf("expected approver actor_id alice, got %q / %q", events[0].ActorID, events[1].ActorID)
	}
}

func (h *testHarness) createAgent(name string, tags ...string) (id string, apiKey string) {
	h.t.Helper()
	resp, body := h.doJSON(http.MethodPost, "/v1/admin/agents", testApproverToken, map[string]any{
		"name": name,
		"tags": tags,
	})
	if resp.StatusCode != http.StatusCreated {
		h.t.Fatalf("create agent %q failed (%d): %s", name, resp.StatusCode, string(body))
	}
	var out struct {
		ID     string `json:"id"`
		APIKey string `json:"api_key"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		h.t.Fatalf("unmarshal agent: %v", err)
	}
	return out.ID, out.APIKey
}

func TestAutoApprovedAccessRequestAndRevokedAgentRejection(t *testing.T) {
	h := newTestHarness(t, map[string]map[string]string{
		"prod/billing": {
			"STRIPE_API_KEY": "sk_live_never_persist_me_123456",
		},
	})

	agentID, apiKey := h.createAgent("deploy-agent", "prod")

	resp, body := h.doJSON(http.MethodPost, "/v1/requests", apiKey, map[string]any{
		"secret_refs": []string{"prod/billing/STRIPE_API_KEY"},
		"mode":        "cli",
		"command":     []string{"curl", "https://api.stripe.com/v1/charges"},
		"reason":      "verify billing webhook",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating request, got %d: %s", resp.StatusCode, string(body))
	}

	var reqResp struct {
		ID         string   `json:"id"`
		AgentID    string   `json:"agent_id"`
		SecretRefs []string `json:"secret_refs"`
		Mode       string   `json:"mode"`
		Status     string   `json:"status"`
		Grant      *struct {
			ID            string    `json:"id"`
			Mode          string    `json:"mode"`
			MaxUses       int       `json:"max_uses"`
			RemainingUses int       `json:"remaining_uses"`
			ExpiresAt     time.Time `json:"expires_at"`
		} `json:"grant"`
	}
	if err := json.Unmarshal(body, &reqResp); err != nil {
		t.Fatalf("unmarshal access request: %v", err)
	}
	if reqResp.ID == "" || reqResp.AgentID != agentID || reqResp.Status != "approved" {
		t.Fatalf("unexpected access request response: %+v", reqResp)
	}
	if reqResp.Grant == nil {
		t.Fatalf("expected one_shot grant on auto-approved request")
	}
	if reqResp.Grant.Mode != "one_shot" || reqResp.Grant.MaxUses != 1 || reqResp.Grant.RemainingUses != 1 {
		t.Fatalf("unexpected grant properties: %+v", reqResp.Grant)
	}
	expectedGrantExpiry := h.clock.Now().Add(60 * time.Second)
	if !reqResp.Grant.ExpiresAt.Equal(expectedGrantExpiry) {
		t.Fatalf("expected grant expiry %s, got %s", expectedGrantExpiry, reqResp.Grant.ExpiresAt)
	}

	// Verify request.created and request.auto_approved Audit Events were written.
	events := h.auditRowsInInsertOrder()
	var types []string
	for _, ev := range events {
		types = append(types, ev.EventType)
	}
	want := []string{"agent.created", "request.created", "request.auto_approved"}
	if strings.Join(types, ",") != strings.Join(want, ",") {
		t.Fatalf("expected audit events %v, got %v", want, types)
	}

	// Revoking the Agent immediately blocks subsequent requests with 401.
	resp, _ = h.doJSON(http.MethodPost, "/v1/admin/agents/"+agentID+"/revoke", testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 revoking agent, got %d", resp.StatusCode)
	}
	resp, _ = h.doJSON(http.MethodPost, "/v1/requests", apiKey, map[string]any{
		"secret_refs": []string{"prod/billing/STRIPE_API_KEY"},
		"mode":        "cli",
		"command":     []string{"curl", "https://api.stripe.com/v1/charges"},
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked agent, got %d", resp.StatusCode)
	}
}

func (h *testHarness) createAutoApprovedRequest(apiKey string, secretRefs []string) string {
	h.t.Helper()
	resp, body := h.doJSON(http.MethodPost, "/v1/requests", apiKey, map[string]any{
		"secret_refs": secretRefs,
		"mode":        "api",
		"action":      "sync invoices",
		"reason":      "nightly reconciliation",
	})
	if resp.StatusCode != http.StatusCreated {
		h.t.Fatalf("create request failed (%d): %s", resp.StatusCode, string(body))
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		h.t.Fatalf("unmarshal request: %v", err)
	}
	return out.ID
}

func (h *testHarness) assertZeroPlaintextInSQLite(forbidden ...string) {
	h.t.Helper()
	files := []string{h.dbPath, h.dbPath + "-wal", h.dbPath + "-shm"}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			h.t.Fatalf("read sqlite file %s: %v", f, err)
		}
		for _, secret := range forbidden {
			if bytes.Contains(data, []byte(secret)) {
				h.t.Fatalf("plaintext secret %q found on disk in %s", secret, f)
			}
		}
	}
}

func TestRedeemOneShotGrantJITAndZeroSecretsAtRest(t *testing.T) {
	const stripeSecret = "sk_live_UNIQUE_STRIPE_VALUE_987654321"
	const dbSecret = "pg_pass_UNIQUE_DB_VALUE_123456789"

	h := newTestHarness(t, map[string]map[string]string{
		"prod/billing": {
			"STRIPE_API_KEY": stripeSecret,
			"UNUSED_KEY":     "should_not_be_returned",
		},
		"prod": {
			"DB_PASS": dbSecret,
		},
	})

	_, apiKey := h.createAgent("billing-sync", "prod")
	reqID := h.createAutoApprovedRequest(apiKey, []string{
		"prod/billing/STRIPE_API_KEY",
		"prod/DB_PASS",
	})

	// Redeem returns the exact approved secrets once.
	resp, body := h.doJSON(http.MethodPost, "/v1/requests/"+reqID+"/redeem", apiKey, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on redeem, got %d: %s", resp.StatusCode, string(body))
	}
	var redeemed struct {
		Secrets map[string]string `json:"secrets"`
	}
	if err := json.Unmarshal(body, &redeemed); err != nil {
		t.Fatalf("unmarshal redeem response: %v", err)
	}
	if len(redeemed.Secrets) != 2 ||
		redeemed.Secrets["prod/billing/STRIPE_API_KEY"] != stripeSecret ||
		redeemed.Secrets["prod/DB_PASS"] != dbSecret {
		t.Fatalf("unexpected redeemed secrets: %+v", redeemed.Secrets)
	}

	// Second redemption on the same one_shot Grant must fail with 409 Conflict.
	resp, body = h.doJSON(http.MethodPost, "/v1/requests/"+reqID+"/redeem", apiKey, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on second redeem, got %d: %s", resp.StatusCode, string(body))
	}

	// Verify grant.redeemed Audit Event exists and SQLite contains zero plaintext secrets.
	events := h.auditEventsAsc("grant.redeemed")
	if len(events) != 1 {
		t.Fatalf("expected 1 grant.redeemed audit event, got %d", len(events))
	}
	if events[0].RequestID == nil || *events[0].RequestID != reqID || events[0].GrantID == nil || *events[0].GrantID == "" {
		t.Fatalf("grant.redeemed missing request_id/grant_id: %+v", events[0])
	}

	h.assertZeroPlaintextInSQLite(stripeSecret, dbSecret, "should_not_be_returned")
}

func TestRedeemConcurrentRaceSingleWinner(t *testing.T) {
	const secretVal = "tok_concurrent_race_secret_value"
	h := newTestHarness(t, map[string]map[string]string{
		"prod": {"API_TOKEN": secretVal},
	})

	_, apiKey := h.createAgent("racer-agent")
	reqID := h.createAutoApprovedRequest(apiKey, []string{"prod/API_TOKEN"})

	const workers = 16
	start := make(chan struct{})
	statuses := make([]int, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			<-start
			resp, _ := h.doJSON(http.MethodPost, "/v1/requests/"+reqID+"/redeem", apiKey, nil)
			statuses[idx] = resp.StatusCode
		}(i)
	}
	close(start)
	wg.Wait()

	okCount := 0
	conflictCount := 0
	for _, st := range statuses {
		switch st {
		case http.StatusOK:
			okCount++
		case http.StatusConflict:
			conflictCount++
		default:
			t.Fatalf("unexpected status code in concurrent redeem race: %d", st)
		}
	}
	if okCount != 1 || conflictCount != workers-1 {
		t.Fatalf("expected 1 OK and %d Conflict, got %d OK and %d Conflict", workers-1, okCount, conflictCount)
	}

	events := h.auditEventsAsc("grant.redeemed")
	if len(events) != 1 {
		t.Fatalf("expected exactly 1 grant.redeemed event, got %d", len(events))
	}
	h.assertZeroPlaintextInSQLite(secretVal)
}

func TestRedeemExpiredGrantReturnsConflict(t *testing.T) {
	h := newTestHarness(t, map[string]map[string]string{
		"prod": {"API_TOKEN": "tok_expired_secret"},
	})

	_, apiKey := h.createAgent("slow-agent")
	reqID := h.createAutoApprovedRequest(apiKey, []string{"prod/API_TOKEN"})

	// Advance clock to exactly Grant TTL expiry (60s).
	h.clock.Advance(60 * time.Second)

	resp, body := h.doJSON(http.MethodPost, "/v1/requests/"+reqID+"/redeem", apiKey, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for expired grant, got %d: %s", resp.StatusCode, string(body))
	}

	count := len(h.auditEventsAsc("grant.redeemed"))
	if count != 0 {
		t.Fatalf("expected 0 grant.redeemed events on expired grant, got %d", count)
	}
}

func TestRedeemProviderErrorReturns502WithoutBurningGrant(t *testing.T) {
	const secretVal = "tok_recovered_after_outage_9999"
	h := newTestHarness(t, map[string]map[string]string{
		"prod": {"DB_PASSWORD": secretVal},
	})

	_, apiKey := h.createAgent("resilient-agent")
	reqID := h.createAutoApprovedRequest(apiKey, []string{"prod/DB_PASSWORD"})

	// Simulate Secret Provider outage.
	h.provider.SetError(errors.New("secret provider unavailable"))

	resp, body := h.doJSON(http.MethodPost, "/v1/requests/"+reqID+"/redeem", apiKey, nil)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on secret provider outage, got %d: %s", resp.StatusCode, string(body))
	}
	count := len(h.auditEventsAsc("grant.redeemed"))
	if count != 0 {
		t.Fatalf("expected 0 grant.redeemed events after provider outage, got %d", count)
	}

	// Secret Provider recovers; the same Grant must still be redeemable once!
	h.provider.SetError(nil)
	resp, body = h.doJSON(http.MethodPost, "/v1/requests/"+reqID+"/redeem", apiKey, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on retry after provider recovery, got %d: %s", resp.StatusCode, string(body))
	}
	var out struct {
		Secrets map[string]string `json:"secrets"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("unmarshal retry redeem: %v", err)
	}
	if out.Secrets["prod/DB_PASSWORD"] != secretVal {
		t.Fatalf("expected secret %q, got %q", secretVal, out.Secrets["prod/DB_PASSWORD"])
	}

	// Subsequent redemption after success must now fail with 409.
	resp, _ = h.doJSON(http.MethodPost, "/v1/requests/"+reqID+"/redeem", apiKey, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 after successful redemption, got %d", resp.StatusCode)
	}
	h.assertZeroPlaintextInSQLite(secretVal)
}

func TestRedeemCrossAgentIsolation(t *testing.T) {
	const secretVal = "tok_agent_a_only_secret"
	h := newTestHarness(t, map[string]map[string]string{
		"prod": {"ONLY_A": secretVal},
	})

	_, keyA := h.createAgent("agent-a")
	_, keyB := h.createAgent("agent-b")

	reqID := h.createAutoApprovedRequest(keyA, []string{"prod/ONLY_A"})

	// Agent B must not be able to redeem Agent A's Grant.
	resp, _ := h.doJSON(http.MethodPost, "/v1/requests/"+reqID+"/redeem", keyB, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when another agent tries to redeem, got %d", resp.StatusCode)
	}

	// Agent A's Grant must still be intact and redeemable.
	resp, body := h.doJSON(http.MethodPost, "/v1/requests/"+reqID+"/redeem", keyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for owning agent, got %d: %s", resp.StatusCode, string(body))
	}
}

func TestClientIPExtractedFromXFFBehindTrustedProxy(t *testing.T) {
	h := newTestHarness(t, map[string]map[string]string{
		"prod": {"STRIPE_KEY": "sk_live_test"},
	})
	_, apiKey := h.createAgent("xff-agent")

	payload := `{"secret_refs":["prod/STRIPE_KEY"],"mode":"cli","command":["stripe","charges","list"]}`

	// 1. Proxied from Caddy on internal Docker/private/loopback network: X-Forwarded-For is extracted.
	req, err := http.NewRequest(http.MethodPost, h.server.URL+"/v1/requests", strings.NewReader(payload))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", "203.0.113.42, 172.18.0.2")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /v1/requests: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", resp.StatusCode, string(body))
	}

	var created broker.AccessRequestView
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("unmarshal access request: %v", err)
	}
	if created.ClientIP != "203.0.113.42" {
		t.Fatalf("AccessRequest.client_ip = %q, want %q", created.ClientIP, "203.0.113.42")
	}

	auditResp, auditBody := h.doJSON(http.MethodGet, "/v1/audit?request_id="+created.ID, testApproverToken, nil)
	if auditResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/audit status=%d body=%s", auditResp.StatusCode, string(auditBody))
	}
	var auditList broker.AuditListResponse
	if err := json.Unmarshal(auditBody, &auditList); err != nil {
		t.Fatalf("unmarshal audit events: %v", err)
	}
	if len(auditList.Events) == 0 {
		t.Fatalf("expected audit events for request %s", created.ID)
	}
	for _, ev := range auditList.Events {
		if ev.ClientIP == nil || *ev.ClientIP != "203.0.113.42" {
			t.Fatalf("AuditEvent %s client_ip = %v, want %q", ev.EventType, ev.ClientIP, "203.0.113.42")
		}
	}

	// 2. Direct connection from untrusted public peer ignores spoofed X-Forwarded-For and uses RemoteAddr.
	directReq := httptest.NewRequest(http.MethodPost, "/v1/requests", strings.NewReader(payload))
	directReq.RemoteAddr = "198.51.100.7:54321"
	directReq.Header.Set("Authorization", "Bearer "+apiKey)
	directReq.Header.Set("Content-Type", "application/json")
	directReq.Header.Set("X-Forwarded-For", "203.0.113.99")
	rec := httptest.NewRecorder()
	h.apiSrv.Handler().ServeHTTP(rec, directReq)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for direct request, got %d: %s", rec.Code, rec.Body.String())
	}
	var directCreated broker.AccessRequestView
	if err := json.Unmarshal(rec.Body.Bytes(), &directCreated); err != nil {
		t.Fatalf("unmarshal direct access request: %v", err)
	}
	if directCreated.ClientIP != "198.51.100.7" {
		t.Fatalf("direct untrusted peer AccessRequest.client_ip = %q, want %q", directCreated.ClientIP, "198.51.100.7")
	}

	// 3. Trusted peer without X-Forwarded-For falls back to RemoteAddr.
	noXFFReq := httptest.NewRequest(http.MethodPost, "/v1/requests", strings.NewReader(payload))
	noXFFReq.RemoteAddr = "10.0.0.15:44444"
	noXFFReq.Header.Set("Authorization", "Bearer "+apiKey)
	noXFFReq.Header.Set("Content-Type", "application/json")
	recNoXFF := httptest.NewRecorder()
	h.apiSrv.Handler().ServeHTTP(recNoXFF, noXFFReq)
	if recNoXFF.Code != http.StatusCreated {
		t.Fatalf("expected 201 for no-XFF request, got %d: %s", recNoXFF.Code, recNoXFF.Body.String())
	}
	var noXFFCreated broker.AccessRequestView
	if err := json.Unmarshal(recNoXFF.Body.Bytes(), &noXFFCreated); err != nil {
		t.Fatalf("unmarshal no-XFF access request: %v", err)
	}
	if noXFFCreated.ClientIP != "10.0.0.15" {
		t.Fatalf("no-XFF AccessRequest.client_ip = %q, want %q", noXFFCreated.ClientIP, "10.0.0.15")
	}
}
