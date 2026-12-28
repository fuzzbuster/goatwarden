package api_test

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/api"
	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/goatwarden/goatwarden/internal/store/entstore"
	_ "modernc.org/sqlite"
)

type sseFrame struct {
	Event string
	Data  string
}

func readSSEFrame(r *bufio.Reader) (sseFrame, error) {
	var frame sseFrame
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return frame, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if frame.Event != "" || frame.Data != "" {
				return frame, nil
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if v, ok := strings.CutPrefix(line, "event:"); ok {
			frame.Event = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "data:"); ok {
			if frame.Data != "" {
				frame.Data += "\n"
			}
			frame.Data += strings.TrimSpace(v)
		}
	}
}

func newHardeningHarness(t *testing.T, opts broker.Options) (*approvalHarness, *clock.FakeClock) {
	t.Helper()
	cfg, err := config.Parse([]byte(defaultApprovalPolicyYAML))
	if err != nil {
		t.Fatalf("parse policy yaml: %v", err)
	}
	engine, err := cfg.Policy.BuildEngine()
	if err != nil {
		t.Fatalf("build policy engine: %v", err)
	}

	dbPath := filepath.Join(t.TempDir(), "goatwarden-hardening.db")
	st, err := entstore.OpenSQLite(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	mem := provider.NewMemoryProvider(map[string]map[string]string{
		"dev":  {"REDIS_URL": "redis://dev.local:6379"},
		"prod": {"DB_PASS": "pg_secret_hardening_test"},
	})
	clk := clock.NewFake(time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	notifier := newStubPendingNotifier()

	opts.Store = st
	opts.Provider = mem
	opts.Policy = engine
	opts.Namespaces = []string{"dev", "prod"}
	opts.Clock = clk
	opts.Logger = logger
	opts.Notifier = notifier
	opts.Approvers = []config.ApproverConfig{
		{ID: "alice", Token: testApproverToken},
	}

	svc, err := broker.New(opts)
	if err != nil {
		t.Fatalf("broker.New: %v", err)
	}
	apiSrv, err := api.New(svc, api.Options{Logger: logger, SSEKeepalive: 5 * time.Second})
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

func TestRequestRateLimitingAndRetryAfterRefill(t *testing.T) {
	h, clk := newHardeningHarness(t, broker.Options{
		RequestRateLimitPerMinute: 60,
		RequestRateLimitBurst:     2,
		MaxPendingPerAgent:        10,
	})
	_, agentA := h.createAgent("agent-a", "ops")
	_, agentB := h.createAgent("agent-b", "ops")

	reqBody := map[string]any{
		"secret_refs": []string{"dev/REDIS_URL"},
		"mode":        "api",
		"action":      "ping cache",
	}

	// Burst of 2 succeeds for agent-a.
	for i := range 2 {
		resp, body := h.doJSON(http.MethodPost, "/v1/requests", agentA, reqBody)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("request %d expected 201, got %d: %s", i+1, resp.StatusCode, string(body))
		}
	}

	// 3rd immediate request from agent-a is rate limited with 429 + Retry-After.
	resp, body := h.doJSON(http.MethodPost, "/v1/requests", agentA, reqBody)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 3rd burst request, got %d: %s", resp.StatusCode, string(body))
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}
	if !strings.Contains(string(body), `"rate_limited"`) {
		t.Fatalf("expected rate_limited error code, got %s", string(body))
	}

	// Different Agent (agent-b) has an independent bucket and succeeds.
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", agentB, reqBody)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for independent agent-b, got %d: %s", resp.StatusCode, string(body))
	}

	// Advance clock by 2 seconds (at 60/min = 1 token/sec -> 2 tokens refilled).
	clk.Advance(2 * time.Second)
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", agentA, reqBody)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 after token refill, got %d: %s", resp.StatusCode, string(body))
	}
}

func TestPerAgentPendingQuotaPreventsNotificationFlood(t *testing.T) {
	h, clk := newHardeningHarness(t, broker.Options{
		MaxPendingPerAgent:        2,
		RequestRateLimitPerMinute: -1,
	})
	_, agentKey := h.createAgent("flood-agent", "ops")

	req1 := h.createPendingRequest(agentKey, []string{"prod/DB_PASS"}, 60)
	_ = h.createPendingRequest(agentKey, []string{"prod/DB_PASS"}, 120)

	// 3rd pending request hits quota and returns 429 without emitting a 3rd notification.
	resp, body := h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"prod/DB_PASS"},
		"mode":        "cli",
		"command":     []string{"psql", "-c", "SELECT 1"},
	})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 3rd pending request, got %d: %s", resp.StatusCode, string(body))
	}
	if !strings.Contains(string(body), `"too_many_pending"`) {
		t.Fatalf("expected too_many_pending error code, got %s", string(body))
	}

	// Approving req1 frees a pending slot immediately.
	resp, body = h.doJSON(http.MethodPost, "/v1/approvals/"+req1.ID+"/approve", testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 approving req1, got %d: %s", resp.StatusCode, string(body))
	}
	_ = h.createPendingRequest(agentKey, []string{"prod/DB_PASS"}, 120)

	// Advancing past TTL frees expired pending requests from the quota even before a sweep.
	clk.Advance(3 * time.Minute)
	_ = h.createPendingRequest(agentKey, []string{"prod/DB_PASS"}, 120)
}

func TestCompleteRequestIsIdempotentAndRejectsDuplicateSpam(t *testing.T) {
	h, _ := newHardeningHarness(t, broker.Options{RequestRateLimitPerMinute: -1})
	_, agentKey := h.createAgent("runner", "ops")

	resp, body := h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"dev/REDIS_URL"},
		"mode":        "cli",
		"command":     []string{"redis-cli", "ping"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create request: %d %s", resp.StatusCode, string(body))
	}
	var created broker.AccessRequestView
	_ = json.Unmarshal(body, &created)

	resp, body = h.doJSON(http.MethodPost, "/v1/requests/"+created.ID+"/complete", agentKey, map[string]any{
		"exit_code":   0,
		"duration_ms": 42,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first /complete expected 200, got %d: %s", resp.StatusCode, string(body))
	}

	// Second /complete must be rejected with 409 already_completed and write no extra Audit Event.
	resp, body = h.doJSON(http.MethodPost, "/v1/requests/"+created.ID+"/complete", agentKey, map[string]any{
		"exit_code":   1,
		"duration_ms": 99,
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("second /complete expected 409, got %d: %s", resp.StatusCode, string(body))
	}
	if !strings.Contains(string(body), `"already_completed"`) {
		t.Fatalf("expected already_completed error code, got %s", string(body))
	}
	if got := len(h.auditEventsAsc("command.completed")); got != 1 {
		t.Fatalf("expected exactly 1 command.completed audit event, got %d", got)
	}
}

func TestAuditVerifyEndpointAndHashChainExposure(t *testing.T) {
	h, _ := newHardeningHarness(t, broker.Options{RequestRateLimitPerMinute: -1})
	_, agentKey := h.createAgent("audit-agent", "ops")

	resp, body := h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"dev/REDIS_URL"},
		"mode":        "api",
		"action":      "verify audit chain",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create request: %d %s", resp.StatusCode, string(body))
	}

	// Verify GET /v1/audit exposes seq, prev_hash, event_hash.
	resp, body = h.doJSON(http.MethodGet, "/v1/audit", testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/audit: %d %s", resp.StatusCode, string(body))
	}
	var auditResp broker.AuditListResponse
	if err := json.Unmarshal(body, &auditResp); err != nil {
		t.Fatalf("unmarshal audit list: %v", err)
	}
	if len(auditResp.Events) < 3 {
		t.Fatalf("expected at least 3 audit events, got %d", len(auditResp.Events))
	}
	for _, ev := range auditResp.Events {
		if ev.Seq == nil || *ev.Seq < 1 || ev.PrevHash == "" || ev.EventHash == "" {
			t.Fatalf("audit event missing hash chain metadata: %+v", ev)
		}
	}

	// GET /v1/audit/verify reports valid chain.
	resp, body = h.doJSON(http.MethodGet, "/v1/audit/verify", testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/audit/verify: %d %s", resp.StatusCode, string(body))
	}
	var ver store.AuditChainVerification
	if err := json.Unmarshal(body, &ver); err != nil {
		t.Fatalf("unmarshal verify response: %v", err)
	}
	if !ver.Valid || ver.TotalEvents != len(auditResp.Events) || ver.CheckedEvents != ver.TotalEvents {
		t.Fatalf("expected valid verification, got %+v", ver)
	}

	// Tamper with a row directly in SQLite -> /v1/audit/verify reports invalid.
	rawDB, err := sql.Open("sqlite", "file:"+h.dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = rawDB.Close() }()
	if _, err := rawDB.Exec(`UPDATE audit_events SET actor_id = 'evil' WHERE seq = 2`); err != nil {
		t.Fatalf("tamper audit event: %v", err)
	}

	resp, body = h.doJSON(http.MethodGet, "/v1/audit/verify", testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/audit/verify after tamper: %d %s", resp.StatusCode, string(body))
	}
	if err := json.Unmarshal(body, &ver); err != nil {
		t.Fatalf("unmarshal tampered verify response: %v", err)
	}
	if ver.Valid || ver.BrokenSeq != 2 {
		t.Fatalf("expected broken chain at seq 2, got %+v", ver)
	}
}

func TestAgentRequestSSEAndApproverQueueSSE(t *testing.T) {
	h, _ := newHardeningHarness(t, broker.Options{RequestRateLimitPerMinute: -1})
	_, agentKey := h.createAgent("sse-agent", "ops")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Connect Approver queue SSE first.
	approverSSEReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, h.server.URL+"/v1/approvals/events", nil)
	approverSSEReq.Header.Set("Authorization", "Bearer "+testApproverToken)
	approverSSEResp, err := http.DefaultClient.Do(approverSSEReq)
	if err != nil {
		t.Fatalf("connect approver SSE: %v", err)
	}
	defer approverSSEResp.Body.Close()
	if approverSSEResp.StatusCode != http.StatusOK || !strings.Contains(approverSSEResp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("unexpected approver SSE response: status=%d ct=%q", approverSSEResp.StatusCode, approverSSEResp.Header.Get("Content-Type"))
	}
	approverReader := bufio.NewReader(approverSSEResp.Body)
	connFrame, err := readSSEFrame(approverReader)
	if err != nil || connFrame.Event != "connected" {
		t.Fatalf("expected connected SSE frame, got %+v (err=%v)", connFrame, err)
	}

	// 2. Create a pending Access Request -> Approver SSE receives request.created.
	pending := h.createPendingRequest(agentKey, []string{"prod/DB_PASS"}, 300)

	createdFrame, err := readSSEFrame(approverReader)
	if err != nil || createdFrame.Event != "approval_update" {
		t.Fatalf("expected approval_update frame on create, got %+v (err=%v)", createdFrame, err)
	}
	var queueEv broker.ApprovalQueueEvent
	if err := json.Unmarshal([]byte(createdFrame.Data), &queueEv); err != nil {
		t.Fatalf("unmarshal queue event: %v", err)
	}
	if queueEv.RequestID != pending.ID || queueEv.Status != "pending" || queueEv.Event != broker.AuditEventRequestCreated {
		t.Fatalf("unexpected queue create event: %+v", queueEv)
	}

	// 3. Connect Agent request SSE -> receives initial pending snapshot.
	agentSSEReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, h.server.URL+"/v1/requests/"+pending.ID+"/events", nil)
	agentSSEReq.Header.Set("Authorization", "Bearer "+agentKey)
	agentSSEResp, err := http.DefaultClient.Do(agentSSEReq)
	if err != nil {
		t.Fatalf("connect agent SSE: %v", err)
	}
	defer agentSSEResp.Body.Close()
	if agentSSEResp.StatusCode != http.StatusOK {
		t.Fatalf("agent SSE status = %d, want 200", agentSSEResp.StatusCode)
	}
	agentReader := bufio.NewReader(agentSSEResp.Body)
	firstFrame, err := readSSEFrame(agentReader)
	if err != nil || firstFrame.Event != "status" {
		t.Fatalf("expected initial status SSE frame, got %+v (err=%v)", firstFrame, err)
	}
	var firstView broker.AccessRequestView
	if err := json.Unmarshal([]byte(firstFrame.Data), &firstView); err != nil || firstView.Status != "pending" {
		t.Fatalf("expected pending initial SSE view, got %+v (err=%v)", firstView, err)
	}
	if !firstView.AllowLease || firstView.AllowLease != pending.AllowLease || firstView.MaxLeaseTTLSeconds != pending.MaxLeaseTTLSeconds {
		t.Fatalf("pending SSE differs from creation: created=%+v stream=%+v", pending, firstView)
	}

	// 4. Approve the request -> Agent SSE receives approved snapshot and closes; Approver SSE receives request.approved.
	resp, body := h.doJSON(http.MethodPost, "/v1/approvals/"+pending.ID+"/approve", testApproverToken, map[string]any{"note": "approved via test"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve request: %d %s", resp.StatusCode, string(body))
	}

	secondFrame, err := readSSEFrame(agentReader)
	if err != nil || secondFrame.Event != "status" {
		t.Fatalf("expected approved status SSE frame, got %+v (err=%v)", secondFrame, err)
	}
	var secondView broker.AccessRequestView
	if err := json.Unmarshal([]byte(secondFrame.Data), &secondView); err != nil || secondView.Status != "approved" {
		t.Fatalf("expected approved SSE view, got %+v (err=%v)", secondView, err)
	}
	if secondView.ApprovalSource != "human" || secondView.Grant == nil || secondView.Grant.Mode != "one_shot" {
		t.Fatalf("approved SSE lost decision source or grant mode: %+v", secondView)
	}
	// Stream should close cleanly after terminal transition.
	if _, err := readSSEFrame(agentReader); err != io.EOF {
		t.Fatalf("expected EOF after terminal SSE status, got %v", err)
	}

	approvedFrame, err := readSSEFrame(approverReader)
	if err != nil || approvedFrame.Event != "approval_update" {
		t.Fatalf("expected approval_update frame on approve, got %+v (err=%v)", approvedFrame, err)
	}
	if err := json.Unmarshal([]byte(approvedFrame.Data), &queueEv); err != nil || queueEv.Status != "approved" {
		t.Fatalf("expected approved queue event, got %+v (err=%v)", queueEv, err)
	}
}
