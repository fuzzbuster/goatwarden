package notifier_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/api"
	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/notifier"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/store/entstore"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type brokerNotifierHarness struct {
	server        *httptest.Server
	approverToken string
	agentKey      string
	clk           *clock.FakeClock
	logs          *syncBuffer
}

func newBrokerNotifierHarness(t *testing.T, pendingNotifier broker.PendingNotifier, clk *clock.FakeClock, logBuf *syncBuffer) *brokerNotifierHarness {
	t.Helper()

	cfg, err := config.Parse([]byte(`
policy:
  rules:
    - name: "deny-blocked"
      secret_refs: ["prod/FORBIDDEN"]
      effect: "deny"
    - name: "auto-dev"
      secret_refs: ["dev/*"]
      effect: "auto_approve"
    - name: "approve-prod"
      secret_refs: ["prod/*"]
      effect: "require_approval"
`))
	if err != nil {
		t.Fatalf("parse policy yaml: %v", err)
	}
	engine, err := cfg.Policy.BuildEngine()
	if err != nil {
		t.Fatalf("build policy engine: %v", err)
	}

	dbPath := filepath.Join(t.TempDir(), "goatwarden-notifier.db")
	st, err := entstore.OpenSQLite(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	mem := provider.NewMemoryProvider(map[string]map[string]string{
		"dev":  {"REDIS_URL": "redis://dev.local:6379"},
		"prod": {"STRIPE_KEY": "sk_live_never_in_notification", "FORBIDDEN": "nope"},
	})

	approverToken := "appr_notifier_test_token_12345"
	logger := slog.New(slog.NewJSONHandler(logBuf, nil))

	svc, err := broker.New(broker.Options{
		Store:             st,
		Provider:          mem,
		Policy:            engine,
		Namespaces:        []string{"dev", "prod"},
		Clock:             clk,
		Logger:            logger,
		Notifier:          pendingNotifier,
		Approvers:         []config.ApproverConfig{{ID: "alice", Token: approverToken}},
		RequestDefaultTTL: 5 * time.Minute,
		RequestMaxTTL:     30 * time.Minute,
		GrantTTL:          60 * time.Second,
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

	// Create an Agent via Admin REST API seam.
	createBody := `{"name":"ops-agent","tags":["ops"]}`
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/admin/agents", strings.NewReader(createBody))
	if err != nil {
		t.Fatalf("new create agent request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+approverToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("create agent: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("create agent status = %d: %s", resp.StatusCode, string(body))
	}
	var created struct {
		APIKey string `json:"api_key"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatalf("decode agent response: %v", err)
	}

	return &brokerNotifierHarness{
		server:        srv,
		approverToken: approverToken,
		agentKey:      created.APIKey,
		clk:           clk,
		logs:          logBuf,
	}
}

func (h *brokerNotifierHarness) submitAccessRequest(t *testing.T, body map[string]any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, h.server.URL+"/v1/requests", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+h.agentKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /v1/requests: %v", err)
	}
	defer resp.Body.Close()
	var parsed map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&parsed)
	return resp.StatusCode, parsed
}

func TestBrokerHTTPSeamTriggersFanOutOnlyForPendingRequests(t *testing.T) {
	type capturedWebhook struct {
		Body []byte
		Sig  string
	}

	webhookCh := make(chan capturedWebhook, 8)
	telegramCh := make(chan string, 8)
	feishuCh := make(chan []byte, 8)

	fakeEndpoints := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.URL.Path == "/webhook":
			webhookCh <- capturedWebhook{Body: body, Sig: r.Header.Get("X-Goatwarden-Signature-256")}
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/bot777:INTEGRATION_TOKEN/sendMessage":
			telegramCh <- string(body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case r.URL.Path == "/feishu":
			feishuCh <- body
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer fakeEndpoints.Close()

	fixedTime := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	clk := clock.NewFake(fixedTime)
	logBuf := &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(logBuf, nil))

	whSecret := "whsec_broker_seam"
	fsSecret := "feishu_broker_seam"

	wh, err := notifier.NewWebhookNotifier(notifier.WebhookOptions{
		Name:   "generic-webhook",
		URL:    fakeEndpoints.URL + "/webhook",
		Secret: whSecret,
	})
	if err != nil {
		t.Fatalf("NewWebhookNotifier: %v", err)
	}
	tg, err := notifier.NewTelegramNotifier(notifier.TelegramOptions{
		BotToken:   "777:INTEGRATION_TOKEN",
		ChatIDs:    []string{"999001"},
		APIBaseURL: fakeEndpoints.URL,
	})
	if err != nil {
		t.Fatalf("NewTelegramNotifier: %v", err)
	}
	fs, err := notifier.NewFeishuNotifier(notifier.FeishuOptions{
		WebhookURL: fakeEndpoints.URL + "/feishu",
		Secret:     fsSecret,
		Clock:      clk,
	})
	if err != nil {
		t.Fatalf("NewFeishuNotifier: %v", err)
	}

	dispatcher := notifier.NewDispatcher(notifier.DispatcherOptions{
		ExternalURL: "https://approvals.goatwarden.internal",
		Notifiers:   []notifier.Notifier{wh, tg, fs},
		Timeout:     2 * time.Second,
		Logger:      logger,
	})

	h := newBrokerNotifierHarness(t, dispatcher, clk, logBuf)

	// 1. auto_approve request must NOT trigger outbound approval notifications.
	status, autoResp := h.submitAccessRequest(t, map[string]any{
		"secret_refs": []string{"dev/REDIS_URL"},
		"mode":        "cli",
		"command":     []string{"redis-cli", "ping"},
	})
	if status != http.StatusCreated || autoResp["status"] != "approved" {
		t.Fatalf("auto_approve response: status=%d body=%v", status, autoResp)
	}

	// 2. deny request must NOT trigger outbound approval notifications.
	status, _ = h.submitAccessRequest(t, map[string]any{
		"secret_refs": []string{"prod/FORBIDDEN"},
		"mode":        "cli",
		"command":     []string{"env"},
	})
	if status != http.StatusForbidden {
		t.Fatalf("expected 403 for denied request, got %d", status)
	}

	// 3. require_approval (pending) request MUST fan out to all three Notifiers.
	status, pendingResp := h.submitAccessRequest(t, map[string]any{
		"secret_refs": []string{"prod/STRIPE_KEY"},
		"mode":        "cli",
		"command":     []string{"stripe", "charges", "list"},
		"reason":      "Audit Q4 billing discrepancies",
	})
	if status != http.StatusCreated || pendingResp["status"] != "pending" {
		t.Fatalf("pending response: status=%d body=%v", status, pendingResp)
	}
	reqID, _ := pendingResp["id"].(string)
	wantApprovalURL := "https://approvals.goatwarden.internal/approvals/" + reqID

	// Verify Generic Webhook delivery + HMAC signature + zero secret values.
	var gotWH capturedWebhook
	select {
	case gotWH = <-webhookCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for webhook notification")
	}
	if strings.Contains(string(gotWH.Body), "sk_live_never_in_notification") {
		t.Fatalf("webhook payload leaked plaintext secret value")
	}
	mac := hmac.New(sha256.New, []byte(whSecret))
	mac.Write(gotWH.Body)
	if wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil)); gotWH.Sig != wantSig {
		t.Fatalf("webhook signature = %q, want %q", gotWH.Sig, wantSig)
	}
	var whJSON map[string]any
	if err := json.Unmarshal(gotWH.Body, &whJSON); err != nil {
		t.Fatalf("unmarshal webhook body: %v", err)
	}
	if whJSON["request_id"] != reqID || whJSON["agent_name"] != "ops-agent" || whJSON["approval_url"] != wantApprovalURL {
		t.Fatalf("unexpected webhook payload: %v", whJSON)
	}

	// Verify Telegram delivery.
	var gotTG string
	select {
	case gotTG = <-telegramCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for telegram notification")
	}
	for _, want := range []string{"999001", "ops-agent", "prod/STRIPE_KEY", "stripe charges list", "Audit Q4 billing discrepancies", wantApprovalURL} {
		if !strings.Contains(gotTG, want) {
			t.Fatalf("telegram payload missing %q: %s", want, gotTG)
		}
	}

	// Verify Feishu delivery + deterministic signature.
	var gotFS []byte
	select {
	case gotFS = <-feishuCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for feishu notification")
	}
	var fsEnv struct {
		Timestamp string          `json:"timestamp"`
		Sign      string          `json:"sign"`
		MsgType   string          `json:"msg_type"`
		Card      json.RawMessage `json:"card"`
	}
	if err := json.Unmarshal(gotFS, &fsEnv); err != nil {
		t.Fatalf("unmarshal feishu body: %v", err)
	}
	const wantTS = "1796119200"
	fsMac := hmac.New(sha256.New, []byte(wantTS+"\n"+fsSecret))
	wantFSSign := base64.StdEncoding.EncodeToString(fsMac.Sum(nil))
	if fsEnv.Timestamp != wantTS || fsEnv.Sign != wantFSSign {
		t.Fatalf("feishu signature mismatch: ts=%q sign=%q wantSign=%q", fsEnv.Timestamp, fsEnv.Sign, wantFSSign)
	}
	if !strings.Contains(string(fsEnv.Card), wantApprovalURL) || !strings.Contains(string(fsEnv.Card), "prod/STRIPE_KEY") {
		t.Fatalf("feishu card missing expected fields: %s", string(fsEnv.Card))
	}

	// Confirm no extra notifications arrived from the auto_approve or deny requests.
	select {
	case extra := <-webhookCh:
		t.Fatalf("unexpected extra webhook notification: %s", string(extra.Body))
	case extra := <-telegramCh:
		t.Fatalf("unexpected extra telegram notification: %s", extra)
	case extra := <-feishuCh:
		t.Fatalf("unexpected extra feishu notification: %s", string(extra))
	case <-time.After(50 * time.Millisecond):
	}
}

func TestBrokerHTTPSeamSlowAndFailingNotifiersNeverBlockOrFailRequestCreation(t *testing.T) {
	releaseSlow := make(chan struct{})
	healthyCh := make(chan string, 2)

	fakeEndpoints := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/slow":
			select {
			case <-releaseSlow:
			case <-r.Context().Done():
			}
			w.WriteHeader(http.StatusOK)
		case "/fail":
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		case "/healthy":
			body, _ := io.ReadAll(r.Body)
			healthyCh <- string(body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
		}
	}))
	t.Cleanup(func() {
		close(releaseSlow)
		fakeEndpoints.Close()
	})

	clk := clock.NewFake(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	logBuf := &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(logBuf, nil))

	slowWH, err := notifier.NewWebhookNotifier(notifier.WebhookOptions{
		Name:    "slow-webhook",
		URL:     fakeEndpoints.URL + "/slow",
		Timeout: 150 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWebhookNotifier slow: %v", err)
	}
	failWH, err := notifier.NewWebhookNotifier(notifier.WebhookOptions{
		Name:    "failing-webhook",
		URL:     fakeEndpoints.URL + "/fail",
		Timeout: 150 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWebhookNotifier fail: %v", err)
	}
	healthyFS, err := notifier.NewFeishuNotifier(notifier.FeishuOptions{
		Name:       "healthy-feishu",
		WebhookURL: fakeEndpoints.URL + "/healthy",
		Clock:      clk,
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewFeishuNotifier healthy: %v", err)
	}

	dispatcher := notifier.NewDispatcher(notifier.DispatcherOptions{
		ExternalURL: "https://gw.example.com",
		Notifiers:   []notifier.Notifier{slowWH, failWH, healthyFS},
		Timeout:     200 * time.Millisecond,
		Logger:      logger,
	})

	h := newBrokerNotifierHarness(t, dispatcher, clk, logBuf)

	start := time.Now()
	status, respBody := h.submitAccessRequest(t, map[string]any{
		"secret_refs": []string{"prod/STRIPE_KEY"},
		"mode":        "api",
		"action":      "Create refund",
		"reason":      "Customer dispute",
	})
	elapsed := time.Since(start)

	if status != http.StatusCreated {
		t.Fatalf("POST /v1/requests status = %d, want 201 (body=%v)", status, respBody)
	}
	if respBody["status"] != "pending" {
		t.Fatalf("expected status pending, got %v", respBody["status"])
	}
	if elapsed > 120*time.Millisecond {
		t.Fatalf("POST /v1/requests blocked on slow/failing notifiers (%s)", elapsed)
	}

	reqID, _ := respBody["id"].(string)

	// Healthy Feishu notifier still receives the pending Access Request promptly.
	select {
	case fsPayload := <-healthyCh:
		if !strings.Contains(fsPayload, "https://gw.example.com/approvals/"+reqID) {
			t.Fatalf("healthy notifier payload missing approval link: %s", fsPayload)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for healthy notifier delivery")
	}

	// Verify the Access Request persisted cleanly and is visible on Admin Approvals API.
	getReq, _ := http.NewRequest(http.MethodGet, h.server.URL+"/v1/approvals/"+reqID, nil)
	getReq.Header.Set("Authorization", "Bearer "+h.approverToken)
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatalf("GET /v1/approvals/%s: %v", reqID, err)
	}
	defer getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/approvals/%s status = %d, want 200", reqID, getResp.StatusCode)
	}

	// Wait briefly for the slow notifier's bounded timeout (150ms) to finish and emit slog errors.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		logs := logBuf.String()
		if strings.Contains(logs, "failing-webhook") && strings.Contains(logs, "slow-webhook") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	logs := logBuf.String()
	if !strings.Contains(logs, "failing-webhook") || !strings.Contains(logs, "slow-webhook") {
		t.Fatalf("expected slog output to record both failing-webhook and slow-webhook errors, got:\n%s", logs)
	}
}

type deadlineCapturingNotifier struct {
	dispatchTimeout time.Duration
	remainingCh     chan time.Duration
}

func (n *deadlineCapturingNotifier) DispatchTimeout() time.Duration {
	return n.dispatchTimeout
}

func (n *deadlineCapturingNotifier) NotifyPending(ctx context.Context, _ broker.PendingRequestEvent) error {
	dl, ok := ctx.Deadline()
	if !ok {
		n.remainingCh <- 0
		return nil
	}
	n.remainingCh <- time.Until(dl)
	return nil
}

func TestBrokerRespectsNotifierDispatchTimeoutBeyondTenSeconds(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	logBuf := &syncBuffer{}

	capNotifier := &deadlineCapturingNotifier{
		dispatchTimeout: 25 * time.Second,
		remainingCh:     make(chan time.Duration, 1),
	}

	h := newBrokerNotifierHarness(t, capNotifier, clk, logBuf)
	status, _ := h.submitAccessRequest(t, map[string]any{
		"secret_refs": []string{"prod/STRIPE_KEY"},
		"mode":        "cli",
		"command":     []string{"stripe", "charges", "list"},
	})
	if status != http.StatusCreated {
		t.Fatalf("POST /v1/requests status = %d, want 201", status)
	}

	select {
	case rem := <-capNotifier.remainingCh:
		if rem < 20*time.Second {
			t.Fatalf("Broker passed notify context with remaining deadline %s, want >= 20s (must not truncate to 10s)", rem)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for NotifyPending invocation")
	}
}
