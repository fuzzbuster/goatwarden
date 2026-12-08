package imchannel_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/imchannel"
	"github.com/goatwarden/goatwarden/internal/policy"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/goatwarden/goatwarden/internal/store/entstore"
	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"
)

func TestTelegramCallbackDataEncodingFits64Bytes(t *testing.T) {
	reqID := "550e8400-e29b-41d4-a716-446655440000"
	for _, tc := range []struct {
		action    string
		ttl       time.Duration
		wantMode  string
		wantAppr  bool
		wantLease time.Duration
	}{
		{"approve", 0, "one_shot", true, 0},
		{"deny", 0, "", false, 0},
		{"lease", 15 * time.Minute, "lease", true, 15 * time.Minute},
		{"lease", time.Hour, "lease", true, time.Hour},
	} {
		data := imchannel.EncodeTelegramCallbackData(tc.action, tc.ttl, reqID)
		if len(data) > 64 {
			t.Fatalf("callback_data %q exceeds Telegram 64-byte limit (%d bytes)", data, len(data))
		}
		appr, mode, ttl, gotID, ok := imchannel.ParseTelegramCallbackData(data)
		if !ok || appr != tc.wantAppr || mode != tc.wantMode || ttl != tc.wantLease || gotID != reqID {
			t.Fatalf("ParseTelegramCallbackData(%q) = (%v,%q,%v,%q,%v)", data, appr, mode, ttl, gotID, ok)
		}
	}
}

func TestStandardWebhookOutboundAndInboundCallbackVerification(t *testing.T) {
	const rawSecret = "whsec_c2VjcmV0X2tleV9mb3Jfc3RhbmRhcmRfd2ViaG9va3M="

	// 1. Verify outbound StandardWebhookChannel emits valid Standard Webhooks headers + legacy HMAC.
	var (
		gotHeaders http.Header
		gotBody    []byte
	)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	clk := clock.RealClock{}
	whCh, err := imchannel.NewStandardWebhookChannel(imchannel.StandardWebhookOptions{
		URL:    receiver.URL,
		Secret: rawSecret,
		Clock:  clk,
	})
	if err != nil {
		t.Fatalf("NewStandardWebhookChannel: %v", err)
	}
	if _, err := whCh.SendApproval(context.Background(), imchannel.ApprovalPrompt{
		RequestID:   "req-sw-1",
		AgentID:     "ag-1",
		AgentName:   "ops",
		SecretRefs:  []string{"prod/KEY"},
		Mode:        "cli",
		Command:     []string{"./sync.sh"},
		ApprovalURL: "https://gw.example/approvals/req-sw-1",
		ExpiresAt:   time.Now().Add(5 * time.Minute),
		CreatedAt:   time.Now(),
	}); err != nil {
		t.Fatalf("SendApproval: %v", err)
	}
	verifier, err := standardwebhooks.NewWebhook(rawSecret)
	if err != nil {
		t.Fatalf("standardwebhooks.NewWebhook: %v", err)
	}
	if err := verifier.Verify(gotBody, gotHeaders); err != nil {
		t.Fatalf("Standard Webhooks Verify failed on outbound payload: %v", err)
	}
	if gotHeaders.Get("X-Goatwarden-Signature-256") == "" {
		t.Fatalf("expected legacy X-Goatwarden-Signature-256 preserved")
	}

	// 2. Verify inbound StandardWebhookCallbackHandler approves Lease when signed validly.
	ctx := context.Background()
	st, err := entstore.OpenSQLite(ctx, filepath.Join(t.TempDir(), "sw.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	eng, _ := policy.NewEngine([]policy.Rule{
		{Name: "prod", SecretRefs: []string{"prod/*"}, Effect: policy.DecisionRequireApproval},
	})
	svc, err := broker.New(broker.Options{
		Store:      st,
		Provider:   provider.NewMemoryProvider(map[string]map[string]string{"prod": {"KEY": "val"}}),
		Policy:     eng,
		Namespaces: []string{"prod"},
		Clock:      clk,
		Logger:     slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Approvers:  []config.ApproverConfig{{ID: "alice", Token: "tok-alice"}},
	})
	if err != nil {
		t.Fatalf("broker.New: %v", err)
	}
	coord, err := imchannel.NewCoordinator(imchannel.CoordinatorOptions{
		Service:      svc,
		Store:        st,
		Clock:        clk,
		Logger:       slog.New(slog.NewJSONHandler(io.Discard, nil)),
		ExternalURL:  "https://gw.example",
		AllowedUsers: map[string]map[string]string{"webhook": {"ext-alice": "alice"}},
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	createdAg, _ := svc.CreateAgent(ctx, broker.CreateAgentInput{Name: "ag", ApproverID: "alice"})
	ag, _ := svc.AuthenticateAgent(ctx, createdAg.APIKey)
	req, err := svc.CreateRequest(ctx, ag, broker.CreateRequestInput{
		SecretRefs: []string{"prod/KEY"},
		Mode:       "cli",
		Command:    []string{"psql", "-c", "SELECT 1"},
	})
	if err != nil {
		t.Fatalf("CreateRequest: %v", err)
	}

	cbHandler, err := coord.StandardWebhookCallbackHandler(rawSecret)
	if err != nil {
		t.Fatalf("StandardWebhookCallbackHandler: %v", err)
	}

	// Unsigned request must be rejected with 401.
	badRec := httptest.NewRecorder()
	cbHandler.ServeHTTP(badRec, httptest.NewRequest(http.MethodPost, "/v1/callbacks/webhook", strings.NewReader(`{}`)))
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned callback expected 401, got %d", badRec.Code)
	}

	// Signed callback from authorized user approves Lease.
	cbPayload, _ := json.Marshal(map[string]any{
		"request_id":       req.ID,
		"action":           "approve",
		"approver_user_id": "ext-alice",
		"grant_mode":       "lease",
		"lease_ttl":        "15m",
	})
	now := time.Now().UTC()
	sig, _ := verifier.Sign("msg_cb_1", now, cbPayload)
	okReq := httptest.NewRequest(http.MethodPost, "/v1/callbacks/webhook", bytes.NewReader(cbPayload))
	okReq.Header.Set(standardwebhooks.HeaderWebhookID, "msg_cb_1")
	okReq.Header.Set(standardwebhooks.HeaderWebhookTimestamp, strconv.FormatInt(now.Unix(), 10))
	okReq.Header.Set(standardwebhooks.HeaderWebhookSignature, sig)
	okRec := httptest.NewRecorder()
	cbHandler.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("signed standard webhook callback expected 200, got %d: %s", okRec.Code, okRec.Body.String())
	}
	var cbBody map[string]any
	if err := json.Unmarshal(okRec.Body.Bytes(), &cbBody); err != nil {
		t.Fatalf("unmarshal callback response: %v", err)
	}
	if cbBody["authorized"] != true || cbBody["applied"] != true {
		t.Fatalf("expected snake_case authorized/applied=true in callback response, got %s", okRec.Body.String())
	}

	updated, _ := svc.GetApproval(ctx, req.ID)
	if updated.Status != "approved" || updated.Grant == nil || updated.Grant.Mode != "lease" {
		t.Fatalf("expected approved lease grant, got %+v", updated)
	}
}

func TestTelegramAndFeishuInteractiveCallbacksAndCrossChannelSync(t *testing.T) {
	ctx := context.Background()

	// Mock Telegram Bot API server.
	var (
		tgMu             sync.Mutex
		tgSentCount      int
		tgAnsweredTexts  []string
		tgEditedMessages []string
		tgEditedDone     = make(chan struct{}, 4)
	)
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			tgMu.Lock()
			tgSentCount++
			msgID := 1000 + tgSentCount
			tgMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     true,
				"result": map[string]any{"message_id": msgID},
			})
		case strings.HasSuffix(r.URL.Path, "/answerCallbackQuery"):
			var p struct {
				Text string `json:"text"`
			}
			_ = json.Unmarshal(body, &p)
			tgMu.Lock()
			tgAnsweredTexts = append(tgAnsweredTexts, p.Text)
			tgMu.Unlock()
			_, _ = w.Write([]byte(`{"ok":true}`))
		case strings.HasSuffix(r.URL.Path, "/editMessageText"):
			var p struct {
				Text string `json:"text"`
			}
			_ = json.Unmarshal(body, &p)
			tgMu.Lock()
			tgEditedMessages = append(tgEditedMessages, p.Text)
			tgMu.Unlock()
			select {
			case tgEditedDone <- struct{}{}:
			default:
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer tgSrv.Close()

	// Mock Feishu Open API server (used by official larksuite/oapi-sdk-go/v3!).
	var (
		fsMu          sync.Mutex
		fsSentCards   []string
		fsPatchedIDs  []string
		fsPatchedDone = make(chan struct{}, 4)
		fsMsgSeq      atomic.Int64
	)
	fsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/open-apis/auth/v3/tenant_access_token/internal":
			_, _ = w.Write([]byte(`{"code":0,"msg":"ok","tenant_access_token":"t-mock-token","expire":7200}`))
		case r.URL.Path == "/open-apis/im/v1/messages" && r.Method == http.MethodPost:
			var p struct {
				Content string `json:"content"`
			}
			_ = json.Unmarshal(body, &p)
			id := "om_feishu_" + strconv.FormatInt(fsMsgSeq.Add(1), 10)
			fsMu.Lock()
			fsSentCards = append(fsSentCards, p.Content)
			fsMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"msg":  "success",
				"data": map[string]any{"message_id": id},
			})
		case strings.HasPrefix(r.URL.Path, "/open-apis/im/v1/messages/") && r.Method == http.MethodPatch:
			msgID := strings.TrimPrefix(r.URL.Path, "/open-apis/im/v1/messages/")
			fsMu.Lock()
			fsPatchedIDs = append(fsPatchedIDs, msgID)
			fsMu.Unlock()
			select {
			case fsPatchedDone <- struct{}{}:
			default:
			}
			_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer fsSrv.Close()

	st, err := entstore.OpenSQLite(ctx, filepath.Join(t.TempDir(), "im.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	eng, _ := policy.NewEngine([]policy.Rule{
		{Name: "prod", SecretRefs: []string{"prod/*"}, Effect: policy.DecisionRequireApproval},
	})
	clk := clock.NewFake(time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	svc, err := broker.New(broker.Options{
		Store:      st,
		Provider:   provider.NewMemoryProvider(map[string]map[string]string{"prod": {"API_KEY": "sk_im_secret"}}),
		Policy:     eng,
		Namespaces: []string{"prod"},
		Clock:      clk,
		Logger:     logger,
		Approvers:  []config.ApproverConfig{{ID: "alice", Token: "tok-alice"}},
	})
	if err != nil {
		t.Fatalf("broker.New: %v", err)
	}

	tgCh, err := imchannel.NewTelegramChannel(imchannel.TelegramOptions{
		BotToken:      "111:MOCK_BOT",
		ChatIDs:       []string{"999001"},
		APIBaseURL:    tgSrv.URL,
		ReceiveMode:   "webhook",
		WebhookSecret: "tg-secret-token-xyz",
		Logger:        logger,
	})
	if err != nil {
		t.Fatalf("NewTelegramChannel: %v", err)
	}

	fsCh, err := imchannel.NewFeishuAppChannel(imchannel.FeishuAppOptions{
		AppID:             "cli_mock_app",
		AppSecret:         "mock_app_secret",
		VerificationToken: "feishu-verify-token",
		ReceiveMode:       "webhook",
		ChatIDs:           []string{"oc_chat_1"},
		BaseURL:           fsSrv.URL,
		Logger:            logger,
	})
	if err != nil {
		t.Fatalf("NewFeishuAppChannel: %v", err)
	}

	coord, err := imchannel.NewCoordinator(imchannel.CoordinatorOptions{
		Service:     svc,
		Store:       st,
		Clock:       clk,
		Logger:      logger,
		ExternalURL: "https://gw.example",
		Channels:    []imchannel.Channel{tgCh, fsCh},
		AllowedUsers: map[string]map[string]string{
			"telegram": {"4242": "alice"},
			"feishu":   {"ou_alice": "alice"},
		},
		LeasePresets: []time.Duration{15 * time.Minute},
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	svc.SetNotifier(coord)

	createdAg, _ := svc.CreateAgent(ctx, broker.CreateAgentInput{Name: "deploy-bot", ApproverID: "alice"})
	ag, _ := svc.AuthenticateAgent(ctx, createdAg.APIKey)

	// 1. Create pending request -> delivers to BOTH Telegram and Feishu and persists NotificationMessages.
	req1, err := svc.CreateRequest(ctx, ag, broker.CreateRequestInput{
		SecretRefs: []string{"prod/API_KEY"},
		Mode:       "cli",
		Command:    []string{"./deploy.sh"},
		Reason:     "ship v2",
	})
	if err != nil {
		t.Fatalf("CreateRequest: %v", err)
	}

	// Wait briefly for async NotifyPending fan-out to record both channel messages.
	deadline := time.Now().Add(3 * time.Second)
	for {
		msgs, _ := st.ListNotificationMessagesByRequest(ctx, req1.ID)
		if len(msgs) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for 2 delivered IM messages, got %d", len(msgs))
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 2. Telegram webhook rejects invalid secret token with 401.
	tgHook := tgCh.WebhookHandler(coord.HandleAction)
	badTG := httptest.NewRecorder()
	tgHook.ServeHTTP(badTG, httptest.NewRequest(http.MethodPost, "/v1/callbacks/telegram", strings.NewReader(`{}`)))
	if badTG.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing telegram secret header, got %d", badTG.Code)
	}

	// 3. Unauthorized Telegram user click is blocked and leaves request pending.
	unauthPayload, _ := json.Marshal(map[string]any{
		"update_id": 1,
		"callback_query": map[string]any{
			"id":      "cq-unauth",
			"from":    map[string]any{"id": 9999},
			"message": map[string]any{"message_id": 1001, "chat": map[string]any{"id": 999001}},
			"data":    imchannel.EncodeTelegramCallbackData("approve", 0, req1.ID),
		},
	})
	unauthReq := httptest.NewRequest(http.MethodPost, "/v1/callbacks/telegram", bytes.NewReader(unauthPayload))
	unauthReq.Header.Set("X-Telegram-Bot-Api-Secret-Token", "tg-secret-token-xyz")
	unauthRec := httptest.NewRecorder()
	tgHook.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusOK {
		t.Fatalf("telegram webhook expected 200, got %d", unauthRec.Code)
	}
	stillPending, _ := svc.GetApproval(ctx, req1.ID)
	if stillPending.Status != "pending" {
		t.Fatalf("expected request still pending after unauthorized click, got %q", stillPending.Status)
	}

	// 4. Feishu official SDK webhook handles url_verification challenge cleanly.
	fsHook := fsCh.WebhookHandler(coord.HandleAction)
	chalRec := httptest.NewRecorder()
	fsHook.ServeHTTP(chalRec, httptest.NewRequest(
		http.MethodPost,
		"/v1/callbacks/feishu",
		strings.NewReader(`{"type":"url_verification","challenge":"chal-12345","token":"feishu-verify-token"}`),
	))
	if chalRec.Code != http.StatusOK || !strings.Contains(chalRec.Body.String(), "chal-12345") {
		t.Fatalf("feishu url_verification failed: code=%d body=%s", chalRec.Code, chalRec.Body.String())
	}

	// 5. Authorized Feishu user clicks "Approve 15m Lease" on official card.action.trigger callback!
	feishuCardClick := map[string]any{
		"schema": "2.0",
		"header": map[string]any{
			"event_id":   "ev_feishu_1",
			"token":      "feishu-verify-token",
			"event_type": "card.action.trigger",
		},
		"event": map[string]any{
			"operator": map[string]any{"open_id": "ou_alice"},
			"context":  map[string]any{"open_message_id": "om_feishu_1", "open_chat_id": "oc_chat_1"},
			"action": map[string]any{
				"tag": "button",
				"value": map[string]any{
					"action":     "lease",
					"lease_ttl":  "15m",
					"request_id": req1.ID,
				},
			},
		},
	}
	fsBody, _ := json.Marshal(feishuCardClick)
	fsRec := httptest.NewRecorder()
	fsHook.ServeHTTP(fsRec, httptest.NewRequest(http.MethodPost, "/v1/callbacks/feishu", bytes.NewReader(fsBody)))
	if fsRec.Code != http.StatusOK {
		t.Fatalf("feishu card callback expected 200, got %d: %s", fsRec.Code, fsRec.Body.String())
	}
	if !strings.Contains(fsRec.Body.String(), `"type":"success"`) || !strings.Contains(fsRec.Body.String(), `"template":"green"`) {
		t.Fatalf("expected Feishu success toast and green updated card, got %s", fsRec.Body.String())
	}

	// Verify request is approved with a 15m Lease AND cross-channel sync edited the Telegram message!
	decided, _ := svc.GetApproval(ctx, req1.ID)
	if decided.Status != "approved" || decided.Grant == nil || decided.Grant.Mode != "lease" {
		t.Fatalf("expected approved 15m lease after Feishu click, got %+v", decided)
	}

	select {
	case <-tgEditedDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for cross-channel Telegram message update after Feishu approval")
	}
	select {
	case <-fsPatchedDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for Feishu PATCH message update")
	}

	tgMu.Lock()
	editedCount := len(tgEditedMessages)
	tgMu.Unlock()
	if editedCount == 0 {
		t.Fatalf("expected Telegram message to be edited with terminal state")
	}
}

func TestStandardWebhookChannelFullBidirectionalLifecycleChallengeAndReplayDedup(t *testing.T) {
	const whSecret = "whsec_c2VjcmV0X2tleV9mb3Jfc3RhbmRhcmRfd2ViaG9va3M="
	verifier, err := standardwebhooks.NewWebhook(whSecret)
	if err != nil {
		t.Fatalf("NewWebhook: %v", err)
	}

	type receivedEvent struct {
		headers http.Header
		body    []byte
		payload map[string]any
	}
	var (
		mu       sync.Mutex
		received []receivedEvent
		evCh     = make(chan receivedEvent, 8)
	)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var p map[string]any
		_ = json.Unmarshal(raw, &p)
		ev := receivedEvent{headers: r.Header.Clone(), body: raw, payload: p}
		mu.Lock()
		received = append(received, ev)
		mu.Unlock()
		evCh <- ev
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	ctx := context.Background()
	st, err := entstore.OpenSQLite(ctx, filepath.Join(t.TempDir(), "swh-bidi.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	eng, _ := policy.NewEngine([]policy.Rule{
		{Name: "prod", SecretRefs: []string{"prod/*"}, Effect: policy.DecisionRequireApproval},
	})
	clk := clock.RealClock{}
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	svc, err := broker.New(broker.Options{
		Store:      st,
		Provider:   provider.NewMemoryProvider(map[string]map[string]string{"prod": {"KEY": "val"}}),
		Policy:     eng,
		Namespaces: []string{"prod"},
		Clock:      clk,
		Logger:     logger,
		Approvers:  []config.ApproverConfig{{ID: "alice", Token: "tok-alice"}},
	})
	if err != nil {
		t.Fatalf("broker.New: %v", err)
	}

	whCh, err := imchannel.NewStandardWebhookChannel(imchannel.StandardWebhookOptions{
		Name:        "custom-bridge",
		URL:         receiver.URL,
		Secret:      whSecret,
		CallbackURL: "https://gw.example/v1/callbacks/webhook",
		Clock:       clk,
	})
	if err != nil {
		t.Fatalf("NewStandardWebhookChannel: %v", err)
	}

	coord, err := imchannel.NewCoordinator(imchannel.CoordinatorOptions{
		Service:      svc,
		Store:        st,
		Clock:        clk,
		Logger:       logger,
		ExternalURL:  "https://gw.example",
		Channels:     []imchannel.Channel{whCh},
		AllowedUsers: map[string]map[string]string{"webhook": {"ext-alice": "alice"}},
		LeasePresets: []time.Duration{15 * time.Minute},
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	svc.SetNotifier(coord)

	cbHandler, err := coord.StandardWebhookCallbackHandler(whSecret)
	if err != nil {
		t.Fatalf("StandardWebhookCallbackHandler: %v", err)
	}

	// 1. Standard Webhooks endpoint challenge verification handshake.
	chalReq := httptest.NewRequest(http.MethodPost, "/v1/callbacks/webhook", nil)
	chalReq.Header.Set(standardwebhooks.HeaderWebhookChallenge, "challenge-xyz-789")
	chalRec := httptest.NewRecorder()
	cbHandler.ServeHTTP(chalRec, chalReq)
	if chalRec.Code != http.StatusOK {
		t.Fatalf("challenge expected 200, got %d", chalRec.Code)
	}
	chalResp := chalRec.Header().Get(standardwebhooks.HeaderWebhookChallengeResponse)
	if err := verifier.VerifyEndpointVerificationResponse("challenge-xyz-789", chalResp); err != nil {
		t.Fatalf("invalid webhook-challenge-response %q: %v", chalResp, err)
	}

	// 2. Create pending request -> outbound Standard Webhook carries allow_lease, lease_presets, callback_url.
	createdAg, _ := svc.CreateAgent(ctx, broker.CreateAgentInput{Name: "bridge-ag", ApproverID: "alice"})
	ag, _ := svc.AuthenticateAgent(ctx, createdAg.APIKey)
	req, err := svc.CreateRequest(ctx, ag, broker.CreateRequestInput{
		SecretRefs: []string{"prod/KEY"},
		Mode:       "cli",
		Command:    []string{"psql", "-c", "SELECT 1"},
	})
	if err != nil {
		t.Fatalf("CreateRequest: %v", err)
	}

	var pendingEv receivedEvent
	select {
	case pendingEv = <-evCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for outbound access_request.pending webhook")
	}
	if err := verifier.Verify(pendingEv.body, pendingEv.headers); err != nil {
		t.Fatalf("outbound pending signature invalid: %v", err)
	}
	if pendingEv.payload["event"] != "access_request.pending" ||
		pendingEv.payload["allow_lease"] != true ||
		pendingEv.payload["callback_url"] != "https://gw.example/v1/callbacks/webhook" {
		t.Fatalf("unexpected pending webhook payload: %+v", pendingEv.payload)
	}
	origMsgID := pendingEv.headers.Get(standardwebhooks.HeaderWebhookID)

	// 3. Approve via signed inbound Standard Webhook callback.
	cbPayload, _ := json.Marshal(map[string]any{
		"request_id":       req.ID,
		"action":           "approve",
		"approver_user_id": "ext-alice",
		"grant_mode":       "lease",
		"lease_ttl":        "15m",
	})
	now := time.Now().UTC()
	sig, _ := verifier.Sign("msg_replay_check_1", now, cbPayload)
	sendCB := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/v1/callbacks/webhook", bytes.NewReader(cbPayload))
		r.Header.Set(standardwebhooks.HeaderWebhookID, "msg_replay_check_1")
		r.Header.Set(standardwebhooks.HeaderWebhookTimestamp, strconv.FormatInt(now.Unix(), 10))
		r.Header.Set(standardwebhooks.HeaderWebhookSignature, sig)
		rec := httptest.NewRecorder()
		cbHandler.ServeHTTP(rec, r)
		return rec
	}
	if rec := sendCB(); rec.Code != http.StatusOK {
		t.Fatalf("first callback expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Replaying the exact same webhook-id must be rejected with 409 duplicate_webhook_id.
	if rec := sendCB(); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "duplicate_webhook_id") {
		t.Fatalf("replayed webhook-id expected 409 duplicate_webhook_id, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Terminal lifecycle event (access_request.approved) is pushed back to the webhook with original_webhook_id!
	var approvedEv receivedEvent
	select {
	case approvedEv = <-evCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for outbound access_request.approved terminal webhook")
	}
	if err := verifier.Verify(approvedEv.body, approvedEv.headers); err != nil {
		t.Fatalf("outbound terminal signature invalid: %v", err)
	}
	if approvedEv.payload["event"] != "access_request.approved" ||
		approvedEv.payload["status"] != "approved" ||
		approvedEv.payload["original_webhook_id"] != origMsgID {
		t.Fatalf("unexpected terminal webhook payload: %+v (want original_webhook_id=%q)", approvedEv.payload, origMsgID)
	}

	// 6. High-risk command emits risk_level=high, non-empty risk_reasons, and allow_lease=false.
	_, err = svc.CreateRequest(ctx, ag, broker.CreateRequestInput{
		SecretRefs: []string{"prod/KEY"},
		Mode:       "cli",
		Command:    []string{"sh", "-c", "env"},
	})
	if err != nil {
		t.Fatalf("CreateRequest high-risk: %v", err)
	}
	var highEv receivedEvent
	select {
	case highEv = <-evCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for high-risk pending webhook")
	}
	reasons, _ := highEv.payload["risk_reasons"].([]any)
	if highEv.payload["risk_level"] != "high" || len(reasons) == 0 || highEv.payload["allow_lease"] != false {
		t.Fatalf("expected high-risk payload with risk_reasons and allow_lease=false, got %+v", highEv.payload)
	}
}

type panickingChannel struct{}

func (panickingChannel) Name() string { return "panic-ch" }
func (panickingChannel) SendApproval(_ context.Context, _ imchannel.ApprovalPrompt) ([]imchannel.DeliveredMessage, error) {
	panic("boom")
}
func (panickingChannel) UpdateApproval(_ context.Context, _ store.NotificationMessage, _ imchannel.ApprovalUpdate) error {
	return nil
}

func TestOneWayFeishuWebhookTelegramAndCoordinatorPanicIsolation(t *testing.T) {
	var (
		mu          sync.Mutex
		gotFeishu   map[string]any
		gotTelegram map[string]any
	)
	mockAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		mu.Lock()
		switch {
		case r.URL.Path == "/feishu":
			gotFeishu = m
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":0,"msg":"ok"}`))
		case strings.HasPrefix(r.URL.Path, "/bot"):
			gotTelegram = m
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":77}}`))
		default:
			http.NotFound(w, r)
		}
		mu.Unlock()
	}))
	defer mockAPI.Close()

	ctx := context.Background()
	st, err := entstore.OpenSQLite(ctx, filepath.Join(t.TempDir(), "oneway.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	clk := clock.NewFake(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	eng, _ := policy.NewEngine([]policy.Rule{{Name: "prod", SecretRefs: []string{"prod/*"}, Effect: policy.DecisionRequireApproval}})
	svc, err := broker.New(broker.Options{
		Store:      st,
		Provider:   provider.NewMemoryProvider(map[string]map[string]string{"prod": {"KEY": "val"}}),
		Policy:     eng,
		Namespaces: []string{"prod"},
		Clock:      clk,
		Logger:     slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Approvers:  []config.ApproverConfig{{ID: "alice", Token: "tok"}},
	})
	if err != nil {
		t.Fatalf("broker.New: %v", err)
	}

	fsCh, err := imchannel.NewFeishuWebhookChannel(imchannel.FeishuWebhookOptions{
		WebhookURL: mockAPI.URL + "/feishu",
		Secret:     "feishu_secret",
		Clock:      clk,
	})
	if err != nil {
		t.Fatalf("NewFeishuWebhookChannel: %v", err)
	}
	tgCh, err := imchannel.NewTelegramChannel(imchannel.TelegramOptions{
		BotToken:   "123:ONEWAY",
		ChatIDs:    []string{"-1009"},
		APIBaseURL: mockAPI.URL,
		OneWay:     true,
	})
	if err != nil {
		t.Fatalf("NewTelegramChannel(one-way): %v", err)
	}

	coord, err := imchannel.NewCoordinator(imchannel.CoordinatorOptions{
		Service:     svc,
		Store:       st,
		Clock:       clk,
		Logger:      slog.New(slog.NewJSONHandler(io.Discard, nil)),
		ExternalURL: "https://gw.example",
		Channels:    []imchannel.Channel{panickingChannel{}, fsCh, tgCh},
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	// Panic in panickingChannel must be isolated so Feishu and Telegram still deliver!
	notifyErr := coord.NotifyPending(ctx, broker.PendingRequestEvent{
		RequestID:   "req-oneway-1",
		AgentID:     "ag-1",
		AgentName:   "ops",
		SecretRefs:  []string{"prod/KEY"},
		Mode:        "cli",
		Command:     []string{"sh", "-c", "env"},
		RiskLevel:   "high",
		RiskReasons: []string{"shell wrapper"},
		ExpiresAt:   clk.Now().Add(5 * time.Minute),
		CreatedAt:   clk.Now(),
	})
	if notifyErr == nil || !strings.Contains(notifyErr.Error(), "panicked") {
		t.Fatalf("expected isolated panic error returned, got %v", notifyErr)
	}

	mu.Lock()
	defer mu.Unlock()
	if gotFeishu["timestamp"] != "1796119200" || gotFeishu["sign"] == "" {
		t.Fatalf("feishu webhook missing timestamp/sign: %+v", gotFeishu)
	}
	card, _ := gotFeishu["card"].(map[string]any)
	header, _ := card["header"].(map[string]any)
	if header["template"] != "red" {
		t.Fatalf("expected red feishu header on high risk, got %+v", header)
	}
	if _, hasMarkup := gotTelegram["reply_markup"]; hasMarkup {
		t.Fatalf("one-way telegram message must omit inline reply_markup: %+v", gotTelegram)
	}
	if text, _ := gotTelegram["text"].(string); !strings.Contains(text, "HIGH RISK") || !strings.Contains(text, "https://gw.example/approvals/req-oneway-1") {
		t.Fatalf("unexpected one-way telegram text: %q", text)
	}
}
