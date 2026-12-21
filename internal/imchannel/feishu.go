package imchannel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	lark "github.com/larksuite/oapi-sdk-go/v3"
	larkcore "github.com/larksuite/oapi-sdk-go/v3/core"
	"github.com/larksuite/oapi-sdk-go/v3/core/httpserverext"
	"github.com/larksuite/oapi-sdk-go/v3/event/dispatcher"
	"github.com/larksuite/oapi-sdk-go/v3/event/dispatcher/callback"
	larkim "github.com/larksuite/oapi-sdk-go/v3/service/im/v1"
	larkws "github.com/larksuite/oapi-sdk-go/v3/ws"

	"github.com/goatwarden/goatwarden/internal/store"
)

// FeishuAppOptions configures an interactive Feishu Self-Built App Bot Channel
// powered by the official github.com/larksuite/oapi-sdk-go/v3 SDK.
type FeishuAppOptions struct {
	AppID             string
	AppSecret         string
	VerificationToken string
	EncryptKey        string
	ReceiveMode       string // "websocket" (default) or "webhook" or "none"
	ChatIDs           []string
	OpenIDs           []string
	BaseURL           string // optional override for testing or Lark global domain
	Timeout           time.Duration
	HTTPClient        *http.Client
	Logger            *slog.Logger
}

// FeishuAppChannel sends interactive Feishu Message Cards via larkim, handles
// card.action.trigger callbacks via either WebSocket long connection (larkws)
// or HTTP Webhook (httpserverext), and patches cards on terminal transitions.
type FeishuAppChannel struct {
	appID             string
	appSecret         string
	verificationToken string
	encryptKey        string
	receiveMode       string
	chatIDs           []string
	openIDs           []string
	baseURL           string
	client            *larkim.V1
	logger            *slog.Logger
}

var (
	_ Channel           = (*FeishuAppChannel)(nil)
	_ BackgroundChannel = (*FeishuAppChannel)(nil)
)

// NewFeishuAppChannel constructs an interactive Feishu App Bot Channel.
func NewFeishuAppChannel(opts FeishuAppOptions) (*FeishuAppChannel, error) {
	appID := strings.TrimSpace(opts.AppID)
	appSecret := strings.TrimSpace(opts.AppSecret)
	if appID == "" || appSecret == "" {
		return nil, fmt.Errorf("feishu app_id and app_secret are required")
	}
	chatIDs := normalizeNonEmpty(opts.ChatIDs)
	openIDs := normalizeNonEmpty(opts.OpenIDs)
	if len(chatIDs) == 0 && len(openIDs) == 0 {
		return nil, fmt.Errorf("feishu app channel requires at least one chat_id or open_id")
	}

	mode := strings.ToLower(strings.TrimSpace(opts.ReceiveMode))
	if mode == "" {
		mode = "websocket"
	}
	if mode != "websocket" && mode != "webhook" && mode != "none" {
		return nil, fmt.Errorf("feishu receive_mode must be websocket, webhook, or none")
	}

	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	baseURL := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	config := &larkcore.Config{
		BaseUrl:          lark.FeishuBaseUrl,
		AppId:            appID,
		AppSecret:        appSecret,
		EnableTokenCache: true,
		AppType:          larkcore.AppTypeSelfBuilt,
		LogLevel:         larkcore.LogLevelError,
	}
	if baseURL != "" {
		config.BaseUrl = baseURL
	}
	if opts.HTTPClient != nil {
		config.HttpClient = opts.HTTPClient
	} else if opts.Timeout > 0 {
		config.ReqTimeout = opts.Timeout
	}
	// Initialize the IM service with the SDK defaults for a self-built app.
	larkcore.NewLogger(config)
	larkcore.NewCache(config)
	larkcore.NewSerialization(config)
	larkcore.NewHttpClient(config)

	return &FeishuAppChannel{
		appID:             appID,
		appSecret:         appSecret,
		verificationToken: strings.TrimSpace(opts.VerificationToken),
		encryptKey:        strings.TrimSpace(opts.EncryptKey),
		receiveMode:       mode,
		chatIDs:           chatIDs,
		openIDs:           openIDs,
		baseURL:           baseURL,
		client:            larkim.New(config),
		logger:            logger,
	}, nil
}

func (f *FeishuAppChannel) Name() string { return "feishu" }

// SendApproval sends an interactive approval card to all configured Feishu
// chats and users, returning their message IDs for cross-channel state syncing.
func (f *FeishuAppChannel) SendApproval(ctx context.Context, prompt ApprovalPrompt) ([]DeliveredMessage, error) {
	cardBytes, err := json.Marshal(buildFeishuInteractiveCard(prompt))
	if err != nil {
		return nil, fmt.Errorf("marshal feishu card: %w", err)
	}
	cardContent := string(cardBytes)

	var (
		delivered []DeliveredMessage
		errs      []error
	)

	sendTarget := func(receiveIDType, targetID string) {
		req := larkim.NewCreateMessageReqBuilder().
			ReceiveIdType(receiveIDType).
			Body(larkim.NewCreateMessageReqBodyBuilder().
				ReceiveId(targetID).
				MsgType(larkim.MsgTypeInteractive).
				Content(cardContent).
				Build()).
			Build()

		resp, err := f.client.Message.Create(ctx, req)
		if err != nil {
			errs = append(errs, fmt.Errorf("feishu send to %s %q: %w", receiveIDType, targetID, err))
			return
		}
		if !resp.Success() {
			errs = append(errs, fmt.Errorf("feishu send to %s %q failed (code=%d): %s", receiveIDType, targetID, resp.Code, resp.Msg))
			return
		}
		if resp.Data != nil && resp.Data.MessageId != nil && *resp.Data.MessageId != "" {
			delivered = append(delivered, DeliveredMessage{
				Channel:   f.Name(),
				TargetID:  receiveIDType + ":" + targetID,
				MessageID: *resp.Data.MessageId,
			})
		}
	}

	for _, chatID := range f.chatIDs {
		sendTarget("chat_id", chatID)
	}
	for _, openID := range f.openIDs {
		sendTarget("open_id", openID)
	}

	return delivered, errors.Join(errs...)
}

// UpdateApproval patches an already-sent Feishu interactive card with the final
// terminal decision and removes all action buttons.
func (f *FeishuAppChannel) UpdateApproval(ctx context.Context, msg store.NotificationMessage, update ApprovalUpdate) error {
	cardBytes, err := json.Marshal(buildFeishuTerminalCard(update))
	if err != nil {
		return fmt.Errorf("marshal feishu terminal card: %w", err)
	}
	req := larkim.NewPatchMessageReqBuilder().
		MessageId(msg.MessageID).
		Body(larkim.NewPatchMessageReqBodyBuilder().
			Content(string(cardBytes)).
			Build()).
		Build()

	resp, err := f.client.Message.Patch(ctx, req)
	if err != nil {
		return fmt.Errorf("feishu patch message %s: %w", msg.MessageID, err)
	}
	if !resp.Success() {
		return fmt.Errorf("feishu patch message %s failed (code=%d): %s", msg.MessageID, resp.Code, resp.Msg)
	}
	return nil
}

// Start runs the official Feishu WebSocket long-connection client when receive_mode == "websocket".
func (f *FeishuAppChannel) Start(ctx context.Context, handler ActionHandler) error {
	if f.receiveMode != "websocket" {
		return nil
	}
	eventHandler := f.newEventDispatcher(handler)
	wsOpts := []larkws.ClientOption{
		larkws.WithEventHandler(eventHandler),
		larkws.WithLogLevel(larkcore.LogLevelError),
	}
	if f.baseURL != "" {
		wsOpts = append(wsOpts, larkws.WithDomain(f.baseURL))
	}
	wsClient := larkws.NewClient(f.appID, f.appSecret, wsOpts...)
	return wsClient.Start(ctx)
}

// WebhookHandler returns an HTTP handler powered by the official Feishu SDK
// dispatcher for POST /v1/callbacks/feishu (supports url_verification, signature
// verification, AES-256-CBC encrypt_key decryption, and synchronous card updates).
func (f *FeishuAppChannel) WebhookHandler(handler ActionHandler) http.Handler {
	eventHandler := f.newEventDispatcher(handler)
	return http.HandlerFunc(httpserverext.NewEventHandlerFunc(eventHandler))
}

func (f *FeishuAppChannel) newEventDispatcher(handler ActionHandler) *dispatcher.EventDispatcher {
	return dispatcher.NewEventDispatcher(f.verificationToken, f.encryptKey).
		OnP2CardActionTrigger(func(ctx context.Context, event *callback.CardActionTriggerEvent) (*callback.CardActionTriggerResponse, error) {
			return f.handleCardAction(ctx, event, handler), nil
		})
}

func (f *FeishuAppChannel) handleCardAction(
	ctx context.Context,
	event *callback.CardActionTriggerEvent,
	handler ActionHandler,
) *callback.CardActionTriggerResponse {
	if event == nil || event.Event == nil || event.Event.Action == nil {
		return &callback.CardActionTriggerResponse{
			Toast: &callback.Toast{Type: "error", Content: "Invalid card callback payload."},
		}
	}

	openID := ""
	if event.Event.Operator != nil {
		openID = strings.TrimSpace(event.Event.Operator.OpenID)
	}
	chatID := ""
	if event.Event.Context != nil {
		chatID = strings.TrimSpace(event.Event.Context.OpenChatID)
	}

	val := event.Event.Action.Value
	reqID, _ := val["request_id"].(string)
	actStr, _ := val["action"].(string)
	leaseStr, _ := val["lease_ttl"].(string)

	approve := false
	grantMode := ""
	var leaseTTL time.Duration
	switch strings.ToLower(strings.TrimSpace(actStr)) {
	case "approve":
		approve = true
		grantMode = "one_shot"
	case "lease":
		approve = true
		grantMode = "lease"
		if d, err := time.ParseDuration(strings.TrimSpace(leaseStr)); err == nil && d > 0 {
			leaseTTL = d
		}
	case "deny":
		approve = false
	default:
		return &callback.CardActionTriggerResponse{
			Toast: &callback.Toast{Type: "warning", Content: "Unsupported card action."},
		}
	}

	outcome := handler(ctx, Action{
		Channel:   f.Name(),
		IMUserID:  openID,
		ChatID:    chatID,
		RequestID: strings.TrimSpace(reqID),
		Approve:   approve,
		GrantMode: grantMode,
		LeaseTTL:  leaseTTL,
		ClientIP:  "feishu:callback",
	})

	toastType := "info"
	switch {
	case !outcome.Authorized:
		toastType = "error"
	case outcome.Applied && approve:
		toastType = "success"
	case outcome.Applied && !approve:
		toastType = "warning"
	case outcome.Conflict:
		toastType = "warning"
	default:
		toastType = "error"
	}

	resp := &callback.CardActionTriggerResponse{
		Toast: &callback.Toast{
			Type:    toastType,
			Content: outcome.Message,
		},
	}
	if outcome.View != nil && (outcome.Applied || outcome.Conflict) {
		resp.Card = &callback.Card{
			Type: "raw",
			Data: buildFeishuTerminalCard(ApprovalUpdate{View: *outcome.View}),
		}
	}
	return resp
}

func buildFeishuInteractiveCard(prompt ApprovalPrompt) map[string]any {
	var md strings.Builder
	fmt.Fprintf(&md, "**Agent:** %s\n", prompt.AgentName)
	fmt.Fprintf(&md, "**Secrets:** `%s`\n", strings.Join(prompt.SecretRefs, ", "))
	label := "Action"
	if prompt.Mode == "cli" || len(prompt.Command) > 0 {
		label = "Command"
	}
	fmt.Fprintf(&md, "**%s:** `%s`\n", label, formatCommandOrActionPrompt(prompt.Mode, prompt.Command, prompt.Action))
	if prompt.RiskLevel != "" {
		fmt.Fprintf(&md, "**Risk:** %s\n", strings.ToUpper(prompt.RiskLevel))
	}
	if len(prompt.RiskReasons) > 0 {
		fmt.Fprintf(&md, "**Risk Signals:** %s\n", strings.Join(prompt.RiskReasons, "; "))
	}
	if reason := strings.TrimSpace(prompt.Reason); reason != "" {
		fmt.Fprintf(&md, "**Reason:** %s\n", reason)
	}
	fmt.Fprintf(&md, "**Request ID:** `%s`\n", prompt.RequestID)
	fmt.Fprintf(&md, "**Expires:** %s", prompt.ExpiresAt.UTC().Format(time.RFC3339))

	actions := []map[string]any{
		{
			"tag":  "button",
			"type": "primary",
			"text": map[string]any{"tag": "plain_text", "content": "✅ Approve Once"},
			"value": map[string]any{
				"action":     "approve",
				"request_id": prompt.RequestID,
			},
		},
	}
	if prompt.AllowLease {
		for _, dur := range prompt.LeasePresets {
			short := formatShortDuration(dur)
			actions = append(actions, map[string]any{
				"tag":  "button",
				"type": "default",
				"text": map[string]any{"tag": "plain_text", "content": fmt.Sprintf("⏱ Approve %s Lease", short)},
				"value": map[string]any{
					"action":     "lease",
					"lease_ttl":  short,
					"request_id": prompt.RequestID,
				},
			})
		}
	}
	actions = append(actions, map[string]any{
		"tag":  "button",
		"type": "danger",
		"text": map[string]any{"tag": "plain_text", "content": "❌ Deny"},
		"value": map[string]any{
			"action":     "deny",
			"request_id": prompt.RequestID,
		},
	})
	if strings.HasPrefix(prompt.ApprovalURL, "http://") || strings.HasPrefix(prompt.ApprovalURL, "https://") {
		actions = append(actions, map[string]any{
			"tag":  "button",
			"type": "default",
			"text": map[string]any{"tag": "plain_text", "content": "🔍 Web Review"},
			"url":  prompt.ApprovalURL,
		})
	}

	headerTemplate := "orange"
	headerTitle := "Goatwarden Approval Required"
	if prompt.RiskLevel == "high" {
		headerTemplate = "red"
		headerTitle = "⚠️ HIGH RISK — Goatwarden Approval Required"
	}
	return map[string]any{
		"config": map[string]any{
			"wide_screen_mode": true,
			"update_multi":     true,
		},
		"header": map[string]any{
			"template": headerTemplate,
			"title": map[string]any{
				"tag":     "plain_text",
				"content": headerTitle,
			},
		},
		"elements": []any{
			map[string]any{
				"tag": "div",
				"text": map[string]any{
					"tag":     "lark_md",
					"content": md.String(),
				},
			},
			map[string]any{
				"tag":     "action",
				"actions": actions,
			},
		},
	}
}

func buildFeishuTerminalCard(update ApprovalUpdate) map[string]any {
	v := update.View
	templateColor := "grey"
	title := "Goatwarden Request " + strings.ToUpper(v.Status)
	switch v.Status {
	case "approved", "consumed":
		templateColor = "green"
	case "denied":
		templateColor = "red"
	}

	act := ""
	if v.Action != nil {
		act = *v.Action
	}
	var md strings.Builder
	fmt.Fprintf(&md, "**Agent:** %s\n", v.AgentName)
	fmt.Fprintf(&md, "**Secrets:** `%s`\n", strings.Join(v.SecretRefs, ", "))
	fmt.Fprintf(&md, "**Command:** `%s`\n", formatCommandOrActionPrompt(v.Mode, v.Command, act))
	fmt.Fprintf(&md, "**Result:** %s\n", formatTerminalSummary(v))
	fmt.Fprintf(&md, "**Request ID:** `%s`", v.ID)

	return map[string]any{
		"config": map[string]any{
			"wide_screen_mode": true,
			"update_multi":     true,
		},
		"header": map[string]any{
			"template": templateColor,
			"title": map[string]any{
				"tag":     "plain_text",
				"content": title,
			},
		},
		"elements": []any{
			map[string]any{
				"tag": "div",
				"text": map[string]any{
					"tag":     "lark_md",
					"content": md.String(),
				},
			},
		},
	}
}
