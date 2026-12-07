package imchannel

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/goatwarden/goatwarden/internal/store"
)

const (
	defaultTelegramAPIBase = "https://api.telegram.org"
	telegramSecretHeader   = "X-Telegram-Bot-Api-Secret-Token"
)

// TelegramOptions configures the Telegram Bot Channel (interactive or one-way).
type TelegramOptions struct {
	BotToken      string
	ChatIDs       []string
	APIBaseURL    string
	OneWay        bool   // when true, omits inline keyboard buttons and disables inbound callbacks
	ReceiveMode   string // "polling" (default), "webhook", or "none"
	WebhookSecret string
	Timeout       time.Duration
	PollTimeout   int // seconds for getUpdates long poll (default 25)
	HTTPClient    *http.Client
	Logger        *slog.Logger
}

// TelegramChannel sends HTML approval messages (with optional inline-keyboard
// buttons), receives callback queries via outbound long-polling (getUpdates) or
// inbound Webhook, answers callbacks, and edits messages upon terminal decisions.
type TelegramChannel struct {
	botToken      string
	chatIDs       []string
	baseURL       string
	oneWay        bool
	receiveMode   string
	webhookSecret string
	timeout       time.Duration
	pollTimeout   int
	client        *resty.Client
	logger        *slog.Logger
}

var (
	_ Channel           = (*TelegramChannel)(nil)
	_ BackgroundChannel = (*TelegramChannel)(nil)
)

// NewTelegramChannel constructs an interactive Telegram Channel.
func NewTelegramChannel(opts TelegramOptions) (*TelegramChannel, error) {
	token := strings.TrimSpace(opts.BotToken)
	if token == "" {
		return nil, fmt.Errorf("telegram bot_token is required")
	}
	chatIDs := normalizeNonEmpty(opts.ChatIDs)
	if len(chatIDs) == 0 {
		return nil, fmt.Errorf("telegram requires at least one chat_id")
	}
	baseURL := strings.TrimRight(strings.TrimSpace(opts.APIBaseURL), "/")
	if baseURL == "" {
		baseURL = defaultTelegramAPIBase
	}
	mode := strings.ToLower(strings.TrimSpace(opts.ReceiveMode))
	if opts.OneWay {
		mode = "none"
	} else if mode == "" {
		mode = "polling"
	}
	if mode != "polling" && mode != "webhook" && mode != "none" {
		return nil, fmt.Errorf("telegram receive_mode must be polling, webhook, or none")
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	pollTimeout := opts.PollTimeout
	if pollTimeout <= 0 {
		pollTimeout = 25
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	var rc *resty.Client
	if opts.HTTPClient != nil {
		rc = resty.NewWithClient(opts.HTTPClient)
	} else {
		rc = resty.New()
	}
	rc.SetTimeout(timeout)

	return &TelegramChannel{
		botToken:      token,
		chatIDs:       chatIDs,
		baseURL:       baseURL,
		oneWay:        opts.OneWay,
		receiveMode:   mode,
		webhookSecret: strings.TrimSpace(opts.WebhookSecret),
		timeout:       timeout,
		pollTimeout:   pollTimeout,
		client:        rc,
		logger:        logger,
	}, nil
}

func (t *TelegramChannel) Name() string { return "telegram" }

type tgInlineButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data,omitempty"`
	URL          string `json:"url,omitempty"`
}

type tgInlineKeyboardMarkup struct {
	InlineKeyboard [][]tgInlineButton `json:"inline_keyboard"`
}

type tgSendMessageReq struct {
	ChatID                string                  `json:"chat_id"`
	Text                  string                  `json:"text"`
	ParseMode             string                  `json:"parse_mode"`
	DisableWebPagePreview bool                    `json:"disable_web_page_preview"`
	ReplyMarkup           *tgInlineKeyboardMarkup `json:"reply_markup,omitempty"`
}

type tgEditMessageReq struct {
	ChatID                string                  `json:"chat_id"`
	MessageID             int64                   `json:"message_id"`
	Text                  string                  `json:"text"`
	ParseMode             string                  `json:"parse_mode"`
	DisableWebPagePreview bool                    `json:"disable_web_page_preview"`
	ReplyMarkup           *tgInlineKeyboardMarkup `json:"reply_markup,omitempty"`
}

type tgAnswerCallbackReq struct {
	CallbackQueryID string `json:"callback_query_id"`
	Text            string `json:"text,omitempty"`
	ShowAlert       bool   `json:"show_alert,omitempty"`
}

type tgMessageResult struct {
	MessageID int64 `json:"message_id"`
}

type tgSendResponse struct {
	OK          bool             `json:"ok"`
	Description string           `json:"description"`
	Result      *tgMessageResult `json:"result"`
}

type tgUpdate struct {
	UpdateID      int64            `json:"update_id"`
	CallbackQuery *tgCallbackQuery `json:"callback_query,omitempty"`
}

type tgCallbackQuery struct {
	ID      string     `json:"id"`
	From    tgUser     `json:"from"`
	Message *tgMessage `json:"message,omitempty"`
	Data    string     `json:"data"`
}

type tgUser struct {
	ID int64 `json:"id"`
}

type tgMessage struct {
	MessageID int64  `json:"message_id"`
	Chat      tgChat `json:"chat"`
}

type tgChat struct {
	ID int64 `json:"id"`
}

type tgGetUpdatesResponse struct {
	OK          bool       `json:"ok"`
	Description string     `json:"description"`
	Result      []tgUpdate `json:"result"`
}

// EncodeTelegramCallbackData builds a compact <=64-byte callback_data token.
// Format: "gw:a:<compactID>" | "gw:d:<compactID>" | "gw:l:<dur>:<compactID>".
func EncodeTelegramCallbackData(action string, leaseTTL time.Duration, requestID string) string {
	compactID := strings.ReplaceAll(strings.TrimSpace(requestID), "-", "")
	if action == "lease" {
		return fmt.Sprintf("gw:l:%s:%s", formatShortDuration(leaseTTL), compactID)
	}
	if action == "approve" {
		return "gw:a:" + compactID
	}
	return "gw:d:" + compactID
}

// ParseTelegramCallbackData parses a callback_data token produced by EncodeTelegramCallbackData.
func ParseTelegramCallbackData(raw string) (approve bool, grantMode string, leaseTTL time.Duration, requestID string, ok bool) {
	parts := strings.Split(strings.TrimSpace(raw), ":")
	if len(parts) < 3 || parts[0] != "gw" {
		return false, "", 0, "", false
	}
	switch parts[1] {
	case "a":
		if len(parts) != 3 {
			return false, "", 0, "", false
		}
		return true, "one_shot", 0, expandCompactUUID(parts[2]), true
	case "d":
		if len(parts) != 3 {
			return false, "", 0, "", false
		}
		return false, "", 0, expandCompactUUID(parts[2]), true
	case "l":
		if len(parts) != 4 {
			return false, "", 0, "", false
		}
		d, err := time.ParseDuration(parts[2])
		if err != nil || d <= 0 {
			return false, "", 0, "", false
		}
		return true, "lease", d, expandCompactUUID(parts[3]), true
	default:
		return false, "", 0, "", false
	}
}

func expandCompactUUID(compact string) string {
	if len(compact) == 32 && !strings.Contains(compact, "-") {
		return fmt.Sprintf("%s-%s-%s-%s-%s",
			compact[0:8], compact[8:12], compact[12:16], compact[16:20], compact[20:32])
	}
	return compact
}

func formatShortDuration(d time.Duration) string {
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	if d%time.Minute == 0 {
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	return fmt.Sprintf("%ds", int(d/time.Second))
}

// SendApproval sends a Telegram HTML approval alert (with inline approval
// buttons unless configured as one-way).
func (t *TelegramChannel) SendApproval(ctx context.Context, prompt ApprovalPrompt) ([]DeliveredMessage, error) {
	text := formatTelegramPromptHTML(prompt)
	var kb *tgInlineKeyboardMarkup
	if !t.oneWay {
		kb = buildTelegramKeyboard(prompt)
	}

	var (
		delivered []DeliveredMessage
		errs      []error
	)
	for _, chatID := range t.chatIDs {
		msgID, err := t.sendMessage(ctx, chatID, text, kb)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !t.oneWay && msgID > 0 {
			delivered = append(delivered, DeliveredMessage{
				Channel:   t.Name(),
				TargetID:  chatID,
				MessageID: strconv.FormatInt(msgID, 10),
			})
		}
	}
	return delivered, errors.Join(errs...)
}

// UpdateApproval edits a previously delivered Telegram message to remove buttons
// and display the final terminal status.
func (t *TelegramChannel) UpdateApproval(ctx context.Context, msg store.NotificationMessage, update ApprovalUpdate) error {
	msgID, err := strconv.ParseInt(strings.TrimSpace(msg.MessageID), 10, 64)
	if err != nil {
		return fmt.Errorf("invalid telegram message_id %q: %w", msg.MessageID, err)
	}
	text := formatTelegramTerminalHTML(update)
	resp, err := t.client.R().
		SetContext(ctx).
		SetHeader("Content-Type", "application/json").
		SetBody(tgEditMessageReq{
			ChatID:                msg.TargetID,
			MessageID:             msgID,
			Text:                  text,
			ParseMode:             "HTML",
			DisableWebPagePreview: true,
			ReplyMarkup:           &tgInlineKeyboardMarkup{InlineKeyboard: [][]tgInlineButton{}},
		}).
		Post(t.apiURL("editMessageText"))
	if err != nil {
		return fmt.Errorf("telegram editMessageText: %s", strings.ReplaceAll(err.Error(), t.botToken, "[REDACTED]"))
	}
	if resp.StatusCode() < 200 || resp.StatusCode() >= 300 {
		// Telegram returns 400 "message is not modified" if already synced.
		if strings.Contains(string(resp.Body()), "message is not modified") {
			return nil
		}
		return fmt.Errorf("telegram editMessageText returned HTTP %d", resp.StatusCode())
	}
	return nil
}

// Start runs outbound getUpdates long-polling when receive_mode == "polling".
func (t *TelegramChannel) Start(ctx context.Context, handler ActionHandler) error {
	if t.receiveMode != "polling" {
		return nil
	}

	// Use a dedicated polling client with timeout longer than Telegram's long-poll window.
	pollClient := resty.NewWithClient(t.client.GetClient())
	pollClient.SetTimeout(time.Duration(t.pollTimeout+10) * time.Second)

	var offset int64
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		updates, err := t.getUpdates(ctx, pollClient, offset)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			t.logger.Warn("telegram getUpdates failed", "error", err)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(2 * time.Second):
			}
			continue
		}
		for _, upd := range updates {
			if upd.UpdateID >= offset {
				offset = upd.UpdateID + 1
			}
			if upd.CallbackQuery != nil {
				t.processCallbackQuery(ctx, upd.CallbackQuery, "telegram:polling", handler)
			}
		}
	}
}

// WebhookHandler returns an HTTP handler for POST /v1/callbacks/telegram.
func (t *TelegramChannel) WebhookHandler(handler ActionHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if t.webhookSecret != "" {
			got := r.Header.Get(telegramSecretHeader)
			if subtle.ConstantTimeCompare([]byte(got), []byte(t.webhookSecret)) != 1 {
				http.Error(w, `{"error":"unauthorized","message":"invalid telegram secret token"}`, http.StatusUnauthorized)
				return
			}
		}

		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, `{"error":"invalid_request","message":"read body failed"}`, http.StatusBadRequest)
			return
		}
		var upd tgUpdate
		if err := json.Unmarshal(raw, &upd); err != nil {
			http.Error(w, `{"error":"invalid_request","message":"invalid json payload"}`, http.StatusBadRequest)
			return
		}
		if upd.CallbackQuery != nil {
			t.processCallbackQuery(r.Context(), upd.CallbackQuery, r.RemoteAddr, handler)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
}

func (t *TelegramChannel) processCallbackQuery(ctx context.Context, cq *tgCallbackQuery, clientIP string, handler ActionHandler) {
	chatID := ""
	if cq.Message != nil {
		chatID = strconv.FormatInt(cq.Message.Chat.ID, 10)
	}
	if chatID != "" && !slices.Contains(t.chatIDs, chatID) {
		_ = t.answerCallback(ctx, cq.ID, "Unauthorized chat.", true)
		return
	}

	approve, grantMode, leaseTTL, reqID, ok := ParseTelegramCallbackData(cq.Data)
	if !ok {
		_ = t.answerCallback(ctx, cq.ID, "Unsupported action.", false)
		return
	}

	outcome := handler(ctx, Action{
		Channel:   t.Name(),
		IMUserID:  strconv.FormatInt(cq.From.ID, 10),
		ChatID:    chatID,
		RequestID: reqID,
		Approve:   approve,
		GrantMode: grantMode,
		LeaseTTL:  leaseTTL,
		ClientIP:  clientIP,
	})

	_ = t.answerCallback(ctx, cq.ID, outcome.Message, !outcome.Authorized)
}

func (t *TelegramChannel) sendMessage(ctx context.Context, chatID, text string, kb *tgInlineKeyboardMarkup) (int64, error) {
	resp, err := t.client.R().
		SetContext(ctx).
		SetHeader("Content-Type", "application/json").
		SetBody(tgSendMessageReq{
			ChatID:                chatID,
			Text:                  text,
			ParseMode:             "HTML",
			DisableWebPagePreview: true,
			ReplyMarkup:           kb,
		}).
		Post(t.apiURL("sendMessage"))
	if err != nil {
		return 0, fmt.Errorf("telegram chat %q sendMessage failed: %s", chatID, strings.ReplaceAll(err.Error(), t.botToken, "[REDACTED]"))
	}
	var parsed tgSendResponse
	if len(resp.Body()) > 0 {
		_ = json.Unmarshal(resp.Body(), &parsed)
	}
	if resp.StatusCode() < 200 || resp.StatusCode() >= 300 || !parsed.OK {
		return 0, fmt.Errorf("telegram chat %q sendMessage HTTP %d: %s", chatID, resp.StatusCode(), parsed.Description)
	}
	if parsed.Result != nil {
		return parsed.Result.MessageID, nil
	}
	return 0, nil
}

func (t *TelegramChannel) getUpdates(ctx context.Context, client *resty.Client, offset int64) ([]tgUpdate, error) {
	resp, err := client.R().
		SetContext(ctx).
		SetQueryParams(map[string]string{
			"offset":          strconv.FormatInt(offset, 10),
			"timeout":         strconv.Itoa(t.pollTimeout),
			"allowed_updates": `["callback_query"]`,
		}).
		Get(t.apiURL("getUpdates"))
	if err != nil {
		return nil, fmt.Errorf("%s", strings.ReplaceAll(err.Error(), t.botToken, "[REDACTED]"))
	}
	var parsed tgGetUpdatesResponse
	if err := json.Unmarshal(resp.Body(), &parsed); err != nil {
		return nil, fmt.Errorf("decode getUpdates: %w", err)
	}
	if !parsed.OK {
		return nil, fmt.Errorf("getUpdates error: %s", parsed.Description)
	}
	return parsed.Result, nil
}

func (t *TelegramChannel) answerCallback(ctx context.Context, callbackQueryID, text string, showAlert bool) error {
	_, err := t.client.R().
		SetContext(ctx).
		SetHeader("Content-Type", "application/json").
		SetBody(tgAnswerCallbackReq{
			CallbackQueryID: callbackQueryID,
			Text:            text,
			ShowAlert:       showAlert,
		}).
		Post(t.apiURL("answerCallbackQuery"))
	return err
}

func (t *TelegramChannel) apiURL(method string) string {
	return fmt.Sprintf("%s/bot%s/%s", t.baseURL, t.botToken, method)
}

func buildTelegramKeyboard(prompt ApprovalPrompt) *tgInlineKeyboardMarkup {
	row1 := []tgInlineButton{
		{
			Text:         "✅ Approve Once",
			CallbackData: EncodeTelegramCallbackData("approve", 0, prompt.RequestID),
		},
		{
			Text:         "❌ Deny",
			CallbackData: EncodeTelegramCallbackData("deny", 0, prompt.RequestID),
		},
	}
	rows := [][]tgInlineButton{row1}

	if prompt.AllowLease && len(prompt.LeasePresets) > 0 {
		var leaseRow []tgInlineButton
		for _, dur := range prompt.LeasePresets {
			leaseRow = append(leaseRow, tgInlineButton{
				Text:         fmt.Sprintf("⏱ Approve %s Lease", formatShortDuration(dur)),
				CallbackData: EncodeTelegramCallbackData("lease", dur, prompt.RequestID),
			})
		}
		rows = append(rows, leaseRow)
	}

	if strings.HasPrefix(prompt.ApprovalURL, "http://") || strings.HasPrefix(prompt.ApprovalURL, "https://") {
		rows = append(rows, []tgInlineButton{
			{Text: "🔍 Review in Web UI", URL: prompt.ApprovalURL},
		})
	}
	return &tgInlineKeyboardMarkup{InlineKeyboard: rows}
}

func formatTelegramPromptHTML(prompt ApprovalPrompt) string {
	var b strings.Builder
	if prompt.RiskLevel == "high" {
		b.WriteString("<b>⚠️ HIGH RISK — Goatwarden Approval Required</b>\n")
	} else if prompt.RiskLevel == "medium" {
		b.WriteString("<b>⚡ MEDIUM RISK — Goatwarden Approval Required</b>\n")
	} else {
		b.WriteString("<b>Goatwarden Approval Required</b>\n")
	}
	fmt.Fprintf(&b, "<b>Agent:</b> %s\n", html.EscapeString(prompt.AgentName))
	fmt.Fprintf(&b, "<b>Secrets:</b> <code>%s</code>\n", html.EscapeString(strings.Join(prompt.SecretRefs, ", ")))
	label := "Action"
	if prompt.Mode == "cli" || len(prompt.Command) > 0 {
		label = "Command"
	}
	fmt.Fprintf(&b, "<b>%s:</b> <code>%s</code>\n", label, html.EscapeString(formatCommandOrActionPrompt(prompt.Mode, prompt.Command, prompt.Action)))
	if len(prompt.RiskReasons) > 0 {
		fmt.Fprintf(&b, "<b>Risk Signals:</b> %s\n", html.EscapeString(strings.Join(prompt.RiskReasons, "; ")))
	}
	if reason := strings.TrimSpace(prompt.Reason); reason != "" {
		fmt.Fprintf(&b, "<b>Reason:</b> %s\n", html.EscapeString(reason))
	}
	fmt.Fprintf(&b, "<b>Request ID:</b> <code>%s</code>\n", html.EscapeString(prompt.RequestID))
	fmt.Fprintf(&b, "<b>Expires:</b> %s", html.EscapeString(prompt.ExpiresAt.UTC().Format(time.RFC3339)))
	if rawURL := strings.TrimSpace(prompt.ApprovalURL); rawURL != "" {
		escapedURL := html.EscapeString(rawURL)
		fmt.Fprintf(&b, "\n<b>Review:</b> <a href=\"%s\">%s</a>", escapedURL, escapedURL)
	}
	return b.String()
}

func formatTelegramTerminalHTML(update ApprovalUpdate) string {
	v := update.View
	icon := "ℹ️"
	switch v.Status {
	case "approved", "consumed":
		icon = "✅"
	case "denied":
		icon = "❌"
	case "expired":
		icon = "⌛"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "<b>%s Goatwarden Request %s</b>\n", icon, html.EscapeString(strings.ToUpper(v.Status)))
	fmt.Fprintf(&b, "<b>Agent:</b> %s\n", html.EscapeString(v.AgentName))
	fmt.Fprintf(&b, "<b>Secrets:</b> <code>%s</code>\n", html.EscapeString(strings.Join(v.SecretRefs, ", ")))
	act := ""
	if v.Action != nil {
		act = *v.Action
	}
	fmt.Fprintf(&b, "<b>Command:</b> <code>%s</code>\n", html.EscapeString(formatCommandOrActionPrompt(v.Mode, v.Command, act)))
	fmt.Fprintf(&b, "<b>Result:</b> %s\n", html.EscapeString(formatTerminalSummary(v)))
	fmt.Fprintf(&b, "<b>Request ID:</b> <code>%s</code>", html.EscapeString(v.ID))
	return b.String()
}

func normalizeNonEmpty(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	var out []string
	for _, s := range items {
		t := strings.TrimSpace(s)
		if t == "" {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out
}
