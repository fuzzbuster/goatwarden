package notifier

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strings"
	"time"

	"github.com/go-resty/resty/v2"
)

const defaultTelegramAPIBaseURL = "https://api.telegram.org"

// TelegramOptions configures a Telegram Bot Notifier.
type TelegramOptions struct {
	Name       string
	BotToken   string
	ChatIDs    []string
	APIBaseURL string
	Timeout    time.Duration
	HTTPClient *http.Client
}

// TelegramNotifier sends formatted HTML approval alerts via the Telegram Bot sendMessage API.
type TelegramNotifier struct {
	name     string
	botToken string
	chatIDs  []string
	endpoint string
	timeout  time.Duration
	client   *resty.Client
}

type telegramSendMessageRequest struct {
	ChatID                string `json:"chat_id"`
	Text                  string `json:"text"`
	ParseMode             string `json:"parse_mode"`
	DisableWebPagePreview bool   `json:"disable_web_page_preview"`
}

type telegramSendMessageResponse struct {
	OK          *bool  `json:"ok"`
	Description string `json:"description"`
}

// NewTelegramNotifier constructs a Telegram Bot Notifier.
func NewTelegramNotifier(opts TelegramOptions) (*TelegramNotifier, error) {
	token := strings.TrimSpace(opts.BotToken)
	if token == "" {
		return nil, fmt.Errorf("telegram bot_token is required")
	}

	chatIDs := normalizeStrings(opts.ChatIDs)
	if len(chatIDs) == 0 {
		return nil, fmt.Errorf("telegram requires at least one chat_id")
	}

	baseURL := strings.TrimSpace(opts.APIBaseURL)
	if baseURL == "" {
		baseURL = defaultTelegramAPIBaseURL
	}
	baseURL, err := validateHTTPURL(baseURL, "telegram api_base_url")
	if err != nil {
		return nil, err
	}
	baseURL = strings.TrimRight(baseURL, "/")

	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = "telegram"
	}

	return &TelegramNotifier{
		name:     name,
		botToken: token,
		chatIDs:  chatIDs,
		endpoint: fmt.Sprintf("%s/bot%s/sendMessage", baseURL, token),
		timeout:  opts.Timeout,
		client:   newRestyClient(opts.HTTPClient, opts.Timeout),
	}, nil
}

// Name returns the configured Notifier name for structured logging.
func (t *TelegramNotifier) Name() string {
	return t.name
}

// Timeout returns the per-Notifier delivery timeout, or 0 when using the Dispatcher default.
func (t *TelegramNotifier) Timeout() time.Duration {
	return t.timeout
}

// Notify sends the pending Access Request summary and Web approval URL to all configured chat IDs.
func (t *TelegramNotifier) Notify(ctx context.Context, req PendingRequest) error {
	text := formatTelegramHTML(req)

	var errs []error
	for _, chatID := range t.chatIDs {
		if err := t.sendToChat(ctx, chatID, text); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (t *TelegramNotifier) sendToChat(ctx context.Context, chatID, text string) error {
	resp, err := t.client.R().
		SetContext(ctx).
		SetHeader("Content-Type", "application/json").
		SetBody(telegramSendMessageRequest{
			ChatID:                chatID,
			Text:                  text,
			ParseMode:             "HTML",
			DisableWebPagePreview: true,
		}).
		Post(t.endpoint)
	if err != nil {
		sanitized := strings.ReplaceAll(err.Error(), t.botToken, "[REDACTED]")
		return fmt.Errorf("telegram %q chat %q post failed: %s", t.name, chatID, sanitized)
	}

	var parsed telegramSendMessageResponse
	if len(resp.Body()) > 0 {
		_ = json.Unmarshal(resp.Body(), &parsed)
	}
	if resp.StatusCode() < 200 || resp.StatusCode() >= 300 {
		if parsed.Description != "" {
			return fmt.Errorf("telegram %q chat %q returned HTTP %d: %s", t.name, chatID, resp.StatusCode(), parsed.Description)
		}
		return fmt.Errorf("telegram %q chat %q returned HTTP %d", t.name, chatID, resp.StatusCode())
	}
	if parsed.OK != nil && !*parsed.OK {
		if parsed.Description != "" {
			return fmt.Errorf("telegram %q chat %q api error: %s", t.name, chatID, parsed.Description)
		}
		return fmt.Errorf("telegram %q chat %q api returned ok=false", t.name, chatID)
	}
	return nil
}

func formatTelegramHTML(req PendingRequest) string {
	var b strings.Builder
	b.WriteString("<b>Goatwarden Approval Required</b>\n")
	if riskLvl := strings.ToLower(strings.TrimSpace(req.RiskLevel)); riskLvl == "high" {
		b.WriteString("<b>Risk:</b> ⚠️ HIGH RISK\n")
	} else if riskLvl == "medium" {
		b.WriteString("<b>Risk:</b> ⚡ MEDIUM RISK\n")
	}
	if len(req.RiskReasons) > 0 {
		fmt.Fprintf(&b, "<b>Risk Signals:</b> %s\n", html.EscapeString(strings.Join(req.RiskReasons, "; ")))
	}
	fmt.Fprintf(&b, "<b>Agent:</b> %s\n", html.EscapeString(req.AgentName))
	fmt.Fprintf(&b, "<b>Secrets:</b> <code>%s</code>\n", html.EscapeString(strings.Join(req.SecretRefs, ", ")))

	label := "Action"
	if req.Mode == "cli" || len(req.Command) > 0 {
		label = "Command"
	}
	fmt.Fprintf(&b, "<b>%s:</b> <code>%s</code>\n", label, html.EscapeString(CommandOrAction(req)))

	if reason := strings.TrimSpace(req.Reason); reason != "" {
		fmt.Fprintf(&b, "<b>Reason:</b> %s\n", html.EscapeString(reason))
	}
	fmt.Fprintf(&b, "<b>Request ID:</b> <code>%s</code>\n", html.EscapeString(req.RequestID))
	fmt.Fprintf(&b, "<b>Expires:</b> %s\n", html.EscapeString(req.ExpiresAt.UTC().Format(time.RFC3339)))

	escapedURL := html.EscapeString(req.ApprovalURL)
	fmt.Fprintf(&b, "<b>Review:</b> <a href=\"%s\">%s</a>", escapedURL, escapedURL)
	return b.String()
}

func normalizeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}
