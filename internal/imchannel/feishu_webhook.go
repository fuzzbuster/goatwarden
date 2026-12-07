package imchannel

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/store"
)

// FeishuWebhookOptions configures a one-way Feishu custom bot webhook Channel
// (for users who do not configure a Feishu Open Platform App).
type FeishuWebhookOptions struct {
	Name       string
	WebhookURL string
	Secret     string
	Clock      clock.Clock
	Timeout    time.Duration
	HTTPClient *http.Client
}

// FeishuWebhookChannel posts interactive-style approval cards (linking to the
// Web UI) to a Feishu custom bot webhook, supporting optional HMAC-SHA256
// timestamp+secret signing.
type FeishuWebhookChannel struct {
	name       string
	webhookURL string
	secret     string
	clock      clock.Clock
	timeout    time.Duration
	client     *resty.Client
}

var _ Channel = (*FeishuWebhookChannel)(nil)

type feishuCustomBotPayload struct {
	Timestamp string               `json:"timestamp,omitempty"`
	Sign      string               `json:"sign,omitempty"`
	MsgType   string               `json:"msg_type"`
	Card      feishuCustomBotCard  `json:"card"`
}

type feishuCustomBotCard struct {
	Config   feishuCardConfig `json:"config"`
	Header   feishuCardHeader `json:"header"`
	Elements []any            `json:"elements"`
}

type feishuCardConfig struct {
	WideScreenMode bool `json:"wide_screen_mode"`
}

type feishuCardHeader struct {
	Template string          `json:"template"`
	Title    feishuPlainText `json:"title"`
}

type feishuPlainText struct {
	Tag     string `json:"tag"`
	Content string `json:"content"`
}

type feishuDivElement struct {
	Tag  string          `json:"tag"`
	Text feishuPlainText `json:"text"`
}

type feishuActionElement struct {
	Tag     string             `json:"tag"`
	Actions []feishuButtonItem `json:"actions"`
}

type feishuButtonItem struct {
	Tag  string          `json:"tag"`
	Text feishuPlainText `json:"text"`
	Type string          `json:"type"`
	URL  string          `json:"url"`
}

type feishuWebhookResponse struct {
	Code          int    `json:"code"`
	Msg           string `json:"msg"`
	StatusCode    int    `json:"StatusCode"`
	StatusMessage string `json:"StatusMessage"`
}

// NewFeishuWebhookChannel constructs a one-way Feishu custom bot webhook Channel.
func NewFeishuWebhookChannel(opts FeishuWebhookOptions) (*FeishuWebhookChannel, error) {
	trimmedURL := strings.TrimSpace(opts.WebhookURL)
	parsed, err := url.Parse(trimmedURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("feishu webhook_url must be a valid http or https URL")
	}
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = "feishu-webhook"
	}
	clk := opts.Clock
	if clk == nil {
		clk = clock.RealClock{}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	var rc *resty.Client
	if opts.HTTPClient != nil {
		rc = resty.NewWithClient(opts.HTTPClient)
	} else {
		rc = resty.New()
	}
	rc.SetTimeout(timeout)

	return &FeishuWebhookChannel{
		name:       name,
		webhookURL: trimmedURL,
		secret:     opts.Secret,
		clock:      clk,
		timeout:    timeout,
		client:     rc,
	}, nil
}

func (f *FeishuWebhookChannel) Name() string { return f.name }

// SendApproval posts a formatted card linking to the Web UI approval page.
func (f *FeishuWebhookChannel) SendApproval(ctx context.Context, prompt ApprovalPrompt) ([]DeliveredMessage, error) {
	payload := feishuCustomBotPayload{
		MsgType: "interactive",
		Card:    buildFeishuWebhookCard(prompt),
	}

	if f.secret != "" {
		ts := f.clock.Now().UTC().Unix()
		payload.Timestamp = strconv.FormatInt(ts, 10)
		payload.Sign = computeFeishuWebhookSignature(ts, f.secret)
	}

	resp, err := f.client.R().
		SetContext(ctx).
		SetHeader("Content-Type", "application/json").
		SetBody(payload).
		Post(f.webhookURL)
	if err != nil {
		return nil, fmt.Errorf("feishu %q post failed: %w", f.name, err)
	}
	if resp.StatusCode() < 200 || resp.StatusCode() >= 300 {
		return nil, fmt.Errorf("feishu %q returned HTTP %d", f.name, resp.StatusCode())
	}

	if len(resp.Body()) > 0 {
		var parsed feishuWebhookResponse
		if err := json.Unmarshal(resp.Body(), &parsed); err == nil {
			if parsed.Code != 0 {
				return nil, fmt.Errorf("feishu %q returned code %d: %s", f.name, parsed.Code, parsed.Msg)
			}
			if parsed.StatusCode != 0 {
				return nil, fmt.Errorf("feishu %q returned status %d: %s", f.name, parsed.StatusCode, parsed.StatusMessage)
			}
		}
	}
	return nil, nil
}

// UpdateApproval is a no-op because Feishu custom bot webhooks do not support editing sent cards.
func (f *FeishuWebhookChannel) UpdateApproval(_ context.Context, _ store.NotificationMessage, _ ApprovalUpdate) error {
	return nil
}

func computeFeishuWebhookSignature(unixSeconds int64, secret string) string {
	stringToSign := fmt.Sprintf("%d\n%s", unixSeconds, secret)
	mac := hmac.New(sha256.New, []byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func buildFeishuWebhookCard(prompt ApprovalPrompt) feishuCustomBotCard {
	var md strings.Builder
	headerTemplate := "orange"
	headerTitle := "Goatwarden Approval Required"
	switch strings.ToLower(strings.TrimSpace(prompt.RiskLevel)) {
	case "high":
		headerTemplate = "red"
		headerTitle = "⚠️ HIGH RISK — Goatwarden Approval Required"
		md.WriteString("**Risk:** HIGH\n")
	case "medium":
		md.WriteString("**Risk:** MEDIUM\n")
	case "low":
		md.WriteString("**Risk:** LOW\n")
	}
	if len(prompt.RiskReasons) > 0 {
		fmt.Fprintf(&md, "**Risk Signals:** %s\n", strings.Join(prompt.RiskReasons, "; "))
	}
	fmt.Fprintf(&md, "**Agent:** %s\n", prompt.AgentName)
	fmt.Fprintf(&md, "**Secrets:** `%s`\n", strings.Join(prompt.SecretRefs, ", "))

	label := "Action"
	if prompt.Mode == "cli" || len(prompt.Command) > 0 {
		label = "Command"
	}
	fmt.Fprintf(&md, "**%s:** `%s`\n", label, formatCommandOrActionPrompt(prompt.Mode, prompt.Command, prompt.Action))

	if reason := strings.TrimSpace(prompt.Reason); reason != "" {
		fmt.Fprintf(&md, "**Reason:** %s\n", reason)
	}
	fmt.Fprintf(&md, "**Request ID:** `%s`\n", prompt.RequestID)
	fmt.Fprintf(&md, "**Expires:** %s\n", prompt.ExpiresAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&md, "**Approval Link:** %s", prompt.ApprovalURL)

	return feishuCustomBotCard{
		Config: feishuCardConfig{WideScreenMode: true},
		Header: feishuCardHeader{
			Template: headerTemplate,
			Title: feishuPlainText{
				Tag:     "plain_text",
				Content: headerTitle,
			},
		},
		Elements: []any{
			feishuDivElement{
				Tag: "div",
				Text: feishuPlainText{
					Tag:     "lark_md",
					Content: md.String(),
				},
			},
			feishuActionElement{
				Tag: "action",
				Actions: []feishuButtonItem{
					{
						Tag: "button",
						Text: feishuPlainText{
							Tag:     "plain_text",
							Content: "Review Access Request",
						},
						Type: "primary",
						URL:  prompt.ApprovalURL,
					},
				},
			},
		},
	}
}
