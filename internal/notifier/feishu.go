package notifier

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/goatwarden/goatwarden/internal/clock"
)

// FeishuOptions configures a Feishu custom bot webhook Notifier.
type FeishuOptions struct {
	Name       string
	WebhookURL string
	Secret     string
	Clock      clock.Clock
	Timeout    time.Duration
	HTTPClient *http.Client
}

// FeishuNotifier sends interactive approval cards to a Feishu custom bot webhook,
// supporting optional Feishu HMAC-SHA256 timestamp+secret signing.
type FeishuNotifier struct {
	name       string
	webhookURL string
	secret     string
	clock      clock.Clock
	timeout    time.Duration
	client     *resty.Client
}

type feishuWebhookPayload struct {
	Timestamp string     `json:"timestamp,omitempty"`
	Sign      string     `json:"sign,omitempty"`
	MsgType   string     `json:"msg_type"`
	Card      feishuCard `json:"card"`
}

type feishuCard struct {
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

// NewFeishuNotifier constructs a Feishu Notifier.
func NewFeishuNotifier(opts FeishuOptions) (*FeishuNotifier, error) {
	webhookURL, err := validateHTTPURL(opts.WebhookURL, "feishu webhook_url")
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = "feishu"
	}
	clk := opts.Clock
	if clk == nil {
		clk = clock.RealClock{}
	}

	return &FeishuNotifier{
		name:       name,
		webhookURL: webhookURL,
		secret:     opts.Secret,
		clock:      clk,
		timeout:    opts.Timeout,
		client:     newRestyClient(opts.HTTPClient, opts.Timeout),
	}, nil
}

// Name returns the configured Notifier name for structured logging.
func (f *FeishuNotifier) Name() string {
	return f.name
}

// Timeout returns the per-Notifier delivery timeout, or 0 when using the Dispatcher default.
func (f *FeishuNotifier) Timeout() time.Duration {
	return f.timeout
}

// Notify posts a formatted interactive card for the pending Access Request to Feishu.
func (f *FeishuNotifier) Notify(ctx context.Context, req PendingRequest) error {
	payload := feishuWebhookPayload{
		MsgType: "interactive",
		Card:    buildFeishuCard(req),
	}

	if f.secret != "" {
		ts := f.clock.Now().UTC().Unix()
		payload.Timestamp = strconv.FormatInt(ts, 10)
		payload.Sign = computeFeishuSignature(ts, f.secret)
	}

	resp, err := f.client.R().
		SetContext(ctx).
		SetHeader("Content-Type", "application/json").
		SetBody(payload).
		Post(f.webhookURL)
	if err != nil {
		return fmt.Errorf("feishu %q post failed: %w", f.name, err)
	}
	if resp.StatusCode() < 200 || resp.StatusCode() >= 300 {
		return fmt.Errorf("feishu %q returned HTTP %d", f.name, resp.StatusCode())
	}

	if len(resp.Body()) > 0 {
		var parsed feishuWebhookResponse
		if err := json.Unmarshal(resp.Body(), &parsed); err == nil {
			if parsed.Code != 0 {
				return fmt.Errorf("feishu %q returned code %d: %s", f.name, parsed.Code, parsed.Msg)
			}
			if parsed.StatusCode != 0 {
				return fmt.Errorf("feishu %q returned status %d: %s", f.name, parsed.StatusCode, parsed.StatusMessage)
			}
		}
	}
	return nil
}

func computeFeishuSignature(unixSeconds int64, secret string) string {
	stringToSign := fmt.Sprintf("%d\n%s", unixSeconds, secret)
	mac := hmac.New(sha256.New, []byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func buildFeishuCard(req PendingRequest) feishuCard {
	var md strings.Builder
	headerTemplate := "orange"
	headerTitle := "Goatwarden Approval Required"
	switch strings.ToLower(strings.TrimSpace(req.RiskLevel)) {
	case "high":
		headerTemplate = "red"
		headerTitle = "⚠️ HIGH RISK — Goatwarden Approval Required"
		md.WriteString("**Risk:** HIGH\n")
	case "medium":
		md.WriteString("**Risk:** MEDIUM\n")
	case "low":
		md.WriteString("**Risk:** LOW\n")
	}
	if len(req.RiskReasons) > 0 {
		fmt.Fprintf(&md, "**Risk Signals:** %s\n", strings.Join(req.RiskReasons, "; "))
	}
	fmt.Fprintf(&md, "**Agent:** %s\n", req.AgentName)
	fmt.Fprintf(&md, "**Secrets:** `%s`\n", strings.Join(req.SecretRefs, ", "))

	label := "Action"
	if req.Mode == "cli" || len(req.Command) > 0 {
		label = "Command"
	}
	fmt.Fprintf(&md, "**%s:** `%s`\n", label, CommandOrAction(req))

	if reason := strings.TrimSpace(req.Reason); reason != "" {
		fmt.Fprintf(&md, "**Reason:** %s\n", reason)
	}
	fmt.Fprintf(&md, "**Request ID:** `%s`\n", req.RequestID)
	fmt.Fprintf(&md, "**Expires:** %s\n", req.ExpiresAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&md, "**Approval Link:** %s", req.ApprovalURL)

	return feishuCard{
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
						URL:  req.ApprovalURL,
					},
				},
			},
		},
	}
}
