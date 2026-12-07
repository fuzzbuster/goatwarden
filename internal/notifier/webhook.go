package notifier

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/google/uuid"
	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"
)

const (
	webhookEventPending    = "access_request.pending"
	webhookEventHeader     = "X-Goatwarden-Event"
	webhookSignatureHeader = "X-Goatwarden-Signature-256"
)

// WebhookOptions configures a Generic JSON Webhook Notifier.
type WebhookOptions struct {
	Name       string
	URL        string
	Secret     string
	Headers    map[string]string
	Clock      clock.Clock
	Timeout    time.Duration
	HTTPClient *http.Client
}

// WebhookNotifier sends structured JSON Access Request alerts via HTTP POST,
// signed with both Standard Webhooks headers (webhook-id, webhook-timestamp,
// webhook-signature) and the legacy X-Goatwarden-Signature-256 HMAC header.
type WebhookNotifier struct {
	name    string
	url     string
	secret  string
	signer  *standardwebhooks.Webhook
	headers map[string]string
	clock   clock.Clock
	timeout time.Duration
	client  *resty.Client
}

type webhookPayload struct {
	Event       string   `json:"event"`
	RequestID   string   `json:"request_id"`
	AgentID     string   `json:"agent_id"`
	AgentName   string   `json:"agent_name"`
	AgentTags   []string `json:"agent_tags,omitempty"`
	SecretRefs  []string `json:"secret_refs"`
	Mode        string   `json:"mode"`
	Command     []string `json:"command,omitempty"`
	Action      string   `json:"action,omitempty"`
	Reason      string   `json:"reason,omitempty"`
	ClientIP    string   `json:"client_ip,omitempty"`
	RiskLevel   string   `json:"risk_level,omitempty"`
	RiskReasons []string `json:"risk_reasons,omitempty"`
	ApprovalURL string   `json:"approval_url"`
	ExpiresAt   string   `json:"expires_at"`
	CreatedAt   string   `json:"created_at"`
}

// NewStandardWebhook creates a Standard Webhooks signer/verifier from either a
// standard "whsec_<base64>" secret or an arbitrary raw secret string.
func NewStandardWebhook(secret string) (*standardwebhooks.Webhook, error) {
	if secret == "" {
		return nil, standardwebhooks.ErrEmptySecret
	}
	if strings.HasPrefix(secret, "whsec_") {
		if wh, err := standardwebhooks.NewWebhook(secret); err == nil {
			return wh, nil
		}
	}
	return standardwebhooks.NewWebhookRaw([]byte(secret))
}

// NewWebhookNotifier constructs a Generic JSON Webhook Notifier.
func NewWebhookNotifier(opts WebhookOptions) (*WebhookNotifier, error) {
	targetURL, err := validateHTTPURL(opts.URL, "webhook url")
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = "webhook"
	}
	clk := opts.Clock
	if clk == nil {
		clk = clock.RealClock{}
	}

	var signer *standardwebhooks.Webhook
	if opts.Secret != "" {
		signer, err = NewStandardWebhook(opts.Secret)
		if err != nil {
			return nil, fmt.Errorf("webhook %q init standard webhooks signer: %w", name, err)
		}
	}

	var headers map[string]string
	if len(opts.Headers) > 0 {
		headers = make(map[string]string, len(opts.Headers))
		for k, v := range opts.Headers {
			if tk := strings.TrimSpace(k); tk != "" {
				headers[tk] = v
			}
		}
	}

	return &WebhookNotifier{
		name:    name,
		url:     targetURL,
		secret:  opts.Secret,
		signer:  signer,
		headers: headers,
		clock:   clk,
		timeout: opts.Timeout,
		client:  newRestyClient(opts.HTTPClient, opts.Timeout),
	}, nil
}

// Name returns the configured Notifier name for structured logging.
func (w *WebhookNotifier) Name() string {
	return w.name
}

// Timeout returns the per-Notifier delivery timeout, or 0 when using the Dispatcher default.
func (w *WebhookNotifier) Timeout() time.Duration {
	return w.timeout
}

// Notify posts a pending Access Request payload to the configured webhook URL.
func (w *WebhookNotifier) Notify(ctx context.Context, req PendingRequest) error {
	payload := webhookPayload{
		Event:       webhookEventPending,
		RequestID:   req.RequestID,
		AgentID:     req.AgentID,
		AgentName:   req.AgentName,
		AgentTags:   req.AgentTags,
		SecretRefs:  req.SecretRefs,
		Mode:        req.Mode,
		Command:     req.Command,
		Action:      req.Action,
		Reason:      req.Reason,
		ClientIP:    req.ClientIP,
		RiskLevel:   req.RiskLevel,
		RiskReasons: req.RiskReasons,
		ApprovalURL: req.ApprovalURL,
		ExpiresAt:   req.ExpiresAt.UTC().Format(time.RFC3339),
		CreatedAt:   req.CreatedAt.UTC().Format(time.RFC3339),
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("webhook %q marshal payload: %w", w.name, err)
	}

	r := w.client.R().
		SetContext(ctx).
		SetHeader("Content-Type", "application/json").
		SetHeader(webhookEventHeader, webhookEventPending).
		SetBody(body)

	for k, v := range w.headers {
		r.SetHeader(k, v)
	}
	if w.secret != "" {
		mac := hmac.New(sha256.New, []byte(w.secret))
		mac.Write(body)
		r.SetHeader(webhookSignatureHeader, "sha256="+hex.EncodeToString(mac.Sum(nil)))

		if w.signer != nil {
			msgID := "msg_" + uuid.NewString()
			ts := w.clock.Now().UTC()
			if sig, signErr := w.signer.Sign(msgID, ts, body); signErr == nil {
				r.SetHeader(standardwebhooks.HeaderWebhookID, msgID)
				r.SetHeader(standardwebhooks.HeaderWebhookTimestamp, strconv.FormatInt(ts.Unix(), 10))
				r.SetHeader(standardwebhooks.HeaderWebhookSignature, sig)
			}
		}
	}

	resp, err := r.Post(w.url)
	if err != nil {
		return fmt.Errorf("webhook %q post failed: %w", w.name, err)
	}
	if resp.StatusCode() < 200 || resp.StatusCode() >= 300 {
		return fmt.Errorf("webhook %q returned HTTP %d", w.name, resp.StatusCode())
	}
	return nil
}
