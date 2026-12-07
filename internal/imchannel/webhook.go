package imchannel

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
	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/google/uuid"
	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"
)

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

const (
	webhookEventHeader     = "X-Goatwarden-Event"
	webhookSignatureHeader = "X-Goatwarden-Signature-256"
)

// StandardWebhookOptions configures a first-class bidirectional Standard Webhooks Channel.
type StandardWebhookOptions struct {
	Name        string
	URL         string
	Secret      string
	Headers     map[string]string
	Events      []string // pending, approved, denied, expired, or all
	CallbackURL string   // optional inbound callback URL included in pending payloads
	Clock       clock.Clock
	Timeout     time.Duration
	HTTPClient  *http.Client
}

// StandardWebhookChannel implements Channel for generic Standard Webhooks receivers,
// delivering both pending approval prompts (with lease/callback metadata) and
// terminal lifecycle updates (approved, denied, expired) signed with official
// Standard Webhooks headers plus legacy X-Goatwarden-Signature-256.
type StandardWebhookChannel struct {
	name        string
	url         string
	secret      string
	signer      *standardwebhooks.Webhook
	headers     map[string]string
	events      map[string]bool
	callbackURL string
	clock       clock.Clock
	timeout     time.Duration
	client      *resty.Client
}

var _ Channel = (*StandardWebhookChannel)(nil)

// NormalizeWebhookEvents expands shorthand event names (pending, approved, denied,
// expired, all) into canonical "access_request.<state>" event types.
func NormalizeWebhookEvents(raw []string, defaultAll bool) (map[string]bool, error) {
	allEvents := []string{
		"access_request.pending",
		"access_request.approved",
		"access_request.denied",
		"access_request.expired",
	}
	if len(raw) == 0 {
		out := make(map[string]bool, len(allEvents))
		if defaultAll {
			for _, ev := range allEvents {
				out[ev] = true
			}
		} else {
			out["access_request.pending"] = true
		}
		return out, nil
	}

	out := make(map[string]bool, len(allEvents))
	for _, item := range raw {
		v := strings.ToLower(strings.TrimSpace(item))
		switch v {
		case "", "*":
			if v == "*" {
				for _, ev := range allEvents {
					out[ev] = true
				}
			}
		case "all":
			for _, ev := range allEvents {
				out[ev] = true
			}
		case "pending", "access_request.pending":
			out["access_request.pending"] = true
		case "approved", "access_request.approved":
			out["access_request.approved"] = true
		case "denied", "access_request.denied":
			out["access_request.denied"] = true
		case "expired", "access_request.expired":
			out["access_request.expired"] = true
		default:
			return nil, fmt.Errorf("unsupported webhook event %q (expected pending, approved, denied, expired, or all)", item)
		}
	}
	if len(out) == 0 {
		out["access_request.pending"] = true
	}
	return out, nil
}

// NewStandardWebhookChannel constructs a Standard Webhooks Channel.
func NewStandardWebhookChannel(opts StandardWebhookOptions) (*StandardWebhookChannel, error) {
	targetURL := strings.TrimSpace(opts.URL)
	if targetURL == "" {
		return nil, fmt.Errorf("standard webhook url is required")
	}
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = "webhook"
	}
	clk := opts.Clock
	if clk == nil {
		clk = clock.RealClock{}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	events, err := NormalizeWebhookEvents(opts.Events, opts.CallbackURL != "")
	if err != nil {
		return nil, err
	}

	var signer *standardwebhooks.Webhook
	if opts.Secret != "" {
		signer, err = NewStandardWebhook(opts.Secret)
		if err != nil {
			return nil, fmt.Errorf("webhook channel %q init signer: %w", name, err)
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

	var rc *resty.Client
	if opts.HTTPClient != nil {
		rc = resty.NewWithClient(opts.HTTPClient)
	} else {
		rc = resty.New()
	}
	rc.SetTimeout(timeout)

	return &StandardWebhookChannel{
		name:        name,
		url:         targetURL,
		secret:      opts.Secret,
		signer:      signer,
		headers:     headers,
		events:      events,
		callbackURL: strings.TrimSpace(opts.CallbackURL),
		clock:       clk,
		timeout:     timeout,
		client:      rc,
	}, nil
}

func (w *StandardWebhookChannel) Name() string { return w.name }

type standardWebhookPendingPayload struct {
	Event        string   `json:"event"`
	RequestID    string   `json:"request_id"`
	AgentID      string   `json:"agent_id"`
	AgentName    string   `json:"agent_name"`
	AgentTags    []string `json:"agent_tags,omitempty"`
	SecretRefs   []string `json:"secret_refs"`
	Mode         string   `json:"mode"`
	Command      []string `json:"command,omitempty"`
	Action       string   `json:"action,omitempty"`
	Reason       string   `json:"reason,omitempty"`
	ClientIP     string   `json:"client_ip,omitempty"`
	RiskLevel    string   `json:"risk_level,omitempty"`
	RiskReasons  []string `json:"risk_reasons,omitempty"`
	AllowLease   bool     `json:"allow_lease"`
	LeasePresets []string `json:"lease_presets,omitempty"`
	ApprovalURL  string   `json:"approval_url"`
	CallbackURL  string   `json:"callback_url,omitempty"`
	ExpiresAt    string   `json:"expires_at"`
	CreatedAt    string   `json:"created_at"`
}

type standardWebhookTerminalPayload struct {
	Event             string               `json:"event"`
	RequestID         string               `json:"request_id"`
	AgentID           string               `json:"agent_id"`
	AgentName         string               `json:"agent_name,omitempty"`
	SecretRefs        []string             `json:"secret_refs"`
	Status            string               `json:"status"`
	ApproverID        *string              `json:"approver_id,omitempty"`
	DecisionNote      *string              `json:"decision_note,omitempty"`
	Grant             *broker.GrantSummary `json:"grant,omitempty"`
	OriginalWebhookID string               `json:"original_webhook_id,omitempty"`
	ApprovalURL       string               `json:"approval_url"`
	DecidedAt         *time.Time           `json:"decided_at,omitempty"`
}

// SendApproval posts an access_request.pending event enriched with lease & callback context.
func (w *StandardWebhookChannel) SendApproval(ctx context.Context, prompt ApprovalPrompt) ([]DeliveredMessage, error) {
	if !w.events["access_request.pending"] {
		// Still return a marker if subscribed to terminal events so UpdateApproval fires.
		if w.hasTerminalSubscription() {
			return []DeliveredMessage{{
				Channel:   w.name,
				TargetID:  w.url,
				MessageID: "sub_" + prompt.RequestID,
			}}, nil
		}
		return nil, nil
	}

	var presetStrs []string
	if prompt.AllowLease {
		for _, p := range prompt.LeasePresets {
			presetStrs = append(presetStrs, formatShortDuration(p))
		}
	}

	payload := standardWebhookPendingPayload{
		Event:        "access_request.pending",
		RequestID:    prompt.RequestID,
		AgentID:      prompt.AgentID,
		AgentName:    prompt.AgentName,
		AgentTags:    prompt.AgentTags,
		SecretRefs:   prompt.SecretRefs,
		Mode:         prompt.Mode,
		Command:      prompt.Command,
		Action:       prompt.Action,
		Reason:       prompt.Reason,
		ClientIP:     prompt.ClientIP,
		RiskLevel:    prompt.RiskLevel,
		RiskReasons:  prompt.RiskReasons,
		AllowLease:   prompt.AllowLease,
		LeasePresets: presetStrs,
		ApprovalURL:  prompt.ApprovalURL,
		CallbackURL:  w.callbackURL,
		ExpiresAt:    prompt.ExpiresAt.UTC().Format(time.RFC3339),
		CreatedAt:    prompt.CreatedAt.UTC().Format(time.RFC3339),
	}

	msgID, err := w.postSigned(ctx, "access_request.pending", payload)
	if err != nil {
		return nil, err
	}
	if !w.hasTerminalSubscription() {
		return nil, nil
	}
	return []DeliveredMessage{{
		Channel:   w.name,
		TargetID:  w.url,
		MessageID: msgID,
	}}, nil
}

// UpdateApproval posts a terminal lifecycle event (access_request.approved,
// access_request.denied, or access_request.expired) when subscribed.
func (w *StandardWebhookChannel) UpdateApproval(ctx context.Context, msg store.NotificationMessage, update ApprovalUpdate) error {
	eventName := "access_request." + update.View.Status
	if !w.events[eventName] {
		return nil
	}

	origID := msg.MessageID
	if strings.HasPrefix(origID, "sub_") {
		origID = ""
	}
	payload := standardWebhookTerminalPayload{
		Event:             eventName,
		RequestID:         update.View.ID,
		AgentID:           update.View.AgentID,
		AgentName:         update.View.AgentName,
		SecretRefs:        update.View.SecretRefs,
		Status:            update.View.Status,
		ApproverID:        update.View.ApproverID,
		DecisionNote:      update.View.DecisionNote,
		Grant:             update.View.Grant,
		OriginalWebhookID: origID,
		ApprovalURL:       update.ApprovalURL,
		DecidedAt:         update.View.DecidedAt,
	}

	_, err := w.postSigned(ctx, eventName, payload)
	return err
}

func (w *StandardWebhookChannel) hasTerminalSubscription() bool {
	return w.events["access_request.approved"] || w.events["access_request.denied"] || w.events["access_request.expired"]
}

func (w *StandardWebhookChannel) postSigned(ctx context.Context, eventName string, payload any) (string, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("webhook %q marshal payload: %w", w.name, err)
	}

	msgID := "msg_" + uuid.NewString()
	r := w.client.R().
		SetContext(ctx).
		SetHeader("Content-Type", "application/json").
		SetHeader(webhookEventHeader, eventName).
		SetBody(body)

	for k, v := range w.headers {
		r.SetHeader(k, v)
	}
	if w.secret != "" {
		mac := hmac.New(sha256.New, []byte(w.secret))
		mac.Write(body)
		r.SetHeader(webhookSignatureHeader, "sha256="+hex.EncodeToString(mac.Sum(nil)))

		if w.signer != nil {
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
		return "", fmt.Errorf("webhook %q post %s failed: %w", w.name, eventName, err)
	}
	if resp.StatusCode() < 200 || resp.StatusCode() >= 300 {
		return "", fmt.Errorf("webhook %q post %s returned HTTP %d", w.name, eventName, resp.StatusCode())
	}
	return msgID, nil
}
