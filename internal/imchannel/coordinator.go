package imchannel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/google/uuid"
	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"
)

// BuildApprovalURL returns the Web approval page link for an Access Request.
func BuildApprovalURL(externalURL, requestID string) string {
	base := strings.TrimRight(strings.TrimSpace(externalURL), "/")
	path := "/approvals/" + url.PathEscape(strings.TrimSpace(requestID))
	if base == "" {
		return path
	}
	return base + path
}

// ApprovalPrompt is the normalized pending Access Request passed to interactive IM channels.
type ApprovalPrompt struct {
	RequestID    string
	AgentID      string
	AgentName    string
	AgentTags    []string
	SecretRefs   []string
	Mode         string
	Command      []string
	Action       string
	Reason       string
	ClientIP     string
	RiskLevel    string
	RiskReasons  []string
	ApprovalURL  string
	AllowLease   bool
	LeasePresets []time.Duration
	ExpiresAt    time.Time
	CreatedAt    time.Time
}

// DeliveredMessage identifies a message or card sent to an IM channel so it can
// be updated later when the Access Request reaches a terminal state.
type DeliveredMessage struct {
	Channel   string
	TargetID  string
	MessageID string
}

// ApprovalUpdate describes a terminal decision used to refresh delivered IM cards.
type ApprovalUpdate struct {
	View        broker.AccessRequestView
	ApprovalURL string
}

// Action is a normalized approval/denial button click received from any IM channel.
type Action struct {
	Channel             string
	IMUserID            string
	ChatID              string
	RequestID           string
	Approve             bool
	GrantMode           string
	LeaseTTL            time.Duration
	MaxUses             int
	ScopeCommandPattern string
	Note                string
	ClientIP            string
}

// ActionOutcome summarizes the result of processing an IM interactive callback.
type ActionOutcome struct {
	Authorized bool                      `json:"authorized"`
	Applied    bool                      `json:"applied"`
	Conflict   bool                      `json:"conflict"`
	Message    string                    `json:"message"`
	View       *broker.AccessRequestView `json:"view,omitempty"`
}

// Channel is implemented by interactive IM adapters (Telegram, Feishu App Bot, etc.).
type Channel interface {
	Name() string
	SendApproval(ctx context.Context, prompt ApprovalPrompt) ([]DeliveredMessage, error)
	UpdateApproval(ctx context.Context, msg store.NotificationMessage, update ApprovalUpdate) error
}

// BackgroundChannel is optionally implemented by channels that run outbound
// listeners (Telegram getUpdates polling or Feishu WebSocket long connection).
type BackgroundChannel interface {
	Channel
	Start(ctx context.Context, handler ActionHandler) error
}

// ActionHandler processes normalized interactive actions from a Channel.
type ActionHandler func(ctx context.Context, action Action) ActionOutcome

// CoordinatorOptions configures a unified notification and interactive IM Coordinator.
type CoordinatorOptions struct {
	Service      *broker.Service
	Store        store.Store
	Clock        clock.Clock
	Logger       *slog.Logger
	ExternalURL  string
	Channels     []Channel
	AllowedUsers map[string]map[string]string // channel -> im_user_id -> approver_id
	LeasePresets []time.Duration
	Timeout      time.Duration
}

// Coordinator fans out pending Access Requests to all configured channels
// (Standard Webhooks, Telegram, Feishu App, and Feishu custom bot webhooks),
// authenticates inbound button clicks against explicit per-channel Approver
// allowlists, invokes Broker CAS decisions, and synchronizes terminal state
// across all delivered messages/cards.
type Coordinator struct {
	svc          *broker.Service
	store        store.Store
	clock        clock.Clock
	logger       *slog.Logger
	externalURL  string
	channels     map[string]Channel
	channelOrder []Channel
	allowedUsers map[string]map[string]string
	leasePresets []time.Duration
	timeout      time.Duration
}

// NewCoordinator constructs a Coordinator and attaches its terminal-state sync
// hook onto the Broker Service.
func NewCoordinator(opts CoordinatorOptions) (*Coordinator, error) {
	if opts.Service == nil {
		return nil, fmt.Errorf("imchannel coordinator requires non-nil broker service")
	}
	if opts.Store == nil {
		return nil, fmt.Errorf("imchannel coordinator requires non-nil store")
	}
	clk := opts.Clock
	if clk == nil {
		clk = opts.Service.Clock()
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	presets := opts.LeasePresets
	if len(presets) == 0 {
		presets = []time.Duration{15 * time.Minute}
	}

	chMap := make(map[string]Channel, len(opts.Channels))
	order := make([]Channel, 0, len(opts.Channels))
	for _, ch := range opts.Channels {
		if ch == nil {
			continue
		}
		chMap[ch.Name()] = ch
		order = append(order, ch)
	}

	allowed := make(map[string]map[string]string, len(opts.AllowedUsers))
	for chName, users := range opts.AllowedUsers {
		m := make(map[string]string, len(users))
		for imUser, apprID := range users {
			u := strings.TrimSpace(imUser)
			a := strings.TrimSpace(apprID)
			if u != "" && a != "" {
				m[u] = a
			}
		}
		allowed[chName] = m
	}

	coord := &Coordinator{
		svc:          opts.Service,
		store:        opts.Store,
		clock:        clk,
		logger:       logger,
		externalURL:  strings.TrimSpace(opts.ExternalURL),
		channels:     chMap,
		channelOrder: order,
		allowedUsers: allowed,
		leasePresets: presets,
		timeout:      timeout,
	}

	opts.Service.AddTerminalHook(coord.OnRequestTerminal)
	return coord, nil
}

// DispatchTimeout bounds async pending notification dispatch in broker.Service.
func (c *Coordinator) DispatchTimeout() time.Duration {
	return c.timeout + 2*time.Second
}

// NotifyPending implements broker.PendingNotifier by fanning out to all
// interactive IM channels (recording delivered message IDs for later updates)
// and any configured one-way fallback Notifiers.
func (c *Coordinator) NotifyPending(ctx context.Context, event broker.PendingRequestEvent) error {
	var presets []time.Duration
	if event.AllowLease {
		for _, p := range c.leasePresets {
			if p <= 0 {
				continue
			}
			if event.MaxLeaseTTL > 0 && p > event.MaxLeaseTTL {
				continue
			}
			presets = append(presets, p)
		}
	}

	prompt := ApprovalPrompt{
		RequestID:    event.RequestID,
		AgentID:      event.AgentID,
		AgentName:    event.AgentName,
		AgentTags:    append([]string(nil), event.AgentTags...),
		SecretRefs:   append([]string(nil), event.SecretRefs...),
		Mode:         event.Mode,
		Command:      append([]string(nil), event.Command...),
		Action:       event.Action,
		Reason:       event.Reason,
		ClientIP:     event.ClientIP,
		RiskLevel:    event.RiskLevel,
		RiskReasons:  append([]string(nil), event.RiskReasons...),
		ApprovalURL:  BuildApprovalURL(c.externalURL, event.RequestID),
		AllowLease:   event.AllowLease && len(presets) > 0,
		LeasePresets: presets,
		ExpiresAt:    event.ExpiresAt,
		CreatedAt:    event.CreatedAt,
	}

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)

	for _, ch := range c.channelOrder {
		channel := ch
		wg.Go(func() {
			defer func() {
				if r := recover(); r != nil {
					c.logger.Error("im channel panicked during send",
						"channel", channel.Name(),
						"request_id", event.RequestID,
						"panic", r,
					)
					mu.Lock()
					errs = append(errs, fmt.Errorf("channel %q panicked: %v", channel.Name(), r))
					mu.Unlock()
				}
			}()

			sendCtx, cancel := context.WithTimeout(ctx, c.timeout)
			defer cancel()
			delivered, err := channel.SendApproval(sendCtx, prompt)
			if err != nil {
				c.logger.Error("im channel send failed",
					"channel", channel.Name(),
					"request_id", event.RequestID,
					"error", err,
				)
				mu.Lock()
				errs = append(errs, fmt.Errorf("channel %q: %w", channel.Name(), err))
				mu.Unlock()
			}
			for _, dm := range delivered {
				if dm.MessageID == "" {
					continue
				}
				recErr := c.store.RecordNotificationMessage(ctx, store.NotificationMessage{
					ID:        uuid.NewString(),
					RequestID: event.RequestID,
					Channel:   dm.Channel,
					TargetID:  dm.TargetID,
					MessageID: dm.MessageID,
					CreatedAt: c.clock.Now().UTC(),
				})
				if recErr != nil {
					c.logger.Warn("record notification message failed",
						"channel", dm.Channel,
						"request_id", event.RequestID,
						"error", recErr,
					)
				}
			}
		})
	}

	wg.Wait()
	return errors.Join(errs...)
}

// StartBackground launches all BackgroundChannels (e.g., Telegram polling, Feishu WS).
func (c *Coordinator) StartBackground(ctx context.Context) {
	for _, ch := range c.channelOrder {
		bg, ok := ch.(BackgroundChannel)
		if !ok {
			continue
		}
		go func(channel BackgroundChannel) {
			if err := channel.Start(ctx, c.HandleAction); err != nil && !errors.Is(err, context.Canceled) {
				c.logger.Error("im background listener exited with error", "channel", channel.Name(), "error", err)
			}
		}(bg)
	}
}

// HandleAction validates IM user authorization against the channel allowlist
// and executes the atomic Broker approval/denial decision.
func (c *Coordinator) HandleAction(ctx context.Context, action Action) ActionOutcome {
	users := c.allowedUsers[action.Channel]
	approverID, ok := users[strings.TrimSpace(action.IMUserID)]
	if !ok || approverID == "" {
		c.logger.Warn("unauthorized im approval action blocked",
			"channel", action.Channel,
			"im_user_id", action.IMUserID,
			"request_id", action.RequestID,
		)
		return ActionOutcome{
			Authorized: false,
			Message:    "Unauthorized: your IM account is not mapped to an Approver.",
		}
	}

	var (
		view *broker.AccessRequestView
		err  error
	)
	if action.Approve {
		view, err = c.svc.ApproveRequest(ctx, action.RequestID, approverID, action.Note, action.ClientIP, broker.ApproveOptions{
			GrantMode:           action.GrantMode,
			LeaseTTL:            action.LeaseTTL,
			MaxUses:             action.MaxUses,
			ScopeCommandPattern: action.ScopeCommandPattern,
			Channel:             action.Channel,
			IMUserID:            action.IMUserID,
		})
	} else {
		view, err = c.svc.DenyRequest(ctx, action.RequestID, approverID, action.Note, action.ClientIP, broker.DenyOptions{
			Channel:  action.Channel,
			IMUserID: action.IMUserID,
		})
	}

	if err != nil {
		if errors.Is(err, broker.ErrNotFound) {
			return ActionOutcome{
				Authorized: true,
				Message:    "Access Request not found.",
			}
		}
		if errors.Is(err, broker.ErrConflict) {
			latest, _ := c.svc.GetApproval(ctx, action.RequestID)
			msg := "Request already decided."
			if latest != nil {
				msg = formatTerminalSummary(*latest)
			}
			return ActionOutcome{
				Authorized: true,
				Conflict:   true,
				Message:    msg,
				View:       latest,
			}
		}
		c.logger.Error("im approval decision failed",
			"channel", action.Channel,
			"approver_id", approverID,
			"request_id", action.RequestID,
			"error", err,
		)
		return ActionOutcome{
			Authorized: true,
			Message:    "Decision failed: " + err.Error(),
		}
	}

	return ActionOutcome{
		Authorized: true,
		Applied:    true,
		Message:    formatTerminalSummary(*view),
		View:       view,
	}
}

// OnRequestTerminal fans out card/message updates across all channels that
// previously delivered a notification for view.ID.
func (c *Coordinator) OnRequestTerminal(ctx context.Context, view broker.AccessRequestView) {
	msgs, err := c.store.ListNotificationMessagesByRequest(ctx, view.ID)
	if err != nil {
		c.logger.Warn("list notification messages for terminal sync failed", "request_id", view.ID, "error", err)
		return
	}
	if len(msgs) == 0 {
		return
	}

	update := ApprovalUpdate{
		View:        view,
		ApprovalURL: BuildApprovalURL(c.externalURL, view.ID),
	}

	var wg sync.WaitGroup
	for _, msg := range msgs {
		ch, ok := c.channels[msg.Channel]
		if !ok {
			continue
		}
		m := *msg
		wg.Go(func() {
			updCtx, cancel := context.WithTimeout(ctx, c.timeout)
			defer cancel()
			if err := ch.UpdateApproval(updCtx, m, update); err != nil {
				c.logger.Warn("sync im card update failed",
					"channel", m.Channel,
					"request_id", view.ID,
					"message_id", m.MessageID,
					"error", err,
				)
			}
		})
	}
	wg.Wait()
}

// StandardWebhookCallbackHandler verifies inbound Standard Webhooks signed
// approval callbacks (webhook-id, webhook-timestamp, webhook-signature),
// supports Standard Webhooks endpoint challenge verification (webhook-challenge),
// deduplicates replayed webhook-ids within a 10-minute window, and dispatches
// valid approval/denial actions through Coordinator.HandleAction.
func (c *Coordinator) StandardWebhookCallbackHandler(secret string) (http.Handler, error) {
	verifier, err := NewStandardWebhook(secret)
	if err != nil {
		return nil, fmt.Errorf("init standard webhook callback verifier: %w", err)
	}

	const replayWindow = 10 * time.Minute
	var (
		seenMu  sync.Mutex
		seenIDs = make(map[string]time.Time)
	)
	claimWebhookID := func(msgID string) bool {
		if msgID == "" {
			return true
		}
		now := c.clock.Now().UTC()
		seenMu.Lock()
		defer seenMu.Unlock()
		for id, exp := range seenIDs {
			if !exp.After(now) {
				delete(seenIDs, id)
			}
		}
		if exp, exists := seenIDs[msgID]; exists && exp.After(now) {
			return false
		}
		seenIDs[msgID] = now.Add(replayWindow)
		return true
	}

	type inboundBody struct {
		RequestID           string `json:"request_id"`
		Action              string `json:"action"` // "approve" | "deny"
		ApproverUserID      string `json:"approver_user_id"`
		GrantMode           string `json:"grant_mode"`
		LeaseTTL            string `json:"lease_ttl"`
		MaxUses             int    `json:"max_uses"`
		ScopeCommandPattern string `json:"scope_command_pattern"`
		Note                string `json:"note"`
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if challenge := strings.TrimSpace(r.Header.Get(standardwebhooks.HeaderWebhookChallenge)); challenge != "" {
			w.Header().Set(standardwebhooks.HeaderWebhookChallengeResponse, verifier.EndpointVerificationResponse(challenge))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}

		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, `{"error":"invalid_request","message":"read body failed"}`, http.StatusBadRequest)
			return
		}
		if err := verifier.Verify(raw, r.Header); err != nil {
			http.Error(w, `{"error":"unauthorized","message":"invalid standard webhook signature"}`, http.StatusUnauthorized)
			return
		}

		msgID := strings.TrimSpace(r.Header.Get(standardwebhooks.HeaderWebhookID))
		if !claimWebhookID(msgID) {
			http.Error(w, `{"error":"duplicate_webhook_id","message":"webhook-id already processed"}`, http.StatusConflict)
			return
		}

		var body inboundBody
		if err := json.Unmarshal(raw, &body); err != nil {
			http.Error(w, `{"error":"invalid_request","message":"invalid json payload"}`, http.StatusBadRequest)
			return
		}
		act := strings.ToLower(strings.TrimSpace(body.Action))
		if act != "approve" && act != "deny" {
			http.Error(w, `{"error":"invalid_request","message":"action must be approve or deny"}`, http.StatusBadRequest)
			return
		}
		var leaseTTL time.Duration
		if strings.TrimSpace(body.LeaseTTL) != "" {
			d, parseErr := time.ParseDuration(strings.TrimSpace(body.LeaseTTL))
			if parseErr != nil {
				http.Error(w, `{"error":"invalid_request","message":"invalid lease_ttl duration"}`, http.StatusBadRequest)
				return
			}
			leaseTTL = d
		}

		outcome := c.HandleAction(r.Context(), Action{
			Channel:             "webhook",
			IMUserID:            strings.TrimSpace(body.ApproverUserID),
			RequestID:           strings.TrimSpace(body.RequestID),
			Approve:             act == "approve",
			GrantMode:           body.GrantMode,
			LeaseTTL:            leaseTTL,
			MaxUses:             body.MaxUses,
			ScopeCommandPattern: body.ScopeCommandPattern,
			Note:                body.Note,
			ClientIP:            r.RemoteAddr,
		})

		w.Header().Set("Content-Type", "application/json")
		switch {
		case !outcome.Authorized:
			w.WriteHeader(http.StatusForbidden)
		case outcome.Conflict:
			w.WriteHeader(http.StatusConflict)
		case !outcome.Applied:
			w.WriteHeader(http.StatusBadRequest)
		default:
			w.WriteHeader(http.StatusOK)
		}
		_ = json.NewEncoder(w).Encode(outcome)
	}), nil
}

func formatCommandOrActionPrompt(mode string, command []string, action string) string {
	if mode == "cli" && len(command) > 0 {
		return strings.Join(command, " ")
	}
	if strings.TrimSpace(action) != "" {
		return strings.TrimSpace(action)
	}
	return "-"
}

func formatTerminalSummary(view broker.AccessRequestView) string {
	actor := "system"
	if view.ApproverID != nil && *view.ApproverID != "" {
		actor = *view.ApproverID
	}
	switch view.Status {
	case "approved", "consumed":
		if view.Grant != nil && view.Grant.Mode == "lease" {
			return fmt.Sprintf("Approved by %s (Lease until %s)", actor, view.Grant.ExpiresAt.UTC().Format("15:04:05 UTC"))
		}
		return fmt.Sprintf("Approved by %s (One-Shot)", actor)
	case "denied":
		return fmt.Sprintf("Denied by %s", actor)
	case "expired":
		return "Expired before approval"
	default:
		return strings.ToUpper(view.Status)
	}
}
