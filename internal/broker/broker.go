package broker

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/policy"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/ratelimit"
	"github.com/goatwarden/goatwarden/internal/store"
)

var (
	// ErrNotFound indicates a requested Broker resource does not exist.
	ErrNotFound = errors.New("not found")
	// ErrConflict indicates a state-transition or uniqueness conflict.
	ErrConflict = errors.New("conflict")
	// ErrInvalidInput indicates invalid request parameters or filter syntax.
	ErrInvalidInput = errors.New("invalid input")
	// ErrUnauthorized indicates missing or invalid caller credentials.
	ErrUnauthorized = errors.New("unauthorized")
	// ErrAgentRevoked indicates the authenticating Agent API key has been revoked.
	ErrAgentRevoked       = errors.New("agent api key has been revoked")
	ErrReapprovalRequired = errors.New("access request requires human reapproval")
	// ErrPolicyDenied indicates the Policy Engine denied an Access Request.
	ErrPolicyDenied = errors.New("access request denied by policy")
	// ErrProviderFailed indicates an upstream Secret Provider error.
	ErrProviderFailed = errors.New("secret provider error")
	// ErrGrantNotRedeemable indicates a Grant cannot be redeemed (expired, consumed, or in-flight).
	ErrGrantNotRedeemable = errors.New("grant not redeemable")
	// ErrAlreadyCompleted indicates completion was already recorded for an Access Request.
	ErrAlreadyCompleted = errors.New("completion already recorded")
	// ErrRateLimited indicates a caller exceeded its allowed request rate.
	ErrRateLimited = errors.New("rate limit exceeded")
	// ErrTooManyPending indicates an Agent has reached its concurrent pending Access Request quota.
	ErrTooManyPending = errors.New("too many pending access requests")
)

// RateLimitError wraps ErrRateLimited with a recommended retry delay.
type RateLimitError struct {
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string {
	return ErrRateLimited.Error()
}

func (e *RateLimitError) Unwrap() error {
	return ErrRateLimited
}

const (
	defaultMaxPollWait               = 20 * time.Second
	defaultMaxPendingPerAgent        = 20
	defaultRequestRateLimitPerMinute = 60
	defaultRequestRateLimitBurst     = 20
	defaultLeaseTTL                  = 15 * time.Minute
	defaultLeaseMaxTTL               = 4 * time.Hour
	defaultLeaseMaxUses              = 100
	defaultCommandReportTimeout      = time.Hour
)

// PendingRequestEvent carries non-secret metadata for a newly pending Access Request
// delivered to outbound Notifiers.
type PendingRequestEvent struct {
	RequestID   string
	AgentID     string
	AgentName   string
	AgentTags   []string
	SecretRefs  []string
	Mode        string
	Command     []string
	Action      string
	Reason      string
	ClientIP    string
	RiskLevel   string
	RiskReasons []string
	AllowLease  bool
	MaxLeaseTTL time.Duration
	ExpiresAt   time.Time
	CreatedAt   time.Time
}

// PendingNotifier alerts Approvers when a new Access Request enters the pending state.
type PendingNotifier interface {
	NotifyPending(ctx context.Context, event PendingRequestEvent) error
}

// TerminalDecisionHook is invoked asynchronously when a pending Access Request
// transitions to a terminal state (approved, denied, or expired) so IM channels
// can synchronize delivered cards across platforms.
type TerminalDecisionHook func(ctx context.Context, view AccessRequestView)

// Options configures a Goatwarden Broker domain Service.
type Options struct {
	Store                     store.Store
	Provider                  provider.SecretProvider
	Policy                    policy.Evaluator
	Namespaces                []string
	Clock                     clock.Clock
	Logger                    *slog.Logger
	Notifier                  PendingNotifier
	Approvers                 []config.ApproverConfig
	RequestDefaultTTL         time.Duration
	RequestMaxTTL             time.Duration
	GrantTTL                  time.Duration
	CommandReportTimeout      time.Duration
	LeaseDefaultTTL           time.Duration
	LeaseMaxTTL               time.Duration
	LeaseDefaultMaxUses       int
	MaxPollWait               time.Duration
	MaxPendingPerAgent        int
	RequestRateLimitPerMinute int
	RequestRateLimitBurst     int
}

// Service coordinates Agent/Approver authentication, Policy Rule evaluation,
// Access Request lifecycle, Grant issuance & JIT redemption, and Audit Events.
// It is transport-agnostic and persistence-implementation-agnostic.
type Service struct {
	store               store.Store
	provider            provider.SecretProvider
	policy              policy.Evaluator
	namespaces          []string
	clock               clock.Clock
	logger              *slog.Logger
	notifier            PendingNotifier
	terminalMu          sync.RWMutex
	terminalHooks       []TerminalDecisionHook
	waiters             *requestWaiterHub
	approvalEvents      *approvalEventHub
	requestLimiter      *ratelimit.Limiter
	redeeming           sync.Map // access request ID -> in-flight redemption
	approvers           []approverEntry
	requestDefaultTTL   time.Duration
	requestMaxTTL       time.Duration
	grantTTL            time.Duration
	commandReportWait   time.Duration
	leaseDefaultTTL     time.Duration
	leaseMaxTTL         time.Duration
	leaseDefaultMaxUses int
	maxPollWait         time.Duration
	maxPendingPerAgent  int
}

// New constructs a new Goatwarden Broker domain Service.
func New(opts Options) (*Service, error) {
	if opts.Store == nil {
		return nil, fmt.Errorf("broker requires non-nil store")
	}
	if opts.Provider == nil {
		return nil, fmt.Errorf("broker requires non-nil SecretProvider")
	}
	if opts.Policy == nil {
		opts.Policy = policy.NewDefaultDenyEngine()
	}
	if opts.Clock == nil {
		opts.Clock = clock.RealClock{}
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.RequestDefaultTTL <= 0 {
		opts.RequestDefaultTTL = 5 * time.Minute
	}
	if opts.RequestMaxTTL <= 0 {
		opts.RequestMaxTTL = 30 * time.Minute
	}
	if opts.GrantTTL <= 0 {
		opts.GrantTTL = 60 * time.Second
	}
	if opts.CommandReportTimeout <= 0 {
		opts.CommandReportTimeout = defaultCommandReportTimeout
	}
	if opts.LeaseDefaultTTL <= 0 {
		opts.LeaseDefaultTTL = defaultLeaseTTL
	}
	if opts.LeaseMaxTTL <= 0 {
		opts.LeaseMaxTTL = defaultLeaseMaxTTL
	}
	if opts.LeaseDefaultTTL > opts.LeaseMaxTTL {
		opts.LeaseDefaultTTL = opts.LeaseMaxTTL
	}
	if opts.LeaseDefaultMaxUses <= 0 {
		opts.LeaseDefaultMaxUses = defaultLeaseMaxUses
	}
	if opts.MaxPollWait <= 0 {
		opts.MaxPollWait = defaultMaxPollWait
	}
	maxPending := opts.MaxPendingPerAgent
	if maxPending == 0 {
		maxPending = defaultMaxPendingPerAgent
	} else if maxPending < 0 {
		maxPending = 0
	}
	reqRate := opts.RequestRateLimitPerMinute
	reqBurst := opts.RequestRateLimitBurst
	if reqRate == 0 {
		reqRate = defaultRequestRateLimitPerMinute
		if reqBurst == 0 {
			reqBurst = defaultRequestRateLimitBurst
		}
	} else if reqRate < 0 {
		reqRate = 0
	}

	namespaces := normalizeNamespaces(opts.Namespaces)

	approvers := make([]approverEntry, 0, len(opts.Approvers))
	for _, a := range opts.Approvers {
		if a.ID == "" || a.Token == "" {
			continue
		}
		approvers = append(approvers, approverEntry{
			id:          a.ID,
			tokenDigest: sha256.Sum256([]byte(a.Token)),
		})
	}

	svc := &Service{
		store:               opts.Store,
		provider:            opts.Provider,
		policy:              opts.Policy,
		namespaces:          namespaces,
		clock:               opts.Clock,
		logger:              opts.Logger,
		notifier:            opts.Notifier,
		waiters:             newRequestWaiterHub(),
		approvalEvents:      newApprovalEventHub(),
		requestLimiter:      ratelimit.New(reqRate, reqBurst, opts.Clock),
		approvers:           approvers,
		requestDefaultTTL:   opts.RequestDefaultTTL,
		requestMaxTTL:       opts.RequestMaxTTL,
		grantTTL:            opts.GrantTTL,
		commandReportWait:   opts.CommandReportTimeout,
		leaseDefaultTTL:      opts.LeaseDefaultTTL,
		leaseMaxTTL:         opts.LeaseMaxTTL,
		leaseDefaultMaxUses: opts.LeaseDefaultMaxUses,
		maxPollWait:         opts.MaxPollWait,
		maxPendingPerAgent:  maxPending,
	}
	if err := svc.attachLocalAudit(context.Background()); err != nil {
		return nil, err
	}
	return svc, nil
}

// AddTerminalHook registers a callback invoked asynchronously whenever a pending
// Access Request leaves pending (approved, denied, or expired).
func (s *Service) AddTerminalHook(fn TerminalDecisionHook) {
	if fn == nil {
		return
	}
	s.terminalMu.Lock()
	s.terminalHooks = append(s.terminalHooks, fn)
	s.terminalMu.Unlock()
}

// SetNotifier configures or replaces the PendingNotifier used for pending requests.
func (s *Service) SetNotifier(n PendingNotifier) {
	s.notifier = n
}

func (s *Service) dispatchTerminalHooks(view AccessRequestView) {
	s.terminalMu.RLock()
	hooks := append([]TerminalDecisionHook(nil), s.terminalHooks...)
	s.terminalMu.RUnlock()

	for _, h := range hooks {
		hook := h
		go func() {
			defer func() {
				if r := recover(); r != nil {
					s.logger.Error("terminal decision hook panicked", "request_id", view.ID, "panic", r)
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			hook(ctx, view)
		}()
	}
}

// Clock returns the Broker's configured Clock.
func (s *Service) Clock() clock.Clock {
	return s.clock
}

// MaxPollWait returns the Broker's configured upper bound for long-polling requests.
func (s *Service) MaxPollWait() time.Duration {
	return s.maxPollWait
}

func normalizeNamespaces(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, ns := range raw {
		trimmed := strings.TrimSpace(ns)
		if trimmed == "" {
			continue
		}
		if _, exists := seen[trimmed]; !exists {
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	slices.Sort(out)
	return out
}
