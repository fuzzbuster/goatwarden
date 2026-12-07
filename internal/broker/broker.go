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
	ErrAgentRevoked = errors.New("agent api key has been revoked")
	// ErrPolicyDenied indicates the Policy Engine denied an Access Request.
	ErrPolicyDenied = errors.New("access request denied by policy")
	// ErrProviderFailed indicates an upstream Secret Provider error.
	ErrProviderFailed = errors.New("secret provider error")
	// ErrGrantNotRedeemable indicates a Grant cannot be redeemed (expired, consumed, or in-flight).
	ErrGrantNotRedeemable = errors.New("grant not redeemable")
)

const defaultMaxPollWait = 20 * time.Second

// PendingRequestEvent carries non-secret metadata for a newly pending Access Request
// delivered to outbound Notifiers.
type PendingRequestEvent struct {
	RequestID  string
	AgentID    string
	AgentName  string
	AgentTags  []string
	SecretRefs []string
	Mode       string
	Command    []string
	Action     string
	Reason     string
	ClientIP   string
	ExpiresAt  time.Time
	CreatedAt  time.Time
}

// PendingNotifier alerts Approvers when a new Access Request enters the pending state.
type PendingNotifier interface {
	NotifyPending(ctx context.Context, event PendingRequestEvent) error
}

// Options configures a Goatwarden Broker domain Service.
type Options struct {
	Store             store.Store
	Provider          provider.SecretProvider
	Policy            policy.Evaluator
	Namespaces        []string
	Clock             clock.Clock
	Logger            *slog.Logger
	Notifier          PendingNotifier
	Approvers         []config.ApproverConfig
	RequestDefaultTTL time.Duration
	RequestMaxTTL     time.Duration
	GrantTTL          time.Duration
	MaxPollWait       time.Duration
}

// Service coordinates Agent/Approver authentication, Policy Rule evaluation,
// Access Request lifecycle, Grant issuance & JIT redemption, and Audit Events.
// It is transport-agnostic and persistence-implementation-agnostic.
type Service struct {
	store             store.Store
	provider          provider.SecretProvider
	policy            policy.Evaluator
	namespaces        []string
	clock             clock.Clock
	logger            *slog.Logger
	notifier          PendingNotifier
	waiters           *requestWaiterHub
	redeeming         sync.Map // access request ID -> in-flight redemption
	approvers         []approverEntry
	requestDefaultTTL time.Duration
	requestMaxTTL     time.Duration
	grantTTL          time.Duration
	maxPollWait       time.Duration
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
	if opts.MaxPollWait <= 0 {
		opts.MaxPollWait = defaultMaxPollWait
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

	return &Service{
		store:             opts.Store,
		provider:          opts.Provider,
		policy:            opts.Policy,
		namespaces:        namespaces,
		clock:             opts.Clock,
		logger:            opts.Logger,
		notifier:          opts.Notifier,
		waiters:           newRequestWaiterHub(),
		approvers:         approvers,
		requestDefaultTTL: opts.RequestDefaultTTL,
		requestMaxTTL:     opts.RequestMaxTTL,
		grantTTL:          opts.GrantTTL,
		maxPollWait:       opts.MaxPollWait,
	}, nil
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
