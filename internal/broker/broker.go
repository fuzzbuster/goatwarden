package broker

import (
	"crypto/sha256"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/ent"
	"github.com/goatwarden/goatwarden/internal/policy"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/labstack/echo/v4"
)

// Options configures a Goatwarden Broker instance.
type Options struct {
	DB                *ent.Client
	Provider          provider.SecretProvider
	Policy            policy.Evaluator
	Namespaces        []string
	Clock             clock.Clock
	Logger            *slog.Logger
	Approvers         []config.ApproverConfig
	RequestDefaultTTL time.Duration
	RequestMaxTTL     time.Duration
	GrantTTL          time.Duration
}

// Broker coordinates authentication, Policy Rule evaluation, Grants, JIT secret
// retrieval, and Audit Events over HTTP.
type Broker struct {
	echo              *echo.Echo
	db                *ent.Client
	provider          provider.SecretProvider
	policy            policy.Evaluator
	namespaces        []string
	clock             clock.Clock
	logger            *slog.Logger
	approvers         []approverEntry
	requestDefaultTTL time.Duration
	requestMaxTTL     time.Duration
	grantTTL          time.Duration
}

type apiError struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// New constructs a new Broker with its Echo HTTP router configured.
func New(opts Options) (*Broker, error) {
	if opts.DB == nil {
		return nil, fmt.Errorf("broker requires non-nil ent database")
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

	e := echo.New()
	e.HideBanner = true
	e.HidePort = true

	b := &Broker{
		echo:              e,
		db:                opts.DB,
		provider:          opts.Provider,
		policy:            opts.Policy,
		namespaces:        namespaces,
		clock:             opts.Clock,
		logger:            opts.Logger,
		approvers:         approvers,
		requestDefaultTTL: opts.RequestDefaultTTL,
		requestMaxTTL:     opts.RequestMaxTTL,
		grantTTL:          opts.GrantTTL,
	}

	b.registerRoutes()
	return b, nil
}

func (b *Broker) registerRoutes() {
	b.echo.GET("/healthz", func(c echo.Context) error {
		return c.JSON(http.StatusOK, map[string]string{"status": "ok"})
	})

	admin := b.echo.Group("/v1/admin", b.requireApprover)
	admin.POST("/agents", b.handleCreateAgent)
	admin.GET("/agents", b.handleListAgents)
	admin.POST("/agents/:id/revoke", b.handleRevokeAgent)

	agentAPI := b.echo.Group("/v1", b.requireAgent)
	agentAPI.GET("/secrets", b.handleListSecrets)
	agentAPI.POST("/requests", b.handleCreateRequest)
	agentAPI.POST("/requests/:id/redeem", b.handleRedeemRequest)
}

// Handler returns the Broker's HTTP handler for serving or testing.
func (b *Broker) Handler() http.Handler {
	return b.echo
}

// Echo returns the underlying Echo router.
func (b *Broker) Echo() *echo.Echo {
	return b.echo
}

func writeError(c echo.Context, status int, code, message string) error {
	return c.JSON(status, apiError{Error: code, Message: message})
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
