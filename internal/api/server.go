package api

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/labstack/echo/v4"
)

const defaultSSEKeepalive = 15 * time.Second

// Options configures the Echo REST API Server wrapping a Broker Service.
type Options struct {
	Logger       *slog.Logger
	SSEKeepalive time.Duration
}

// Server exposes the Goatwarden Broker's REST HTTP API over Echo v4.
type Server struct {
	echo         *echo.Echo
	svc          *broker.Service
	logger       *slog.Logger
	sseKeepalive time.Duration
	waitContext  context.Context
	cancelWaits  context.CancelFunc
	sessionAuth  ApproverSessionAuthenticator
	cleanupMu    sync.Mutex
	cleanup      func() error
	cleanupOnce  sync.Once
	cleanupErr   error
}

type apiError struct {
	Error     string `json:"error"`
	Message   string `json:"message"`
	RequestID string `json:"request_id,omitempty"`
}

// New constructs a new REST API Server backed by the provided Broker Service.
func New(svc *broker.Service, opts Options) (*Server, error) {
	if svc == nil {
		return nil, fmt.Errorf("api server requires non-nil broker service")
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	e := echo.New()
	e.HideBanner = true
	e.HidePort = true
	e.IPExtractor = echo.ExtractIPFromXFFHeader(
		echo.TrustLoopback(true),
		echo.TrustLinkLocal(true),
		echo.TrustPrivateNet(true),
	)

	keepalive := opts.SSEKeepalive
	if keepalive <= 0 {
		keepalive = defaultSSEKeepalive
	}

	waitContext, cancelWaits := context.WithCancel(context.Background())
	s := &Server{
		echo:         e,
		svc:          svc,
		logger:       logger,
		sseKeepalive: keepalive,
		waitContext:  waitContext,
		cancelWaits:  cancelWaits,
	}
	s.echo.Pre(noStoreSecrets)
	s.registerRoutes()
	return s, nil
}

func (s *Server) registerRoutes() {
	s.echo.GET("/healthz", func(c echo.Context) error {
		return c.JSON(http.StatusOK, map[string]string{"status": "ok"})
	})

	admin := s.echo.Group("/v1/admin", s.requireApprover)
	admin.POST("/agents", s.handleCreateAgent)
	admin.GET("/agents", s.handleListAgents)
	admin.POST("/agents/:id/revoke", s.handleRevokeAgent)

	secrets := admin.Group("/secrets", s.requireLocalSecrets)
	secrets.GET("", s.handleListLocalSecrets)
	secrets.GET("/item", s.handleGetLocalSecret)
	secrets.PUT("/item", s.handleSetLocalSecret)
	secrets.DELETE("/item", s.handleDeleteLocalSecret)
	secrets.POST("/reveal", s.handleRevealLocalSecret)
	secrets.POST("/import", s.handleImportLocalSecrets)

	approvals := s.echo.Group("/v1/approvals", s.requireApprover)
	approvals.GET("", s.handleListApprovals)
	approvals.GET("/events", s.handleApprovalEventsSSE, s.SSELifecycle)
	approvals.GET("/:id", s.handleGetApproval)
	approvals.POST("/:id/approve", s.handleApproveRequest)
	approvals.POST("/:id/deny", s.handleDenyRequest)

	auditGroup := s.echo.Group("/v1/audit", s.requireApprover)
	auditGroup.GET("", s.handleQueryAudit)
	auditGroup.GET("/verify", s.handleVerifyAudit)

	leases := s.echo.Group("/v1/leases", s.requireApprover)
	leases.GET("", s.handleListLeases)
	leases.POST("/:id/revoke", s.handleRevokeLease)

	agentAPI := s.echo.Group("/v1", s.requireAgent)
	agentAPI.GET("/secrets", s.handleListSecrets)
	agentAPI.GET("/agent/leases", s.handleListAgentLeases)
	agentAPI.POST("/requests", s.handleCreateRequest)
	agentAPI.GET("/requests/:id", s.handleGetRequest)
	agentAPI.GET("/requests/:id/events", s.handleRequestEventsSSE, s.SSELifecycle)
	agentAPI.POST("/requests/:id/redeem", s.handleRedeemRequest)
	agentAPI.POST("/requests/:id/complete", s.handleCompleteRequest)
}

func (s *Server) withWaitContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(s.waitContext, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

// SSELifecycle cancels a stream on disconnect or server shutdown.
func (s *Server) SSELifecycle(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		req := c.Request()
		ctx, cancel := s.withWaitContext(req.Context())
		defer cancel()
		c.SetRequest(req.WithContext(ctx))
		return next(c)
	}
}

// StopWaits cancels the server's SSE streams and long polls for HTTP shutdown.
func (s *Server) StopWaits() {
	s.cancelWaits()
}

// Handler returns the HTTP handler for serving or testing.
func (s *Server) Handler() http.Handler {
	return s.echo
}

// Echo returns the underlying Echo router (for mounting Web UI routes).
func (s *Server) Echo() *echo.Echo {
	return s.echo
}

// Service returns the underlying Broker domain Service.
func (s *Server) Service() *broker.Service {
	return s.svc
}

// SetCleanup registers resource cleanup before the server is served or closed.
func (s *Server) SetCleanup(fn func() error) {
	s.cleanupMu.Lock()
	s.cleanup = fn
	s.cleanupMu.Unlock()
}

// Close releases resources once and preserves the cleanup result for callers.
func (s *Server) Close() error {
	s.cleanupOnce.Do(func() {
		s.cleanupMu.Lock()
		cleanup := s.cleanup
		s.cleanupMu.Unlock()
		if cleanup != nil {
			s.cleanupErr = cleanup()
		}
	})
	return s.cleanupErr
}

// RegisterCallbackRoute mounts an inbound IM/Webhook callback handler under
// /v1/callbacks/<name>, isolated from Approver Bearer / Web Session auth so
// each channel enforces its own signature / secret-token verification.
func (s *Server) RegisterCallbackRoute(name string, h http.Handler) {
	if h == nil || name == "" {
		return
	}
	s.echo.POST("/v1/callbacks/"+name, echo.WrapHandler(h))
}

func writeError(c echo.Context, status int, code, message string) error {
	return c.JSON(status, apiError{Error: code, Message: message})
}
