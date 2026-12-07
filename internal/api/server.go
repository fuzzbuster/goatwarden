package api

import (
	"fmt"
	"log/slog"
	"net/http"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/labstack/echo/v4"
)

// Options configures the Echo REST API Server wrapping a Broker Service.
type Options struct {
	Logger *slog.Logger
}

// Server exposes the Goatwarden Broker's REST HTTP API over Echo v4.
type Server struct {
	echo        *echo.Echo
	svc         *broker.Service
	logger      *slog.Logger
	sessionAuth ApproverSessionAuthenticator
}

type apiError struct {
	Error   string `json:"error"`
	Message string `json:"message"`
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

	s := &Server{
		echo:   e,
		svc:    svc,
		logger: logger,
	}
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

	approvals := s.echo.Group("/v1/approvals", s.requireApprover)
	approvals.GET("", s.handleListApprovals)
	approvals.GET("/:id", s.handleGetApproval)
	approvals.POST("/:id/approve", s.handleApproveRequest)
	approvals.POST("/:id/deny", s.handleDenyRequest)

	auditGroup := s.echo.Group("/v1/audit", s.requireApprover)
	auditGroup.GET("", s.handleQueryAudit)

	agentAPI := s.echo.Group("/v1", s.requireAgent)
	agentAPI.GET("/secrets", s.handleListSecrets)
	agentAPI.POST("/requests", s.handleCreateRequest)
	agentAPI.GET("/requests/:id", s.handleGetRequest)
	agentAPI.POST("/requests/:id/redeem", s.handleRedeemRequest)
	agentAPI.POST("/requests/:id/complete", s.handleCompleteRequest)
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

func writeError(c echo.Context, status int, code, message string) error {
	return c.JSON(status, apiError{Error: code, Message: message})
}
