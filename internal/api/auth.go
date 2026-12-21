package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/labstack/echo/v4"
)

const (
	ctxKeyApproverID     = "goatwarden.approver_id"
	ctxKeyApproverSource = "goatwarden.approver_source"
	ctxKeyAgent          = "goatwarden.agent"
)

// ApproverSessionAuthenticator validates an Approver Web session cookie (and
// CSRF token for state-changing HTTP methods) on Admin REST endpoints.
// If err is non-nil, the request is rejected with 403 Forbidden.
type ApproverSessionAuthenticator func(c echo.Context) (approverID string, ok bool, err error)

// SetApproverSessionAuth registers an optional session authenticator used by
// Approver/Admin REST endpoints when no Authorization Bearer header is supplied.
func (s *Server) SetApproverSessionAuth(fn ApproverSessionAuthenticator) {
	s.sessionAuth = fn
}

func (s *Server) requireApprover(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		authHeader := c.Request().Header.Get("Authorization")
		if authHeader != "" {
			token, ok := extractBearerToken(authHeader)
			if !ok {
				return s.rejectApprover(c, http.StatusUnauthorized, "unauthorized", "missing or invalid bearer token", "unauthorized")
			}
			matchedID, ok := s.svc.AuthenticateApprover(token)
			if !ok {
				return s.rejectApprover(c, http.StatusUnauthorized, "unauthorized", "invalid approver token", "unauthorized")
			}
			c.Set(ctxKeyApproverID, matchedID)
			c.Set(ctxKeyApproverSource, "api")
			return next(c)
		}

		if s.sessionAuth != nil {
			matchedID, ok, err := s.sessionAuth(c)
			if err != nil {
				if isAdminSecretsPath(c.Request().URL.Path) {
					c.Set(ctxKeyApproverSource, "web")
					return s.rejectApprover(c, http.StatusForbidden, "forbidden", "invalid or missing csrf token", "csrf")
				}
				return writeError(c, http.StatusForbidden, "forbidden", err.Error())
			}
			if ok {
				c.Set(ctxKeyApproverID, matchedID)
				c.Set(ctxKeyApproverSource, "web")
				return next(c)
			}
		}

		return s.rejectApprover(c, http.StatusUnauthorized, "unauthorized", "missing or invalid bearer token", "unauthorized")
	}
}

func (s *Server) requireAgent(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		key, ok := extractBearerToken(c.Request().Header.Get("Authorization"))
		if !ok {
			return writeError(c, http.StatusUnauthorized, "unauthorized", "missing or invalid agent api key")
		}
		ag, err := s.svc.AuthenticateAgent(c.Request().Context(), key)
		if err != nil {
			if errors.Is(err, broker.ErrUnauthorized) {
				return writeError(c, http.StatusUnauthorized, "unauthorized", "invalid agent api key")
			}
			if errors.Is(err, broker.ErrAgentRevoked) {
				return writeError(c, http.StatusUnauthorized, "unauthorized", "agent api key has been revoked")
			}
			s.logger.Error("authenticate agent failed", "error", err)
			return writeError(c, http.StatusInternalServerError, "internal_error", "authentication failed")
		}
		c.Set(ctxKeyAgent, ag)
		return next(c)
	}
}

func approverIDFromContext(c echo.Context) string {
	v, _ := c.Get(ctxKeyApproverID).(string)
	return v
}

func agentFromContext(c echo.Context) *store.Agent {
	v, _ := c.Get(ctxKeyAgent).(*store.Agent)
	return v
}

func extractBearerToken(header string) (string, bool) {
	if header == "" {
		return "", false
	}
	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	tok := strings.TrimSpace(parts[1])
	if tok == "" {
		return "", false
	}
	return tok, true
}
