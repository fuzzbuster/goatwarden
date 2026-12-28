package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/provider/local"
	"github.com/labstack/echo/v4"
)

type listSecretsResponse struct {
	Secrets []broker.DiscoveredSecretView `json:"secrets"`
}

type createAccessRequestBody struct {
	SecretRefs []string `json:"secret_refs"`
	Mode       string   `json:"mode"`
	Command    []string `json:"command"`
	Action     string   `json:"action"`
	Reason     string   `json:"reason"`
	TTLSeconds int      `json:"ttl_seconds"`
}

type redeemResponse struct {
	Secrets map[string]string `json:"secrets"`
}

type completeAccessRequestBody struct {
	ExitCode   *int   `json:"exit_code"`
	DurationMS *int64 `json:"duration_ms"`
}

func (s *Server) handleListSecrets(c echo.Context) error {
	ag := agentFromContext(c)
	items, err := s.svc.ListSecrets(c.Request().Context(), ag, c.RealIP())
	if err != nil {
		if errors.Is(err, local.ErrAuditUnavailable) {
			return writeError(c, http.StatusServiceUnavailable, "audit_unavailable", "local secret audit unavailable")
		}
		if errors.Is(err, broker.ErrProviderFailed) {
			return writeError(c, http.StatusBadGateway, "provider_error", "failed to list secrets from secret provider")
		}
		s.logger.Error("list secrets failed", "agent_id", ag.ID, "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to list secrets")
	}
	return c.JSON(http.StatusOK, listSecretsResponse{Secrets: items})
}

func (s *Server) handleCreateRequest(c echo.Context) error {
	ag := agentFromContext(c)
	var req createAccessRequestBody
	if err := c.Bind(&req); err != nil {
		return writeError(c, http.StatusBadRequest, "invalid_request", "invalid json payload")
	}

	view, err := s.svc.CreateRequest(c.Request().Context(), ag, broker.CreateRequestInput{
		SecretRefs: req.SecretRefs,
		Mode:       req.Mode,
		Command:    req.Command,
		Action:     req.Action,
		Reason:     req.Reason,
		TTLSeconds: req.TTLSeconds,
		ClientIP:   c.RealIP(),
	})
	if err != nil {
		var rlErr *broker.RateLimitError
		switch {
		case errors.As(err, &rlErr):
			secs := int(rlErr.RetryAfter.Seconds())
			if secs < 1 {
				secs = 1
			}
			c.Response().Header().Set("Retry-After", strconv.Itoa(secs))
			return writeError(c, http.StatusTooManyRequests, "rate_limited", err.Error())
		case errors.Is(err, broker.ErrTooManyPending):
			return writeError(c, http.StatusTooManyRequests, "too_many_pending", err.Error())
		case errors.Is(err, broker.ErrInvalidInput):
			return writeError(c, http.StatusBadRequest, "invalid_request", err.Error())
		case errors.Is(err, broker.ErrPolicyDenied):
			return c.JSON(http.StatusForbidden, apiError{Error: "policy_denied", Message: "access request denied by policy", RequestID: view.ID})
		default:
			s.logger.Error("create access request failed", "agent_id", ag.ID, "error", err)
			return writeError(c, http.StatusInternalServerError, "internal_error", "failed to create access request")
		}
	}

	return c.JSON(http.StatusCreated, view)
}

func (s *Server) handleGetRequest(c echo.Context) error {
	ag := agentFromContext(c)
	reqID := c.Param("id")

	waitDuration, err := parseWaitParam(c.QueryParam("wait"), s.svc.MaxPollWait())
	if err != nil {
		return writeError(c, http.StatusBadRequest, "invalid_request", err.Error())
	}

	ctx := c.Request().Context()
	if waitDuration > 0 {
		waitCtx, cancel := s.withWaitContext(ctx)
		defer cancel()
		ctx = waitCtx
	}
	view, err := s.svc.GetRequest(ctx, ag, reqID, waitDuration)
	if err != nil {
		switch {
		case errors.Is(err, context.Canceled):
			return nil
		case errors.Is(err, broker.ErrInvalidInput):
			return writeError(c, http.StatusBadRequest, "invalid_request", err.Error())
		case errors.Is(err, broker.ErrNotFound):
			return writeError(c, http.StatusNotFound, "not_found", "access request not found")
		default:
			s.logger.Error("get access request failed", "request_id", reqID, "error", err)
			return writeError(c, http.StatusInternalServerError, "internal_error", "failed to load access request")
		}
	}
	return c.JSON(http.StatusOK, view)
}

func (s *Server) handleRedeemRequest(c echo.Context) error {
	c.Response().Header().Set("Cache-Control", "no-store")
	c.Response().Header().Set("Pragma", "no-cache")
	ag := agentFromContext(c)
	reqID := c.Param("id")

	secrets, err := s.svc.RedeemRequest(c.Request().Context(), ag, reqID, c.RealIP())
	if err != nil {
		switch {
		case errors.Is(err, local.ErrAuditUnavailable):
			return writeError(c, http.StatusServiceUnavailable, "audit_unavailable", "local secret audit unavailable")
		case errors.Is(err, broker.ErrInvalidInput):
			return writeError(c, http.StatusBadRequest, "invalid_request", "invalid access request")
		case errors.Is(err, broker.ErrNotFound):
			return writeError(c, http.StatusNotFound, "not_found", "access request not found")
		case errors.Is(err, broker.ErrPolicyDenied):
			return c.JSON(http.StatusForbidden, apiError{Error: "policy_denied", Message: err.Error(), RequestID: reqID})
		case errors.Is(err, broker.ErrReapprovalRequired):
			return c.JSON(http.StatusConflict, apiError{Error: "reapproval_required", Message: err.Error(), RequestID: reqID})
		case errors.Is(err, broker.ErrGrantNotRedeemable):
			return writeError(c, http.StatusConflict, "grant_not_redeemable", "grant is not redeemable")
		case errors.Is(err, broker.ErrProviderFailed):
			return writeError(c, http.StatusBadGateway, "provider_error", "failed to fetch secrets from secret provider")
		default:
			s.logger.Error("redeem access request failed", "request_id", reqID)
			return writeError(c, http.StatusInternalServerError, "internal_error", "failed to finalize grant redemption")
		}
	}
	defer clear(secrets)

	return c.JSON(http.StatusOK, redeemResponse{Secrets: secrets})
}

func (s *Server) handleCompleteRequest(c echo.Context) error {
	ag := agentFromContext(c)
	reqID := c.Param("id")

	var req completeAccessRequestBody
	if err := c.Bind(&req); err != nil {
		return writeError(c, http.StatusBadRequest, "invalid_request", "invalid json payload")
	}

	res, err := s.svc.CompleteRequest(c.Request().Context(), ag, reqID, broker.CompleteRequestInput{
		ExitCode:   req.ExitCode,
		DurationMS: req.DurationMS,
		ClientIP:   c.RealIP(),
	})
	if err != nil {
		switch {
		case errors.Is(err, broker.ErrInvalidInput):
			return writeError(c, http.StatusBadRequest, "invalid_request", err.Error())
		case errors.Is(err, broker.ErrNotFound):
			return writeError(c, http.StatusNotFound, "not_found", "access request not found")
		case errors.Is(err, broker.ErrAlreadyCompleted):
			return writeError(c, http.StatusConflict, "already_completed", err.Error())
		case errors.Is(err, broker.ErrConflict):
			return writeError(c, http.StatusConflict, "invalid_state", err.Error())
		default:
			s.logger.Error("complete access request failed", "request_id", reqID, "error", err)
			return writeError(c, http.StatusInternalServerError, "internal_error", "failed to write audit event")
		}
	}
	return c.JSON(http.StatusOK, res)
}

func parseWaitParam(raw string, maxWait time.Duration) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		if secs, intErr := strconv.Atoi(trimmed); intErr == nil {
			d = time.Duration(secs) * time.Second
		} else {
			return 0, fmt.Errorf("invalid wait duration %q", raw)
		}
	}
	if d < 0 {
		return 0, fmt.Errorf("wait duration must not be negative")
	}
	if d > maxWait {
		d = maxWait
	}
	return d, nil
}
