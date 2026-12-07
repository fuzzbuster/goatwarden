package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/labstack/echo/v4"
)

type decisionBody struct {
	Note                string `json:"note"`
	GrantMode           string `json:"grant_mode"`
	LeaseTTL            string `json:"lease_ttl"`
	MaxUses             int    `json:"max_uses"`
	ScopeCommandPattern string `json:"scope_command_pattern"`
}

type listApprovalsResponse struct {
	Approvals []broker.AccessRequestView `json:"approvals"`
}

func (s *Server) handleListApprovals(c echo.Context) error {
	status := c.QueryParam("status")
	views, err := s.svc.ListApprovals(c.Request().Context(), status)
	if err != nil {
		if errors.Is(err, broker.ErrInvalidInput) {
			return writeError(c, http.StatusBadRequest, "invalid_request", err.Error())
		}
		s.logger.Error("list approvals failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to list approvals")
	}
	return c.JSON(http.StatusOK, listApprovalsResponse{Approvals: views})
}

func (s *Server) handleGetApproval(c echo.Context) error {
	reqID := c.Param("id")
	view, err := s.svc.GetApproval(c.Request().Context(), reqID)
	if err != nil {
		switch {
		case errors.Is(err, broker.ErrInvalidInput):
			return writeError(c, http.StatusBadRequest, "invalid_request", err.Error())
		case errors.Is(err, broker.ErrNotFound):
			return writeError(c, http.StatusNotFound, "not_found", "access request not found")
		default:
			s.logger.Error("get approval failed", "request_id", reqID, "error", err)
			return writeError(c, http.StatusInternalServerError, "internal_error", "failed to load access request")
		}
	}
	return c.JSON(http.StatusOK, view)
}

func (s *Server) handleApproveRequest(c echo.Context) error {
	return s.handleDecision(c, true)
}

func (s *Server) handleDenyRequest(c echo.Context) error {
	return s.handleDecision(c, false)
}

func (s *Server) handleDecision(c echo.Context, approve bool) error {
	body, err := decodeOptionalDecisionBody(c.Request())
	if err != nil {
		return writeError(c, http.StatusBadRequest, "invalid_request", "invalid json payload")
	}

	reqID := c.Param("id")
	approverID := approverIDFromContext(c)
	clientIP := c.RealIP()

	var (
		view   *broker.AccessRequestView
		action string
	)
	if approve {
		action = "approve"
		var leaseTTL time.Duration
		if rawTTL := strings.TrimSpace(body.LeaseTTL); rawTTL != "" {
			d, parseErr := time.ParseDuration(rawTTL)
			if parseErr != nil {
				return writeError(c, http.StatusBadRequest, "invalid_request", "invalid lease_ttl duration")
			}
			leaseTTL = d
		}
		view, err = s.svc.ApproveRequestWithOptions(c.Request().Context(), reqID, approverID, body.Note, clientIP, broker.ApproveOptions{
			GrantMode:           body.GrantMode,
			LeaseTTL:            leaseTTL,
			MaxUses:             body.MaxUses,
			ScopeCommandPattern: body.ScopeCommandPattern,
			Channel:             "api",
		})
	} else {
		action = "deny"
		view, err = s.svc.DenyRequestWithOptions(c.Request().Context(), reqID, approverID, body.Note, clientIP, broker.DenyOptions{
			Channel: "api",
		})
	}
	if err != nil {
		return s.writeDecisionError(c, reqID, action, err)
	}
	return c.JSON(http.StatusOK, view)
}

func (s *Server) writeDecisionError(c echo.Context, reqID, action string, err error) error {
	switch {
	case errors.Is(err, broker.ErrInvalidInput):
		return writeError(c, http.StatusBadRequest, "invalid_request", err.Error())
	case errors.Is(err, broker.ErrNotFound):
		return writeError(c, http.StatusNotFound, "not_found", "access request not found")
	case errors.Is(err, broker.ErrConflict):
		return writeError(c, http.StatusConflict, "conflict", err.Error())
	default:
		s.logger.Error("decision failed", "action", action, "request_id", reqID, "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to process approval decision")
	}
}

func decodeOptionalDecisionBody(r *http.Request) (decisionBody, error) {
	var body decisionBody
	if r == nil || r.Body == nil || r.ContentLength == 0 {
		return body, nil
	}
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&body); err != nil {
		if errors.Is(err, io.EOF) {
			return body, nil
		}
		return body, err
	}
	return body, nil
}
