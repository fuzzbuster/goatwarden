package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/labstack/echo/v4"
)

type listLeasesResponse struct {
	Leases []broker.LeaseView `json:"leases"`
}

func (s *Server) handleListLeases(c echo.Context) error {
	agentFilter := strings.TrimSpace(c.QueryParam("agent"))
	if agentFilter == "" {
		agentFilter = strings.TrimSpace(c.QueryParam("agent_id"))
	}
	activeRaw := strings.ToLower(strings.TrimSpace(c.QueryParam("active_only")))
	activeOnly := activeRaw == "true" || activeRaw == "1"

	leases, err := s.svc.ListLeases(c.Request().Context(), agentFilter, activeOnly)
	if err != nil {
		s.logger.Error("list leases failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to list leases")
	}
	return c.JSON(http.StatusOK, listLeasesResponse{Leases: leases})
}

func (s *Server) handleListAgentLeases(c echo.Context) error {
	ag := agentFromContext(c)
	leases, err := s.svc.ListAgentLeases(c.Request().Context(), ag)
	if err != nil {
		s.logger.Error("list agent leases failed", "agent_id", ag.ID, "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to list active leases")
	}
	return c.JSON(http.StatusOK, listLeasesResponse{Leases: leases})
}

func (s *Server) handleRevokeLease(c echo.Context) error {
	leaseID := c.Param("id")
	view, err := s.svc.RevokeLease(c.Request().Context(), leaseID, approverIDFromContext(c), c.RealIP())
	if err != nil {
		switch {
		case errors.Is(err, broker.ErrInvalidInput):
			return writeError(c, http.StatusBadRequest, "invalid_request", err.Error())
		case errors.Is(err, broker.ErrNotFound):
			return writeError(c, http.StatusNotFound, "not_found", "lease not found")
		default:
			s.logger.Error("revoke lease failed", "lease_id", leaseID, "error", err)
			return writeError(c, http.StatusInternalServerError, "internal_error", "failed to revoke lease")
		}
	}
	return c.JSON(http.StatusOK, view)
}
