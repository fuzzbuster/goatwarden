package api

import (
	"errors"
	"net/http"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/labstack/echo/v4"
)

type createAgentRequest struct {
	Name string   `json:"name"`
	Tags []string `json:"tags"`
}

type listAgentsResponse struct {
	Agents []broker.AgentView `json:"agents"`
}

func (s *Server) handleCreateAgent(c echo.Context) error {
	var req createAgentRequest
	if err := c.Bind(&req); err != nil {
		return writeError(c, http.StatusBadRequest, "invalid_request", "invalid json payload")
	}

	view, err := s.svc.CreateAgent(c.Request().Context(), broker.CreateAgentInput{
		Name:       req.Name,
		Tags:       req.Tags,
		ApproverID: approverIDFromContext(c),
		ClientIP:   c.RealIP(),
	})
	if err != nil {
		switch {
		case errors.Is(err, broker.ErrInvalidInput):
			return writeError(c, http.StatusBadRequest, "invalid_request", err.Error())
		case errors.Is(err, broker.ErrConflict):
			return writeError(c, http.StatusConflict, "conflict", "agent with this name already exists")
		default:
			s.logger.Error("create agent failed", "error", err)
			return writeError(c, http.StatusInternalServerError, "internal_error", "failed to create agent")
		}
	}

	c.Response().Header().Set("Cache-Control", "no-store")
	return c.JSON(http.StatusCreated, view)
}

func (s *Server) handleListAgents(c echo.Context) error {
	agents, err := s.svc.ListAgents(c.Request().Context())
	if err != nil {
		s.logger.Error("list agents failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to list agents")
	}
	return c.JSON(http.StatusOK, listAgentsResponse{Agents: agents})
}

func (s *Server) handleRevokeAgent(c echo.Context) error {
	id := c.Param("id")
	view, err := s.svc.RevokeAgent(c.Request().Context(), id, approverIDFromContext(c), c.RealIP())
	if err != nil {
		switch {
		case errors.Is(err, broker.ErrInvalidInput):
			return writeError(c, http.StatusBadRequest, "invalid_request", err.Error())
		case errors.Is(err, broker.ErrNotFound):
			return writeError(c, http.StatusNotFound, "not_found", "agent not found")
		default:
			s.logger.Error("revoke agent failed", "agent_id", id, "error", err)
			return writeError(c, http.StatusInternalServerError, "internal_error", "failed to revoke agent")
		}
	}
	return c.JSON(http.StatusOK, view)
}
