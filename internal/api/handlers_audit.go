package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/labstack/echo/v4"
)

func (s *Server) handleQueryAudit(c echo.Context) error {
	filter, err := parseAuditQueryParams(c)
	if err != nil {
		return writeError(c, http.StatusBadRequest, "invalid_request", err.Error())
	}

	resp, err := s.svc.QueryAuditEvents(c.Request().Context(), filter)
	if err != nil {
		if errors.Is(err, broker.ErrInvalidInput) {
			return writeError(c, http.StatusBadRequest, "invalid_request", err.Error())
		}
		s.logger.Error("query audit events failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to query audit events")
	}
	return c.JSON(http.StatusOK, resp)
}

func (s *Server) handleVerifyAudit(c echo.Context) error {
	res, err := s.svc.VerifyAuditChain(c.Request().Context())
	if err != nil {
		s.logger.Error("verify audit hash chain failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to verify audit chain")
	}
	return c.JSON(http.StatusOK, res)
}

func parseAuditQueryParams(c echo.Context) (broker.AuditFilter, error) {
	agentParam := strings.TrimSpace(c.QueryParam("agent"))
	if agentParam == "" {
		agentParam = strings.TrimSpace(c.QueryParam("agent_id"))
	}

	filter := broker.AuditFilter{
		Agent:     agentParam,
		SecretRef: strings.TrimSpace(c.QueryParam("secret_ref")),
		EventType: strings.TrimSpace(c.QueryParam("event_type")),
		RequestID: strings.TrimSpace(c.QueryParam("request_id")),
	}

	fromRaw := strings.TrimSpace(c.QueryParam("from"))
	if fromRaw == "" {
		fromRaw = strings.TrimSpace(c.QueryParam("since"))
	}
	if fromRaw != "" {
		ts, err := parseRFC3339Time(fromRaw)
		if err != nil {
			return filter, fmt.Errorf("invalid from timestamp %q (expected RFC3339)", fromRaw)
		}
		filter.From = &ts
	}

	toRaw := strings.TrimSpace(c.QueryParam("to"))
	if toRaw == "" {
		toRaw = strings.TrimSpace(c.QueryParam("until"))
	}
	if toRaw != "" {
		ts, err := parseRFC3339Time(toRaw)
		if err != nil {
			return filter, fmt.Errorf("invalid to timestamp %q (expected RFC3339)", toRaw)
		}
		filter.To = &ts
	}

	if limitRaw := strings.TrimSpace(c.QueryParam("limit")); limitRaw != "" {
		v, err := strconv.Atoi(limitRaw)
		if err != nil || v < 0 {
			return filter, fmt.Errorf("invalid limit %q", limitRaw)
		}
		filter.Limit = v
	}

	if offsetRaw := strings.TrimSpace(c.QueryParam("offset")); offsetRaw != "" {
		v, err := strconv.Atoi(offsetRaw)
		if err != nil || v < 0 {
			return filter, fmt.Errorf("invalid offset %q", offsetRaw)
		}
		filter.Offset = v
	}

	return filter, nil
}

func parseRFC3339Time(raw string) (time.Time, error) {
	if ts, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return ts.UTC(), nil
	}
	ts, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, err
	}
	return ts.UTC(), nil
}
