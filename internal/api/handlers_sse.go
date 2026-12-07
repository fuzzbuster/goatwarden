package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/labstack/echo/v4"
)

func prepareSSEHeaders(c echo.Context) *echo.Response {
	w := c.Response()
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	w.Flush()
	return w
}

func writeSSEEvent(w *echo.Response, eventName string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventName, raw); err != nil {
		return err
	}
	w.Flush()
	return nil
}

func writeSSEKeepalive(w *echo.Response) error {
	if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
		return err
	}
	w.Flush()
	return nil
}

func (s *Server) handleRequestEventsSSE(c echo.Context) error {
	ag := agentFromContext(c)
	reqID := c.Param("id")
	ctx := c.Request().Context()

	ch, err := s.svc.WatchRequest(ctx, ag, reqID)
	if err != nil {
		switch {
		case errors.Is(err, broker.ErrInvalidInput):
			return writeError(c, http.StatusBadRequest, "invalid_request", err.Error())
		case errors.Is(err, broker.ErrNotFound):
			return writeError(c, http.StatusNotFound, "not_found", "access request not found")
		default:
			s.logger.Error("watch access request sse failed", "request_id", reqID, "error", err)
			return writeError(c, http.StatusInternalServerError, "internal_error", "failed to stream access request")
		}
	}

	w := prepareSSEHeaders(c)
	ticker := time.NewTicker(s.sseKeepalive)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case view, ok := <-ch:
			if !ok {
				return nil
			}
			if err := writeSSEEvent(w, "status", view); err != nil {
				return nil
			}
		case <-ticker.C:
			if err := writeSSEKeepalive(w); err != nil {
				return nil
			}
		}
	}
}

func (s *Server) handleApprovalEventsSSE(c echo.Context) error {
	ctx := c.Request().Context()
	ch := s.svc.SubscribeApprovalEvents(ctx)

	w := prepareSSEHeaders(c)
	if err := writeSSEEvent(w, "connected", map[string]string{"status": "connected"}); err != nil {
		return nil
	}

	ticker := time.NewTicker(s.sseKeepalive)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-ch:
			if !ok {
				return nil
			}
			if err := writeSSEEvent(w, "approval_update", ev); err != nil {
				return nil
			}
		case <-ticker.C:
			if err := writeSSEKeepalive(w); err != nil {
				return nil
			}
		}
	}
}
