package webui

import (
	"errors"
	"net/http"
	"strings"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/labstack/echo/v4"
)

type leasesPageData struct {
	basePageData
	ActiveOnly bool
	Leases     []broker.LeaseView
}

func (u *UI) handleLeasesList(c echo.Context) error {
	activeRaw := strings.ToLower(strings.TrimSpace(c.QueryParam("active_only")))
	activeOnly := activeRaw != "false" && activeRaw != "0"
	agentFilter := strings.TrimSpace(c.QueryParam("agent"))

	leases, err := u.broker.ListLeases(c.Request().Context(), agentFilter, activeOnly)
	if err != nil {
		u.logger.Error("webui list leases failed", "error", err)
		return c.String(http.StatusInternalServerError, "failed to load Lease Grants")
	}

	sess := webSessionFromContext(c)
	return u.renderPage(c, http.StatusOK, "leases", leasesPageData{
		basePageData: basePageData{
			PageTitle:  "Lease Grants",
			ActiveNav:  "leases",
			ApproverID: sess.ApproverID,
			CSRFToken:  sess.CSRFToken,
		},
		ActiveOnly: activeOnly,
		Leases:     leases,
	})
}

func (u *UI) handleLeaseRevoke(c echo.Context) error {
	leaseID := strings.TrimSpace(c.Param("id"))
	sess := webSessionFromContext(c)
	if _, err := u.broker.RevokeLease(c.Request().Context(), leaseID, sess.ApproverID, c.RealIP()); err != nil {
		if errors.Is(err, broker.ErrNotFound) {
			return c.String(http.StatusNotFound, "Lease Grant not found")
		}
		if errors.Is(err, broker.ErrInvalidInput) {
			return c.String(http.StatusBadRequest, err.Error())
		}
		u.logger.Error("webui revoke lease failed", "lease_id", leaseID, "error", err)
		return c.String(http.StatusInternalServerError, "failed to revoke Lease Grant")
	}
	return c.Redirect(http.StatusSeeOther, "/leases")
}
