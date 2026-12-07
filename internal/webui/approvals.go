package webui

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/labstack/echo/v4"
)

type approvalItemVM struct {
	broker.AccessRequestView
	CommandDisplay  string
	ReasonText      string
	ApproverText    string
	DecisionNoteTxt string
	CountdownText   string
	StatusClass     string
	RiskLabel       string
	RiskBadgeClass  string
	RiskAlertClass  string
}

type approvalsPageData struct {
	basePageData
	Status    string
	Approvals []approvalItemVM
	NowUTC    time.Time
}

type approvalDetailPageData struct {
	basePageData
	Request         approvalItemVM
	ConflictMessage string
	SuccessMessage  string
}

func (u *UI) handleApprovalsList(c echo.Context) error {
	status := strings.ToLower(strings.TrimSpace(c.QueryParam("status")))
	if status == "" {
		status = "pending"
	}

	views, err := u.broker.ListApprovals(c.Request().Context(), status)
	if err != nil {
		if errors.Is(err, broker.ErrInvalidInput) {
			return c.String(http.StatusBadRequest, err.Error())
		}
		u.logger.Error("webui list approvals failed", "error", err)
		return c.String(http.StatusInternalServerError, "failed to load Access Requests")
	}

	now := u.broker.Clock().Now().UTC()
	items := make([]approvalItemVM, 0, len(views))
	for _, v := range views {
		items = append(items, toApprovalItemVM(v, now))
	}

	sess := webSessionFromContext(c)
	data := approvalsPageData{
		basePageData: basePageData{
			PageTitle:  "Access Requests",
			ActiveNav:  "approvals",
			ApproverID: sess.ApproverID,
			CSRFToken:  sess.CSRFToken,
		},
		Status:    status,
		Approvals: items,
		NowUTC:    now,
	}

	if isHTMXRequest(c) {
		return u.renderPartial(c, http.StatusOK, "approvals_list_partial", data)
	}
	return u.renderPage(c, http.StatusOK, "approvals", data)
}

func (u *UI) handleApprovalsEventsSSE(c echo.Context) error {
	ctx := c.Request().Context()
	ch := u.broker.SubscribeApprovalEvents(ctx)

	w := c.Response()
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, "event: connected\ndata: {\"status\":\"connected\"}\n\n")
	w.Flush()

	ticker := time.NewTicker(u.sseKeepalive)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-ch:
			if !ok {
				return nil
			}
			raw, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "event: approval_update\ndata: %s\n\n", raw); err != nil {
				return nil
			}
			w.Flush()
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return nil
			}
			w.Flush()
		}
	}
}

func (u *UI) handleApprovalDetail(c echo.Context) error {
	reqID := strings.TrimSpace(c.Param("id"))
	view, err := u.broker.GetApproval(c.Request().Context(), reqID)
	if err != nil {
		if errors.Is(err, broker.ErrNotFound) {
			return c.String(http.StatusNotFound, "Access Request not found")
		}
		if errors.Is(err, broker.ErrInvalidInput) {
			return c.String(http.StatusBadRequest, err.Error())
		}
		u.logger.Error("webui get approval failed", "request_id", reqID, "error", err)
		return c.String(http.StatusInternalServerError, "failed to load Access Request")
	}

	sess := webSessionFromContext(c)
	now := u.broker.Clock().Now().UTC()
	return u.renderPage(c, http.StatusOK, "approval_detail", approvalDetailPageData{
		basePageData: basePageData{
			PageTitle:  "Inspect Access Request",
			ActiveNav:  "approvals",
			ApproverID: sess.ApproverID,
			CSRFToken:  sess.CSRFToken,
		},
		Request: toApprovalItemVM(*view, now),
	})
}

func (u *UI) handleApprove(c echo.Context) error {
	return u.handleDecision(c, true)
}

func (u *UI) handleDeny(c echo.Context) error {
	return u.handleDecision(c, false)
}

func (u *UI) handleDecision(c echo.Context, approve bool) error {
	reqID := strings.TrimSpace(c.Param("id"))
	note := strings.TrimSpace(c.FormValue("note"))
	sess := webSessionFromContext(c)
	ctx := c.Request().Context()
	clientIP := c.RealIP()

	var (
		view *broker.AccessRequestView
		err  error
	)
	if approve {
		grantMode := strings.TrimSpace(c.FormValue("grant_mode"))
		var leaseTTL time.Duration
		if rawTTL := strings.TrimSpace(c.FormValue("lease_ttl")); rawTTL != "" {
			d, parseErr := time.ParseDuration(rawTTL)
			if parseErr != nil {
				return c.String(http.StatusBadRequest, "invalid lease_ttl duration")
			}
			leaseTTL = d
		}
		var maxUses int
		if rawUses := strings.TrimSpace(c.FormValue("max_uses")); rawUses != "" {
			v, parseErr := strconv.Atoi(rawUses)
			if parseErr != nil {
				return c.String(http.StatusBadRequest, "invalid max_uses")
			}
			maxUses = v
		}
		view, err = u.broker.ApproveRequestWithOptions(ctx, reqID, sess.ApproverID, note, clientIP, broker.ApproveOptions{
			GrantMode:           grantMode,
			LeaseTTL:            leaseTTL,
			MaxUses:             maxUses,
			ScopeCommandPattern: strings.TrimSpace(c.FormValue("scope_command_pattern")),
			Channel:             "web",
		})
	} else {
		view, err = u.broker.DenyRequestWithOptions(ctx, reqID, sess.ApproverID, note, clientIP, broker.DenyOptions{
			Channel: "web",
		})
	}

	if err != nil {
		if errors.Is(err, broker.ErrNotFound) {
			return c.String(http.StatusNotFound, "Access Request not found")
		}
		if errors.Is(err, broker.ErrInvalidInput) {
			return c.String(http.StatusBadRequest, err.Error())
		}
		if errors.Is(err, broker.ErrConflict) {
			latest, getErr := u.broker.GetApproval(ctx, reqID)
			if getErr != nil {
				u.logger.Error("webui reload approval after conflict failed", "request_id", reqID, "error", getErr)
				return c.String(http.StatusConflict, "Conflict: "+err.Error())
			}
			now := u.broker.Clock().Now().UTC()
			data := approvalDetailPageData{
				basePageData: basePageData{
					PageTitle:  "Inspect Access Request",
					ActiveNav:  "approvals",
					ApproverID: sess.ApproverID,
					CSRFToken:  sess.CSRFToken,
				},
				Request:         toApprovalItemVM(*latest, now),
				ConflictMessage: fmt.Sprintf("Decision conflict: %s.", err.Error()),
			}
			if isHTMXRequest(c) {
				return u.renderPartial(c, http.StatusConflict, "approval_decision_partial", data)
			}
			return u.renderPage(c, http.StatusConflict, "approval_detail", data)
		}
		u.logger.Error("webui decision failed", "request_id", reqID, "approve", approve, "error", err)
		return c.String(http.StatusInternalServerError, "failed to record decision")
	}

	if !isHTMXRequest(c) {
		return c.Redirect(http.StatusSeeOther, "/approvals/"+reqID)
	}

	now := u.broker.Clock().Now().UTC()
	msg := "Access Request denied."
	if approve {
		if view != nil && view.Grant != nil && view.Grant.Mode == "lease" {
			msg = "Access Request approved and Lease Grant issued."
		} else {
			msg = "Access Request approved and one_shot Grant issued."
		}
	}
	return u.renderPartial(c, http.StatusOK, "approval_decision_partial", approvalDetailPageData{
		basePageData: basePageData{
			PageTitle:  "Inspect Access Request",
			ActiveNav:  "approvals",
			ApproverID: sess.ApproverID,
			CSRFToken:  sess.CSRFToken,
		},
		Request:        toApprovalItemVM(*view, now),
		SuccessMessage: msg,
	})
}

func toApprovalItemVM(v broker.AccessRequestView, now time.Time) approvalItemVM {
	riskLabel, riskBadge, riskAlert := riskDisplay(v.RiskLevel)
	return approvalItemVM{
		AccessRequestView: v,
		CommandDisplay:    formatCommandOrActionDisplay(v),
		ReasonText:        derefString(v.Reason),
		ApproverText:      derefString(v.ApproverID),
		DecisionNoteTxt:   derefString(v.DecisionNote),
		CountdownText:     formatExpiryCountdown(v.Status, v.ExpiresAt, now),
		StatusClass:       statusBadgeClass(v.Status),
		RiskLabel:         riskLabel,
		RiskBadgeClass:    riskBadge,
		RiskAlertClass:    riskAlert,
	}
}

func riskDisplay(level string) (label, badgeClass, alertClass string) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "high":
		return "HIGH", "badge-denied", "alert-error"
	case "medium":
		return "MEDIUM", "badge-pending", "alert-warn"
	default:
		return "LOW", "badge-neutral", "alert-warn"
	}
}

func formatCommandOrActionDisplay(v broker.AccessRequestView) string {
	if v.Mode == "cli" && len(v.Command) > 0 {
		return strings.Join(v.Command, " ")
	}
	if v.Action != nil && strings.TrimSpace(*v.Action) != "" {
		return *v.Action
	}
	return "-"
}

func formatExpiryCountdown(status string, expiresAt, now time.Time) string {
	if status != "pending" {
		return status
	}
	rem := expiresAt.Sub(now)
	if rem <= 0 {
		return "Expired"
	}
	totalSeconds := int(rem.Round(time.Second).Seconds())
	mins := totalSeconds / 60
	secs := totalSeconds % 60
	if mins > 0 {
		return fmt.Sprintf("%dm %ds remaining", mins, secs)
	}
	return fmt.Sprintf("%ds remaining", secs)
}

func statusBadgeClass(status string) string {
	switch status {
	case "pending":
		return "badge-pending"
	case "approved", "consumed":
		return "badge-approved"
	case "denied", "expired":
		return "badge-denied"
	default:
		return "badge-neutral"
	}
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
