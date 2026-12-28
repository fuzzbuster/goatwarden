package webui

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/provider/local"
	"github.com/labstack/echo/v4"
)

const defaultWebAuditLimit = 25

type auditEventVM struct {
	broker.AuditEventView
	ActorDisplay    string
	RequestIDText   string
	CommandText     string
	ReasonText      string
	DecisionText    string
	ClientIPText    string
	OutcomeSummary  string
	EventBadgeClass string
}

type auditFilterForm struct {
	Agent     string
	SecretRef string
	EventType string
	RequestID string
	From      string
	To        string
	Limit     int
	Offset    int
}

type auditPageData struct {
	basePageData
	Filter       auditFilterForm
	Events       []auditEventVM
	Total        int
	ShowingStart int
	ShowingEnd   int
	HasPrev      bool
	HasNext      bool
	PrevURL      string
	NextURL      string
	FilterError  string
	EventTypes   []string
}

var knownAuditEventTypes = append([]string{
	broker.AuditEventRequestCreated,
	broker.AuditEventRequestAutoApproved,
	broker.AuditEventRequestApproved,
	broker.AuditEventRequestLeaseApproved,
	broker.AuditEventRequestDenied,
	broker.AuditEventRequestExpired,
	broker.AuditEventReapprovalRequired,
	broker.AuditEventRedemptionDenied,
	broker.AuditEventGrantRedeemed,
	broker.AuditEventGrantRevoked,
	broker.AuditEventCommandCompleted,
	broker.AuditEventAgentCreated,
	broker.AuditEventAgentRevoked,
}, local.EventTypes...)

func (u *UI) handleAuditView(c echo.Context) error {
	form, filter, parseErr := parseWebAuditFilter(c)
	sess := webSessionFromContext(c)

	data := auditPageData{
		basePageData: basePageData{
			PageTitle:  "Audit Events",
			ActiveNav:  "audit",
			ApproverID: sess.ApproverID,
			CSRFToken:  sess.CSRFToken,
		},
		Filter:     form,
		EventTypes: knownAuditEventTypes,
	}

	if parseErr != nil {
		data.FilterError = parseErr.Error()
		if isHTMXRequest(c) {
			return u.renderPartial(c, http.StatusBadRequest, "audit_table_partial", data)
		}
		return u.renderPage(c, http.StatusBadRequest, "audit", data)
	}

	resp, err := u.broker.QueryAuditEvents(c.Request().Context(), filter)
	if err != nil {
		if errors.Is(err, broker.ErrInvalidInput) {
			data.FilterError = err.Error()
			if isHTMXRequest(c) {
				return u.renderPartial(c, http.StatusBadRequest, "audit_table_partial", data)
			}
			return u.renderPage(c, http.StatusBadRequest, "audit", data)
		}
		u.logger.Error("webui query audit events failed", "error", err)
		return c.String(http.StatusInternalServerError, "failed to load Audit Events")
	}

	items := make([]auditEventVM, 0, len(resp.Events))
	for _, ev := range resp.Events {
		items = append(items, toAuditEventVM(ev))
	}

	data.Events = items
	data.Total = resp.Total
	data.Filter.Limit = resp.Limit
	data.Filter.Offset = resp.Offset

	if len(items) > 0 {
		data.ShowingStart = resp.Offset + 1
		data.ShowingEnd = resp.Offset + len(items)
	}
	if resp.Offset > 0 {
		prevOffset := resp.Offset - resp.Limit
		if prevOffset < 0 {
			prevOffset = 0
		}
		data.HasPrev = true
		data.PrevURL = buildAuditPageURL(form, resp.Limit, prevOffset)
	}
	if resp.HasMore {
		data.HasNext = true
		data.NextURL = buildAuditPageURL(form, resp.Limit, resp.Offset+resp.Limit)
	}

	if isHTMXRequest(c) {
		return u.renderPartial(c, http.StatusOK, "audit_table_partial", data)
	}
	return u.renderPage(c, http.StatusOK, "audit", data)
}

func parseWebAuditFilter(c echo.Context) (auditFilterForm, broker.AuditFilter, error) {
	form := auditFilterForm{
		Agent:     strings.TrimSpace(c.QueryParam("agent")),
		SecretRef: strings.TrimSpace(c.QueryParam("secret_ref")),
		EventType: strings.TrimSpace(c.QueryParam("event_type")),
		RequestID: strings.TrimSpace(c.QueryParam("request_id")),
		From:      strings.TrimSpace(c.QueryParam("from")),
		To:        strings.TrimSpace(c.QueryParam("to")),
		Limit:     defaultWebAuditLimit,
		Offset:    0,
	}

	filter := broker.AuditFilter{
		Agent:     form.Agent,
		SecretRef: form.SecretRef,
		EventType: form.EventType,
		RequestID: form.RequestID,
		Limit:     defaultWebAuditLimit,
	}

	if form.From != "" {
		ts, err := parseFlexibleTime(form.From)
		if err != nil {
			return form, filter, fmt.Errorf("invalid from time %q", form.From)
		}
		filter.From = &ts
	}
	if form.To != "" {
		ts, err := parseFlexibleTime(form.To)
		if err != nil {
			return form, filter, fmt.Errorf("invalid to time %q", form.To)
		}
		filter.To = &ts
	}
	if rawLimit := strings.TrimSpace(c.QueryParam("limit")); rawLimit != "" {
		v, err := strconv.Atoi(rawLimit)
		if err != nil || v <= 0 {
			return form, filter, fmt.Errorf("invalid limit %q", rawLimit)
		}
		form.Limit = v
		filter.Limit = v
	}
	if rawOffset := strings.TrimSpace(c.QueryParam("offset")); rawOffset != "" {
		v, err := strconv.Atoi(rawOffset)
		if err != nil || v < 0 {
			return form, filter, fmt.Errorf("invalid offset %q", rawOffset)
		}
		form.Offset = v
		filter.Offset = v
	}

	return form, filter, nil
}

func parseFlexibleTime(raw string) (time.Time, error) {
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05",
		"2006-01-02T15:04",
	}
	for _, layout := range layouts {
		if ts, err := time.Parse(layout, raw); err == nil {
			return ts.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unsupported timestamp format")
}

func buildAuditPageURL(form auditFilterForm, limit, offset int) string {
	q := url.Values{}
	if form.Agent != "" {
		q.Set("agent", form.Agent)
	}
	if form.SecretRef != "" {
		q.Set("secret_ref", form.SecretRef)
	}
	if form.EventType != "" {
		q.Set("event_type", form.EventType)
	}
	if form.RequestID != "" {
		q.Set("request_id", form.RequestID)
	}
	if form.From != "" {
		q.Set("from", form.From)
	}
	if form.To != "" {
		q.Set("to", form.To)
	}
	q.Set("limit", strconv.Itoa(limit))
	q.Set("offset", strconv.Itoa(offset))
	return "/audit?" + q.Encode()
}

func toAuditEventVM(ev broker.AuditEventView) auditEventVM {
	actor := fmt.Sprintf("%s:%s", ev.ActorType, ev.ActorID)
	if ev.Metadata != nil {
		if agentName, ok := ev.Metadata["agent_name"].(string); ok && agentName != "" && agentName != ev.ActorID {
			actor = fmt.Sprintf("%s (%s)", actor, agentName)
		}
	}

	var outcomeParts []string
	if ev.Decision != nil && *ev.Decision != "" {
		outcomeParts = append(outcomeParts, *ev.Decision)
	}
	if ev.ExitCode != nil {
		outcomeParts = append(outcomeParts, fmt.Sprintf("exit=%d", *ev.ExitCode))
	}
	if ev.DurationMS != nil {
		outcomeParts = append(outcomeParts, fmt.Sprintf("%dms", *ev.DurationMS))
	}
	if ev.Metadata != nil {
		if note, ok := ev.Metadata["decision_note"].(string); ok && note != "" {
			outcomeParts = append(outcomeParts, note)
		}
		if strings.HasPrefix(ev.EventType, "secret.") {
			for _, key := range []string{"result", "source", "previous_version", "version", "operation_id"} {
				if value, ok := ev.Metadata[key]; ok {
					outcomeParts = append(outcomeParts, fmt.Sprintf("%s=%v", key, value))
				}
			}
		}
	}

	return auditEventVM{
		AuditEventView:  ev,
		ActorDisplay:    actor,
		RequestIDText:   derefString(ev.RequestID),
		CommandText:     derefString(ev.CommandOrAction),
		ReasonText:      derefString(ev.Reason),
		DecisionText:    derefString(ev.Decision),
		ClientIPText:    derefString(ev.ClientIP),
		OutcomeSummary:  strings.Join(outcomeParts, " · "),
		EventBadgeClass: auditEventBadgeClass(ev.EventType),
	}
}

func auditEventBadgeClass(eventType string) string {
	switch eventType {
	case broker.AuditEventRequestApproved, broker.AuditEventRequestAutoApproved, broker.AuditEventGrantRedeemed, broker.AuditEventCommandCompleted:
		return "badge-approved"
	case broker.AuditEventRequestDenied, broker.AuditEventRequestExpired, broker.AuditEventAgentRevoked:
		return "badge-denied"
	case broker.AuditEventRequestCreated:
		return "badge-pending"
	default:
		return "badge-neutral"
	}
}
