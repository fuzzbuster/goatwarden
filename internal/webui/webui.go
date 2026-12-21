package webui

import (
	"bytes"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"time"

	"github.com/goatwarden/goatwarden/internal/api"
	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/ratelimit"
	"github.com/labstack/echo/v4"
)

const (
	defaultSessionTTL           = 12 * time.Hour
	defaultLoginRateLimitPerMin = 20
	defaultLoginRateLimitBurst  = 10
	defaultWebSSEKeepalive      = 15 * time.Second
)

// Options configures the embedded HTMX Web UI mounted on a Goatwarden Broker.
type Options struct {
	SessionSecret string
	// CookieSecure controls the Secure attribute on Web session cookies.
	// When nil, it defaults to true.
	CookieSecure            *bool
	SessionTTL              time.Duration
	LoginRateLimitPerMinute int
	LoginRateLimitBurst     int
	SSEKeepalive            time.Duration
	Logger                  *slog.Logger
}

// UI serves server-rendered HTMX pages and embedded static assets for Approvers.
type UI struct {
	broker       *broker.Service
	codec        *sessionCodec
	cookieSecure bool
	sessionTTL   time.Duration
	loginLimiter *ratelimit.Limiter
	sseKeepalive time.Duration
	logger       *slog.Logger
	pages        map[string]*template.Template
	partials     map[string]*template.Template
}

type basePageData struct {
	PageTitle  string
	ActiveNav  string
	ApproverID string
	CSRFToken  string
}

// Register mounts the embedded HTMX Web UI and static assets onto the API Server's
// Echo router and enables Web session cookie + CSRF authentication on Approver/Admin REST endpoints.
func Register(srv *api.Server, opts Options) error {
	if srv == nil || srv.Service() == nil {
		return fmt.Errorf("webui requires non-nil api server and broker service")
	}

	cookieSecure := true
	if opts.CookieSecure != nil {
		cookieSecure = *opts.CookieSecure
	}
	sessionTTL := opts.SessionTTL
	if sessionTTL <= 0 {
		sessionTTL = defaultSessionTTL
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	codec, err := newSessionCodec(opts.SessionSecret)
	if err != nil {
		return err
	}

	pages, partials, err := parseTemplates(srv.Service().LocalSecretsEnabled())
	if err != nil {
		return err
	}

	loginRate := opts.LoginRateLimitPerMinute
	loginBurst := opts.LoginRateLimitBurst
	if loginRate == 0 {
		loginRate = defaultLoginRateLimitPerMin
		if loginBurst == 0 {
			loginBurst = defaultLoginRateLimitBurst
		}
	} else if loginRate < 0 {
		loginRate = 0
	}
	sseKeepalive := opts.SSEKeepalive
	if sseKeepalive <= 0 {
		sseKeepalive = defaultWebSSEKeepalive
	}

	ui := &UI{
		broker:       srv.Service(),
		codec:        codec,
		cookieSecure: cookieSecure,
		sessionTTL:   sessionTTL,
		loginLimiter: ratelimit.New(loginRate, loginBurst, srv.Service().Clock()),
		sseKeepalive: sseKeepalive,
		logger:       logger,
		pages:        pages,
		partials:     partials,
	}

	srv.SetApproverSessionAuth(ui.authenticateRESTSession)
	ui.registerRoutes(srv.Echo(), srv.SSELifecycle)
	return nil
}

func parseTemplates(localEnabled bool) (map[string]*template.Template, map[string]*template.Template, error) {
	funcMap := template.FuncMap{"localSecretsEnabled": func() bool { return localEnabled }}

	pageFiles := map[string][]string{
		"login":           {"templates/layout.html", "templates/login.html"},
		"approvals":       {"templates/layout.html", "templates/approvals.html", "templates/approvals_list_partial.html"},
		"approval_detail": {"templates/layout.html", "templates/approval_detail.html", "templates/approval_decision_partial.html"},
		"leases":          {"templates/layout.html", "templates/leases.html"},
		"audit":           {"templates/layout.html", "templates/audit.html", "templates/audit_table_partial.html"},
		"secrets":         {"templates/layout.html", "templates/secrets.html", "templates/secrets_list_partial.html"},
		"secret_edit":     {"templates/layout.html", "templates/secret_edit.html", "templates/secret_feedback_partial.html"},
		"secret_delete":   {"templates/layout.html", "templates/secret_delete.html", "templates/secret_feedback_partial.html"},
		"secret_import":   {"templates/layout.html", "templates/secret_import.html", "templates/secret_import_partial.html"},
		"secret_reveal":   {"templates/layout.html", "templates/secret_reveal.html"},
	}

	pages := make(map[string]*template.Template, len(pageFiles))
	for name, files := range pageFiles {
		t, err := template.New("layout").Funcs(funcMap).ParseFS(templateFS, files...)
		if err != nil {
			return nil, nil, fmt.Errorf("parse web template %q: %w", name, err)
		}
		pages[name] = t
	}

	partialFiles := map[string][]string{
		"approvals_list_partial":    {"templates/approvals_list_partial.html"},
		"approval_decision_partial": {"templates/approval_decision_partial.html"},
		"audit_table_partial":       {"templates/audit_table_partial.html"},
		"secrets_list_partial":      {"templates/secrets_list_partial.html"},
		"secret_feedback_partial":   {"templates/secret_feedback_partial.html"},
		"secret_import_partial":     {"templates/secret_import_partial.html"},
	}
	partials := make(map[string]*template.Template, len(partialFiles))
	for name, files := range partialFiles {
		t, err := template.New(name).Funcs(funcMap).ParseFS(templateFS, files...)
		if err != nil {
			return nil, nil, fmt.Errorf("parse web partial %q: %w", name, err)
		}
		partials[name] = t
	}
	return pages, partials, nil
}

func (u *UI) registerRoutes(e *echo.Echo, sseLifecycle echo.MiddlewareFunc) {
	e.Use(u.secretCachePolicy)
	e.GET("/static/htmx.min.js", u.serveStaticAsset("static/htmx.min.js", "application/javascript; charset=utf-8"))
	e.GET("/static/style.css", u.serveStaticAsset("static/style.css", "text/css; charset=utf-8"))
	e.GET("/static/secrets.js", u.serveStaticAsset("static/secrets.js", "application/javascript; charset=utf-8"))

	e.GET("/", u.handleRoot)
	e.GET("/login", u.handleLoginPage)
	e.POST("/login", u.handleLoginSubmit)

	authed := e.Group("", u.requireWebSession)
	authed.POST("/logout", u.handleLogout, u.requireCSRF)
	authed.GET("/approvals", u.handleApprovalsList)
	authed.GET("/approvals/events", u.handleApprovalsEventsSSE, sseLifecycle)
	authed.GET("/approvals/:id", u.handleApprovalDetail)
	authed.POST("/approvals/:id/approve", u.handleApprove, u.requireCSRF)
	authed.POST("/approvals/:id/deny", u.handleDeny, u.requireCSRF)
	authed.GET("/leases", u.handleLeasesList)
	authed.POST("/leases/:id/revoke", u.handleLeaseRevoke, u.requireCSRF)
	authed.GET("/audit", u.handleAuditView)

	secrets := e.Group("/secrets", u.requireSecretResponse, u.requireWebSession, u.requireLocalSecrets)
	secrets.GET("", u.handleSecretsList)
	secrets.GET("/new", u.handleSecretNew)
	secrets.GET("/edit", u.handleSecretEdit)
	secrets.POST("/save", u.handleSecretSave, u.requireCSRF)
	secrets.GET("/delete", u.handleSecretDeletePage)
	secrets.POST("/delete", u.handleSecretDelete, u.requireCSRF)
	secrets.POST("/reveal", u.handleSecretReveal, u.requireCSRF)
	secrets.GET("/import", u.handleSecretImportPage)
	secrets.POST("/import/preview", u.handleSecretImportPreview, u.requireCSRF)
	secrets.POST("/import", u.handleSecretImport, u.requireCSRF)
}

func (u *UI) renderPage(c echo.Context, status int, name string, data any) error {
	t, ok := u.pages[name]
	if !ok {
		return fmt.Errorf("unknown page template %q", name)
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", data); err != nil {
		u.logger.Error("render page template failed", "template", name, "error", err)
		return c.String(http.StatusInternalServerError, "template render error")
	}
	c.Response().Header().Set("X-Content-Type-Options", "nosniff")
	c.Response().Header().Set("X-Frame-Options", "DENY")
	return c.HTMLBlob(status, buf.Bytes())
}

func (u *UI) renderPartial(c echo.Context, status int, name string, data any) error {
	t, ok := u.partials[name]
	if !ok {
		return fmt.Errorf("unknown partial template %q", name)
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, name, data); err != nil {
		u.logger.Error("render partial template failed", "template", name, "error", err)
		return c.String(http.StatusInternalServerError, "template render error")
	}
	c.Response().Header().Set("X-Content-Type-Options", "nosniff")
	return c.HTMLBlob(status, buf.Bytes())
}

func (u *UI) serveStaticAsset(assetPath, contentType string) echo.HandlerFunc {
	return func(c echo.Context) error {
		data, err := staticFS.ReadFile(assetPath)
		if err != nil {
			return echo.NewHTTPError(http.StatusNotFound, "static asset not found")
		}
		c.Response().Header().Set("Cache-Control", "public, max-age=86400")
		return c.Blob(http.StatusOK, contentType, data)
	}
}
