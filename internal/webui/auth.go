package webui

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/labstack/echo/v4"
)

const ctxKeyWebSession = "goatwarden.web_session"

type loginPageData struct {
	basePageData
	Next  string
	Error string
}

func (u *UI) currentSession(c echo.Context) (approverSession, bool) {
	cookie, err := c.Cookie(sessionCookieName)
	if err != nil || cookie == nil || cookie.Value == "" {
		return approverSession{}, false
	}
	return u.codec.parseSession(cookie.Value, u.broker.Clock().Now())
}

func webSessionFromContext(c echo.Context) approverSession {
	v, _ := c.Get(ctxKeyWebSession).(approverSession)
	return v
}

func (u *UI) authenticateRESTSession(c echo.Context) (string, bool, error) {
	sess, ok := u.currentSession(c)
	if !ok {
		return "", false, nil
	}
	if !isSafeHTTPMethod(c.Request().Method) {
		provided := extractRequestCSRF(c)
		if !constantTimeEqual(provided, sess.CSRFToken) {
			return "", false, errors.New("invalid or missing csrf token")
		}
	}
	return sess.ApproverID, true, nil
}

func (u *UI) requireWebSession(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		sess, ok := u.currentSession(c)
		if !ok {
			if isSecretRoute(c) {
				if err := u.auditSecretRejection(c, "unauthorized"); err != nil {
					return err
				}
				if c.Response().Committed {
					return nil
				}
			}
			target := "/login"
			reqURI := sanitizeNextURL(c.Request().URL.RequestURI())
			if isSecretRoute(c) {
				reqURI = "/secrets"
			}
			if reqURI != "" {
				target = "/login?next=" + url.QueryEscape(reqURI)
			}
			if isHTMXRequest(c) {
				c.Response().Header().Set("HX-Redirect", target)
				return c.String(http.StatusUnauthorized, "session required")
			}
			return c.Redirect(http.StatusSeeOther, target)
		}
		c.Set(ctxKeyWebSession, sess)
		return next(c)
	}
}

func (u *UI) requireCSRF(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		if isSafeHTTPMethod(c.Request().Method) {
			return next(c)
		}
		sess := webSessionFromContext(c)
		provided := extractRequestCSRF(c)
		if !constantTimeEqual(provided, sess.CSRFToken) {
			if isSecretRoute(c) {
				if err := u.auditSecretRejection(c, "csrf"); err != nil {
					return err
				}
				if c.Response().Committed {
					return nil
				}
			}
			return c.String(http.StatusForbidden, "invalid or missing CSRF token")
		}
		return next(c)
	}
}

func (u *UI) handleRoot(c echo.Context) error {
	if _, ok := u.currentSession(c); ok {
		return c.Redirect(http.StatusSeeOther, "/approvals")
	}
	return c.Redirect(http.StatusSeeOther, "/login")
}

func (u *UI) ensureLoginCSRF(c echo.Context) (string, error) {
	now := u.broker.Clock().Now()
	if existing, err := c.Cookie(loginCSRFCookieName); err == nil && existing != nil {
		if tok, ok := u.codec.parseLoginCSRF(existing.Value, now); ok {
			return tok, nil
		}
	}
	tok, signed, err := u.codec.createLoginCSRF(now)
	if err != nil {
		return "", err
	}
	u.setCookie(c, loginCSRFCookieName, signed, loginCSRFTTL)
	return tok, nil
}

func (u *UI) handleLoginPage(c echo.Context) error {
	nextURL := sanitizeNextURL(c.QueryParam("next"))
	if _, ok := u.currentSession(c); ok {
		return c.Redirect(http.StatusSeeOther, nextURL)
	}

	csrfToken, err := u.ensureLoginCSRF(c)
	if err != nil {
		u.logger.Error("generate login csrf token failed", "error", err)
		return c.String(http.StatusInternalServerError, "failed to prepare sign-in page")
	}

	return u.renderPage(c, http.StatusOK, "login", loginPageData{
		basePageData: basePageData{
			PageTitle: "Approver Sign In",
			CSRFToken: csrfToken,
		},
		Next: nextURL,
	})
}

func (u *UI) handleLoginSubmit(c echo.Context) error {
	now := u.broker.Clock().Now()

	loginCookie, err := c.Cookie(loginCSRFCookieName)
	if err != nil || loginCookie == nil {
		return c.String(http.StatusForbidden, "invalid or missing CSRF token")
	}
	expectedCSRF, ok := u.codec.parseLoginCSRF(loginCookie.Value, now)
	providedCSRF := extractRequestCSRF(c)
	if !ok || !constantTimeEqual(providedCSRF, expectedCSRF) {
		return c.String(http.StatusForbidden, "invalid or missing CSRF token")
	}

	nextURL := sanitizeNextURL(c.FormValue("next"))
	if allowed, retryAfter := u.loginLimiter.Allow(c.RealIP()); !allowed {
		secs := int(retryAfter.Seconds())
		if secs < 1 {
			secs = 1
		}
		c.Response().Header().Set("Retry-After", strconv.Itoa(secs))
		return u.renderPage(c, http.StatusTooManyRequests, "login", loginPageData{
			basePageData: basePageData{
				PageTitle: "Approver Sign In",
				CSRFToken: expectedCSRF,
			},
			Next:  nextURL,
			Error: "Too many sign-in attempts. Please wait and try again.",
		})
	}

	token := strings.TrimSpace(c.FormValue("token"))
	approverID, valid := u.broker.AuthenticateApprover(token)
	if !valid {
		return u.renderPage(c, http.StatusUnauthorized, "login", loginPageData{
			basePageData: basePageData{
				PageTitle: "Approver Sign In",
				CSRFToken: expectedCSRF,
			},
			Next:  nextURL,
			Error: "Invalid Approver Token.",
		})
	}

	_, signedSession, err := u.codec.createSession(approverID, now, u.sessionTTL)
	if err != nil {
		u.logger.Error("create web session failed", "error", err)
		return c.String(http.StatusInternalServerError, "failed to establish session")
	}

	u.clearCookie(c, loginCSRFCookieName)
	u.setCookie(c, sessionCookieName, signedSession, u.sessionTTL)
	return c.Redirect(http.StatusSeeOther, nextURL)
}

func (u *UI) handleLogout(c echo.Context) error {
	u.clearCookie(c, sessionCookieName)
	return c.Redirect(http.StatusSeeOther, "/login")
}

func (u *UI) setCookie(c echo.Context, name, value string, ttl time.Duration) {
	maxAge := int(ttl.Seconds())
	if maxAge <= 0 {
		maxAge = 1
	}
	c.SetCookie(&http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   u.cookieSecure,
		MaxAge:   maxAge,
		Expires:  u.broker.Clock().Now().UTC().Add(ttl),
	})
}

func (u *UI) clearCookie(c echo.Context, name string) {
	c.SetCookie(&http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   u.cookieSecure,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
	})
}
