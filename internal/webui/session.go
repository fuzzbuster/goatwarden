package webui

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/labstack/echo/v4"
)

const (
	sessionCookieName   = "gw_session"
	loginCSRFCookieName = "gw_login_csrf"
	csrfHeaderName      = "X-CSRF-Token"
	csrfFormFieldName   = "csrf_token"
	loginCSRFTTL        = 30 * time.Minute
)

type approverSession struct {
	ApproverID string `json:"approver_id"`
	CSRFToken  string `json:"csrf"`
	IssuedAt   int64  `json:"iat"`
	ExpiresAt  int64  `json:"exp"`
}

type loginCSRFPayload struct {
	Token     string `json:"tok"`
	ExpiresAt int64  `json:"exp"`
}

type sessionCodec struct {
	secret []byte
}

func newSessionCodec(rawSecret string) (*sessionCodec, error) {
	trimmed := strings.TrimSpace(rawSecret)
	if trimmed != "" {
		return &sessionCodec{secret: []byte(trimmed)}, nil
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("generate ephemeral web session secret: %w", err)
	}
	return &sessionCodec{secret: buf}, nil
}

func (sc *sessionCodec) signPayload(payload []byte) string {
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, sc.secret)
	_, _ = mac.Write([]byte(encoded))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return encoded + "." + sig
}

func (sc *sessionCodec) verifyPayload(cookieValue string) ([]byte, error) {
	parts := strings.Split(cookieValue, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, errors.New("malformed signed cookie")
	}
	mac := hmac.New(sha256.New, sc.secret)
	_, _ = mac.Write([]byte(parts[0]))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(parts[1]), []byte(expectedSig)) != 1 {
		return nil, errors.New("invalid cookie signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode signed cookie payload: %w", err)
	}
	return raw, nil
}

func (sc *sessionCodec) createSession(approverID string, now time.Time, ttl time.Duration) (approverSession, string, error) {
	csrf, err := randomHexToken(32)
	if err != nil {
		return approverSession{}, "", err
	}
	sess := approverSession{
		ApproverID: approverID,
		CSRFToken:  csrf,
		IssuedAt:   now.UTC().Unix(),
		ExpiresAt:  now.UTC().Add(ttl).Unix(),
	}
	payload, err := json.Marshal(sess)
	if err != nil {
		return approverSession{}, "", fmt.Errorf("marshal session: %w", err)
	}
	return sess, sc.signPayload(payload), nil
}

func (sc *sessionCodec) parseSession(cookieValue string, now time.Time) (approverSession, bool) {
	raw, err := sc.verifyPayload(cookieValue)
	if err != nil {
		return approverSession{}, false
	}
	var sess approverSession
	if err := json.Unmarshal(raw, &sess); err != nil {
		return approverSession{}, false
	}
	if sess.ApproverID == "" || sess.CSRFToken == "" {
		return approverSession{}, false
	}
	if now.UTC().Unix() >= sess.ExpiresAt {
		return approverSession{}, false
	}
	return sess, true
}

func (sc *sessionCodec) createLoginCSRF(now time.Time) (token string, signedCookie string, err error) {
	token, err = randomHexToken(32)
	if err != nil {
		return "", "", err
	}
	payload, err := json.Marshal(loginCSRFPayload{
		Token:     token,
		ExpiresAt: now.UTC().Add(loginCSRFTTL).Unix(),
	})
	if err != nil {
		return "", "", fmt.Errorf("marshal login csrf: %w", err)
	}
	return token, sc.signPayload(payload), nil
}

func (sc *sessionCodec) parseLoginCSRF(cookieValue string, now time.Time) (string, bool) {
	raw, err := sc.verifyPayload(cookieValue)
	if err != nil {
		return "", false
	}
	var p loginCSRFPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return "", false
	}
	if p.Token == "" || now.UTC().Unix() >= p.ExpiresAt {
		return "", false
	}
	return p.Token, true
}

func randomHexToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func extractRequestCSRF(c echo.Context) string {
	if hdr := strings.TrimSpace(c.Request().Header.Get(csrfHeaderName)); hdr != "" {
		return hdr
	}
	return strings.TrimSpace(c.FormValue(csrfFormFieldName))
}

func constantTimeEqual(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// sanitizeNextURL guards against open redirects by allowing only local,
// relative paths (e.g. "/approvals/123" or "/audit?agent=foo") and falling
// back to "/approvals" for external URLs, protocol-relative URLs, backslashes,
// control characters, or auth loop paths.
func sanitizeNextURL(raw string) string {
	const fallback = "/approvals"
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fallback
	}
	if !strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "//") {
		return fallback
	}
	if strings.ContainsRune(trimmed, '\\') {
		return fallback
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return fallback
		}
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return fallback
	}
	if parsed.Scheme != "" || parsed.Host != "" || parsed.Opaque != "" {
		return fallback
	}
	if !strings.HasPrefix(parsed.Path, "/") || strings.HasPrefix(parsed.Path, "//") {
		return fallback
	}
	if parsed.Path == "/login" || parsed.Path == "/logout" {
		return fallback
	}
	return parsed.RequestURI()
}

func isHTMXRequest(c echo.Context) bool {
	return strings.EqualFold(strings.TrimSpace(c.Request().Header.Get("HX-Request")), "true")
}

func isSafeHTTPMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	default:
		return false
	}
}
