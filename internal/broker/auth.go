package broker

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"

	"github.com/goatwarden/goatwarden/internal/ent"
	"github.com/goatwarden/goatwarden/internal/ent/agent"
	"github.com/labstack/echo/v4"
)

const (
	ctxKeyApproverID = "goatwarden.approver_id"
	ctxKeyAgent      = "goatwarden.agent"
	agentKeyPrefix   = "gw_ag_"
)

type approverEntry struct {
	id          string
	tokenDigest [sha256.Size]byte
}

// AuthenticateApprover verifies an Approver token in constant time and returns
// the matching Approver ID if valid.
func (b *Broker) AuthenticateApprover(token string) (string, bool) {
	if token == "" {
		return "", false
	}
	providedDigest := sha256.Sum256([]byte(token))

	matchedID := ""
	for _, a := range b.approvers {
		if subtle.ConstantTimeCompare(providedDigest[:], a.tokenDigest[:]) == 1 {
			matchedID = a.id
		}
	}
	if matchedID == "" {
		return "", false
	}
	return matchedID, true
}

// ApproverSessionAuthenticator validates an Approver Web session cookie (and
// CSRF token for state-changing HTTP methods) on Admin REST endpoints.
// If err is non-nil, the request is rejected with 403 Forbidden.
type ApproverSessionAuthenticator func(c echo.Context) (approverID string, ok bool, err error)

// SetApproverSessionAuth registers an optional session authenticator used by
// Approver/Admin REST endpoints when no Authorization Bearer header is supplied.
func (b *Broker) SetApproverSessionAuth(fn ApproverSessionAuthenticator) {
	b.sessionAuth = fn
}

func (b *Broker) requireApprover(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		authHeader := c.Request().Header.Get("Authorization")
		if authHeader != "" {
			token, ok := extractBearerToken(authHeader)
			if !ok {
				return writeError(c, http.StatusUnauthorized, "unauthorized", "missing or invalid bearer token")
			}
			matchedID, ok := b.AuthenticateApprover(token)
			if !ok {
				return writeError(c, http.StatusUnauthorized, "unauthorized", "invalid approver token")
			}
			c.Set(ctxKeyApproverID, matchedID)
			return next(c)
		}

		if b.sessionAuth != nil {
			matchedID, ok, err := b.sessionAuth(c)
			if err != nil {
				return writeError(c, http.StatusForbidden, "forbidden", err.Error())
			}
			if ok {
				c.Set(ctxKeyApproverID, matchedID)
				return next(c)
			}
		}

		return writeError(c, http.StatusUnauthorized, "unauthorized", "missing or invalid bearer token")
	}
}

func (b *Broker) requireAgent(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		key, ok := extractBearerToken(c.Request().Header.Get("Authorization"))
		if !ok {
			return writeError(c, http.StatusUnauthorized, "unauthorized", "missing or invalid agent api key")
		}
		keyHash := hashSecret(key)
		ag, err := b.db.Agent.Query().Where(agent.KeyHashEQ(keyHash)).Only(c.Request().Context())
		if err != nil {
			if ent.IsNotFound(err) {
				return writeError(c, http.StatusUnauthorized, "unauthorized", "invalid agent api key")
			}
			b.logger.Error("lookup agent failed", "error", err)
			return writeError(c, http.StatusInternalServerError, "internal_error", "authentication failed")
		}
		if subtle.ConstantTimeCompare([]byte(ag.KeyHash), []byte(keyHash)) != 1 {
			return writeError(c, http.StatusUnauthorized, "unauthorized", "invalid agent api key")
		}
		if ag.RevokedAt != nil {
			return writeError(c, http.StatusUnauthorized, "unauthorized", "agent api key has been revoked")
		}
		c.Set(ctxKeyAgent, ag)
		return next(c)
	}
}

func approverIDFromContext(c echo.Context) string {
	v, _ := c.Get(ctxKeyApproverID).(string)
	return v
}

func agentFromContext(c echo.Context) *ent.Agent {
	v, _ := c.Get(ctxKeyAgent).(*ent.Agent)
	return v
}

func extractBearerToken(header string) (string, bool) {
	if header == "" {
		return "", false
	}
	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	tok := strings.TrimSpace(parts[1])
	if tok == "" {
		return "", false
	}
	return tok, true
}

func generateAgentKey() (plaintext string, prefix string, keyHash string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", "", fmt.Errorf("generate random key: %w", err)
	}
	plaintext = agentKeyPrefix + hex.EncodeToString(buf)
	prefix = plaintext[:14]
	keyHash = hashSecret(plaintext)
	return plaintext, prefix, keyHash, nil
}

func hashSecret(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
