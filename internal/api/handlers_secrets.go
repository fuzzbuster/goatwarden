package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/provider/local"
	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/labstack/echo/v4"
)

const maxLocalJSONBytes = 8 << 20

type listLocalSecretsResponse struct {
	Secrets    []local.Metadata `json:"secrets"`
	Namespaces []string         `json:"namespaces"`
}

type revealLocalSecretRequest struct {
	SecretRef string `json:"secret_ref"`
	Purpose   string `json:"purpose"`
}

type importLocalSecretsRequest struct {
	Entries []local.Entry `json:"entries"`
	DryRun  bool          `json:"dry_run"`
}

func isAdminSecretsPath(path string) bool {
	return path == "/v1/admin/secrets" || strings.HasPrefix(path, "/v1/admin/secrets/")
}

func noStoreSecrets(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		path := c.Request().URL.Path
		if isAdminSecretsPath(path) || path == "/secrets" || strings.HasPrefix(path, "/secrets/") {
			c.Response().Header().Set("Cache-Control", "no-store")
			c.Response().Header().Set("Pragma", "no-cache")
		}
		return next(c)
	}
}

func localActorFromContext(c echo.Context) local.Actor {
	actor := local.Actor{Type: store.AuditActorTypeSystem, ID: "anonymous", Source: "api"}
	if source, _ := c.Get(ctxKeyApproverSource).(string); source == "web" {
		actor.Source = "web"
	}
	if id := approverIDFromContext(c); id != "" {
		actor.Type = store.AuditActorTypeApprover
		actor.ID = id
	}
	if ip := net.ParseIP(c.RealIP()); ip != nil {
		actor.ClientIP = ip.String()
	}
	return actor
}

func (s *Server) rejectApprover(c echo.Context, status int, code, message, reason string) error {
	if isAdminSecretsPath(c.Request().URL.Path) {
		return s.rejectLocalRequest(c, status, code, message, reason)
	}
	return writeError(c, status, code, message)
}

func (s *Server) rejectLocalRequest(c echo.Context, status int, code, message, reason string) error {
	if err := s.svc.AuditLocalRejection(c.Request().Context(), localActorFromContext(c), reason); err != nil {
		return writeError(c, http.StatusServiceUnavailable, "audit_unavailable", "local secret audit unavailable")
	}
	return writeError(c, status, code, message)
}

func (s *Server) requireLocalSecrets(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		if !s.svc.LocalSecretsEnabled() {
			return s.rejectLocalRequest(c, http.StatusNotImplemented, "unsupported_provider", "local secret management is unavailable", "unsupported_provider")
		}
		return next(c)
	}
}

func (s *Server) invalidLocalRequest(c echo.Context) error {
	return s.rejectLocalRequest(c, http.StatusBadRequest, "invalid_request", "invalid local secret request", "invalid_input")
}

func localQuery(c echo.Context, allowed ...string) (url.Values, error) {
	values, err := url.ParseQuery(c.Request().URL.RawQuery)
	if err != nil {
		return nil, err
	}
	for key, entries := range values {
		found := false
		for _, name := range allowed {
			if key == name {
				found = true
				break
			}
		}
		if !found || len(entries) != 1 {
			return nil, local.ErrInvalidInput
		}
	}
	return values, nil
}

func decodeLocalJSON(c echo.Context, dst any) error {
	mediaType, _, err := mime.ParseMediaType(c.Request().Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return local.ErrInvalidInput
	}
	raw, err := io.ReadAll(http.MaxBytesReader(c.Response(), c.Request().Body, maxLocalJSONBytes))
	defer clear(raw)
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return local.ErrInvalidInput
	}
	if err := uniqueLocalJSONKeys(json.NewDecoder(bytes.NewReader(raw)), 0); err != nil {
		return local.ErrInvalidInput
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return local.ErrInvalidInput
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return local.ErrInvalidInput
	}
	return nil
}

func uniqueLocalJSONKeys(decoder *json.Decoder, depth int) error {
	if depth > 16 {
		return local.ErrInvalidInput
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	keys := make(map[string]struct{})
	for decoder.More() {
		if delim == '{' {
			token, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := token.(string)
			if !ok {
				return local.ErrInvalidInput
			}
			key = strings.ToLower(key)
			if _, exists := keys[key]; exists {
				return local.ErrInvalidInput
			}
			keys[key] = struct{}{}
		}
		if err := uniqueLocalJSONKeys(decoder, depth+1); err != nil {
			return err
		}
	}
	_, err = decoder.Token()
	return err
}

func (s *Server) decodeLocalRequest(c echo.Context, dst any) (bool, error) {
	if _, err := localQuery(c); err != nil {
		return false, s.invalidLocalRequest(c)
	}
	if err := decodeLocalJSON(c, dst); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return false, s.rejectLocalRequest(c, http.StatusRequestEntityTooLarge, "request_too_large", "local secret request exceeds size limit", "invalid_input")
		}
		return false, s.rejectLocalRequest(c, http.StatusBadRequest, "invalid_request", "invalid local secret request", "invalid_json")
	}
	return true, nil
}

func (s *Server) handleListLocalSecrets(c echo.Context) error {
	query, err := localQuery(c, "namespace", "q")
	if err != nil {
		return s.invalidLocalRequest(c)
	}
	secrets, err := s.svc.ListLocalSecrets(c.Request().Context(), localActorFromContext(c), query.Get("namespace"), query.Get("q"))
	if err != nil {
		return s.writeLocalError(c, err)
	}
	if secrets == nil {
		secrets = []local.Metadata{}
	}
	namespaces := s.svc.LocalNamespaces()
	if namespaces == nil {
		namespaces = []string{}
	}
	return c.JSON(http.StatusOK, listLocalSecretsResponse{Secrets: secrets, Namespaces: namespaces})
}

func (s *Server) handleGetLocalSecret(c echo.Context) error {
	query, err := localQuery(c, "ref")
	if err != nil {
		return s.invalidLocalRequest(c)
	}
	metadata, err := s.svc.GetLocalSecret(c.Request().Context(), localActorFromContext(c), query.Get("ref"))
	if err != nil {
		return s.writeLocalError(c, err)
	}
	return c.JSON(http.StatusOK, metadata)
}

func (s *Server) handleSetLocalSecret(c echo.Context) error {
	var entry local.Entry
	if ok, err := s.decodeLocalRequest(c, &entry); !ok {
		return err
	}
	if entry.ExpectedVersion == nil {
		return s.invalidLocalRequest(c)
	}
	result, err := s.svc.SetLocalSecret(c.Request().Context(), localActorFromContext(c), entry)
	entry.Value = ""
	if err != nil {
		return s.writeLocalError(c, err)
	}
	return c.JSON(http.StatusOK, result)
}

func (s *Server) handleDeleteLocalSecret(c echo.Context) error {
	query, err := localQuery(c, "ref", "expected_version")
	if err != nil {
		return s.invalidLocalRequest(c)
	}
	expected, err := strconv.ParseInt(query.Get("expected_version"), 10, 64)
	if err != nil || expected < 1 {
		return s.invalidLocalRequest(c)
	}
	result, err := s.svc.DeleteLocalSecret(c.Request().Context(), localActorFromContext(c), query.Get("ref"), expected)
	if err != nil {
		return s.writeLocalError(c, err)
	}
	return c.JSON(http.StatusOK, result)
}

func (s *Server) handleRevealLocalSecret(c echo.Context) error {
	var req revealLocalSecretRequest
	if ok, err := s.decodeLocalRequest(c, &req); !ok {
		return err
	}
	result, err := s.svc.RevealLocalSecret(c.Request().Context(), localActorFromContext(c), req.SecretRef, req.Purpose)
	if err != nil {
		return s.writeLocalError(c, err)
	}
	return c.JSON(http.StatusOK, result)
}

func (s *Server) handleImportLocalSecrets(c echo.Context) error {
	var req importLocalSecretsRequest
	if ok, err := s.decodeLocalRequest(c, &req); !ok {
		return err
	}
	result, err := s.svc.ImportLocalSecrets(c.Request().Context(), localActorFromContext(c), req.Entries, req.DryRun)
	for i := range req.Entries {
		req.Entries[i].Value = ""
	}
	if err != nil {
		return s.writeLocalError(c, err)
	}
	return c.JSON(http.StatusOK, result)
}

func (s *Server) writeLocalError(c echo.Context, err error) error {
	switch {
	case errors.Is(err, local.ErrAuditUnavailable):
		return writeError(c, http.StatusServiceUnavailable, "audit_unavailable", "local secret audit unavailable; operation may have committed")
	case errors.Is(err, local.ErrInvalidInput), errors.Is(err, broker.ErrInvalidInput):
		return writeError(c, http.StatusBadRequest, "invalid_request", "invalid local secret request")
	case errors.Is(err, local.ErrConflict):
		return writeError(c, http.StatusConflict, "conflict", "local secret version conflict")
	case errors.Is(err, provider.ErrSecretNotFound), errors.Is(err, provider.ErrNamespaceNotFound):
		return writeError(c, http.StatusNotFound, "not_found", "local secret or namespace not found")
	case errors.Is(err, broker.ErrUnauthorized):
		return writeError(c, http.StatusForbidden, "forbidden", "local secret access denied")
	case errors.Is(err, local.ErrLocked):
		return writeError(c, http.StatusLocked, "locked", "local secret provider is locked")
	case errors.Is(err, local.ErrCorrupt), errors.Is(err, local.ErrStorage):
		return writeError(c, http.StatusServiceUnavailable, "provider_unavailable", "local secret provider unavailable")
	case errors.Is(err, broker.ErrProviderFailed):
		return writeError(c, http.StatusNotImplemented, "unsupported_provider", "local secret management is unavailable")
	default:
		return writeError(c, http.StatusInternalServerError, "internal_error", "local secret operation failed")
	}
}
