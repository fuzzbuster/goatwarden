package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/provider/local"
	"github.com/labstack/echo/v4"
)

func TestLocalSecretErrorHTTPMapping(t *testing.T) {
	cases := []struct {
		err    error
		status int
		code   string
	}{
		{local.ErrInvalidInput, http.StatusBadRequest, "invalid_request"},
		{local.ErrConflict, http.StatusConflict, "conflict"},
		{provider.ErrSecretNotFound, http.StatusNotFound, "not_found"},
		{provider.ErrNamespaceNotFound, http.StatusNotFound, "not_found"},
		{local.ErrLocked, http.StatusLocked, "locked"},
		{local.ErrCorrupt, http.StatusServiceUnavailable, "provider_unavailable"},
		{local.ErrStorage, http.StatusServiceUnavailable, "provider_unavailable"},
		{local.ErrAuditUnavailable, http.StatusServiceUnavailable, "audit_unavailable"},
		{errors.Join(local.ErrInvalidInput, local.ErrAuditUnavailable), http.StatusServiceUnavailable, "audit_unavailable"},
		{errors.Join(local.ErrConflict, local.ErrAuditUnavailable), http.StatusServiceUnavailable, "audit_unavailable"},
		{broker.ErrUnauthorized, http.StatusForbidden, "forbidden"},
		{broker.ErrProviderFailed, http.StatusNotImplemented, "unsupported_provider"},
		{errors.New("unexpected secret value"), http.StatusInternalServerError, "internal_error"},
	}
	for _, tc := range cases {
		t.Run(tc.err.Error(), func(t *testing.T) {
			e := echo.New()
			e.Pre(noStoreSecrets)
			s := &Server{}
			e.GET("/v1/admin/secrets", func(c echo.Context) error {
				return s.writeLocalError(c, fmt.Errorf("DO_NOT_REFLECT_SECRET: %w", tc.err))
			})
			recorder := httptest.NewRecorder()
			e.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/v1/admin/secrets", nil))
			if recorder.Code != tc.status || !strings.Contains(recorder.Body.String(), `"error":"`+tc.code+`"`) {
				t.Fatalf("unexpected error response %d %s", recorder.Code, recorder.Body.String())
			}
			if strings.Contains(recorder.Body.String(), "DO_NOT_REFLECT_SECRET") || strings.Contains(recorder.Body.String(), "unexpected secret value") {
				t.Fatal("raw error reflected to HTTP response")
			}
			if recorder.Header().Get("Cache-Control") != "no-store" || recorder.Header().Get("Pragma") != "no-cache" {
				t.Fatal("error response is cacheable")
			}
		})
	}
}

func TestSecretPageResponsesNeverCache(t *testing.T) {
	for _, path := range []string{"/secrets", "/secrets/new", "/secrets/import", "/v1/admin/secrets", "/v1/admin/secrets/item", "/v1/admin/secrets/unknown"} {
		e := echo.New()
		e.Pre(noStoreSecrets)
		recorder := httptest.NewRecorder()
		e.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Header().Get("Cache-Control") != "no-store" || recorder.Header().Get("Pragma") != "no-cache" {
			t.Fatalf("missing non-cacheable headers for %s", path)
		}
	}
}
