package webui

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/provider/local"
	"github.com/goatwarden/goatwarden/internal/secretinput"
	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/labstack/echo/v4"
)

type secretsPageData struct {
	basePageData
	Namespaces []string
	Namespace  string
	Query      string
	Entries    []local.Metadata
	Error      string
}

type secretFormData struct {
	basePageData
	Namespaces []string
	Entry      local.Metadata
	Editing    bool
	Error      string
	Message    string
}

type secretImportData struct {
	basePageData
	Namespaces []string
	Batch      *local.BatchResult
	Error      string
}

type secretRevealData struct {
	basePageData
	local.RevealResult
	Purpose string
}

const maxSecretRequestBytes = 8 << 20

func (u *UI) secretBase(c echo.Context, title string) basePageData {
	sess := webSessionFromContext(c)
	return basePageData{PageTitle: title, ActiveNav: "secrets", ApproverID: sess.ApproverID, CSRFToken: sess.CSRFToken}
}

func isSecretRoute(c echo.Context) bool {
	return c.Path() == "/secrets" || strings.HasPrefix(c.Path(), "/secrets/")
}

func (u *UI) requireSecretResponse(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		c.Request().Body = http.MaxBytesReader(c.Response(), c.Request().Body, maxSecretRequestBytes)
		return next(c)
	}
}

func (u *UI) secretCachePolicy(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		path := c.Request().URL.Path
		if path == "/secrets" || strings.HasPrefix(path, "/secrets/") {
			c.Response().Header().Set("Cache-Control", "no-store")
			c.Response().Header().Set("Pragma", "no-cache")
			c.Response().Header().Set("X-Content-Type-Options", "nosniff")
			c.Response().Header().Set("X-Frame-Options", "DENY")
		}
		return next(c)
	}
}

func (u *UI) requireLocalSecrets(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		if !u.broker.LocalSecretsEnabled() {
			return c.String(http.StatusNotFound, "Local secret management is unavailable.")
		}
		return next(c)
	}
}

func secretActor(c echo.Context) local.Actor {
	sess := webSessionFromContext(c)
	actor := local.Actor{Type: store.AuditActorTypeApprover, ID: sess.ApproverID, Source: "web", ClientIP: c.RealIP()}
	if actor.ID == "" {
		actor.ID = "anonymous"
	}
	return actor
}

func (u *UI) auditSecretRejection(c echo.Context, reason string) error {
	if err := u.broker.AuditLocalRejection(c.Request().Context(), secretActor(c), reason); err != nil {
		return c.String(http.StatusServiceUnavailable, "Audit is unavailable. The request was not completed.")
	}
	return nil
}

func (u *UI) handleSecretsList(c echo.Context) error {
	data := secretsPageData{basePageData: u.secretBase(c, "Secrets"), Namespaces: u.broker.LocalNamespaces()}
	entries, err := u.broker.ListLocalSecrets(c.Request().Context(), secretActor(c), c.QueryParam("namespace"), c.QueryParam("q"))
	status := http.StatusOK
	if err != nil {
		status, data.Error = secretError(err)
	} else {
		data.Namespace, data.Query, data.Entries = c.QueryParam("namespace"), c.QueryParam("q"), entries
	}
	if isHTMXRequest(c) {
		return u.renderPartial(c, status, "secrets_list_partial", data)
	}
	return u.renderPage(c, status, "secrets", data)
}

func (u *UI) handleSecretNew(c echo.Context) error {
	return u.renderPage(c, http.StatusOK, "secret_edit", secretFormData{basePageData: u.secretBase(c, "New Secret"), Namespaces: u.broker.LocalNamespaces(), Entry: local.Metadata{Kind: local.KindSecret}})
}

func (u *UI) secretMetadata(c echo.Context) (local.Metadata, error) {
	return u.broker.GetLocalSecret(c.Request().Context(), secretActor(c), c.QueryParam("ref"))
}

func (u *UI) handleSecretEdit(c echo.Context) error {
	entry, err := u.secretMetadata(c)
	if err != nil {
		status, message := secretError(err)
		return c.String(status, message)
	}
	return u.renderPage(c, http.StatusOK, "secret_edit", secretFormData{basePageData: u.secretBase(c, "Edit Secret"), Entry: entry, Editing: true})
}

func (u *UI) secretFormFailure(c echo.Context, err error) error {
	status, message := secretError(err)
	data := secretFormData{basePageData: u.secretBase(c, "Secret operation failed"), Error: message}
	if isHTMXRequest(c) {
		return u.renderPartial(c, status, "secret_feedback_partial", data)
	}
	return c.HTML(status, "<div class=\"alert alert-error\" role=\"alert\">"+message+"</div><a href=\"/secrets\">Back to Secrets</a>")
}

func (u *UI) invalidSecretForm(c echo.Context) error {
	if err := u.auditSecretRejection(c, "invalid_input"); err != nil {
		return err
	}
	if c.Response().Committed {
		return nil
	}
	return u.secretFormFailure(c, local.ErrInvalidInput)
}

func (u *UI) handleSecretSave(c echo.Context) error {
	if err := c.Request().ParseForm(); err != nil {
		return u.invalidSecretForm(c)
	}
	expected, err := strconv.ParseInt(c.FormValue("expected_version"), 10, 64)
	if err != nil || expected < 0 {
		return u.invalidSecretForm(c)
	}
	ref := c.FormValue("secret_ref")
	if expected == 0 {
		ref = c.FormValue("namespace") + "/" + c.FormValue("key")
	}
	result, err := u.broker.SetLocalSecret(c.Request().Context(), secretActor(c), local.Entry{SecretRef: ref, Kind: c.FormValue("kind"), Value: c.FormValue("value"), ExpectedVersion: &expected})
	if err != nil {
		return u.secretFormFailure(c, err)
	}
	target := "/secrets/edit?ref=" + url.QueryEscape(result.SecretRef)
	if isHTMXRequest(c) {
		c.Response().Header().Set("HX-Redirect", target)
		return c.NoContent(http.StatusNoContent)
	}
	return c.Redirect(http.StatusSeeOther, target)
}

func (u *UI) handleSecretDeletePage(c echo.Context) error {
	entry, err := u.secretMetadata(c)
	if err != nil {
		status, message := secretError(err)
		return c.String(status, message)
	}
	return u.renderPage(c, http.StatusOK, "secret_delete", secretFormData{basePageData: u.secretBase(c, "Delete Secret"), Entry: entry})
}

func (u *UI) handleSecretDelete(c echo.Context) error {
	if err := c.Request().ParseForm(); err != nil {
		return u.invalidSecretForm(c)
	}
	expected, err := strconv.ParseInt(c.FormValue("expected_version"), 10, 64)
	if err != nil || expected <= 0 || c.FormValue("confirm") != "delete" {
		return u.invalidSecretForm(c)
	}
	_, err = u.broker.DeleteLocalSecret(c.Request().Context(), secretActor(c), c.FormValue("secret_ref"), expected)
	if err != nil {
		return u.secretFormFailure(c, err)
	}
	if isHTMXRequest(c) {
		c.Response().Header().Set("HX-Redirect", "/secrets")
		return c.NoContent(http.StatusNoContent)
	}
	return c.Redirect(http.StatusSeeOther, "/secrets")
}

func (u *UI) handleSecretReveal(c echo.Context) error {
	if err := c.Request().ParseForm(); err != nil {
		return u.invalidSecretForm(c)
	}
	purpose := c.FormValue("purpose")
	result, err := u.broker.RevealLocalSecret(c.Request().Context(), secretActor(c), c.FormValue("secret_ref"), purpose)
	if err != nil {
		status, message := secretError(err)
		if strings.Contains(c.Request().Header.Get("Accept"), "application/json") {
			return c.JSON(status, map[string]string{"error": message})
		}
		return u.secretFormFailure(c, err)
	}
	data := secretRevealData{basePageData: u.secretBase(c, "Secret requested"), RevealResult: result, Purpose: purpose}
	if strings.Contains(c.Request().Header.Get("Accept"), "application/json") {
		return c.JSON(http.StatusOK, struct {
			local.RevealResult
			Purpose string `json:"purpose"`
		}{result, purpose})
	}
	return u.renderPage(c, http.StatusOK, "secret_reveal", data)
}

func (u *UI) handleSecretImportPage(c echo.Context) error {
	return u.renderPage(c, http.StatusOK, "secret_import", secretImportData{basePageData: u.secretBase(c, "Import Secrets"), Namespaces: u.broker.LocalNamespaces()})
}

func (u *UI) handleSecretImportPreview(c echo.Context) error { return u.runSecretImport(c, true) }
func (u *UI) handleSecretImport(c echo.Context) error        { return u.runSecretImport(c, false) }

func (u *UI) runSecretImport(c echo.Context, dryRun bool) error {
	data := secretImportData{basePageData: u.secretBase(c, "Import Secrets"), Namespaces: u.broker.LocalNamespaces()}
	status := http.StatusOK
	var content []byte
	err := c.Request().ParseMultipartForm(maxSecretRequestBytes)
	parsed := false
	if err == nil {
		defer c.Request().MultipartForm.RemoveAll()
		file, _, fileErr := c.Request().FormFile("file")
		if fileErr == nil {
			defer file.Close()
			content, err = secretinput.Read(file)
		} else {
			err = local.ErrInvalidInput
		}
	}
	if err == nil {
		var entries []local.Entry
		entries, err = secretinput.Parse(content, c.FormValue("format"), c.FormValue("namespace"))
		clear(content)
		if err == nil {
			parsed = true
			var batch local.BatchResult
			batch, err = u.broker.ImportLocalSecrets(c.Request().Context(), secretActor(c), entries, dryRun)
			for i := range entries {
				entries[i].Value = ""
			}
			if err == nil {
				data.Batch = &batch
			}
		}
	}
	if err != nil {
		if !parsed {
			if auditErr := u.auditSecretRejection(c, "invalid_input"); auditErr != nil {
				return auditErr
			}
			if c.Response().Committed {
				return nil
			}
		}
		status, data.Error = secretError(err)
	}
	if isHTMXRequest(c) {
		return u.renderPartial(c, status, "secret_import_partial", data)
	}
	return u.renderPage(c, status, "secret_import", data)
}

func secretError(err error) (int, string) {
	switch {
	case errors.Is(err, local.ErrConflict):
		return http.StatusConflict, "This entry changed. Reload its metadata and retry with the current version."
	case errors.Is(err, provider.ErrSecretNotFound):
		return http.StatusNotFound, "The secret was not found. Refresh the list."
	case errors.Is(err, local.ErrAuditUnavailable):
		return http.StatusServiceUnavailable, "Audit delivery is unavailable. The operation may have committed. Refresh metadata before retrying."
	case errors.Is(err, local.ErrTOTPExpiry):
		return http.StatusServiceUnavailable, "TOTP expiry is out of range. Replace or delete this entry."
	case errors.Is(err, local.ErrStorage), errors.Is(err, local.ErrLocked), errors.Is(err, local.ErrCorrupt):
		return http.StatusServiceUnavailable, "Local secret storage is unavailable. Try again when the provider is ready."
	case errors.Is(err, broker.ErrUnauthorized):
		return http.StatusForbidden, "You are not authorized to manage local secrets."
	default:
		return http.StatusBadRequest, "Invalid secret input. Check the reference, kind, non-empty value, and version. Import requires a valid JSON or .env file."
	}
}
