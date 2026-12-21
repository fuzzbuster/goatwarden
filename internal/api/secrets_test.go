package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/api"
	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/policy"
	"github.com/goatwarden/goatwarden/internal/provider/local"
	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/goatwarden/goatwarden/internal/store/entstore"
	"github.com/labstack/echo/v4"
)

type localAuditFailureStore struct {
	store.Store
	fail atomic.Bool
}

func (s *localAuditFailureStore) CreateAuditEvent(ctx context.Context, params store.CreateAuditEventParams) (*store.AuditEvent, error) {
	if s.fail.Load() {
		return nil, errors.New("audit failure with DO_NOT_REFLECT_SECRET")
	}
	return s.Store.CreateAuditEvent(ctx, params)
}

func (s *localAuditFailureStore) RunInTx(ctx context.Context, fn func(context.Context, store.Repository) error) error {
	return s.Store.RunInTx(ctx, func(ctx context.Context, tx store.Repository) error {
		return fn(ctx, &localAuditFailureRepository{Repository: tx, failureStore: s})
	})
}

type localAuditFailureRepository struct {
	store.Repository
	failureStore *localAuditFailureStore
}

func (s *localAuditFailureRepository) CreateAuditEvent(ctx context.Context, params store.CreateAuditEventParams) (*store.AuditEvent, error) {
	if s.failureStore.fail.Load() {
		return nil, errors.New("audit failure with DO_NOT_REFLECT_SECRET")
	}
	return s.Repository.CreateAuditEvent(ctx, params)
}

type localAPIHarness struct {
	*testHarness
	localProvider *local.Provider
	auditStore    *localAuditFailureStore
	logs          *bytes.Buffer
}

func newLocalAPIHarness(t *testing.T) *localAPIHarness {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "audit.db")
	st, err := entstore.OpenSQLite(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	clk := clock.NewFake(time.Unix(59, 0).UTC())
	p, err := local.Open(context.Background(), local.Options{
		Path: filepath.Join(dir, "secrets.db"), Key: bytes.Repeat([]byte{0x72}, 32), Namespaces: []string{"dev", "prod"}, Clock: clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	auditStore := &localAuditFailureStore{Store: st}
	logs := new(bytes.Buffer)
	logger := slog.New(slog.NewJSONHandler(logs, nil))
	engine, err := policy.NewEngine([]policy.Rule{{Name: "test-auto", SecretRefs: []string{"**"}, Effect: policy.DecisionAutoApprove}})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := broker.New(broker.Options{
		Store: auditStore, Provider: p, Policy: engine, Namespaces: []string{"dev", "prod"}, Clock: clk, Logger: logger,
		Approvers: []config.ApproverConfig{{ID: "alice", Token: testApproverToken}},
	})
	if err != nil {
		t.Fatal(err)
	}
	apiSrv, err := api.New(svc, api.Options{Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(srv.Close)
	return &localAPIHarness{
		testHarness:   &testHarness{t: t, broker: svc, apiSrv: apiSrv, server: srv, store: st, dbPath: dbPath, clock: clk},
		localProvider: p, auditStore: auditStore, logs: logs,
	}
}

func assertSecretsResponse(t *testing.T, resp *http.Response, body []byte, status int, forbidden ...string) {
	t.Helper()
	if resp.StatusCode != status {
		t.Fatalf("expected HTTP %d, got %d: %s", status, resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Pragma") != "no-cache" {
		t.Fatalf("missing non-cacheable headers: %v", resp.Header)
	}
	if !json.Valid(body) {
		t.Fatalf("response is not JSON: %s", body)
	}
	for _, value := range forbidden {
		if strings.Contains(string(body), value) {
			t.Fatalf("response leaked a forbidden value")
		}
	}
}

func decodeLocalResponse[T any](t *testing.T, body []byte) T {
	t.Helper()
	var result T
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func localEntry(ref, kind, value string, version int64) local.Entry {
	return local.Entry{SecretRef: ref, Kind: kind, Value: value, ExpectedVersion: &version}
}

func TestAdminLocalSecretsCRUDRevealAndTOTP(t *testing.T) {
	h := newLocalAPIHarness(t)
	const secret = "admin_secret_value_NEVER_IN_METADATA"
	const updatedSecret = "admin_secret_updated_NEVER_IN_AUDIT"
	const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	const totpURI = "otpauth://totp/test?secret=" + seed + "&algorithm=SHA1&digits=8&period=60"

	resp, body := h.doJSON(http.MethodPut, "/v1/admin/secrets/item", testApproverToken, localEntry("prod/KEY", local.KindSecret, secret, 0))
	assertSecretsResponse(t, resp, body, http.StatusOK, secret)
	created := decodeLocalResponse[local.Result](t, body)
	if created.Result != "created" || created.Version != 1 || created.PreviousVersion != 0 || created.OperationID == "" {
		t.Fatalf("unexpected create result: %+v", created)
	}

	resp, body = h.doJSON(http.MethodGet, "/v1/admin/secrets?namespace=prod&q=KEY", testApproverToken, nil)
	assertSecretsResponse(t, resp, body, http.StatusOK, secret, `"value"`)
	listed := decodeLocalResponse[struct {
		Secrets    []local.Metadata `json:"secrets"`
		Namespaces []string         `json:"namespaces"`
	}](t, body)
	if len(listed.Secrets) != 1 || listed.Secrets[0].SecretRef != "prod/KEY" || !slices.Equal(listed.Namespaces, []string{"dev", "prod"}) {
		t.Fatalf("unexpected listing: %+v", listed)
	}
	resp, body = h.doJSON(http.MethodGet, "/v1/admin/secrets/item?ref=prod%2FKEY", testApproverToken, nil)
	assertSecretsResponse(t, resp, body, http.StatusOK, secret, `"value"`)
	metadata := decodeLocalResponse[local.Metadata](t, body)
	if metadata.Version != 1 || metadata.Kind != local.KindSecret || metadata.UpdatedAt.IsZero() {
		t.Fatalf("unexpected metadata: %+v", metadata)
	}

	resp, body = h.doJSON(http.MethodPut, "/v1/admin/secrets/item", testApproverToken, localEntry("prod/KEY", local.KindSecret, updatedSecret, 1))
	assertSecretsResponse(t, resp, body, http.StatusOK, secret, updatedSecret)
	updated := decodeLocalResponse[local.Result](t, body)
	if updated.Result != "updated" || updated.PreviousVersion != 1 || updated.Version != 2 {
		t.Fatalf("unexpected update: %+v", updated)
	}
	resp, body = h.doJSON(http.MethodPut, "/v1/admin/secrets/item", testApproverToken, localEntry("prod/KEY", local.KindSecret, secret, 1))
	assertSecretsResponse(t, resp, body, http.StatusConflict, secret, updatedSecret)

	for _, purpose := range []string{"view", "copy"} {
		resp, body = h.doJSON(http.MethodPost, "/v1/admin/secrets/reveal", testApproverToken, map[string]string{"secret_ref": "prod/KEY", "purpose": purpose})
		assertSecretsResponse(t, resp, body, http.StatusOK)
		revealed := decodeLocalResponse[local.RevealResult](t, body)
		if revealed.Value != updatedSecret || revealed.Code != "" || revealed.Version != 2 || revealed.OperationID == "" {
			t.Fatal("explicit reveal did not return only the ordinary secret")
		}
	}

	resp, body = h.doJSON(http.MethodPut, "/v1/admin/secrets/item", testApproverToken, localEntry("prod/TOTP", local.KindTOTP, totpURI, 0))
	assertSecretsResponse(t, resp, body, http.StatusOK, seed, totpURI)
	resp, body = h.doJSON(http.MethodPost, "/v1/admin/secrets/reveal", testApproverToken, map[string]string{"secret_ref": "prod/TOTP", "purpose": "view"})
	assertSecretsResponse(t, resp, body, http.StatusOK, seed, totpURI, `"value"`)
	totp := decodeLocalResponse[local.RevealResult](t, body)
	if totp.Code != "84755224" || totp.ValidUntil == nil || !totp.ValidUntil.Equal(time.Unix(60, 0)) {
		t.Fatalf("unexpected 60-second TOTP response: %+v", totp)
	}

	resp, body = h.doJSON(http.MethodDelete, "/v1/admin/secrets/item?ref=prod%2FKEY&expected_version=1", testApproverToken, nil)
	assertSecretsResponse(t, resp, body, http.StatusConflict, secret, updatedSecret)
	resp, body = h.doJSON(http.MethodDelete, "/v1/admin/secrets/item?ref=prod%2FKEY&expected_version=2", testApproverToken, nil)
	assertSecretsResponse(t, resp, body, http.StatusOK, secret, updatedSecret)
	deleted := decodeLocalResponse[local.Result](t, body)
	if deleted.Result != "deleted" || deleted.PreviousVersion != 2 {
		t.Fatalf("unexpected delete result: %+v", deleted)
	}
	for _, path := range []string{"/v1/admin/secrets/item?ref=prod%2FKEY", "/v1/admin/secrets?namespace=missing"} {
		resp, body = h.doJSON(http.MethodGet, path, testApproverToken, nil)
		assertSecretsResponse(t, resp, body, http.StatusNotFound, secret, updatedSecret)
	}
	resp, body = h.doJSON(http.MethodGet, "/v1/admin/secrets?namespace=dev", testApproverToken, nil)
	assertSecretsResponse(t, resp, body, http.StatusOK)
	if !bytes.Contains(body, []byte(`"secrets":[]`)) {
		t.Fatalf("empty list must be an array: %s", body)
	}

	resp, body = h.doJSON(http.MethodGet, "/v1/audit?limit=200", testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("audit API failed: %d %s", resp.StatusCode, body)
	}
	for _, value := range []string{secret, updatedSecret, seed, totpURI, totp.Code} {
		if bytes.Contains(body, []byte(value)) || strings.Contains(h.logs.String(), value) {
			t.Fatal("audit or logs leaked a secret or generated code")
		}
	}
	for _, eventType := range []string{"secret.created", "secret.updated", "secret.listed", "secret.metadata", "secret.revealed", "secret.copy_requested", "secret.totp_generated", "secret.deleted", "secret.operation_failed"} {
		if !bytes.Contains(body, []byte(eventType)) {
			t.Fatalf("audit API missing %s", eventType)
		}
	}
	verification, err := h.broker.VerifyAuditChain(context.Background())
	if err != nil || !verification.Valid {
		t.Fatalf("audit chain failed: %+v %v", verification, err)
	}
}

func TestAdminLocalSecretsIncrementalImport(t *testing.T) {
	h := newLocalAPIHarness(t)
	const value = "import_value_MUST_NOT_APPEAR_IN_RESULTS"
	for _, entry := range []local.Entry{localEntry("prod/CHANGED", local.KindSecret, "before", 0), localEntry("prod/SAME", local.KindSecret, value, 0)} {
		resp, body := h.doJSON(http.MethodPut, "/v1/admin/secrets/item", testApproverToken, entry)
		assertSecretsResponse(t, resp, body, http.StatusOK, value)
	}
	entries := []local.Entry{
		{SecretRef: "prod/NEW", Kind: local.KindSecret, Value: value},
		{SecretRef: "prod/CHANGED", Kind: local.KindSecret, Value: value},
		{SecretRef: "prod/SAME", Kind: local.KindSecret, Value: value},
	}
	resp, body := h.doJSON(http.MethodPost, "/v1/admin/secrets/import", testApproverToken, map[string]any{"entries": entries, "dry_run": true})
	assertSecretsResponse(t, resp, body, http.StatusOK, value, `"value"`)
	preview := decodeLocalResponse[local.BatchResult](t, body)
	if !preview.DryRun || preview.Created != 1 || preview.Updated != 1 || preview.Unchanged != 1 || len(preview.Entries) != 3 || preview.OperationID == "" {
		t.Fatalf("unexpected preview: %+v", preview)
	}
	resp, body = h.doJSON(http.MethodGet, "/v1/admin/secrets/item?ref=prod%2FNEW", testApproverToken, nil)
	assertSecretsResponse(t, resp, body, http.StatusNotFound, value)

	atomicEntries := []local.Entry{localEntry("prod/ATOMIC_NEW", local.KindSecret, value, 0), localEntry("prod/CHANGED", local.KindSecret, value, 99)}
	resp, body = h.doJSON(http.MethodPost, "/v1/admin/secrets/import", testApproverToken, map[string]any{"entries": atomicEntries, "dry_run": false})
	assertSecretsResponse(t, resp, body, http.StatusConflict, value)
	resp, body = h.doJSON(http.MethodGet, "/v1/admin/secrets/item?ref=prod%2FATOMIC_NEW", testApproverToken, nil)
	assertSecretsResponse(t, resp, body, http.StatusNotFound, value)

	resp, body = h.doJSON(http.MethodPost, "/v1/admin/secrets/import", testApproverToken, map[string]any{"entries": []local.Entry{entries[0], entries[0]}})
	assertSecretsResponse(t, resp, body, http.StatusBadRequest, value)
	resp, body = h.doJSON(http.MethodPost, "/v1/admin/secrets/import", testApproverToken, map[string]any{"entries": entries, "dry_run": false})
	assertSecretsResponse(t, resp, body, http.StatusOK, value)
	applied := decodeLocalResponse[local.BatchResult](t, body)
	if applied.DryRun || applied.Created != 1 || applied.Updated != 1 || applied.Unchanged != 1 {
		t.Fatalf("unexpected import result: %+v", applied)
	}
	resp, body = h.doJSON(http.MethodPost, "/v1/admin/secrets/import", testApproverToken, map[string]any{"entries": entries})
	assertSecretsResponse(t, resp, body, http.StatusOK, value)
	repeated := decodeLocalResponse[local.BatchResult](t, body)
	if repeated.Created != 0 || repeated.Updated != 0 || repeated.Unchanged != 3 {
		t.Fatalf("repeated import changed versions: %+v", repeated)
	}
	resp, body = h.doJSON(http.MethodGet, "/v1/admin/secrets/item?ref=prod%2FCHANGED", testApproverToken, nil)
	assertSecretsResponse(t, resp, body, http.StatusOK, value)
	if metadata := decodeLocalResponse[local.Metadata](t, body); metadata.Version != 2 {
		t.Fatalf("wrong version after idempotent import: %+v", metadata)
	}
	resp, body = h.doJSON(http.MethodPut, "/v1/admin/secrets/item", testApproverToken, localEntry("prod/CHANGED", local.KindSecret, value, 2))
	assertSecretsResponse(t, resp, body, http.StatusOK, value)
	if unchanged := decodeLocalResponse[local.Result](t, body); unchanged.Result != "unchanged" || unchanged.Version != 2 {
		t.Fatalf("identical write changed version: %+v", unchanged)
	}

	events := h.auditEventsAsc()
	raw, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(value)) || strings.Contains(h.logs.String(), value) {
		t.Fatal("import content leaked into audit or logs")
	}
	for _, name := range []string{"secret.import_preview", "secret.imported", "secret.import_entry", "secret.unchanged"} {
		if !bytes.Contains(raw, []byte(name)) {
			t.Fatalf("missing import audit event %s", name)
		}
	}
}

func (h *localAPIHarness) doLocalRaw(method, path, authorization, payload string, headers map[string]string) (*http.Response, []byte) {
	h.t.Helper()
	req, err := http.NewRequest(method, h.server.URL+path, strings.NewReader(payload))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	return resp, body
}

func TestAdminLocalSecretsStrictInputAndRejectionAudit(t *testing.T) {
	h := newLocalAPIHarness(t)
	const sensitive = "DO_NOT_REFLECT_SECRET"
	cases := []struct {
		method, path, payload string
		status                int
	}{
		{http.MethodPut, "/v1/admin/secrets/item", `{"secret_ref":"prod/KEY","kind":"secret","value":"` + sensitive + `"}`, http.StatusBadRequest},
		{http.MethodPut, "/v1/admin/secrets/item", `{"secret_ref":"prod/KEY","kind":"secret","value":"` + sensitive + `","expected_version":null}`, http.StatusBadRequest},
		{http.MethodPut, "/v1/admin/secrets/item", `{"secret_ref":"prod/KEY","kind":"secret","value":"` + sensitive + `","expected_version":0,"unknown":"` + sensitive + `"}`, http.StatusBadRequest},
		{http.MethodPut, "/v1/admin/secrets/item", `{"secret_ref":"prod/KEY","kind":"secret","value":"` + sensitive + `","expected_version":0} {}`, http.StatusBadRequest},
		{http.MethodPut, "/v1/admin/secrets/item", `{"secret_ref":"prod/KEY","kind":"secret","value":"` + sensitive + `","expected_version":1,"expected_version":0}`, http.StatusBadRequest},
		{http.MethodPut, "/v1/admin/secrets/item", `{"secret_ref":"prod/KEY","kind":"secret","value":"` + sensitive + `","expected_version":1,"EXPECTED_VERSION":0}`, http.StatusBadRequest},
		{http.MethodPost, "/v1/admin/secrets/import", `{"entries":[{"secret_ref":"prod/KEY","kind":"secret","value":"` + sensitive + `","value":"other"}]}`, http.StatusBadRequest},
		{http.MethodPost, "/v1/admin/secrets/import", `{"entries":[{"secret_ref":"prod/KEY","kind":"secret","value":"` + sensitive + `","expected_version":1,"expected_ver\u017fion":0}]}`, http.StatusBadRequest},
		{http.MethodPut, "/v1/admin/secrets/item", `null`, http.StatusBadRequest},
		{http.MethodPut, "/v1/admin/secrets/item", `[]`, http.StatusBadRequest},
		{http.MethodPut, "/v1/admin/secrets/item", `{"value":"` + sensitive, http.StatusBadRequest},
		{http.MethodPut, "/v1/admin/secrets/item", `{"secret_ref":"prod/KEY","kind":"secret","value":"` + strings.Repeat("x", 8<<20) + `","expected_version":0}`, http.StatusRequestEntityTooLarge},
		{http.MethodGet, "/v1/admin/secrets?q=" + sensitive + "&unknown=" + sensitive, "", http.StatusBadRequest},
		{http.MethodGet, "/v1/admin/secrets?q=" + sensitive + "&q=other", "", http.StatusBadRequest},
		{http.MethodGet, "/v1/admin/secrets?namespace=%zz&q=" + sensitive, "", http.StatusBadRequest},
		{http.MethodGet, "/v1/admin/secrets/item?ref=..%2F" + sensitive, "", http.StatusBadRequest},
		{http.MethodDelete, "/v1/admin/secrets/item?ref=prod%2FKEY&expected_version=" + sensitive, "", http.StatusBadRequest},
		{http.MethodDelete, "/v1/admin/secrets/item?ref=prod%2FKEY&expected_version=-1", "", http.StatusBadRequest},
		{http.MethodPost, "/v1/admin/secrets/reveal", `{"secret_ref":"prod/KEY","purpose":"` + sensitive + `"}`, http.StatusBadRequest},
		{http.MethodPost, "/v1/admin/secrets/import", `{"entries":[{"secret_ref":"prod/KEY","kind":"secret","value":"` + sensitive + `","unknown":true}]}`, http.StatusBadRequest},
	}
	for i, tc := range cases {
		t.Run(strings.Join([]string{tc.method, tc.path, string(rune('A' + i))}, "_"), func(t *testing.T) {
			resp, body := h.doLocalRaw(tc.method, tc.path, "Bearer "+testApproverToken, tc.payload, nil)
			assertSecretsResponse(t, resp, body, tc.status, sensitive)
		})
	}
	resp, body := h.doLocalRaw(http.MethodPut, "/v1/admin/secrets/item", "Bearer "+testApproverToken, `{}`, map[string]string{"Content-Type": "text/plain"})
	assertSecretsResponse(t, resp, body, http.StatusBadRequest)
	resp, body = h.doJSON(http.MethodGet, "/v1/admin/secrets", testApproverToken, nil)
	assertSecretsResponse(t, resp, body, http.StatusOK, sensitive)
	if !bytes.Contains(body, []byte(`"secrets":[]`)) {
		t.Fatalf("rejected writes created an entry: %s", body)
	}
	events := h.auditEventsAsc()
	raw, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(sensitive)) || strings.Contains(h.logs.String(), sensitive) {
		t.Fatal("rejected input leaked to audit or logs")
	}
	var domainRejection bool
	for _, event := range events {
		if event.EventType != "secret.access_rejected" && event.Metadata["result"] == "invalid_input" {
			domainRejection = true
		}
	}
	if !bytes.Contains(raw, []byte("secret.access_rejected")) || !domainRejection {
		t.Fatal("missing boundary and domain rejection audits")
	}
}

func TestAdminLocalSecretsRejectInvalidUTF8WithoutWrites(t *testing.T) {
	h := newLocalAPIHarness(t)
	const authorization = "Bearer " + testApproverToken
	const itemPath = "/v1/admin/secrets/item"
	const importPath = "/v1/admin/secrets/import"
	const sensitive = "DO_NOT_REFLECT_MALFORMED_VALUE"
	const invalidValue = sensitive + "\xff"
	const validValue = "  密钥🔐\t\n"

	resp, body := h.doLocalRaw(http.MethodPut, itemPath, authorization, `{"Secret_Ref":"prod/KEY","kind":"secret","VaLuE":"  密钥🔐\t\n","expected_version":0}`, nil)
	assertSecretsResponse(t, resp, body, http.StatusOK)

	cases := []struct {
		name, method, path, payload string
	}{
		{"create", http.MethodPut, itemPath, `{"secret_ref":"prod/NEW","kind":"secret","value":"` + invalidValue + `","expected_version":0}`},
		{"update", http.MethodPut, itemPath, `{"secret_ref":"prod/KEY","kind":"secret","value":"` + invalidValue + `","expected_version":1}`},
		{"import", http.MethodPost, importPath, `{"entries":[{"secret_ref":"prod/FIRST","kind":"secret","value":"first"},{"secret_ref":"prod/SECOND","kind":"secret","value":"` + invalidValue + `"}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := h.doLocalRaw(tc.method, tc.path, authorization, tc.payload, nil)
			assertSecretsResponse(t, resp, body, http.StatusBadRequest, sensitive)
		})
	}

	resp, body = h.doJSON(http.MethodPost, "/v1/admin/secrets/reveal", testApproverToken, map[string]string{"secret_ref": "prod/KEY", "purpose": "view"})
	assertSecretsResponse(t, resp, body, http.StatusOK)
	revealed := decodeLocalResponse[local.RevealResult](t, body)
	if revealed.Value != validValue || revealed.Version != 1 {
		t.Error("stored value or version changed")
	}

	resp, body = h.doJSON(http.MethodGet, "/v1/admin/secrets", testApproverToken, nil)
	assertSecretsResponse(t, resp, body, http.StatusOK, sensitive)
	listed := decodeLocalResponse[struct {
		Secrets []local.Metadata `json:"secrets"`
	}](t, body)
	if len(listed.Secrets) != 1 || listed.Secrets[0].SecretRef != "prod/KEY" {
		t.Fatal("invalid UTF-8 requests created entries")
	}
}

func TestAdminLocalSecretsEncodedEnvelopeAndLogicalValueLimits(t *testing.T) {
	h := newLocalAPIHarness(t)
	value := strings.Repeat("\x01", 1<<20)
	entry := localEntry("prod/ESCAPED", local.KindSecret, value, 0)
	encoded, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) <= 6<<20 || len(encoded) > 8<<20 {
		t.Fatalf("fixture must contain a 6 MiB escaped value within the 8 MiB envelope, got %d bytes", len(encoded))
	}
	resp, body := h.doJSON(http.MethodPut, "/v1/admin/secrets/item", testApproverToken, entry)
	assertSecretsResponse(t, resp, body, http.StatusOK, `"value"`, strings.Repeat(`\u0001`, 64))
	created := decodeLocalResponse[local.Result](t, body)
	if created.Result != "created" || created.Version != 1 {
		t.Fatalf("exactly 1 MiB logical value was not accepted: %+v", created)
	}
	for _, path := range []string{"/v1/admin/secrets", "/v1/admin/secrets/item?ref=prod%2FESCAPED"} {
		resp, body = h.doJSON(http.MethodGet, path, testApproverToken, nil)
		assertSecretsResponse(t, resp, body, http.StatusOK, `"value"`, strings.Repeat(`\u0001`, 64))
	}
	resp, body = h.doJSON(http.MethodPut, "/v1/admin/secrets/item", testApproverToken, localEntry("prod/TOO_LARGE", local.KindSecret, value+"\x01", 0))
	assertSecretsResponse(t, resp, body, http.StatusBadRequest, `"value"`, strings.Repeat(`\u0001`, 64))
	resp, body = h.doJSON(http.MethodGet, "/v1/admin/secrets/item?ref=prod%2FTOO_LARGE", testApproverToken, nil)
	assertSecretsResponse(t, resp, body, http.StatusNotFound)
	events := h.auditEventsAsc()
	raw, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	for _, output := range []string{string(raw), h.logs.String()} {
		if strings.Contains(output, value) || strings.Contains(output, strings.Repeat(`\u0001`, 64)) {
			t.Fatal("escaped logical value leaked into audit or logs")
		}
	}
}

func TestAdminLocalSecretsAuthenticationSourcesAndAuditFailure(t *testing.T) {
	h := newLocalAPIHarness(t)
	const sensitive = "DO_NOT_REFLECT_SECRET"
	path := "/v1/admin/secrets/item?ref=" + url.QueryEscape(sensitive)
	for _, authorization := range []string{"", "Basic " + sensitive, "Bearer " + sensitive} {
		resp, body := h.doLocalRaw(http.MethodGet, path, authorization, sensitive, map[string]string{"X-Goatwarden-Source": sensitive, "X-Approver-ID": sensitive})
		assertSecretsResponse(t, resp, body, http.StatusUnauthorized, sensitive)
	}
	h.apiSrv.SetApproverSessionAuth(func(c echo.Context) (string, bool, error) {
		if c.Request().Header.Get("X-Test-Session") != "verified" {
			return "", false, nil
		}
		if c.Request().Method != http.MethodGet && c.Request().Header.Get("X-Test-CSRF") != "valid" {
			return sensitive, false, errors.New(sensitive)
		}
		return "alice", true, nil
	})
	resp, body := h.doLocalRaw(http.MethodPut, "/v1/admin/secrets/item", "", `{"secret_ref":"prod/WEB","kind":"secret","value":"`+sensitive+`","expected_version":0}`, map[string]string{"X-Test-Session": "verified"})
	assertSecretsResponse(t, resp, body, http.StatusForbidden, sensitive)
	resp, body = h.doLocalRaw(http.MethodPut, "/v1/admin/secrets/item", "", `{"secret_ref":"prod/WEB","kind":"secret","value":"`+sensitive+`","expected_version":0}`, map[string]string{"X-Test-Session": "verified", "X-Test-CSRF": "valid", "X-Goatwarden-Source": "cli"})
	assertSecretsResponse(t, resp, body, http.StatusOK, sensitive)
	resp, body = h.doLocalRaw(http.MethodGet, "/v1/admin/secrets/item?ref=prod%2FWEB", "Bearer "+testApproverToken, "", map[string]string{"X-Test-Session": "verified", "X-Goatwarden-Source": "cli"})
	assertSecretsResponse(t, resp, body, http.StatusOK, sensitive)
	resp, body = h.doLocalRaw(http.MethodGet, "/v1/admin/secrets", "Bearer "+sensitive, "", map[string]string{"X-Test-Session": "verified"})
	assertSecretsResponse(t, resp, body, http.StatusUnauthorized, sensitive)

	events := h.auditEventsAsc()
	var rejects int
	for _, event := range events {
		if event.EventType == "secret.access_rejected" {
			rejects++
			if event.ActorID != "anonymous" || event.ActorType != store.AuditActorTypeSystem || len(event.SecretRefs) != 0 {
				t.Fatalf("unverified request entered audit identity or refs: %+v", event)
			}
			wantSource := "api"
			if event.Metadata["result"] == "csrf" {
				wantSource = "web"
			}
			if event.Metadata["source"] != wantSource {
				t.Fatalf("incorrect verified rejection source: %+v", event)
			}
		}
		if event.EventType == "secret.created" && event.ActorID == "alice" && event.Metadata["source"] != "web" {
			t.Fatalf("session source was not verified web: %+v", event)
		}
		if event.EventType == "secret.metadata" && event.ActorID == "alice" && event.Metadata["source"] != "api" {
			t.Fatalf("bearer source was not api: %+v", event)
		}
	}
	if rejects != 5 {
		t.Fatalf("expected five auth/CSRF rejects, got %d", rejects)
	}
	raw, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(sensitive)) || strings.Contains(h.logs.String(), sensitive) {
		t.Fatal("auth rejection or spoofed headers leaked into audit")
	}

	h.auditStore.fail.Store(true)
	resp, body = h.doJSON(http.MethodGet, "/v1/admin/secrets", "", nil)
	assertSecretsResponse(t, resp, body, http.StatusServiceUnavailable, sensitive)
	resp, body = h.doJSON(http.MethodGet, "/v1/admin/secrets", testApproverToken, nil)
	assertSecretsResponse(t, resp, body, http.StatusServiceUnavailable, sensitive)
	h.auditStore.fail.Store(false)
	resp, body = h.doJSON(http.MethodGet, "/v1/admin/secrets", testApproverToken, nil)
	assertSecretsResponse(t, resp, body, http.StatusOK, sensitive)
	h.auditStore.fail.Store(true)
	resp, body = h.doJSON(http.MethodPut, "/v1/admin/secrets/item", testApproverToken, localEntry("prod/COMMITTED", local.KindSecret, sensitive, 0))
	assertSecretsResponse(t, resp, body, http.StatusServiceUnavailable, sensitive)
	if !bytes.Contains(body, []byte("audit_unavailable")) {
		t.Fatal("audit failure did not report its fixed classification")
	}
	h.auditStore.fail.Store(false)
	resp, body = h.doJSON(http.MethodGet, "/v1/admin/secrets/item?ref=prod%2FCOMMITTED", testApproverToken, nil)
	assertSecretsResponse(t, resp, body, http.StatusOK, sensitive)
	if verification, err := h.broker.VerifyAuditChain(context.Background()); err != nil || !verification.Valid {
		t.Fatalf("recovered audit chain is invalid: %+v %v", verification, err)
	}
}

func TestAdminLocalSecretsNonlocalProvider(t *testing.T) {
	h := newTestHarness(t, nil)
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/v1/admin/secrets"},
		{http.MethodGet, "/v1/admin/secrets/item?ref=prod%2FKEY"},
		{http.MethodPut, "/v1/admin/secrets/item"},
		{http.MethodDelete, "/v1/admin/secrets/item?ref=prod%2FKEY&expected_version=1"},
		{http.MethodPost, "/v1/admin/secrets/reveal"},
		{http.MethodPost, "/v1/admin/secrets/import"},
	} {
		resp, body := h.doJSON(tc.method, tc.path, testApproverToken, map[string]string{"value": "DO_NOT_REFLECT_SECRET"})
		assertSecretsResponse(t, resp, body, http.StatusNotImplemented, "DO_NOT_REFLECT_SECRET")
	}
	resp, body := h.doJSON(http.MethodGet, "/v1/admin/secrets", "", nil)
	assertSecretsResponse(t, resp, body, http.StatusUnauthorized)
}

func TestLocalRedemptionAuditFailureDoesNotLeakOrConsumeGrant(t *testing.T) {
	h := newLocalAPIHarness(t)
	const sensitive = "DO_NOT_REFLECT_SECRET"
	resp, body := h.doJSON(http.MethodPut, "/v1/admin/secrets/item", testApproverToken, localEntry("prod/KEY", local.KindSecret, sensitive, 0))
	assertSecretsResponse(t, resp, body, http.StatusOK, sensitive)
	_, agentKey := h.createAgent("local-redemption-agent")
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"prod/KEY"}, "mode": "api", "action": "read key",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("request failed: %d %s", resp.StatusCode, body)
	}
	request := decodeLocalResponse[broker.AccessRequestView](t, body)
	if request.Status != "approved" || request.Grant == nil {
		t.Fatal("request was not auto-approved")
	}
	h.auditStore.fail.Store(true)
	path := "/v1/requests/" + request.ID + "/redeem"
	resp, body = h.doJSON(http.MethodPost, path, agentKey, nil)
	assertSecretsResponse(t, resp, body, http.StatusServiceUnavailable, sensitive)
	if !bytes.Contains(body, []byte("audit_unavailable")) || strings.Contains(h.logs.String(), sensitive) {
		t.Fatal("redemption audit failure lacked safe classification")
	}
	h.auditStore.fail.Store(false)
	resp, body = h.doJSON(http.MethodPost, path, agentKey, nil)
	assertSecretsResponse(t, resp, body, http.StatusOK)
	result := decodeLocalResponse[struct {
		Secrets map[string]string `json:"secrets"`
	}](t, body)
	if result.Secrets["prod/KEY"] != sensitive {
		t.Fatal("retry did not deliver approved secret")
	}
}

func TestServerCleanupRunsOnceAndPreservesError(t *testing.T) {
	h := newTestHarness(t, nil)
	var count atomic.Int32
	want := errors.New("cleanup failure")
	h.apiSrv.SetCleanup(func() error {
		count.Add(1)
		return want
	})
	results := make(chan error, 16)
	for range 16 {
		go func() { results <- h.apiSrv.Close() }()
	}
	for range 16 {
		if err := <-results; !errors.Is(err, want) {
			t.Fatalf("cleanup error lost: %v", err)
		}
	}
	if count.Load() != 1 {
		t.Fatalf("cleanup ran %d times", count.Load())
	}
}
