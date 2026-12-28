package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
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
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/store/entstore"
)

func newPolicyTestHarness(t *testing.T, policyYAML string, secrets map[string]map[string]string, namespaces ...string) *testHarness {
	t.Helper()

	cfg, err := config.Parse([]byte(policyYAML))
	if err != nil {
		t.Fatalf("parse policy yaml: %v", err)
	}
	engine, err := cfg.Policy.BuildEngine()
	if err != nil {
		t.Fatalf("build policy engine: %v", err)
	}

	dbPath := filepath.Join(t.TempDir(), "goatwarden-policy.db")
	st, err := entstore.OpenSQLite(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if len(namespaces) == 0 && len(secrets) > 0 {
		for ns := range secrets {
			namespaces = append(namespaces, ns)
		}
		slices.Sort(namespaces)
	}

	mem := provider.NewMemoryProvider(secrets)
	clk := clock.NewFake(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	svc, err := broker.New(broker.Options{
		Store:      st,
		Provider:   mem,
		Policy:     engine,
		Namespaces: namespaces,
		Clock:      clk,
		Logger:     logger,
		Approvers: []config.ApproverConfig{
			{ID: "alice", Token: testApproverToken},
		},
		RequestDefaultTTL: 5 * time.Minute,
		RequestMaxTTL:     30 * time.Minute,
		GrantTTL:          60 * time.Second,
	})
	if err != nil {
		t.Fatalf("create broker: %v", err)
	}

	apiSrv, err := api.New(svc, api.Options{Logger: logger})
	if err != nil {
		t.Fatalf("create api server: %v", err)
	}

	srv := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(srv.Close)

	return &testHarness{
		t:        t,
		broker:   svc,
		apiSrv:   apiSrv,
		server:   srv,
		store:    st,
		dbPath:   dbPath,
		provider: mem,
		clock:    clk,
	}
}

func TestPolicyFirstMatchAndDefaultDeny(t *testing.T) {
	policyYAML := `
policy:
  rules:
    - name: "deny-prod-root"
      secret_refs: ["prod/ROOT_*"]
      effect: "deny"
    - name: "prod-requires-approval"
      secret_refs: ["prod/*"]
      effect: "require_approval"
    - name: "dev-auto-approve"
      secret_refs: ["dev/*"]
      effect: "auto_approve"
`
	h := newPolicyTestHarness(t, policyYAML, map[string]map[string]string{
		"dev":  {"REDIS_URL": "redis://dev:6379"},
		"prod": {"ROOT_KEY": "root_secret", "API_KEY": "prod_secret"},
		"qa":   {"QA_KEY": "qa_secret"},
	})

	_, apiKey := h.createAgent("runner-agent")

	// 1. Unmatched Secret Reference falls back to default-deny (403) and logs request.denied Audit Event.
	resp, body := h.doJSON(http.MethodPost, "/v1/requests", apiKey, map[string]any{
		"secret_refs": []string{"qa/QA_KEY"},
		"mode":        "api",
		"action":      "run smoke test",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unmatched secret reference, got %d: %s", resp.StatusCode, string(body))
	}

	// 2. Top-to-bottom first match: prod/ROOT_KEY hits deny before prod/* require_approval.
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", apiKey, map[string]any{
		"secret_refs": []string{"prod/ROOT_KEY"},
		"mode":        "api",
		"action":      "rotate root",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for explicit deny rule before require_approval, got %d: %s", resp.StatusCode, string(body))
	}

	deniedEvents := h.auditEventsAsc("request.denied")
	if len(deniedEvents) != 2 {
		t.Fatalf("expected 2 request.denied audit events, got %d", len(deniedEvents))
	}

	// 3. Matching require_approval places Access Request in pending with no Grant.
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", apiKey, map[string]any{
		"secret_refs": []string{"prod/API_KEY"},
		"mode":        "api",
		"action":      "sync metrics",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for require_approval request, got %d: %s", resp.StatusCode, string(body))
	}
	var pendingResp struct {
		ID     string          `json:"id"`
		Status string          `json:"status"`
		Grant  json.RawMessage `json:"grant"`
	}
	if err := json.Unmarshal(body, &pendingResp); err != nil {
		t.Fatalf("unmarshal pending response: %v", err)
	}
	if pendingResp.Status != "pending" {
		t.Fatalf("expected status pending, got %q", pendingResp.Status)
	}
	if len(pendingResp.Grant) != 0 && string(pendingResp.Grant) != "null" {
		t.Fatalf("expected no grant on pending request, got %s", string(pendingResp.Grant))
	}

	// 4. Matching auto_approve immediately approves and issues a one_shot Grant.
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", apiKey, map[string]any{
		"secret_refs": []string{"dev/REDIS_URL"},
		"mode":        "api",
		"action":      "check dev cache",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for auto_approve request, got %d: %s", resp.StatusCode, string(body))
	}
	var approvedResp struct {
		Status string `json:"status"`
		Grant  *struct {
			Mode    string `json:"mode"`
			MaxUses int    `json:"max_uses"`
		} `json:"grant"`
	}
	if err := json.Unmarshal(body, &approvedResp); err != nil {
		t.Fatalf("unmarshal approved response: %v", err)
	}
	if approvedResp.Status != "approved" || approvedResp.Grant == nil || approvedResp.Grant.Mode != "one_shot" || approvedResp.Grant.MaxUses != 1 {
		t.Fatalf("expected approved request with one_shot grant, got %+v", approvedResp)
	}
}

func TestPolicyMatchingByAgentIDTagGlobModeAndCommandRegex(t *testing.T) {
	// Bootstrap an Agent first so we can reference its exact UUID in YAML Policy Rules.
	dbPath := filepath.Join(t.TempDir(), "goatwarden-matching.db")
	st, err := entstore.OpenSQLite(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	secrets := map[string]map[string]string{
		"dev":          {"REDIS_URL": "redis://dev"},
		"prod":         {"DB_PASS": "pg_secret", "ADMIN_TOKEN": "admin_secret"},
		"prod/billing": {"STRIPE_API_KEY": "sk_live_billing"},
	}
	mem := provider.NewMemoryProvider(secrets)
	clk := clock.NewFake(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	bootstrapSvc, err := broker.New(broker.Options{
		Store:    st,
		Provider: mem,
		Clock:    clk,
		Logger:   logger,
		Approvers: []config.ApproverConfig{
			{ID: "alice", Token: testApproverToken},
		},
	})
	if err != nil {
		t.Fatalf("create bootstrap broker: %v", err)
	}
	bootstrapAPI, err := api.New(bootstrapSvc, api.Options{Logger: logger})
	if err != nil {
		t.Fatalf("create bootstrap api: %v", err)
	}
	bootSrv := httptest.NewServer(bootstrapAPI.Handler())
	bootH := &testHarness{t: t, broker: bootstrapSvc, apiSrv: bootstrapAPI, server: bootSrv, store: st, dbPath: dbPath, provider: mem, clock: clk}
	opsID, opsKey := bootH.createAgent("ops-runner", "ops")
	_, devKey := bootH.createAgent("dev-assistant", "dev")
	_, billingKey := bootH.createAgent("billing-service", "billing")
	bootSrv.Close()

	policyYAML := fmt.Sprintf(`
policy:
  rules:
    - name: "ops-agent-id-cli-psql-only"
      agents: [%q]
      secret_refs: ["prod/DB_PASS"]
      modes: ["cli"]
      command_regex: "^psql(\\s|$)"
      effect: "require_approval"
    - name: "billing-nested-glob-regex"
      agent_tags: ["billing"]
      secret_refs: ["prod/**"]
      command_regex: "^stripe-cli\\s+(charges|invoices)\\b"
      effect: "require_approval"
    - name: "dev-tag-dev-secrets"
      agent_tags: ["dev"]
      secret_refs: ["dev/*"]
      effect: "auto_approve"
`, opsID)

	cfg, err := config.Parse([]byte(policyYAML))
	if err != nil {
		t.Fatalf("parse policy yaml: %v", err)
	}
	engine, err := cfg.Policy.BuildEngine()
	if err != nil {
		t.Fatalf("build engine: %v", err)
	}

	svc, err := broker.New(broker.Options{
		Store:      st,
		Provider:   mem,
		Policy:     engine,
		Namespaces: []string{"dev", "prod", "prod/billing"},
		Clock:      clk,
		Logger:     logger,
		Approvers: []config.ApproverConfig{
			{ID: "alice", Token: testApproverToken},
		},
	})
	if err != nil {
		t.Fatalf("create broker: %v", err)
	}
	apiSrv, err := api.New(svc, api.Options{Logger: logger})
	if err != nil {
		t.Fatalf("create api server: %v", err)
	}
	srv := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(srv.Close)
	h := &testHarness{t: t, broker: svc, apiSrv: apiSrv, server: srv, store: st, dbPath: dbPath, provider: mem, clock: clk}

	// Agent matched by exact Agent ID with allowed CLI command_regex -> 201 pending.
	resp, body := h.doJSON(http.MethodPost, "/v1/requests", opsKey, map[string]any{
		"secret_refs": []string{"prod/DB_PASS"},
		"mode":        "cli",
		"command":     []string{"psql", "-h", "db.internal", "-c", "SELECT 1"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for ops-runner running psql, got %d: %s", resp.StatusCode, string(body))
	}

	// Same Agent running disallowed exfiltration command -> 403 denied.
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", opsKey, map[string]any{
		"secret_refs": []string{"prod/DB_PASS"},
		"mode":        "cli",
		"command":     []string{"env"},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for ops-runner running env, got %d: %s", resp.StatusCode, string(body))
	}

	// Same Agent attempting API mode on CLI-only command_regex secret -> 403 denied.
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", opsKey, map[string]any{
		"secret_refs": []string{"prod/DB_PASS"},
		"mode":        "api",
		"action":      "run query programmatically",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for API mode on cli-only secret, got %d: %s", resp.StatusCode, string(body))
	}

	// Nested Namespace Secret Reference matched by prod/** with command_regex (even when modes omitted, API mode must still be rejected!).
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", billingKey, map[string]any{
		"secret_refs": []string{"prod/billing/STRIPE_API_KEY"},
		"mode":        "api",
		"action":      "list charges via api",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for API mode on command_regex rule with omitted modes, got %d: %s", resp.StatusCode, string(body))
	}

	resp, body = h.doJSON(http.MethodPost, "/v1/requests", billingKey, map[string]any{
		"secret_refs": []string{"prod/billing/STRIPE_API_KEY"},
		"mode":        "cli",
		"command":     []string{"stripe-cli", "charges", "list"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for billing agent matching nested glob + command_regex, got %d: %s", resp.StatusCode, string(body))
	}

	// Tag-based matching: dev agent gets dev/* auto_approve, denied prod/DB_PASS.
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", devKey, map[string]any{
		"secret_refs": []string{"dev/REDIS_URL"},
		"mode":        "api",
		"action":      "ping dev redis",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for dev agent requesting dev/REDIS_URL, got %d: %s", resp.StatusCode, string(body))
	}
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", devKey, map[string]any{
		"secret_refs": []string{"prod/DB_PASS"},
		"mode":        "cli",
		"command":     []string{"psql"},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for dev agent requesting prod/DB_PASS, got %d: %s", resp.StatusCode, string(body))
	}
}

func TestMultiSecretDenyFirstAggregation(t *testing.T) {
	policyYAML := `
policy:
  rules:
    - name: "deny-secret-root"
      secret_refs: ["prod/ROOT_*"]
      effect: "deny"
    - name: "prod-approval"
      secret_refs: ["prod/*"]
      effect: "require_approval"
    - name: "dev-auto"
      secret_refs: ["dev/*"]
      effect: "auto_approve"
`
	h := newPolicyTestHarness(t, policyYAML, map[string]map[string]string{
		"dev":  {"REDIS_URL": "redis://dev", "CACHE_KEY": "cache_val"},
		"prod": {"STRIPE_KEY": "sk_live_prod", "ROOT_KEY": "root_val"},
	})

	_, apiKey := h.createAgent("multi-agent")

	// 1. A denied reference denies the entire request, including its audit record.
	resp, body := h.doJSON(http.MethodPost, "/v1/requests", apiKey, map[string]any{
		"secret_refs": []string{"dev/REDIS_URL", "prod/ROOT_KEY"},
		"mode":        "cli",
		"command":     []string{"deploy-tool", "--all"},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for auto_approve+deny, got %d: %s", resp.StatusCode, string(body))
	}

	// 2. require_approval + unmatched default-deny -> entire request rejected with 403.
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", apiKey, map[string]any{
		"secret_refs": []string{"prod/STRIPE_KEY", "unmatched/SECRET"},
		"mode":        "api",
		"action":      "sync all",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for require_approval+default_deny, got %d: %s", resp.StatusCode, string(body))
	}

	arCount := h.countRows("access_requests")
	if arCount != 2 {
		t.Fatalf("expected 2 persisted denied AccessRequests, got %d", arCount)
	}
	var rejection struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(body, &rejection); err != nil || rejection.RequestID == "" {
		t.Fatalf("denial must return its request ID: %s", body)
	}
	denials := h.auditEventsAsc("request.denied")
	hasAudit := false
	for _, event := range denials {
		if event.RequestID != nil && *event.RequestID == rejection.RequestID {
			hasAudit = true
		}
	}
	if len(denials) != 2 || !hasAudit {
		t.Fatalf("denial missing matching audit event: %+v", denials)
	}
	resp, body = h.doJSON(http.MethodGet, "/v1/requests/"+rejection.RequestID, apiKey, nil)
	var denied broker.AccessRequestView
	if err := json.Unmarshal(body, &denied); err != nil || resp.StatusCode != http.StatusOK || denied.Status != "denied" || denied.Grant != nil {
		t.Fatalf("could not retrieve denied request: HTTP %d %s", resp.StatusCode, body)
	}

	// 3. auto_approve + require_approval -> entire request enters pending with no Grant (redeem rejected with 409).
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", apiKey, map[string]any{
		"secret_refs": []string{"dev/REDIS_URL", "prod/STRIPE_KEY"},
		"mode":        "cli",
		"command":     []string{"sync-job"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for auto_approve+require_approval, got %d: %s", resp.StatusCode, string(body))
	}
	var pending struct {
		ID     string          `json:"id"`
		Status string          `json:"status"`
		Grant  json.RawMessage `json:"grant"`
	}
	if err := json.Unmarshal(body, &pending); err != nil {
		t.Fatalf("unmarshal pending: %v", err)
	}
	if pending.Status != "pending" {
		t.Fatalf("expected status pending, got %q", pending.Status)
	}
	if len(pending.Grant) != 0 && string(pending.Grant) != "null" {
		t.Fatalf("expected no grant on pending multi-secret request, got %s", string(pending.Grant))
	}
	resp, _ = h.doJSON(http.MethodPost, "/v1/requests/"+pending.ID+"/redeem", apiKey, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 when redeeming pending request, got %d", resp.StatusCode)
	}

	// 4. All auto_approve -> immediately approved with a one_shot Grant redeemable for all requested secrets.
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", apiKey, map[string]any{
		"secret_refs": []string{"dev/REDIS_URL", "dev/CACHE_KEY"},
		"mode":        "api",
		"action":      "warm caches",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for all auto_approve, got %d: %s", resp.StatusCode, string(body))
	}
	var approved struct {
		ID     string `json:"id"`
		Status string `json:"status"`
		Grant  *struct {
			Mode    string `json:"mode"`
			MaxUses int    `json:"max_uses"`
		} `json:"grant"`
	}
	if err := json.Unmarshal(body, &approved); err != nil {
		t.Fatalf("unmarshal approved: %v", err)
	}
	if approved.Status != "approved" || approved.Grant == nil || approved.Grant.Mode != "one_shot" || approved.Grant.MaxUses != 1 {
		t.Fatalf("expected approved with one_shot grant, got %+v", approved)
	}
}

func TestAccessRequestModeContextValidation(t *testing.T) {
	policyYAML := `
policy:
  rules:
    - name: "allow-dev"
      secret_refs: ["dev/*"]
      effect: "auto_approve"
`
	h := newPolicyTestHarness(t, policyYAML, map[string]map[string]string{
		"dev": {"REDIS_URL": "redis://dev"},
	})
	_, apiKey := h.createAgent("validator-agent")

	invalidPayloads := []struct {
		name string
		body map[string]any
	}{
		{
			name: "cli mode missing command",
			body: map[string]any{
				"secret_refs": []string{"dev/REDIS_URL"},
				"mode":        "cli",
			},
		},
		{
			name: "cli mode empty command array",
			body: map[string]any{
				"secret_refs": []string{"dev/REDIS_URL"},
				"mode":        "cli",
				"command":     []string{},
			},
		},
		{
			name: "cli mode blank argv[0]",
			body: map[string]any{
				"secret_refs": []string{"dev/REDIS_URL"},
				"mode":        "cli",
				"command":     []string{"   ", "--flag"},
			},
		},
		{
			name: "api mode missing action",
			body: map[string]any{
				"secret_refs": []string{"dev/REDIS_URL"},
				"mode":        "api",
			},
		},
		{
			name: "api mode blank action",
			body: map[string]any{
				"secret_refs": []string{"dev/REDIS_URL"},
				"mode":        "api",
				"action":      "   ",
			},
		},
		{
			name: "invalid mode",
			body: map[string]any{
				"secret_refs": []string{"dev/REDIS_URL"},
				"mode":        "shell",
				"command":     []string{"ls"},
			},
		},
		{
			name: "negative ttl_seconds",
			body: map[string]any{
				"secret_refs": []string{"dev/REDIS_URL"},
				"mode":        "api",
				"action":      "ping",
				"ttl_seconds": -10,
			},
		},
	}

	for _, tc := range invalidPayloads {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := h.doJSON(http.MethodPost, "/v1/requests", apiKey, tc.body)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("expected 400 for %s, got %d: %s", tc.name, resp.StatusCode, string(body))
			}
		})
	}

	// Reason is optional in both cli and api modes.
	resp, body := h.doJSON(http.MethodPost, "/v1/requests", apiKey, map[string]any{
		"secret_refs": []string{"dev/REDIS_URL"},
		"mode":        "cli",
		"command":     []string{"redis-cli", "ping"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for cli mode without reason, got %d: %s", resp.StatusCode, string(body))
	}

	resp, body = h.doJSON(http.MethodPost, "/v1/requests", apiKey, map[string]any{
		"secret_refs": []string{"dev/REDIS_URL"},
		"mode":        "api",
		"action":      "ping dev redis",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for api mode without reason, got %d: %s", resp.StatusCode, string(body))
	}
}

type metadataOnlySpyProvider struct {
	inner      provider.SecretProvider
	fetchCalls atomic.Int64
	listCalls  atomic.Int64
}

func (s *metadataOnlySpyProvider) ListSecrets(ctx context.Context, namespace string) ([]string, error) {
	s.listCalls.Add(1)
	return s.inner.ListSecrets(ctx, namespace)
}

func (s *metadataOnlySpyProvider) FetchSecrets(ctx context.Context, namespace string, keys []string) (map[string]string, error) {
	s.fetchCalls.Add(1)
	return s.inner.FetchSecrets(ctx, namespace, keys)
}

func TestSecretDiscoveryFiltersDeniedAndExposesEffectivePolicyWithoutValues(t *testing.T) {
	policyYAML := `
policy:
  rules:
    - name: "deny-prod-root-unconditionally"
      secret_refs: ["prod/ROOT_*"]
      effect: "deny"
    - name: "deny-exfil-commands-on-billing"
      agent_tags: ["ops"]
      secret_refs: ["prod/billing/*"]
      modes: ["cli"]
      command_regex: "^(env|printenv|echo)\\b"
      effect: "deny"
    - name: "deny-api-mode-on-readonly-token"
      agent_tags: ["ops"]
      secret_refs: ["prod/billing/READONLY_TOKEN"]
      modes: ["api"]
      effect: "deny"
    - name: "allow-cli-auto-on-readonly-token"
      agent_tags: ["ops"]
      secret_refs: ["prod/billing/READONLY_TOKEN"]
      modes: ["cli"]
      effect: "auto_approve"
    - name: "allow-billing-cli-approval"
      agent_tags: ["ops"]
      secret_refs: ["prod/billing/*"]
      modes: ["cli"]
      effect: "require_approval"
    - name: "allow-prod-db-psql-only"
      agent_tags: ["ops"]
      secret_refs: ["prod/DB_PASS"]
      modes: ["cli"]
      command_regex: "^psql\\b"
      effect: "require_approval"
    - name: "allow-dev-auto"
      agent_tags: ["dev", "ops"]
      secret_refs: ["dev/*"]
      effect: "auto_approve"
`
	cfg, err := config.Parse([]byte(policyYAML))
	if err != nil {
		t.Fatalf("parse yaml: %v", err)
	}
	engine, err := cfg.Policy.BuildEngine()
	if err != nil {
		t.Fatalf("build engine: %v", err)
	}

	dbPath := filepath.Join(t.TempDir(), "goatwarden-discovery.db")
	st, err := entstore.OpenSQLite(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	secretValues := []string{
		"SUPER_SECRET_DEV_REDIS_VALUE",
		"SUPER_SECRET_PROD_ROOT_VALUE",
		"SUPER_SECRET_PROD_DB_VALUE",
		"SUPER_SECRET_STRIPE_BILLING_VALUE",
		"SUPER_SECRET_READONLY_VALUE",
		"SUPER_SECRET_INTERNAL_ONLY_VALUE",
	}
	mem := provider.NewMemoryProvider(map[string]map[string]string{
		"dev": {
			"REDIS_URL": secretValues[0],
		},
		"prod": {
			"ROOT_KEY": secretValues[1],
			"DB_PASS":  secretValues[2],
		},
		"prod/billing": {
			"STRIPE_API_KEY": secretValues[3],
			"READONLY_TOKEN": secretValues[4],
		},
		"internal": {
			"PRIVATE_KEY": secretValues[5],
		},
	})
	spy := &metadataOnlySpyProvider{inner: mem}
	clk := clock.NewFake(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	svc, err := broker.New(broker.Options{
		Store:      st,
		Provider:   spy,
		Policy:     engine,
		Namespaces: []string{"prod/billing", "dev", "prod", "internal"},
		Clock:      clk,
		Logger:     logger,
		Approvers: []config.ApproverConfig{
			{ID: "alice", Token: testApproverToken},
		},
	})
	if err != nil {
		t.Fatalf("create broker: %v", err)
	}
	apiSrv, err := api.New(svc, api.Options{Logger: logger})
	if err != nil {
		t.Fatalf("create api server: %v", err)
	}
	srv := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(srv.Close)
	h := &testHarness{t: t, broker: svc, apiSrv: apiSrv, server: srv, store: st, dbPath: dbPath, provider: mem, clock: clk}

	// Unauthenticated request must return 401.
	resp, _ := h.doJSON(http.MethodGet, "/v1/secrets", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated GET /v1/secrets, got %d", resp.StatusCode)
	}

	_, opsKey := h.createAgent("ops-agent", "ops")
	_, devKey := h.createAgent("dev-agent", "dev")
	_, nobodyKey := h.createAgent("nobody-agent")

	type discoveredSecret struct {
		SecretRef string `json:"secret_ref"`
		Namespace string `json:"namespace"`
		Key       string `json:"key"`
		Policy    string `json:"policy"`
	}
	type discoveryResp struct {
		Secrets []discoveredSecret `json:"secrets"`
	}

	// Ops Agent sees dev/REDIS_URL (auto_approve), prod/DB_PASS (require_approval despite command_regex),
	// prod/billing/READONLY_TOKEN (auto_approve despite api-only deny), prod/billing/STRIPE_API_KEY
	// (require_approval despite command_regex deny), and does NOT see prod/ROOT_KEY or internal/PRIVATE_KEY.
	resp, body := h.doJSON(http.MethodGet, "/v1/secrets", opsKey, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for ops GET /v1/secrets, got %d: %s", resp.StatusCode, string(body))
	}
	for _, secretVal := range secretValues {
		if strings.Contains(string(body), secretVal) {
			t.Fatalf("GET /v1/secrets leaked secret value %q in response: %s", secretVal, string(body))
		}
	}
	if spy.fetchCalls.Load() != 0 {
		t.Fatalf("GET /v1/secrets must never call FetchSecrets, got %d calls", spy.fetchCalls.Load())
	}
	if spy.listCalls.Load() == 0 {
		t.Fatalf("expected GET /v1/secrets to call ListSecrets on configured Namespaces")
	}

	var opsGot discoveryResp
	if err := json.Unmarshal(body, &opsGot); err != nil {
		t.Fatalf("unmarshal ops discovery response: %v", err)
	}
	wantOps := []discoveredSecret{
		{SecretRef: "dev/REDIS_URL", Namespace: "dev", Key: "REDIS_URL", Policy: "auto_approve"},
		{SecretRef: "prod/DB_PASS", Namespace: "prod", Key: "DB_PASS", Policy: "require_approval"},
		{SecretRef: "prod/billing/READONLY_TOKEN", Namespace: "prod/billing", Key: "READONLY_TOKEN", Policy: "auto_approve"},
		{SecretRef: "prod/billing/STRIPE_API_KEY", Namespace: "prod/billing", Key: "STRIPE_API_KEY", Policy: "require_approval"},
	}
	if !slices.Equal(opsGot.Secrets, wantOps) {
		t.Fatalf("ops discovery mismatch:\ngot:  %+v\nwant: %+v", opsGot.Secrets, wantOps)
	}

	// Dev Agent only sees dev/REDIS_URL (auto_approve).
	resp, body = h.doJSON(http.MethodGet, "/v1/secrets", devKey, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for dev GET /v1/secrets, got %d: %s", resp.StatusCode, string(body))
	}
	var devGot discoveryResp
	if err := json.Unmarshal(body, &devGot); err != nil {
		t.Fatalf("unmarshal dev discovery response: %v", err)
	}
	wantDev := []discoveredSecret{
		{SecretRef: "dev/REDIS_URL", Namespace: "dev", Key: "REDIS_URL", Policy: "auto_approve"},
	}
	if !slices.Equal(devGot.Secrets, wantDev) {
		t.Fatalf("dev discovery mismatch:\ngot:  %+v\nwant: %+v", devGot.Secrets, wantDev)
	}

	// Untagged Agent sees an empty JSON array (never null) and zero secrets.
	resp, body = h.doJSON(http.MethodGet, "/v1/secrets", nobodyKey, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for nobody GET /v1/secrets, got %d: %s", resp.StatusCode, string(body))
	}
	var nobodyGot discoveryResp
	if err := json.Unmarshal(body, &nobodyGot); err != nil {
		t.Fatalf("unmarshal nobody discovery response: %v", err)
	}
	if nobodyGot.Secrets == nil || len(nobodyGot.Secrets) != 0 {
		t.Fatalf("expected empty non-nil secrets list for nobody, got %#v (%s)", nobodyGot.Secrets, string(body))
	}

	// Secret Provider error on ListSecrets returns 502 Bad Gateway.
	mem.SetError(errors.New("secret provider unreachable"))
	resp, body = h.doJSON(http.MethodGet, "/v1/secrets", opsKey, nil)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 when Secret Provider ListSecrets fails, got %d: %s", resp.StatusCode, string(body))
	}
}
