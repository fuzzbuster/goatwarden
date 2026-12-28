package cli_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/api"
	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/cli"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/policy"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/store/entstore"
)

type cliTestEnv struct {
	t             *testing.T
	server        *httptest.Server
	broker        *broker.Service
	apiSrv        *api.Server
	provider      *provider.MemoryProvider
	approverToken string
	agentID       string
	agentKey      string
}

type testBrokerOpts struct {
	rules             []policy.Rule
	secrets           map[string]map[string]string
	namespaces        []string
	requestDefaultTTL time.Duration
	maxPollWait       time.Duration
	disableSSE        bool
	onRequest         func(r *http.Request)
}

func newCLITestEnv(t *testing.T, opts testBrokerOpts) *cliTestEnv {
	t.Helper()

	if opts.secrets == nil {
		opts.secrets = map[string]map[string]string{
			"dev": {
				"REDIS_URL": "redis://dev-secret-value-999",
				"DB_PASS":   "dev-db-pass-secret-888",
				"API_KEY":   "dev-api-key-secret-777",
			},
			"prod": {
				"STRIPE_API_KEY": "sk_live_super_secret_stripe_key",
				"MAIN_DB_PASS":   "pg_prod_super_secret_password",
			},
			"restricted": {
				"ROOT_KEY": "root_secret_never_exposed",
			},
		}
	}
	if opts.namespaces == nil {
		opts.namespaces = []string{"dev", "prod", "restricted"}
	}
	if opts.rules == nil {
		opts.rules = []policy.Rule{
			{
				Name:       "allow-dev-auto",
				Agents:     []string{"cli-agent"},
				SecretRefs: []string{"dev/*"},
				Effect:     policy.DecisionAutoApprove,
			},
			{
				Name:       "prod-requires-approval",
				Agents:     []string{"cli-agent"},
				SecretRefs: []string{"prod/*"},
				Effect:     policy.DecisionRequireApproval,
			},
		}
	}

	eng, err := policy.NewEngine(opts.rules)
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}

	dbPath := filepath.Join(t.TempDir(), "broker.db")
	st, err := entstore.OpenSQLite(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("entstore.OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	memProv := provider.NewMemoryProvider(opts.secrets)
	approverToken := "approver-test-token-123"

	svc, err := broker.New(broker.Options{
		Store:             st,
		Provider:          memProv,
		Policy:            eng,
		Namespaces:        opts.namespaces,
		Clock:             clock.RealClock{},
		Approvers:         []config.ApproverConfig{{ID: "approver-1", Token: approverToken}},
		RequestDefaultTTL: opts.requestDefaultTTL,
		MaxPollWait:       opts.maxPollWait,
	})
	if err != nil {
		t.Fatalf("broker.New: %v", err)
	}

	apiSrv, err := api.New(svc, api.Options{})
	if err != nil {
		t.Fatalf("api.New: %v", err)
	}

	handler := apiSrv.Handler()
	if opts.onRequest != nil || opts.disableSSE {
		base := handler
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if opts.onRequest != nil {
				opts.onRequest(r)
			}
			if opts.disableSSE && strings.HasSuffix(r.URL.Path, "/events") {
				http.NotFound(w, r)
				return
			}
			base.ServeHTTP(w, r)
		})
	}

	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	env := &cliTestEnv{
		t:             t,
		server:        srv,
		broker:        svc,
		apiSrv:        apiSrv,
		provider:      memProv,
		approverToken: approverToken,
	}

	// Provision an Agent via the Admin REST API.
	agentID, agentKey := env.createAgent("cli-agent", []string{"ci"})
	env.agentID = agentID
	env.agentKey = agentKey
	return env
}

func (e *cliTestEnv) createAgent(name string, tags []string) (string, string) {
	e.t.Helper()
	body, _ := json.Marshal(map[string]any{
		"name": name,
		"tags": tags,
	})
	req, err := http.NewRequest(http.MethodPost, e.server.URL+"/v1/admin/agents", bytes.NewReader(body))
	if err != nil {
		e.t.Fatalf("new create agent request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+e.approverToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("create agent HTTP error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		e.t.Fatalf("create agent status = %d, want 201", resp.StatusCode)
	}

	var parsed struct {
		ID     string `json:"id"`
		APIKey string `json:"api_key"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		e.t.Fatalf("decode create agent response: %v", err)
	}
	return parsed.ID, parsed.APIKey
}

func runCLI(ctx context.Context, args ...string) (stdout, stderr string, err error) {
	cmd := cli.NewRootCmd()
	var outBuf, errBuf bytes.Buffer
	cmd.SetOut(&outBuf)
	cmd.SetErr(&errBuf)
	cmd.SetArgs(args)
	err = cmd.ExecuteContext(ctx)
	return outBuf.String(), errBuf.String(), err
}

func TestCLIListHumanAndJSONFormats(t *testing.T) {
	env := newCLITestEnv(t, testBrokerOpts{})

	t.Run("human readable via environment variables", func(t *testing.T) {
		t.Setenv("GOATWARDEN_URL", env.server.URL)
		t.Setenv("GOATWARDEN_TOKEN", env.agentKey)

		stdout, stderr, err := runCLI(context.Background(), "list")
		if err != nil {
			t.Fatalf("goatwarden list failed: %v (stderr=%q)", err, stderr)
		}
		if cli.ExitCode(err) != 0 {
			t.Fatalf("ExitCode = %d, want 0", cli.ExitCode(err))
		}

		// Permitted Secret References and effective policies must appear.
		for _, want := range []string{
			"dev/REDIS_URL",
			"auto_approve",
			"prod/STRIPE_API_KEY",
			"require_approval",
		} {
			if !strings.Contains(stdout, want) {
				t.Errorf("stdout missing %q:\n%s", want, stdout)
			}
		}

		// Denied secrets and plaintext secret values must NEVER appear.
		for _, forbidden := range []string{
			"restricted/ROOT_KEY",
			"redis://dev-secret-value-999",
			"sk_live_super_secret_stripe_key",
			"pg_prod_super_secret_password",
			"root_secret_never_exposed",
		} {
			if strings.Contains(stdout, forbidden) || strings.Contains(stderr, forbidden) {
				t.Errorf("output leaked forbidden string %q:\nstdout=%s\nstderr=%s", forbidden, stdout, stderr)
			}
		}
	})

	t.Run("json format via explicit flags overriding env", func(t *testing.T) {
		t.Setenv("GOATWARDEN_URL", "http://127.0.0.1:1")
		t.Setenv("GOATWARDEN_TOKEN", "wrong-token")

		stdout, stderr, err := runCLI(
			context.Background(),
			"list",
			"--url", env.server.URL,
			"--token", env.agentKey,
			"--json",
		)
		if err != nil {
			t.Fatalf("goatwarden list --json failed: %v (stderr=%q)", err, stderr)
		}

		var payload struct {
			Secrets []struct {
				SecretRef string `json:"secret_ref"`
				Namespace string `json:"namespace"`
				Key       string `json:"key"`
				Policy    string `json:"policy"`
			} `json:"secrets"`
		}
		if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
			t.Fatalf("invalid json output: %v\nraw=%s", err, stdout)
		}
		if len(payload.Secrets) != 5 {
			t.Fatalf("got %d secrets, want 5: %+v", len(payload.Secrets), payload.Secrets)
		}
		got := make(map[string]string, len(payload.Secrets))
		for _, s := range payload.Secrets {
			got[s.SecretRef] = s.Policy
		}
		if got["dev/REDIS_URL"] != "auto_approve" {
			t.Errorf("dev/REDIS_URL policy = %q, want auto_approve", got["dev/REDIS_URL"])
		}
		if got["prod/STRIPE_API_KEY"] != "require_approval" {
			t.Errorf("prod/STRIPE_API_KEY policy = %q, want require_approval", got["prod/STRIPE_API_KEY"])
		}
		if _, exists := got["restricted/ROOT_KEY"]; exists {
			t.Errorf("restricted/ROOT_KEY should not be visible")
		}
	})

	t.Run("missing configuration fails cleanly", func(t *testing.T) {
		t.Setenv("GOATWARDEN_URL", "")
		t.Setenv("GOATWARDEN_TOKEN", "")

		_, _, err := runCLI(context.Background(), "list")
		if err == nil {
			t.Fatalf("expected error when GOATWARDEN_URL and GOATWARDEN_TOKEN are unset")
		}
		if cli.ExitCode(err) != 1 {
			t.Fatalf("ExitCode = %d, want 1", cli.ExitCode(err))
		}
	})
}

type auditEventItem struct {
	ID              string   `json:"id"`
	EventType       string   `json:"event_type"`
	ActorType       string   `json:"actor_type"`
	ActorID         string   `json:"actor_id"`
	RequestID       *string  `json:"request_id"`
	SecretRefs      []string `json:"secret_refs"`
	CommandOrAction *string  `json:"command_or_action"`
	Reason          *string  `json:"reason"`
	ExitCode        *int     `json:"exit_code"`
	DurationMS      *int64   `json:"duration_ms"`
}

func (e *cliTestEnv) queryAudit(eventType string) ([]auditEventItem, string) {
	e.t.Helper()
	u := e.server.URL + "/v1/audit"
	if eventType != "" {
		u += "?event_type=" + eventType
	}
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		e.t.Fatalf("new audit query: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+e.approverToken)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("audit query HTTP error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("audit query status = %d, want 200", resp.StatusCode)
	}

	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		e.t.Fatalf("read audit body: %v", err)
	}
	var parsed struct {
		Events []auditEventItem `json:"events"`
	}
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		e.t.Fatalf("decode audit response: %v", err)
	}
	return parsed.Events, buf.String()
}

// TestHelperProcess acts as a real child executable spawned by goatwarden run during tests.
// It is inert during normal `go test` execution unless invoked with `gw-helper` as first positional arg.
func TestHelperProcess(t *testing.T) {
	args := flag.Args()
	if len(args) < 2 || args[0] != "gw-helper" {
		return
	}

	switch args[1] {
	case "dump-env":
		out := make(map[string]string, len(args)-2)
		for _, k := range args[2:] {
			if v, ok := os.LookupEnv(k); ok {
				out[k] = v
			}
		}
		_ = json.NewEncoder(os.Stdout).Encode(out)
		os.Exit(0)
	case "dump-env-sha256":
		out := make(map[string]string, len(args)-2)
		for _, k := range args[2:] {
			if v, ok := os.LookupEnv(k); ok {
				sum := sha256.Sum256([]byte(v))
				out[k] = hex.EncodeToString(sum[:])
			}
		}
		_ = json.NewEncoder(os.Stdout).Encode(out)
		os.Exit(0)
	case "leak-variants":
		code := 0
		if len(args) >= 3 {
			code, _ = strconv.Atoi(args[2])
		}
		complexVal := os.Getenv("COMPLEX_SECRET")
		shortVal := os.Getenv("SHORT_SECRET")
		exactSix := os.Getenv("EXACT_SIX")
		line := fmt.Sprintf(
			"begin raw=%s q=%s p=%s b64std=%s b64rawstd=%s b64url=%s b64rawurl=%s short=%s shortb64=%s six=%s end\n",
			complexVal,
			url.QueryEscape(complexVal),
			url.PathEscape(complexVal),
			base64.StdEncoding.EncodeToString([]byte(complexVal)),
			base64.RawStdEncoding.EncodeToString([]byte(complexVal)),
			base64.URLEncoding.EncodeToString([]byte(complexVal)),
			base64.RawURLEncoding.EncodeToString([]byte(complexVal)),
			shortVal,
			base64.StdEncoding.EncodeToString([]byte(shortVal)),
			exactSix,
		)
		_, _ = os.Stdout.WriteString("STDOUT:" + line)
		_, _ = os.Stderr.WriteString("STDERR:" + line)
		os.Exit(code)
	case "leak-chunked":
		secretVal := os.Getenv("STRIPE_API_KEY")
		b64Val := base64.StdEncoding.EncodeToString([]byte(secretVal))
		writeSlowChunks := func(f *os.File, payload string) {
			for i := 0; i < len(payload); i += 3 {
				end := i + 3
				if end > len(payload) {
					end = len(payload)
				}
				_, _ = f.Write([]byte(payload[i:end]))
				time.Sleep(2 * time.Millisecond)
			}
		}
		// 1. Small multi-syscall writes splitting raw and base64 secrets across OS pipe reads.
		writeSlowChunks(os.Stdout, "chunk-out:"+secretVal+":"+b64Val+":")
		writeSlowChunks(os.Stderr, "chunk-err:"+secretVal+":"+b64Val+":")
		// 2. Large (>32KiB) write with secret straddling 32KiB boundary, plus partial prefix tail at EOF on stdout
		//    and exact secret ending at EOF on stderr.
		pad := strings.Repeat("A", 32*1024-10)
		partialPrefix := secretVal[:7]
		_, _ = os.Stdout.WriteString(pad + secretVal + ":tail=" + partialPrefix)
		_, _ = os.Stderr.WriteString(pad + secretVal + ":eof=" + secretVal)
		os.Exit(0)
	case "exit":
		code := 0
		if len(args) >= 3 {
			code, _ = strconv.Atoi(args[2])
		}
		if len(args) >= 4 {
			_, _ = fmt.Fprintln(os.Stdout, args[3])
		}
		if len(args) >= 5 {
			_, _ = fmt.Fprintln(os.Stderr, args[4])
		}
		os.Exit(code)
	case "wait-for-release":
		if len(args) != 4 || os.WriteFile(args[2], nil, 0600) != nil {
			os.Exit(2)
		}
		deadline := time.Now().Add(12 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(args[3]); err == nil {
				os.Exit(0)
			}
			time.Sleep(10 * time.Millisecond)
		}
		os.Exit(3)
	case "trap-signal":
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
		if len(args) > 2 {
			if err := os.WriteFile(args[2], nil, 0600); err != nil {
				os.Exit(2)
			}
		}
		_, _ = fmt.Fprintln(os.Stdout, "READY")
		sig := <-sigCh
		_, _ = fmt.Fprintf(os.Stdout, "CAUGHT:%s\n", sig.String())
		os.Exit(99)
	default:
		_, _ = fmt.Fprintf(os.Stderr, "unknown helper mode: %s\n", args[1])
		os.Exit(2)
	}
}

func helperCommand(subargs ...string) []string {
	cmd := []string{os.Args[0], "-test.run=^TestHelperProcess$", "gw-helper"}
	return append(cmd, subargs...)
}

type testRunReceipt struct {
	RequestID      string `json:"request_id"`
	ApprovalStatus string `json:"approval_status"`
	ApprovalSource string `json:"approval_source"`
	GrantMode      string `json:"grant_mode"`
	Status         string `json:"status"`
	ExitCode       *int   `json:"exit_code"`
	Stdout         string `json:"stdout"`
	Stderr         string `json:"stderr"`
	ErrorCode      string `json:"error_code"`
}

func decodeRunReceipt(t *testing.T, output string) testRunReceipt {
	t.Helper()
	var receipt testRunReceipt
	if err := json.Unmarshal([]byte(output), &receipt); err != nil || receipt.RequestID == "" {
		t.Fatalf("expected a single execution receipt with a request ID: %v, %q", err, output)
	}
	return receipt
}

func TestCLIRunAutoApproveThreeLayerMappingAndCompletionAudit(t *testing.T) {
	env := newCLITestEnv(t, testBrokerOpts{})
	t.Setenv("GOATWARDEN_URL", env.server.URL)
	t.Setenv("GOATWARDEN_TOKEN", env.agentKey)
	t.Setenv("GOATWARDEN_APPROVER_TOKEN", env.approverToken)

	isolatedTmp := t.TempDir()
	t.Setenv("TMPDIR", isolatedTmp)

	envFilePath := filepath.Join(t.TempDir(), ".env.gw")
	envFileContent := strings.Join([]string{
		"# Non-sensitive env template",
		"",
		"TEMPLATE_API_KEY=gw://dev/API_KEY",
		"APP_ENV=staging",
		`QUOTED_LITERAL="hello world # keep"`,
		"export EXPORTED_PLAIN=yes",
		"OVERRIDE_ME=from-file",
	}, "\n") + "\n"
	if err := os.WriteFile(envFilePath, []byte(envFileContent), 0o600); err != nil {
		t.Fatalf("write env template: %v", err)
	}

	args := []string{
		"run",
		"-s", "dev/REDIS_URL",
		"-s", "CUSTOM_DB_PASS=dev/DB_PASS",
		"-s", "OVERRIDE_ME=dev/REDIS_URL",
		"--env-file", envFilePath,
		"-r", "run integration migration",
		"--",
	}
	args = append(args, helperCommand(
		"dump-env-sha256",
		"REDIS_URL",
		"CUSTOM_DB_PASS",
		"TEMPLATE_API_KEY",
		"APP_ENV",
		"QUOTED_LITERAL",
		"EXPORTED_PLAIN",
		"OVERRIDE_ME",
		"GOATWARDEN_TOKEN",
		"GOATWARDEN_APPROVER_TOKEN",
	)...)

	stdout, stderr, err := runCLI(context.Background(), args...)
	if err != nil {
		t.Fatalf("goatwarden run failed: %v (stderr=%q)", err, stderr)
	}
	if cli.ExitCode(err) != 0 {
		t.Fatalf("ExitCode = %d, want 0", cli.ExitCode(err))
	}

	var gotEnvHashes map[string]string
	receipt := decodeRunReceipt(t, stdout)
	if receipt.ApprovalStatus != "approved" || receipt.ApprovalSource != "policy" || receipt.GrantMode != "one_shot" || receipt.ExitCode == nil || *receipt.ExitCode != 0 {
		t.Fatalf("unexpected auto approval receipt: %+v", receipt)
	}
	if err := json.Unmarshal([]byte(receipt.Stdout), &gotEnvHashes); err != nil {
		t.Fatalf("parse child dump-env-sha256 stdout: %v\nraw=%q", err, stdout)
	}

	wantEnv := map[string]string{
		"REDIS_URL":        "redis://dev-secret-value-999",
		"CUSTOM_DB_PASS":   "dev-db-pass-secret-888",
		"TEMPLATE_API_KEY": "dev-api-key-secret-777",
		"APP_ENV":          "staging",
		"QUOTED_LITERAL":   "hello world # keep",
		"EXPORTED_PLAIN":   "yes",
		"OVERRIDE_ME":      "redis://dev-secret-value-999",
	}
	for k, want := range wantEnv {
		if gotEnvHashes[k] != sha256Hex(want) {
			t.Errorf("child env[%q] sha256 = %q, want %q (for %q)", k, gotEnvHashes[k], sha256Hex(want), want)
		}
	}
	for _, name := range []string{"GOATWARDEN_TOKEN", "GOATWARDEN_APPROVER_TOKEN"} {
		if _, leaked := gotEnvHashes[name]; leaked {
			t.Errorf("child process unexpectedly inherited %s", name)
		}
	}

	// Verify zero temp files were written to TMPDIR.
	entries, err := os.ReadDir(isolatedTmp)
	if err != nil {
		t.Fatalf("readdir TMPDIR: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected zero temp files written to disk, found %d", len(entries))
	}

	// Verify completion Audit Event was recorded on the Broker with zero secret plaintext.
	events, rawAudit := env.queryAudit("command.completed")
	if len(events) != 1 {
		t.Fatalf("command.completed events = %d, want 1", len(events))
	}
	ev := events[0]
	if ev.ExitCode == nil || *ev.ExitCode != 0 {
		t.Fatalf("audit exit_code = %v, want 0", ev.ExitCode)
	}
	if ev.DurationMS == nil || *ev.DurationMS < 0 {
		t.Fatalf("audit duration_ms = %v, want >= 0", ev.DurationMS)
	}
	if ev.Reason == nil || *ev.Reason != "run integration migration" {
		t.Fatalf("audit reason = %v, want %q", ev.Reason, "run integration migration")
	}
	if ev.CommandOrAction == nil || !strings.Contains(*ev.CommandOrAction, "gw-helper dump-env") {
		t.Fatalf("audit command_or_action = %v, want helper command", ev.CommandOrAction)
	}
	for _, secretVal := range []string{
		"redis://dev-secret-value-999",
		"dev-db-pass-secret-888",
		"dev-api-key-secret-777",
	} {
		if strings.Contains(rawAudit, secretVal) {
			t.Errorf("audit response leaked secret value %q", secretVal)
		}
	}
}

func TestCLIRunValidationAndNoScrubFlagRejected(t *testing.T) {
	env := newCLITestEnv(t, testBrokerOpts{})
	t.Setenv("GOATWARDEN_URL", env.server.URL)
	t.Setenv("GOATWARDEN_TOKEN", env.agentKey)

	t.Run("missing double dash rejected", func(t *testing.T) {
		_, _, err := runCLI(context.Background(), "run", "-s", "dev/REDIS_URL", "echo", "hi")
		if err == nil {
			t.Fatalf("expected error when -- separator is omitted")
		}
	})

	t.Run("empty command after double dash rejected", func(t *testing.T) {
		_, _, err := runCLI(context.Background(), "run", "-s", "dev/REDIS_URL", "--")
		if err == nil {
			t.Fatalf("expected error when no command follows --")
		}
	})

	t.Run("no secrets configured rejected", func(t *testing.T) {
		_, _, err := runCLI(context.Background(), "run", "--", "echo", "hi")
		if err == nil {
			t.Fatalf("expected error when no Secret References are requested")
		}
	})

	t.Run("no-scrub flag must not exist", func(t *testing.T) {
		_, _, err := runCLI(context.Background(), "run", "--no-scrub", "-s", "dev/REDIS_URL", "--", "echo", "hi")
		if err == nil {
			t.Fatalf("expected unknown flag error for --no-scrub")
		}
		if !strings.Contains(err.Error(), "no-scrub") {
			t.Fatalf("error = %q, want mention of unknown flag no-scrub", err.Error())
		}
	})
}

type approvalItem struct {
	ID         string   `json:"id"`
	Status     string   `json:"status"`
	Mode       string   `json:"mode"`
	SecretRefs []string `json:"secret_refs"`
	Command    []string `json:"command"`
	Reason     *string  `json:"reason"`
}

func (e *cliTestEnv) listPendingApprovals() []approvalItem {
	e.t.Helper()
	req, err := http.NewRequest(http.MethodGet, e.server.URL+"/v1/approvals?status=pending", nil)
	if err != nil {
		e.t.Fatalf("new list approvals request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+e.approverToken)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("list approvals HTTP error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("list approvals status = %d, want 200", resp.StatusCode)
	}

	var parsed struct {
		Approvals []approvalItem `json:"approvals"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		e.t.Fatalf("decode approvals: %v", err)
	}
	return parsed.Approvals
}

func (e *cliTestEnv) waitForPendingApproval(timeout time.Duration) approvalItem {
	e.t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		items := e.listPendingApprovals()
		if len(items) > 0 {
			return items[0]
		}
		time.Sleep(15 * time.Millisecond)
	}
	e.t.Fatalf("timed out waiting for pending Access Request")
	return approvalItem{}
}

func (e *cliTestEnv) decideApproval(requestID, action, note string) {
	e.t.Helper()
	body, _ := json.Marshal(map[string]string{"note": note})
	req, err := http.NewRequest(
		http.MethodPost,
		fmt.Sprintf("%s/v1/approvals/%s/%s", e.server.URL, requestID, action),
		bytes.NewReader(body),
	)
	if err != nil {
		e.t.Fatalf("new %s request: %v", action, err)
	}
	req.Header.Set("Authorization", "Bearer "+e.approverToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("%s HTTP error: %v", action, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("%s status = %d, want 200", action, resp.StatusCode)
	}
}

func TestCLIRunLongPollApprovalDenialAndTimeout(t *testing.T) {
	t.Run("prefers SSE stream then runs immediately on human approval", func(t *testing.T) {
		var mu sync.Mutex
		var observedSSE int
		var observedPollWaits []string
		sseSeenCh := make(chan struct{}, 1)

		env := newCLITestEnv(t, testBrokerOpts{
			onRequest: func(r *http.Request) {
				if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/requests/") {
					mu.Lock()
					if strings.HasSuffix(r.URL.Path, "/events") {
						observedSSE++
						select {
						case sseSeenCh <- struct{}{}:
						default:
						}
					} else {
						observedPollWaits = append(observedPollWaits, r.URL.Query().Get("wait"))
					}
					mu.Unlock()
				}
			},
		})
		t.Setenv("GOATWARDEN_URL", env.server.URL)
		t.Setenv("GOATWARDEN_TOKEN", env.agentKey)

		runCtx, cancelRun := context.WithCancel(context.Background())
		t.Cleanup(cancelRun)

		type cliResult struct {
			stdout string
			stderr string
			err    error
		}
		resCh := make(chan cliResult, 1)
		args := []string{"run", "-s", "prod/STRIPE_API_KEY", "-r", "charge invoice", "--"}
		args = append(args, helperCommand("dump-env-sha256", "STRIPE_API_KEY")...)
		go func() {
			stdout, stderr, err := runCLI(runCtx, args...)
			resCh <- cliResult{stdout: stdout, stderr: stderr, err: err}
		}()

		pending := env.waitForPendingApproval(3 * time.Second)
		if pending.Mode != "cli" {
			t.Fatalf("pending.Mode = %q, want cli", pending.Mode)
		}
		if pending.Reason == nil || *pending.Reason != "charge invoice" {
			t.Fatalf("pending.Reason = %v, want %q", pending.Reason, "charge invoice")
		}
		if len(pending.SecretRefs) != 1 || pending.SecretRefs[0] != "prod/STRIPE_API_KEY" {
			t.Fatalf("pending.SecretRefs = %v, want [prod/STRIPE_API_KEY]", pending.SecretRefs)
		}
		if len(pending.Command) < 4 || pending.Command[2] != "gw-helper" || pending.Command[3] != "dump-env-sha256" {
			t.Fatalf("pending.Command = %v, want exact helper argv", pending.Command)
		}

		// Wait for CLI to subscribe to SSE stream before approving.
		select {
		case <-sseSeenCh:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for CLI SSE GET /v1/requests/{id}/events")
		}

		env.decideApproval(pending.ID, "approve", "looks safe")

		var res cliResult
		select {
		case res = <-resCh:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for goatwarden run to finish after approval")
		}

		if res.err != nil {
			t.Fatalf("goatwarden run failed after approval: %v (stderr=%q)", res.err, res.stderr)
		}
		if cli.ExitCode(res.err) != 0 {
			t.Fatalf("ExitCode = %d, want 0", cli.ExitCode(res.err))
		}
		if !strings.Contains(res.stderr, "pending approval") || !strings.Contains(res.stderr, "approved") {
			t.Errorf("stderr missing concise approval status:\n%s", res.stderr)
		}

		var gotEnvHashes map[string]string
		receipt := decodeRunReceipt(t, res.stdout)
		if receipt.RequestID != pending.ID || receipt.ApprovalSource != "human" || receipt.GrantMode != "one_shot" {
			t.Fatalf("unexpected manual approval receipt: %+v", receipt)
		}
		if err := json.Unmarshal([]byte(receipt.Stdout), &gotEnvHashes); err != nil {
			t.Fatalf("parse child stdout: %v (raw=%q)", err, res.stdout)
		}
		if gotEnvHashes["STRIPE_API_KEY"] != sha256Hex("sk_live_super_secret_stripe_key") {
			t.Fatalf("STRIPE_API_KEY sha256 = %q, want %q", gotEnvHashes["STRIPE_API_KEY"], sha256Hex("sk_live_super_secret_stripe_key"))
		}

		mu.Lock()
		sseHits := observedSSE
		waits := append([]string(nil), observedPollWaits...)
		mu.Unlock()
		if sseHits == 0 {
			t.Fatalf("expected SSE endpoint to be used, got sseHits=%d waits=%v", sseHits, waits)
		}
		if len(waits) != 0 {
			t.Fatalf("expected zero long-poll fallbacks when SSE succeeds, got waits=%v", waits)
		}

		events, _ := env.queryAudit("command.completed")
		if len(events) != 1 || events[0].ExitCode == nil || *events[0].ExitCode != 0 {
			t.Fatalf("expected 1 command.completed event with exit_code=0, got %+v", events)
		}
	})

	t.Run("falls back to ?wait=20s long poll across multiple windows when SSE is unavailable", func(t *testing.T) {
		var mu sync.Mutex
		pollCount := 0
		var observedWaits []string
		secondPollCh := make(chan struct{}, 1)

		env := newCLITestEnv(t, testBrokerOpts{
			maxPollWait: 40 * time.Millisecond,
			disableSSE:  true,
			onRequest: func(r *http.Request) {
				if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/requests/") && !strings.HasSuffix(r.URL.Path, "/events") {
					mu.Lock()
					pollCount++
					observedWaits = append(observedWaits, r.URL.Query().Get("wait"))
					c := pollCount
					mu.Unlock()
					if c >= 2 {
						select {
						case secondPollCh <- struct{}{}:
						default:
						}
					}
				}
			},
		})
		t.Setenv("GOATWARDEN_URL", env.server.URL)
		t.Setenv("GOATWARDEN_TOKEN", env.agentKey)

		runCtx, cancelRun := context.WithCancel(context.Background())
		t.Cleanup(cancelRun)

		type cliResult struct {
			stdout string
			stderr string
			err    error
		}
		resCh := make(chan cliResult, 1)
		args := []string{"run", "-s", "prod/MAIN_DB_PASS", "--"}
		args = append(args, helperCommand("dump-env-sha256", "MAIN_DB_PASS")...)
		go func() {
			stdout, stderr, err := runCLI(runCtx, args...)
			resCh <- cliResult{stdout: stdout, stderr: stderr, err: err}
		}()

		pending := env.waitForPendingApproval(3 * time.Second)

		select {
		case <-secondPollCh:
		case <-time.After(3 * time.Second):
			t.Fatalf("expected CLI to fall back and continue polling across multiple poll windows")
		}

		env.decideApproval(pending.ID, "approve", "approved after multiple polls")

		res := <-resCh
		if res.err != nil {
			t.Fatalf("goatwarden run failed after multi-poll approval: %v (stderr=%q)", res.err, res.stderr)
		}
		if !strings.Contains(res.stdout, sha256Hex("pg_prod_super_secret_password")) {
			t.Fatalf("stdout missing injected MAIN_DB_PASS sha256: %q", res.stdout)
		}
		mu.Lock()
		waits := append([]string(nil), observedWaits...)
		mu.Unlock()
		if len(waits) < 2 || waits[0] != "20s" {
			t.Fatalf("expected fallback long-poll waits starting with 20s, got %v", waits)
		}
	})

	t.Run("human denial exits 77 without executing command", func(t *testing.T) {
		env := newCLITestEnv(t, testBrokerOpts{})
		t.Setenv("GOATWARDEN_URL", env.server.URL)
		t.Setenv("GOATWARDEN_TOKEN", env.agentKey)

		runCtx, cancelRun := context.WithCancel(context.Background())
		t.Cleanup(cancelRun)

		type cliResult struct {
			stdout string
			stderr string
			err    error
		}
		resCh := make(chan cliResult, 1)
		args := []string{"run", "-s", "prod/STRIPE_API_KEY", "--"}
		args = append(args, helperCommand("exit", "0", "SHOULD_NOT_RUN")...)
		go func() {
			stdout, stderr, err := runCLI(runCtx, args...)
			resCh <- cliResult{stdout: stdout, stderr: stderr, err: err}
		}()

		pending := env.waitForPendingApproval(3 * time.Second)
		env.decideApproval(pending.ID, "deny", "suspicious command")

		res := <-resCh
		if cli.ExitCode(res.err) != 77 {
			t.Fatalf("ExitCode = %d, want 77 (err=%v, stderr=%q)", cli.ExitCode(res.err), res.err, res.stderr)
		}
		if strings.Contains(res.stdout, "SHOULD_NOT_RUN") {
			t.Fatalf("child command executed despite denial")
		}
		denial := decodeRunReceipt(t, res.stdout)
		if denial.RequestID != pending.ID || denial.Status != "denied" || denial.ErrorCode != "approver_denied" || denial.ExitCode != nil {
			t.Fatalf("unexpected denied receipt: %+v", denial)
		}
		if !strings.Contains(res.stderr, "denied") || !strings.Contains(res.stderr, "suspicious command") {
			t.Errorf("stderr = %q, want denial reason", res.stderr)
		}
	})

	t.Run("policy denial exits 77 without executing command", func(t *testing.T) {
		env := newCLITestEnv(t, testBrokerOpts{})
		t.Setenv("GOATWARDEN_URL", env.server.URL)
		t.Setenv("GOATWARDEN_TOKEN", env.agentKey)

		args := []string{"run", "-s", "restricted/ROOT_KEY", "--"}
		args = append(args, helperCommand("exit", "0", "SHOULD_NOT_RUN")...)
		stdout, stderr, err := runCLI(context.Background(), args...)
		if cli.ExitCode(err) != 77 {
			t.Fatalf("ExitCode = %d, want 77 (err=%v, stderr=%q)", cli.ExitCode(err), err, stderr)
		}
		if strings.Contains(stdout, "SHOULD_NOT_RUN") {
			t.Fatalf("child command executed despite policy denial")
		}
		if want := "goatwarden: access request denied by policy\n"; stderr != want {
			t.Fatalf("stderr = %q, want %q", stderr, want)
		}
	})

	t.Run("cli --timeout elapsed exits 124 without executing command", func(t *testing.T) {
		env := newCLITestEnv(t, testBrokerOpts{})
		t.Setenv("GOATWARDEN_URL", env.server.URL)
		t.Setenv("GOATWARDEN_TOKEN", env.agentKey)

		start := time.Now()
		args := []string{"run", "-s", "prod/STRIPE_API_KEY", "--timeout", "200ms", "--"}
		args = append(args, helperCommand("exit", "0", "SHOULD_NOT_RUN")...)
		stdout, stderr, err := runCLI(context.Background(), args...)
		elapsed := time.Since(start)

		if cli.ExitCode(err) != 124 {
			t.Fatalf("ExitCode = %d, want 124 (err=%v, stderr=%q)", cli.ExitCode(err), err, stderr)
		}
		if elapsed > 3*time.Second {
			t.Fatalf("timeout took %s, expected prompt cancellation around 200ms", elapsed)
		}
		if strings.Contains(stdout, "SHOULD_NOT_RUN") {
			t.Fatalf("child command executed despite timeout")
		}
	})

	t.Run("broker request expiry exits 124 without executing command", func(t *testing.T) {
		env := newCLITestEnv(t, testBrokerOpts{
			requestDefaultTTL: 150 * time.Millisecond,
		})
		t.Setenv("GOATWARDEN_URL", env.server.URL)
		t.Setenv("GOATWARDEN_TOKEN", env.agentKey)

		args := []string{"run", "-s", "prod/STRIPE_API_KEY", "--"}
		args = append(args, helperCommand("exit", "0", "SHOULD_NOT_RUN")...)
		stdout, stderr, err := runCLI(context.Background(), args...)
		if cli.ExitCode(err) != 124 {
			t.Fatalf("ExitCode = %d, want 124 (err=%v, stderr=%q)", cli.ExitCode(err), err, stderr)
		}
		if strings.Contains(stdout, "SHOULD_NOT_RUN") {
			t.Fatalf("child command executed despite expiry")
		}
	})
}

func TestCLIRunChildExitCodeSignalForwardingAndBestEffortComplete(t *testing.T) {
	t.Run("preserves child non-zero exit code and reports completion audit", func(t *testing.T) {
		env := newCLITestEnv(t, testBrokerOpts{})
		t.Setenv("GOATWARDEN_URL", env.server.URL)
		t.Setenv("GOATWARDEN_TOKEN", env.agentKey)

		args := []string{"run", "-s", "dev/REDIS_URL", "--"}
		args = append(args, helperCommand("exit", "42", "hello-stdout", "hello-stderr")...)
		stdout, stderr, err := runCLI(context.Background(), args...)
		if cli.ExitCode(err) != 42 {
			t.Fatalf("ExitCode = %d, want 42 (err=%v)", cli.ExitCode(err), err)
		}
		receipt := decodeRunReceipt(t, stdout)
		if receipt.ExitCode == nil || *receipt.ExitCode != 42 || !strings.Contains(receipt.Stdout, "hello-stdout") ||
			!strings.Contains(receipt.Stderr, "hello-stderr") || strings.Contains(stderr, "hello-stderr") {
			t.Errorf("unexpected nonzero exit receipt or leaked child stderr: %+v, %q", receipt, stderr)
		}

		events, _ := env.queryAudit("command.completed")
		if len(events) != 1 || events[0].ExitCode == nil || *events[0].ExitCode != 42 {
			t.Fatalf("expected command.completed with exit_code=42, got %+v", events)
		}
	})

	t.Run("best-effort complete failure does not mask child exit code", func(t *testing.T) {
		baseEnv := newCLITestEnv(t, testBrokerOpts{})
		// Wrap Broker handler so /complete returns 500 Internal Server Error.
		failCompleteSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/complete") {
				http.Error(w, `{"error":"internal_error","message":"simulated failure"}`, http.StatusInternalServerError)
				return
			}
			baseEnv.apiSrv.Handler().ServeHTTP(w, r)
		}))
		defer failCompleteSrv.Close()

		t.Setenv("GOATWARDEN_URL", failCompleteSrv.URL)
		t.Setenv("GOATWARDEN_TOKEN", baseEnv.agentKey)

		args := []string{"run", "-s", "dev/REDIS_URL", "--"}
		args = append(args, helperCommand("exit", "7", "ok-body")...)
		stdout, _, err := runCLI(context.Background(), args...)
		if cli.ExitCode(err) != 7 {
			t.Fatalf("ExitCode = %d, want 7 even when /complete fails (err=%v)", cli.ExitCode(err), err)
		}
		if !strings.Contains(stdout, "ok-body") {
			t.Errorf("stdout = %q, want ok-body", stdout)
		}
	})

	t.Run("compiled binary forwards SIGTERM to child and preserves exit codes", func(t *testing.T) {
		env := newCLITestEnv(t, testBrokerOpts{})

		binPath := filepath.Join(t.TempDir(), "goatwarden")
		buildCmd := exec.Command("go", "build", "-o", binPath, "../../cmd/goatwarden")
		buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("build goatwarden binary failed: %v\n%s", err, string(out))
		}

		// 1. Verify real binary forwards SIGTERM to child, preserves child's exit code 99,
		//    and reports completion to Broker.
		runArgs := []string{"run", "--stream", "--url", env.server.URL, "--token", env.agentKey, "-s", "dev/REDIS_URL", "--"}
		runArgs = append(runArgs, helperCommand("trap-signal")...)
		cmd := exec.Command(binPath, runArgs...)
		var stdoutBuf, stderrBuf bytes.Buffer
		stdoutPipe, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatalf("stdout pipe: %v", err)
		}
		cmd.Stderr = &stderrBuf

		if err := cmd.Start(); err != nil {
			t.Fatalf("start goatwarden binary: %v", err)
		}

		readyCh := make(chan struct{})
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			buf := make([]byte, 256)
			signaled := false
			for {
				n, rerr := stdoutPipe.Read(buf)
				if n > 0 {
					stdoutBuf.Write(buf[:n])
					if !signaled && strings.Contains(stdoutBuf.String(), "READY") {
						signaled = true
						close(readyCh)
					}
				}
				if rerr != nil {
					return
				}
			}
		}()

		select {
		case <-readyCh:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			t.Fatalf("timed out waiting for child READY (stdout=%q stderr=%q)", stdoutBuf.String(), stderrBuf.String())
		}

		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatalf("send SIGTERM to goatwarden: %v", err)
		}

		<-readDone
		waitErr := cmd.Wait()
		var exitErr *exec.ExitError
		if waitErr == nil || !errorsAsExitError(waitErr, &exitErr) || exitErr.ExitCode() != 99 {
			t.Fatalf("binary wait err = %v, want exit code 99 (stdout=%q stderr=%q)", waitErr, stdoutBuf.String(), stderrBuf.String())
		}
		if !strings.Contains(stdoutBuf.String(), "CAUGHT:terminated") {
			t.Fatalf("child did not receive forwarded SIGTERM; stdout=%q stderr=%q", stdoutBuf.String(), stderrBuf.String())
		}

		events, _ := env.queryAudit("command.completed")
		if len(events) != 1 || events[0].ExitCode == nil || *events[0].ExitCode != 99 {
			t.Fatalf("expected command.completed with exit_code=99 after SIGTERM, got %+v", events)
		}

		// 2. Verify real binary exits 77 on policy denial with clean stderr.
		denyArgs := []string{"run", "--url", env.server.URL, "--token", env.agentKey, "-s", "restricted/ROOT_KEY", "--"}
		denyArgs = append(denyArgs, helperCommand("exit", "0")...)
		denyCmd := exec.Command(binPath, denyArgs...)
		denyOut, denyErr := denyCmd.CombinedOutput()
		if denyErr == nil || !errorsAsExitError(denyErr, &exitErr) || exitErr.ExitCode() != 77 {
			t.Fatalf("policy denial binary exit = %v, want 77 (output=%q)", denyErr, string(denyOut))
		}
	})
}

func errorsAsExitError(err error, target **exec.ExitError) bool {
	if ee, ok := err.(*exec.ExitError); ok {
		*target = ee
		return true
	}
	return false
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestCLIRunStreamingOutputScrubbing(t *testing.T) {
	t.Run("scrubs raw URL-encoded and Base64 variants on stdout and stderr while honoring min length 6 and exit code", func(t *testing.T) {
		const (
			complexSecret = "a?>b>? c=1"
			shortSecret   = "12345"
			exactSix      = "abc123"
		)
		env := newCLITestEnv(t, testBrokerOpts{
			secrets: map[string]map[string]string{
				"dev": {
					"COMPLEX_SECRET": complexSecret,
					"SHORT_SECRET":   shortSecret,
					"EXACT_SIX":      exactSix,
				},
			},
			namespaces: []string{"dev"},
		})
		t.Setenv("GOATWARDEN_URL", env.server.URL)
		t.Setenv("GOATWARDEN_TOKEN", env.agentKey)

		args := []string{
			"run", "--stream",
			"-s", "dev/COMPLEX_SECRET",
			"-s", "dev/SHORT_SECRET",
			"-s", "dev/EXACT_SIX",
			"--",
		}
		args = append(args, helperCommand("leak-variants", "23")...)

		stdout, stderr, err := runCLI(context.Background(), args...)
		if cli.ExitCode(err) != 23 {
			t.Fatalf("ExitCode = %d, want 23 (err=%v, stderr=%q)", cli.ExitCode(err), err, stderr)
		}

		wantLine := "begin raw=[REDACTED] q=[REDACTED] p=[REDACTED] b64std=[REDACTED] b64rawstd=[REDACTED] b64url=[REDACTED] b64rawurl=[REDACTED] short=12345 shortb64=MTIzNDU= six=[REDACTED] end\n"
		if stdout != "STDOUT:"+wantLine {
			t.Errorf("stdout mismatch:\ngot  %q\nwant %q", stdout, "STDOUT:"+wantLine)
		}
		if stderr != "STDERR:"+wantLine {
			t.Errorf("stderr mismatch:\ngot  %q\nwant %q", stderr, "STDERR:"+wantLine)
		}

		// Double-check zero encoded or raw variants of eligible secrets leaked into either stream.
		forbidden := []string{
			complexSecret,
			"a%3F%3Eb%3E%3F+c%3D1",
			"a%3F%3Eb%3E%3F%20c=1",
			"YT8+Yj4/IGM9MQ==",
			"YT8+Yj4/IGM9MQ",
			"YT8-Yj4_IGM9MQ==",
			"YT8-Yj4_IGM9MQ",
			exactSix,
		}
		for _, f := range forbidden {
			if strings.Contains(stdout, f) || strings.Contains(stderr, f) {
				t.Errorf("secret variant %q leaked in output\nstdout=%q\nstderr=%q", f, stdout, stderr)
			}
		}

		events, _ := env.queryAudit("command.completed")
		if len(events) != 1 || events[0].ExitCode == nil || *events[0].ExitCode != 23 {
			t.Fatalf("expected command.completed with exit_code=23, got %+v", events)
		}
	})

	t.Run("scrubs secrets split across OS pipe read chunks and 32KiB boundaries with clean EOF tail flush", func(t *testing.T) {
		const secretVal = "sk_live_super_secret_stripe_key"
		env := newCLITestEnv(t, testBrokerOpts{
			secrets: map[string]map[string]string{
				"dev": {
					"STRIPE_API_KEY": secretVal,
				},
			},
			namespaces: []string{"dev"},
		})
		t.Setenv("GOATWARDEN_URL", env.server.URL)
		t.Setenv("GOATWARDEN_TOKEN", env.agentKey)

		args := []string{"run", "--stream", "-s", "dev/STRIPE_API_KEY", "--"}
		args = append(args, helperCommand("leak-chunked")...)

		stdout, stderr, err := runCLI(context.Background(), args...)
		if err != nil {
			t.Fatalf("goatwarden run failed: %v (stderr=%q)", err, stderr)
		}
		if cli.ExitCode(err) != 0 {
			t.Fatalf("ExitCode = %d, want 0", cli.ExitCode(err))
		}

		pad := strings.Repeat("A", 32*1024-10)
		wantStdout := "chunk-out:[REDACTED]:[REDACTED]:" + pad + "[REDACTED]:tail=" + secretVal[:7]
		wantStderr := "chunk-err:[REDACTED]:[REDACTED]:" + pad + "[REDACTED]:eof=[REDACTED]"
		if stdout != wantStdout {
			t.Errorf("stdout mismatch: len(got)=%d len(want)=%d\ngot prefix=%q suffix=%q",
				len(stdout), len(wantStdout), stdout[:min(60, len(stdout))], stdout[max(0, len(stdout)-60):])
		}
		if stderr != wantStderr {
			t.Errorf("stderr mismatch: len(got)=%d len(want)=%d\ngot prefix=%q suffix=%q",
				len(stderr), len(wantStderr), stderr[:min(60, len(stderr))], stderr[max(0, len(stderr)-60):])
		}
		if strings.Contains(stdout, secretVal) || strings.Contains(stderr, secretVal) {
			t.Errorf("raw secret leaked across chunk boundaries")
		}
	})

	t.Run("dump-env child printing secret and non-secret env vars redacts only secrets", func(t *testing.T) {
		env := newCLITestEnv(t, testBrokerOpts{})
		t.Setenv("GOATWARDEN_URL", env.server.URL)
		t.Setenv("GOATWARDEN_TOKEN", env.agentKey)

		envFilePath := filepath.Join(t.TempDir(), ".env.gw")
		if err := os.WriteFile(envFilePath, []byte("PLAIN_CFG=visible-value\n"), 0o600); err != nil {
			t.Fatalf("write env template: %v", err)
		}

		args := []string{"run", "--stream", "-s", "dev/REDIS_URL", "--env-file", envFilePath, "--"}
		args = append(args, helperCommand("dump-env", "REDIS_URL", "PLAIN_CFG")...)

		stdout, stderr, err := runCLI(context.Background(), args...)
		if err != nil {
			t.Fatalf("goatwarden run failed: %v (stderr=%q)", err, stderr)
		}

		var got map[string]string
		if err := json.Unmarshal([]byte(stdout), &got); err != nil {
			t.Fatalf("unmarshal stdout: %v\nraw=%q", err, stdout)
		}
		if got["REDIS_URL"] != "[REDACTED]" {
			t.Errorf("REDIS_URL stdout = %q, want [REDACTED]", got["REDIS_URL"])
		}
		if got["PLAIN_CFG"] != "visible-value" {
			t.Errorf("PLAIN_CFG stdout = %q, want visible-value", got["PLAIN_CFG"])
		}
	})
}
