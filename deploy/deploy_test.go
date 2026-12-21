package deploy_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/goatwarden/goatwarden/internal/cli"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/policy"
	"github.com/goatwarden/goatwarden/internal/store/entstore"
	"go.yaml.in/yaml/v3"
)

const sampleConfigPath = "goatwarden.example.yaml"

func TestSampleBrokerConfigBootsRealBroker(t *testing.T) {
	raw, err := os.ReadFile(sampleConfigPath)
	if err != nil {
		t.Fatalf("read sample broker config %q: %v", sampleConfigPath, err)
	}

	if _, err := config.Load(sampleConfigPath); err == nil || !strings.Contains(err.Error(), "example value") {
		t.Fatalf("unconfigured sample should fail on placeholder credentials, got %v", err)
	}
	configured := strings.NewReplacer(
		"replace-with-32-byte-random-hex-session-secret", "test-only-session-secret-0123456789",
		"replace-with-strong-random-approver-token", "test-only-approver-token-0123456789",
		"replace-with-infisical-universal-auth-client-id", "test-client-id",
		"replace-with-infisical-universal-auth-client-secret", "test-client-secret",
		"00000000-0000-0000-0000-000000000000", "00000000-0000-0000-0000-000000000001",
	).Replace(string(raw))
	cfg, err := config.Parse([]byte(configured))
	if err != nil {
		t.Fatalf("parse configured sample %q: %v", sampleConfigPath, err)
	}

	if cfg.Database.Path != "/data/goatwarden.db" {
		t.Fatalf("database.path = %q, want %q", cfg.Database.Path, "/data/goatwarden.db")
	}
	if cfg.Provider.Type != "infisical" {
		t.Fatalf("provider.type = %q, want %q", cfg.Provider.Type, "infisical")
	}
	if !strings.HasPrefix(cfg.Provider.Infisical.BaseURL, "http://infisical:") {
		t.Fatalf("provider.infisical.base_url = %q, want internal infisical service URL", cfg.Provider.Infisical.BaseURL)
	}
	if len(cfg.Provider.Namespaces) < 2 {
		t.Fatalf("expected at least 2 sample Namespaces, got %d", len(cfg.Provider.Namespaces))
	}
	if len(cfg.Approvers) == 0 {
		t.Fatalf("expected at least 1 sample Approver")
	}
	if len(cfg.Policy.Rules) < 3 {
		t.Fatalf("expected at least 3 sample Policy Rules, got %d", len(cfg.Policy.Rules))
	}

	// Verify sample Policy Rules cover deny, auto_approve, and require_approval.
	seenEffects := make(map[policy.Decision]bool)
	for _, r := range cfg.Policy.Rules {
		seenEffects[policy.Decision(r.Effect)] = true
	}
	for _, want := range []policy.Decision{
		policy.DecisionDeny,
		policy.DecisionAutoApprove,
		policy.DecisionRequireApproval,
	} {
		if !seenEffects[want] {
			t.Fatalf("sample Policy Rules missing effect %q (seen: %v)", want, seenEffects)
		}
	}

	if len(cfg.Notifiers.Webhooks) != 0 || cfg.Notifiers.Telegram != nil || cfg.Notifiers.Feishu != nil {
		t.Fatal("sample Notifiers must be disabled by default")
	}

	// Boot a real Broker backed by a temporary SQLite database using the sample config.
	st, err := entstore.OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "goatwarden.db"))
	if err != nil {
		t.Fatalf("entstore.OpenSQLite failed: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	apiSrv, err := cli.BuildServer(cfg, st, clock.RealClock{}, logger)
	if err != nil {
		t.Fatalf("cli.BuildServer failed with sample config: %v", err)
	}

	srv := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(srv.Close)

	// 1. /healthz responds 200 OK.
	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz status = %d, want 200", resp.StatusCode)
	}
	var health map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&health); err != nil || health["status"] != "ok" {
		t.Fatalf("GET /healthz body = %v (err=%v), want status=ok", health, err)
	}

	// 2. /login Web UI responds 200 OK.
	loginResp, err := http.Get(srv.URL + "/login")
	if err != nil {
		t.Fatalf("GET /login: %v", err)
	}
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /login status = %d, want 200", loginResp.StatusCode)
	}

	// 3. /v1/approvals enforces Approver authentication and accepts the configured sample Approver token.
	unauthResp, err := http.Get(srv.URL + "/v1/approvals")
	if err != nil {
		t.Fatalf("GET /v1/approvals (unauth): %v", err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET /v1/approvals (unauth) status = %d, want 401", unauthResp.StatusCode)
	}

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/v1/approvals", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Approvers[0].Token)
	authResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /v1/approvals (authed): %v", err)
	}
	authResp.Body.Close()
	if authResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/approvals (authed) status = %d, want 200", authResp.StatusCode)
	}

	// 4. POST /v1/admin/agents succeeds end-to-end against the SQLite DB.
	createReq, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/admin/agents", strings.NewReader(`{"name":"smoke-agent","tags":["dev"]}`))
	if err != nil {
		t.Fatalf("new create agent request: %v", err)
	}
	createReq.Header.Set("Authorization", "Bearer "+cfg.Approvers[0].Token)
	createReq.Header.Set("Content-Type", "application/json")
	createResp, err := http.DefaultClient.Do(createReq)
	if err != nil {
		t.Fatalf("POST /v1/admin/agents: %v", err)
	}
	createResp.Body.Close()
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /v1/admin/agents status = %d, want 201", createResp.StatusCode)
	}
}

func TestDockerfileMultiStageStaticNonRootBuild(t *testing.T) {
	goModBytes, err := os.ReadFile(filepath.Join("..", "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	goVerMatch := regexp.MustCompile(`(?m)^go\s+(\d+)\.(\d+)`).FindStringSubmatch(string(goModBytes))
	if len(goVerMatch) < 3 {
		t.Fatalf("could not parse go version from go.mod")
	}
	wantGoMajorMinor := goVerMatch[1] + "." + goVerMatch[2]
	major, _ := strconv.Atoi(goVerMatch[1])
	minor, _ := strconv.Atoi(goVerMatch[2])
	if major < 1 || (major == 1 && minor < 27) {
		t.Fatalf("go.mod Go version = %s, want >= 1.27", wantGoMajorMinor)
	}

	raw, err := os.ReadFile(filepath.Join("..", "Dockerfile"))
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	content := string(raw)

	fromLines := regexp.MustCompile(`(?im)^FROM\s+.+$`).FindAllString(content, -1)
	if len(fromLines) < 2 {
		t.Fatalf("Dockerfile must be multi-stage (>=2 FROM directives), found %d", len(fromLines))
	}

	wantBuilderPrefix := "golang:" + wantGoMajorMinor
	if !strings.Contains(fromLines[0], wantBuilderPrefix) {
		t.Fatalf("builder stage %q must match go.mod Go version (%q)", fromLines[0], wantBuilderPrefix)
	}

	if !strings.Contains(content, "CGO_ENABLED=0") {
		t.Fatalf("Dockerfile must build a static binary with CGO_ENABLED=0")
	}
	if !strings.Contains(content, "./cmd/goatwarden") {
		t.Fatalf("Dockerfile must build ./cmd/goatwarden")
	}

	// Verify runtime stage copies binary from builder stage and runs non-root.
	finalStageIdx := strings.LastIndex(content, fromLines[len(fromLines)-1])
	finalStage := content[finalStageIdx:]

	if !strings.Contains(finalStage, "COPY --from=") {
		t.Fatalf("final stage must copy compiled binary from builder stage")
	}

	userMatches := regexp.MustCompile(`(?im)^USER\s+(\S+)`).FindAllStringSubmatch(finalStage, -1)
	if len(userMatches) == 0 {
		t.Fatalf("final stage must specify a non-root USER")
	}
	finalUser := strings.ToLower(strings.TrimSpace(userMatches[len(userMatches)-1][1]))
	if finalUser == "root" || finalUser == "0" || strings.HasPrefix(finalUser, "0:") || strings.HasPrefix(finalUser, "root:") {
		t.Fatalf("final stage USER must be non-root, got %q", finalUser)
	}

	if !regexp.MustCompile(`(?im)^VOLUME\s+.*\/data`).MatchString(finalStage) {
		t.Fatalf("final stage must declare /data VOLUME for persisted SQLite storage")
	}
	if !regexp.MustCompile(`(?im)^EXPOSE\s+8080\b`).MatchString(finalStage) {
		t.Fatalf("final stage must EXPOSE 8080")
	}
	if !strings.Contains(finalStage, "/etc/goatwarden/goatwarden.yaml") {
		t.Fatalf("final stage must default to /etc/goatwarden/goatwarden.yaml config path")
	}
}

type composeFile struct {
	Services map[string]composeService `yaml:"services"`
	Networks map[string]composeNetwork `yaml:"networks"`
	Volumes  map[string]any            `yaml:"volumes"`
}

type composeService struct {
	Image    string   `yaml:"image"`
	Build    any      `yaml:"build"`
	Ports    []string `yaml:"ports"`
	Volumes  []string `yaml:"volumes"`
	Networks []string `yaml:"networks"`
}

type composeNetwork struct {
	Internal bool `yaml:"internal"`
}

func TestDockerComposeInternalNetworkIsolation(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "docker-compose.yml"))
	if err != nil {
		t.Fatalf("read docker-compose.yml: %v", err)
	}

	var cf composeFile
	if err := yaml.Unmarshal(raw, &cf); err != nil {
		t.Fatalf("parse docker-compose.yml: %v", err)
	}

	for _, required := range []string{"caddy", "goatwarden", "infisical"} {
		if _, ok := cf.Services[required]; !ok {
			t.Fatalf("docker-compose.yml missing required service %q", required)
		}
	}

	// Identify internal-only networks (internal: true).
	internalNets := make(map[string]bool)
	for name, net := range cf.Networks {
		if net.Internal {
			internalNets[name] = true
		}
	}
	if len(internalNets) == 0 {
		t.Fatalf("docker-compose.yml must define at least one internal: true Docker network")
	}

	// Verify ONLY caddy publishes host ports, and all other services publish zero ports.
	for name, svc := range cf.Services {
		if name == "caddy" {
			if len(svc.Ports) == 0 {
				t.Fatalf("caddy service must publish HTTPS/HTTP ports")
			}
			joined := strings.Join(svc.Ports, ",")
			if !strings.Contains(joined, "80:80") || !strings.Contains(joined, "443:443") {
				t.Fatalf("caddy ports %v must publish 80:80 and 443:443", svc.Ports)
			}
			continue
		}
		if len(svc.Ports) > 0 {
			t.Fatalf("service %q must not publish host ports, got %v", name, svc.Ports)
		}
	}

	// Verify goatwarden and infisical live strictly on internal: true Docker network(s)
	// and share at least one internal network with each other and caddy.
	for _, svcName := range []string{"goatwarden", "infisical"} {
		svc := cf.Services[svcName]
		if len(svc.Networks) == 0 {
			t.Fatalf("service %q must attach to an internal Docker network", svcName)
		}
		for _, n := range svc.Networks {
			if !internalNets[n] {
				t.Fatalf("service %q attaches to non-internal network %q; must be strictly isolated on internal: true network", svcName, n)
			}
		}
	}

	// Verify caddy bridges an external network and the internal network shared with goatwarden & infisical.
	caddySvc := cf.Services["caddy"]
	caddyHasInternal := false
	caddyHasExternal := false
	for _, n := range caddySvc.Networks {
		if internalNets[n] {
			caddyHasInternal = true
		} else {
			caddyHasExternal = true
		}
	}
	if !caddyHasInternal || !caddyHasExternal {
		t.Fatalf("caddy networks %v must include both an external edge network and an internal network", caddySvc.Networks)
	}

	// Verify goatwarden mounts a persistent named SQLite volume at /data and its config read-only.
	gwSvc := cf.Services["goatwarden"]
	hasPersistentDataVol := false
	hasConfigMount := false
	for _, vol := range gwSvc.Volumes {
		if strings.HasSuffix(vol, ":/etc/goatwarden/goatwarden.yaml:ro") {
			hasConfigMount = true
			continue
		}
		parts := strings.Split(vol, ":")
		if len(parts) < 2 {
			continue
		}
		src, dst := parts[0], parts[1]
		if dst == "/data" {
			if _, declared := cf.Volumes[src]; declared {
				hasPersistentDataVol = true
			}
		}
	}
	if !hasPersistentDataVol {
		t.Fatalf("goatwarden must mount a declared named persistent volume at /data; volumes=%v top-level=%v", gwSvc.Volumes, cf.Volumes)
	}
	if !hasConfigMount {
		t.Fatalf("goatwarden must mount Broker YAML config read-only at /etc/goatwarden/goatwarden.yaml:ro; volumes=%v", gwSvc.Volumes)
	}

	// Verify caddy mounts ./Caddyfile read-only.
	hasCaddyfile := false
	for _, vol := range caddySvc.Volumes {
		if vol == "./Caddyfile:/etc/caddy/Caddyfile:ro" {
			hasCaddyfile = true
			break
		}
	}
	if !hasCaddyfile {
		t.Fatalf("caddy must mount ./Caddyfile:/etc/caddy/Caddyfile:ro; volumes=%v", caddySvc.Volumes)
	}
}

func TestCaddyfileDualDomainAndCIDRRestrictions(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "Caddyfile"))
	if err != nil {
		t.Fatalf("read Caddyfile: %v", err)
	}
	content := string(raw)

	// Check balanced braces on active (non-comment) lines, ignoring Caddy {$VAR} placeholders.
	braceDepth := 0
	placeholderRe := regexp.MustCompile(`\{\$[A-Za-z0-9_]+(?::[^}]*)?\}`)
	for i, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if idx := strings.Index(trimmed, " #"); idx >= 0 {
			trimmed = trimmed[:idx]
		}
		cleaned := placeholderRe.ReplaceAllString(trimmed, "")
		braceDepth += strings.Count(cleaned, "{")
		braceDepth -= strings.Count(cleaned, "}")
		if braceDepth < 0 {
			t.Fatalf("Caddyfile line %d has unmatched closing brace: %q", i+1, line)
		}
	}
	if braceDepth != 0 {
		t.Fatalf("Caddyfile has unbalanced braces (final depth=%d)", braceDepth)
	}

	// Locate the two separate active (non-comment) site block headers.
	infLoc := regexp.MustCompile(`(?m)^\{\$INFISICAL_DOMAIN[^}]*\}\s*\{`).FindStringIndex(content)
	gwLoc := regexp.MustCompile(`(?m)^\{\$GOATWARDEN_DOMAIN[^}]*\}\s*\{`).FindStringIndex(content)
	if infLoc == nil {
		t.Fatalf("Caddyfile must configure an active site block for {$INFISICAL_DOMAIN}")
	}
	if gwLoc == nil {
		t.Fatalf("Caddyfile must configure an active site block for {$GOATWARDEN_DOMAIN}")
	}
	infIdx, gwIdx := infLoc[0], gwLoc[0]

	var infBlock, gwBlock string
	if infIdx < gwIdx {
		infBlock = content[infIdx:gwIdx]
		gwBlock = content[gwIdx:]
	} else {
		gwBlock = content[gwIdx:infIdx]
		infBlock = content[infIdx:]
	}

	if !strings.Contains(infBlock, "reverse_proxy infisical:8080") {
		t.Fatalf("Infisical site block must transparently reverse_proxy directly to infisical:8080")
	}
	if strings.Contains(infBlock, "goatwarden:8080") {
		t.Fatalf("Infisical site block must not intercept traffic through goatwarden")
	}
	if !strings.Contains(gwBlock, "reverse_proxy goatwarden:8080") {
		t.Fatalf("Goatwarden site block must reverse_proxy to goatwarden:8080")
	}

	// Verify commented, ready-to-enable private LAN / Tailscale CIDR restrictions on admin/approval/audit paths.
	requiredTokens := []string{
		"remote_ip",
		"100.64.0.0/10",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"/v1/admin/*",
		"/v1/approvals/*",
		"/approvals/*",
		"/audit",
	}
	for _, tok := range requiredTokens {
		if !strings.Contains(gwBlock, tok) {
			t.Fatalf("Goatwarden Caddyfile site block missing required CIDR restriction token %q", tok)
		}
	}

	// Confirm the CIDR restriction snippet is commented out by default (ready-to-enable)
	// so first-time deployments do not lock themselves out before customizing CIDRs.
	hasCommentedRemoteIP := false
	for _, line := range strings.Split(gwBlock, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") && strings.Contains(trimmed, "remote_ip") {
			hasCommentedRemoteIP = true
			break
		}
	}
	if !hasCommentedRemoteIP {
		t.Fatalf("expected commented, ready-to-enable remote_ip restriction example in Goatwarden site block")
	}
}

func TestDeploymentQuickstartReferencesBundleConsistently(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "docs", "deployment.md"))
	if err != nil {
		t.Fatalf("read docs/deployment.md: %v", err)
	}
	content := string(raw)

	for _, ref := range []string{
		"Dockerfile",
		"docker-compose.yml",
		"Caddyfile",
		"deploy/goatwarden.example.yaml",
		".env.example",
		"/healthz",
		"/v1/admin/agents",
		"goatwarden list",
		"goatwarden run",
	} {
		if !strings.Contains(content, ref) {
			t.Fatalf("docs/deployment.md missing expected reference %q", ref)
		}
	}
}
