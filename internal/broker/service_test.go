package broker_test

import (
	"context"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/policy"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/store/entstore"
)

func TestServicePureDomainLifecycleWithoutHTTP(t *testing.T) {
	ctx := context.Background()
	st, err := entstore.OpenSQLite(ctx, filepath.Join(t.TempDir(), "service.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	eng, err := policy.NewEngine([]policy.Rule{
		{
			Name:       "prod-requires-approval",
			SecretRefs: []string{"prod/*"},
			Modes:      []string{policy.ModeCLI},
			Effect:     policy.DecisionRequireApproval,
		},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	clk := clock.NewFake(time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))
	svc, err := broker.New(broker.Options{
		Store:      st,
		Provider:   provider.NewMemoryProvider(map[string]map[string]string{"prod": {"API_KEY": "sk_domain_only_999"}}),
		Policy:     eng,
		Namespaces: []string{"prod"},
		Clock:      clk,
		Logger:     slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Approvers:  []config.ApproverConfig{{ID: "alice", Token: "tok-alice"}},
	})
	if err != nil {
		t.Fatalf("broker.New: %v", err)
	}

	created, err := svc.CreateAgent(ctx, broker.CreateAgentInput{
		Name:       "domain-agent",
		Tags:       []string{"prod"},
		ApproverID: "alice",
		ClientIP:   "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}

	ag, err := svc.AuthenticateAgent(ctx, created.APIKey)
	if err != nil {
		t.Fatalf("AuthenticateAgent: %v", err)
	}

	req, err := svc.CreateRequest(ctx, ag, broker.CreateRequestInput{
		SecretRefs: []string{"prod/API_KEY"},
		Mode:       "cli",
		Command:    []string{"./deploy.sh"},
		Reason:     "release",
		ClientIP:   "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("CreateRequest: %v", err)
	}
	if req.Status != "pending" {
		t.Fatalf("expected pending request, got %q", req.Status)
	}

	approved, err := svc.ApproveRequest(ctx, req.ID, "alice", "lgtm", "127.0.0.1", broker.ApproveOptions{})
	if err != nil {
		t.Fatalf("ApproveRequest: %v", err)
	}
	if approved.Status != "approved" || approved.Grant == nil {
		t.Fatalf("expected approved request with grant, got %+v", approved)
	}

	secrets, err := svc.RedeemRequest(ctx, ag, req.ID, "127.0.0.1")
	if err != nil {
		t.Fatalf("RedeemRequest: %v", err)
	}
	if secrets["prod/API_KEY"] != "sk_domain_only_999" {
		t.Fatalf("unexpected redeemed secrets: %+v", secrets)
	}

	if _, err := svc.RedeemRequest(ctx, ag, req.ID, "127.0.0.1"); !errors.Is(err, broker.ErrGrantNotRedeemable) {
		t.Fatalf("expected ErrGrantNotRedeemable on second redeem, got %v", err)
	}
}

func TestBackendLayerImportBoundaries(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	checkDir := func(relDir string, forbiddenPrefixes []string, skipTests bool) {
		t.Helper()
		dir := filepath.Join(repoRoot, relDir)
		fset := token.NewFileSet()
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				// Do not descend into subpackages when checking parent package boundaries.
				if path != dir && relDir == "internal/store" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") {
				return nil
			}
			if skipTests && strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if parseErr != nil {
				return parseErr
			}
			relPath, _ := filepath.Rel(repoRoot, path)
			for _, imp := range file.Imports {
				impPath := strings.Trim(imp.Path.Value, `"`)
				for _, forbidden := range forbiddenPrefixes {
					if impPath == forbidden || strings.HasPrefix(impPath, forbidden+"/") {
						t.Errorf("layer boundary violation in %s: forbidden import %q", relPath, impPath)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", relDir, err)
		}
	}

	const (
		entPkg  = "github.com/goatwarden/goatwarden/internal/ent"
		echoPkg = "github.com/labstack/echo"
	)

	// Domain service must remain free of HTTP framework (echo) and ORM (ent).
	checkDir("internal/broker", []string{entPkg, echoPkg}, false)
	// Store interfaces/models must remain free of ORM (ent) and HTTP framework (echo).
	checkDir("internal/store", []string{entPkg, echoPkg}, false)
	// Transport, IMChannel, WebUI, CLI, and deploy layers must never import internal/ent directly.
	checkDir("internal/api", []string{entPkg}, false)
	checkDir("internal/imchannel", []string{entPkg}, false)
	checkDir("internal/webui", []string{entPkg}, false)
	checkDir("internal/cli", []string{entPkg}, false)
	checkDir("deploy", []string{entPkg}, false)
}
