package broker_test

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/policy"
	"github.com/goatwarden/goatwarden/internal/provider/local"
	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/goatwarden/goatwarden/internal/store/entstore"
)

func localBroker(t *testing.T) (*broker.Service, *local.Provider) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := entstore.OpenSQLite(ctx, filepath.Join(dir, "broker.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	clk := clock.NewFake(time.Date(2026, 12, 21, 10, 0, 1, 0, time.UTC))
	p, err := local.Open(ctx, local.Options{Path: filepath.Join(dir, "secrets.db"), Key: []byte(strings.Repeat("k", 32)), Namespaces: []string{"prod"}, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	engine, err := policy.NewEngine([]policy.Rule{{Name: "approved", SecretRefs: []string{"prod/*"}, Modes: []string{"api"}, Effect: policy.DecisionAutoApprove}})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := broker.New(broker.Options{Store: st, Provider: p, Policy: engine, Namespaces: []string{"prod"}, Clock: clk, Approvers: []config.ApproverConfig{{ID: "alice", Token: "test-approver"}}})
	if err != nil {
		t.Fatal(err)
	}
	return svc, p
}

func TestLocalBrokerManagementAndVersionedRedemptionAudit(t *testing.T) {
	ctx := context.Background()
	svc, _ := localBroker(t)
	actor := local.Actor{Type: store.AuditActorTypeApprover, ID: "alice", Source: "api", ClientIP: "127.0.0.1"}
	zero := int64(0)
	secret := "test-local-password-value-never-audited"
	result, err := svc.SetLocalSecret(ctx, actor, local.Entry{SecretRef: "prod/KEY", Kind: local.KindSecret, Value: secret, ExpectedVersion: &zero})
	if err != nil || result.Version != 1 {
		t.Fatalf("create: %+v %v", result, err)
	}
	agent, err := svc.CreateAgent(ctx, broker.CreateAgentInput{Name: "local-agent", ApproverID: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := svc.AuthenticateAgent(ctx, agent.APIKey)
	if err != nil {
		t.Fatal(err)
	}
	discovered, err := svc.ListSecrets(ctx, ag, "127.0.0.1")
	if err != nil || len(discovered) != 1 {
		t.Fatalf("local discovery: %v", err)
	}
	request, err := svc.CreateRequest(ctx, ag, broker.CreateRequestInput{SecretRefs: []string{"prod/KEY"}, Mode: "api", Action: "read"})
	if err != nil {
		t.Fatal(err)
	}
	values, err := svc.RedeemRequest(ctx, ag, request.ID, "127.0.0.1")
	if err != nil || values["prod/KEY"] != secret {
		t.Fatalf("redemption failed: %v", err)
	}
	clear(values)
	if _, err := svc.RedeemRequest(ctx, ag, request.ID, "127.0.0.1"); !errors.Is(err, broker.ErrGrantNotRedeemable) {
		t.Fatalf("second redemption: %v", err)
	}
	audit, err := svc.QueryAuditEvents(ctx, broker.AuditFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	var versioned, failed, discovery bool
	for _, event := range audit.Events {
		if event.EventType == "secret.listed" && event.ActorType == "agent" && event.ActorID == ag.ID && event.ClientIP != nil && *event.ClientIP == "127.0.0.1" {
			discovery = true
		}
		if event.EventType == broker.AuditEventGrantRedeemed {
			_, versioned = event.Metadata["local_versions"]
		}
		if event.EventType == "secret.redemption_failed" {
			failed = event.RequestID != nil && *event.RequestID == request.ID
		}
	}
	if !versioned || !failed || !discovery {
		t.Fatalf("versioned, failure or discovery audits missing: %v %v %v", versioned, failed, discovery)
	}
	raw, _ := json.Marshal(audit)
	if strings.Contains(string(raw), secret) {
		t.Fatal("secret in audit")
	}
	chain, err := svc.VerifyAuditChain(ctx)
	if err != nil || !chain.Valid {
		t.Fatalf("chain: %+v %v", chain, err)
	}
}

func TestLocalBrokerRejectsUntrustedActorsAndUnsafeReferences(t *testing.T) {
	ctx := context.Background()
	svc, _ := localBroker(t)
	input := "malformed-secret-input@do-not-echo"
	if _, err := svc.ListLocalSecrets(ctx, local.Actor{Type: store.AuditActorTypeApprover, ID: input, Source: "spoofed", ClientIP: input}, "prod", input); !errors.Is(err, broker.ErrUnauthorized) {
		t.Fatalf("untrusted actor: %v", err)
	}
	agent, err := svc.CreateAgent(ctx, broker.CreateAgentInput{Name: "local-invalid-agent", ApproverID: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := svc.AuthenticateAgent(ctx, agent.APIKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateRequest(ctx, ag, broker.CreateRequestInput{SecretRefs: []string{input}, Mode: "api", Action: "read"}); !errors.Is(err, broker.ErrInvalidInput) {
		t.Fatalf("unsafe reference: %v", err)
	}
	if _, err := svc.RedeemRequest(ctx, ag, input, input); err == nil {
		t.Fatal("invalid request id accepted")
	}
	audit, err := svc.QueryAuditEvents(ctx, broker.AuditFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(audit)
	if strings.Contains(string(raw), input) || strings.Contains(string(raw), "spoofed") {
		t.Fatal("unsafe input leaked to audit")
	}
}
