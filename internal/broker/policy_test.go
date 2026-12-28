package broker_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/policy"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/store/entstore"
)

func TestServiceUsesCompletePolicyResult(t *testing.T) {
	for _, tc := range []struct {
		name           string
		result         policy.EvalResult
		wantStatus     string
		wantTTLSeconds int
	}{
		{"deny", policy.EvalResult{Decision: policy.DecisionDeny}, "", 0},
		{"auto approve", policy.EvalResult{Decision: policy.DecisionAutoApprove, AllowLease: true}, "approved", 0},
		{"approval forbids lease", policy.EvalResult{Decision: policy.DecisionRequireApproval, MaxLeaseTTL: 3 * time.Minute}, "pending", 0},
		{"policy caps lease", policy.EvalResult{Decision: policy.DecisionRequireApproval, AllowLease: true, MaxLeaseTTL: 3 * time.Minute}, "pending", 180},
		{"broker caps lease", policy.EvalResult{Decision: policy.DecisionRequireApproval, AllowLease: true, MaxLeaseTTL: 10 * time.Minute}, "pending", 300},
		{"uncapped policy uses broker cap", policy.EvalResult{Decision: policy.DecisionRequireApproval, AllowLease: true}, "pending", 300},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			st, err := entstore.OpenSQLite(ctx, filepath.Join(t.TempDir(), "policy.db"))
			if err != nil {
				t.Fatalf("OpenSQLite: %v", err)
			}
			t.Cleanup(func() { _ = st.Close() })
			clk := clock.NewFake(time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))
			svc, err := broker.New(broker.Options{
				Store:       st,
				Provider:    provider.NewMemoryProvider(map[string]map[string]string{"prod": {"KEY": "test-secret"}}),
				Policy:      fixedPolicyResult{result: tc.result},
				Clock:       clk,
				Logger:      slog.New(slog.NewJSONHandler(io.Discard, nil)),
				Approvers:   []config.ApproverConfig{{ID: "alice", Token: "test-approver"}},
				LeaseMaxTTL: 5 * time.Minute,
			})
			if err != nil {
				t.Fatalf("broker.New: %v", err)
			}
			created, err := svc.CreateAgent(ctx, broker.CreateAgentInput{Name: "policy-agent", ApproverID: "alice"})
			if err != nil {
				t.Fatalf("CreateAgent: %v", err)
			}
			ag, err := svc.AuthenticateAgent(ctx, created.APIKey)
			if err != nil {
				t.Fatalf("AuthenticateAgent: %v", err)
			}
			req, err := svc.CreateRequest(ctx, ag, broker.CreateRequestInput{
				SecretRefs: []string{"prod/KEY"}, Mode: policy.ModeCLI, Command: []string{"psql"}, ClientIP: "127.0.0.1",
			})
			if tc.result.Decision == policy.DecisionDeny {
				if !errors.Is(err, broker.ErrPolicyDenied) || req == nil || req.ID == "" || req.Status != "denied" || req.Grant != nil {
					t.Fatalf("CreateRequest = %+v, %v, want a traceable denial without a grant", req, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("CreateRequest: %v", err)
			}
			if req.Status != tc.wantStatus {
				t.Fatalf("request status = %q, want %q", req.Status, tc.wantStatus)
			}
			if tc.wantStatus == "approved" {
				if req.Grant == nil || req.Grant.Mode != "one_shot" {
					t.Fatalf("auto approval should issue one_shot Grant, got %+v", req.Grant)
				}
				return
			}
			assertLeasePolicy := func(view *broker.AccessRequestView) {
				t.Helper()
				if view.AllowLease != tc.result.AllowLease || view.MaxLeaseTTLSeconds != tc.wantTTLSeconds {
					t.Fatalf("Lease metadata = (%t, %d), want (%t, %d)", view.AllowLease, view.MaxLeaseTTLSeconds, tc.result.AllowLease, tc.wantTTLSeconds)
				}
			}
			assertLeasePolicy(req)
			approval, err := svc.GetApproval(ctx, req.ID)
			if err != nil {
				t.Fatalf("GetApproval: %v", err)
			}
			assertLeasePolicy(approval)
			approvals, err := svc.ListApprovals(ctx, "pending")
			if err != nil || len(approvals) != 1 {
				t.Fatalf("ListApprovals = %+v, %v, want one pending request", approvals, err)
			}
			assertLeasePolicy(&approvals[0])

			approved, err := svc.ApproveRequest(ctx, req.ID, "alice", "", "127.0.0.1", broker.ApproveOptions{GrantMode: "lease", LeaseTTL: time.Hour})
			if !tc.result.AllowLease {
				if !errors.Is(err, broker.ErrInvalidInput) {
					t.Fatalf("ApproveRequest should reject Lease, got %+v, %v", approved, err)
				}
				pending, err := svc.GetApproval(ctx, req.ID)
				if err != nil || pending.Status != "pending" || pending.Grant != nil {
					t.Fatalf("rejected Lease should leave request pending, got %+v, %v", pending, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ApproveRequest: %v", err)
			}
			if approved.Status != "approved" || approved.Grant == nil || approved.Grant.Mode != "lease" {
				t.Fatalf("expected approved request with Lease, got %+v", approved)
			}
			if wantExpiry := clk.Now().Add(time.Duration(tc.wantTTLSeconds) * time.Second); !approved.Grant.ExpiresAt.Equal(wantExpiry) {
				t.Fatalf("Lease expiry = %s, want %s", approved.Grant.ExpiresAt, wantExpiry)
			}
		})
	}
}

type fixedPolicyResult struct {
	result policy.EvalResult
}

func (p fixedPolicyResult) EvaluateDetail(policy.EvalInput) policy.EvalResult {
	return p.result
}

func (fixedPolicyResult) EvaluateDiscovery(policy.AgentContext, string) policy.Decision {
	return policy.DecisionDeny
}
