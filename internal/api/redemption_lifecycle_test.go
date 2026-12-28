package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/api"
	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/policy"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/store"
)

type gatedSecretProvider struct {
	provider.SecretProvider
	started chan struct{}
	proceed chan struct{}
}

func (p gatedSecretProvider) FetchSecrets(ctx context.Context, namespace string, keys []string) (map[string]string, error) {
	close(p.started)
	select {
	case <-p.proceed:
		return p.SecretProvider.FetchSecrets(ctx, namespace, keys)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestRedemptionRevalidatesBeforeCommitting(t *testing.T) {
	for _, name := range []string{"grant expired", "agent revoked"} {
		t.Run(name, func(t *testing.T) {
			h := newTestHarness(t, map[string]map[string]string{"prod": {"KEY": "fixture-value"}})
			agentID, key := h.createAgent("runner")
			requestID := h.createAutoApprovedRequest(key, []string{"prod/KEY"})
			path := "/v1/requests/" + requestID + "/redeem"
			p := gatedSecretProvider{h.provider, make(chan struct{}), make(chan struct{})}
			svc, err := broker.New(broker.Options{Store: h.store, Provider: p, Clock: h.clock, Policy: redemptionPolicy(t, policy.DecisionAutoApprove)})
			if err != nil {
				t.Fatal(err)
			}
			apiSrv, err := api.New(svc, api.Options{})
			if err != nil {
				t.Fatal(err)
			}
			finishFetch := sync.OnceFunc(func() { close(p.proceed) })
			defer finishFetch()

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, path, nil)
			req.Header.Set("Authorization", "Bearer "+key)
			rec := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				defer close(done)
				apiSrv.Handler().ServeHTTP(rec, req)
			}()

			select {
			case <-p.started:
			case <-ctx.Done():
				t.Fatal("provider fetch did not start")
			}
			assertUnused := func() {
				t.Helper()
				g, err := h.store.GetLatestGrantForRequest(ctx, requestID, agentID)
				if err != nil || g.RemainingUses != 1 || g.ConsumedAt != nil {
					t.Fatalf("expected unconsumed Grant, got %v (err=%v)", g, err)
				}
			}
			assertUnused()

			if name == "grant expired" {
				h.clock.Advance(time.Minute)
			} else {
				resp, _ := h.doJSON(http.MethodPost, "/v1/admin/agents/"+agentID+"/revoke", testApproverToken, nil)
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("revoke Agent: HTTP %d", resp.StatusCode)
				}
			}

			finishFetch()
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("redemption did not finish")
			}
			if rec.Code != http.StatusConflict {
				t.Fatalf("expected no redemption after %s, got HTTP %d", name, rec.Code)
			}
			assertUnused()
			if count := len(h.auditEventsAsc("grant.redeemed")); count != 0 {
				t.Fatalf("expected no redemption Audit Event, got %d", count)
			}
		})
	}
}

func redemptionPolicy(t *testing.T, effect policy.Decision) policy.Evaluator {
	t.Helper()
	engine, err := policy.NewEngine([]policy.Rule{{Name: "test", SecretRefs: []string{"**"}, Effect: effect}})
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

type countedProvider struct {
	provider.SecretProvider
	calls atomic.Int32
}

func (p *countedProvider) FetchSecrets(ctx context.Context, ns string, keys []string) (map[string]string, error) {
	p.calls.Add(1)
	return p.SecretProvider.FetchSecrets(ctx, ns, keys)
}

func TestRedeemAfterPolicyChange(t *testing.T) {
	for _, next := range []string{"policy deny", "approve", "deny"} {
		t.Run(next, func(t *testing.T) {
			ctx := context.Background()
			h := newTestHarness(t, map[string]map[string]string{"prod": {"KEY": "fixture-value"}})
			_, key := h.createAgent("runner")
			id := h.createAutoApprovedRequest(key, []string{"prod/KEY"})
			old, err := h.store.GetAccessRequest(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			effect := policy.DecisionRequireApproval
			if next == "policy deny" {
				effect = policy.DecisionDeny
			}
			p := &countedProvider{SecretProvider: h.provider}
			h.server.Close()
			svc, err := broker.New(broker.Options{Store: h.store, Provider: p, Clock: h.clock,
				Policy: redemptionPolicy(t, effect), Approvers: []config.ApproverConfig{{ID: "alice", Token: testApproverToken}},
			})
			if err != nil {
				t.Fatal(err)
			}
			server, err := api.New(svc, api.Options{})
			if err != nil {
				t.Fatal(err)
			}
			h.server = httptest.NewServer(server.Handler())
			t.Cleanup(h.server.Close)

			path := "/v1/requests/" + id
			assertBlocked := func(code int, reason string) {
				t.Helper()
				resp, body := h.doJSON(http.MethodPost, path+"/redeem", key, nil)
				if resp.StatusCode != code || !strings.Contains(string(body), reason) || strings.Contains(string(body), "fixture-value") || p.calls.Load() != 0 {
					t.Fatalf("redemption returned %d %s, provider calls %d", resp.StatusCode, body, p.calls.Load())
				}
				g, err := h.store.GetGrantByID(ctx, old.LatestGrant.ID)
				if err != nil || g.RemainingUses != 1 || g.ConsumedAt != nil {
					t.Fatalf("old grant = %v, %v", g, err)
				}
			}
			if next == "policy deny" {
				assertBlocked(403, "policy_denied")
				return
			}
			assertBlocked(409, "reapproval_required")
			assertBlocked(409, "reapproval_required")
			queue, err := svc.ListApprovals(ctx, "pending")
			if err != nil || len(queue) != 1 || queue[0].ID != id || queue[0].ApprovalSource != "" || queue[0].Grant != nil {
				t.Fatalf("pending approvals = %v, %v", queue, err)
			}
			resp, body := h.doJSON(http.MethodPost, "/v1/approvals/"+id+"/"+next, testApproverToken, nil)
			if resp.StatusCode != 200 {
				t.Fatalf("decision %d %s", resp.StatusCode, body)
			}
			var view broker.AccessRequestView
			if err := json.Unmarshal(body, &view); err != nil || view.ID != id {
				t.Fatalf("decision %s %v", body, err)
			}
			if next == "deny" {
				assertBlocked(409, "grant_not_redeemable")
			} else {
				resp, body = h.doJSON(http.MethodPost, path+"/redeem", key, nil)
				if resp.StatusCode != 200 || !strings.Contains(string(body), "fixture-value") || p.calls.Load() != 1 {
					t.Fatalf("redeem %d %s", resp.StatusCode, body)
				}
				v, err := svc.GetApproval(ctx, id)
				if err != nil || v.ApprovalSource != store.ApprovalHuman || v.Grant.ID == old.LatestGrant.ID || v.Grant.RemainingUses != 0 {
					t.Fatalf("redeemed view %v %v", v, err)
				}
			}
			original, err := h.store.GetGrantByID(ctx, old.LatestGrant.ID)
			if err != nil || original.RevokedAt == nil || original.RemainingUses != 1 {
				t.Fatalf("retired grant %v, %v", original, err)
			}
			history, err := h.store.QueryAuditEvents(ctx, store.AuditQueryFilter{RequestID: id, EventTypes: []string{
				broker.AuditEventRequestAutoApproved, broker.AuditEventReapprovalRequired, broker.AuditEventRequestApproved, broker.AuditEventRequestDenied,
			}, Limit: 10})
			if err != nil || len(history.Events) != 3 || history.Events[2].EventType != broker.AuditEventRequestAutoApproved ||
				history.Events[1].EventType != broker.AuditEventReapprovalRequired || history.Events[0].ActorID != "alice" {
				t.Fatalf("decision history %v, %v", history, err)
			}
		})
	}
}
