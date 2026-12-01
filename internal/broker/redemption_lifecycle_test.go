package broker_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/ent/auditevent"
	"github.com/goatwarden/goatwarden/internal/ent/grant"
	"github.com/goatwarden/goatwarden/internal/provider"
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
			b, err := broker.New(broker.Options{DB: h.db, Provider: p, Clock: h.clock})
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
				b.Handler().ServeHTTP(rec, req)
			}()

			select {
			case <-p.started:
			case <-ctx.Done():
				t.Fatal("provider fetch did not start")
			}
			assertUnused := func() {
				t.Helper()
				g, err := h.db.Grant.Query().Where(grant.RequestIDEQ(requestID)).Only(ctx)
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
			count, err := h.db.AuditEvent.Query().Where(auditevent.EventTypeEQ("grant.redeemed")).Count(ctx)
			if err != nil || count != 0 {
				t.Fatalf("expected no redemption Audit Event, got %d (err=%v)", count, err)
			}
		})
	}
}
