package entstore

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/store"
)

func FuzzGrantConsumptionAndAuditRollback(f *testing.F) {
	f.Add(uint8(1), uint8(7), uint16(0x11))
	f.Add(uint8(3), uint8(12), uint16(0x1))
	f.Add(uint8(6), uint8(4), uint16(0xffff))
	f.Fuzz(func(t *testing.T, useCount, attempts uint8, abortMask uint16) {
		ctx := context.Background()
		path := filepath.Join(t.TempDir(), "two-brokers.sqlite")
		first, err := OpenSQLite(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		defer first.Close()
		second, err := OpenSQLite(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		defer second.Close()
		agent := requestListAgent(t, first.sqlDB)
		request := requestListInsert(t, first.sqlDB, agent, "source", store.AccessRequestStatusApproved, "low", "[]", nil)
		uses := 1 + int(useCount%8)
		grant, err := first.CreateGrant(ctx, store.CreateGrantParams{ID: "lease", RequestID: request.ID, AgentID: agent.ID,
			Mode: store.GrantModeLease, MaxUses: uses, RemainingUses: uses, ScopeSecretRefs: request.SecretRefs,
			CreatedAt: requestListNow, ExpiresAt: requestListNow.Add(time.Minute)})
		if err != nil {
			t.Fatal(err)
		}
		abort := errors.New("transaction aborted after Audit Event insert")
		n := 1 + int(attempts%16)
		var wg sync.WaitGroup
		var committed atomic.Int32
		var eligible int
		for i := range n {
			shouldAbort := abortMask&(1<<i) != 0
			if !shouldAbort {
				eligible++
			}
			db := []*Store{first, second}[i%2]
			wg.Go(func() {
				var consumed bool
				err := db.RunInTx(ctx, func(ctx context.Context, tx store.Repository) error {
					changed, err := tx.CASConsumeGrantUse(ctx, grant.ID, requestListNow)
					if err != nil || !changed {
						return err
					}
					consumed = true
					if _, err := tx.CreateAuditEvent(ctx, store.CreateAuditEventParams{
						ID: string(rune('a' + i)), EventType: "grant.redeemed",
						ActorID: agent.ID, ActorType: store.AuditActorTypeAgent,
						RequestID: &request.ID, GrantID: &grant.ID, CreatedAt: requestListNow,
					}); err != nil {
						return err
					}
					if shouldAbort {
						return abort
					}
					return nil
				})
				if err != nil && !errors.Is(err, abort) {
					t.Errorf("redeem transaction: %v", err)
				}
				if err == nil && consumed {
					committed.Add(1)
				}
			})
		}
		wg.Wait()
		want := min(eligible, uses)
		g, err := second.GetGrantByID(ctx, grant.ID)
		if err != nil || int(committed.Load()) != want || g.RemainingUses != uses-want || (g.ConsumedAt != nil) != (want == uses) {
			t.Fatalf("concurrent Grant accounting: commits=%d, expected=%d, read error=%v", committed.Load(), want, err)
		}
		result, err := second.VerifyAuditChain(ctx)
		if err != nil || !result.Valid || result.TotalEvents != want {
			t.Fatalf("expected %d committed Audit Events, got %+v: %v", want, result, err)
		}
	})
}
