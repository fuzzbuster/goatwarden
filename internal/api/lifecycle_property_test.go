package api_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/store"
)

func FuzzAccessRequestLifecycle(f *testing.F) {
	for _, trace := range [][]byte{
		{0, 4, 5, 5, 6, 6}, // Approve, provider failure, retry, replay, complete.
		{2, 2, 1, 0, 5},    // Deny at the expiry boundary.
		{0, 2, 2, 5},       // Grant expires while Access Request remains approved.
		{1, 0, 5, 6},       // Deny once and reject later transitions.
		{0, 3, 5, 6},       // A different Agent cannot redeem or complete.
		{0, 6, 5},          // An approved Access Request can record completion.
	} {
		f.Add(trace)
	}
	f.Fuzz(func(t *testing.T, trace []byte) {
		ctx := context.Background()
		h := newApprovalHarness(t, defaultApprovalPolicyYAML, map[string]map[string]string{"prod": {"KEY": "fixture-value"}}, 0)
		agentID, key := h.createAgent("owner")
		agent, err := h.store.GetAgentByID(ctx, agentID)
		if err != nil {
			t.Fatal(err)
		}
		otherID, _ := h.createAgent("other")
		other, err := h.store.GetAgentByID(ctx, otherID)
		if err != nil {
			t.Fatal(err)
		}
		request := h.createPendingRequest(key, []string{"prod/KEY"}, 60)

		state := store.AccessRequestStatusPending
		step, grantExpiry := 0, 0
		approved, consumed, completed := false, false, false
		wantAudit := map[string]int{broker.AuditEventRequestCreated: 1}
		code, duration := 42, int64(123)

		for i, instruction := range trace[:min(len(trace), 24)] {
			op := instruction % 7
			canDecide := state == store.AccessRequestStatusPending && step < 2
			if op != 2 && op != 3 && state == store.AccessRequestStatusPending && step >= 2 {
				state = store.AccessRequestStatusExpired
				wantAudit[broker.AuditEventRequestExpired]++
			}
			var err error
			wantSuccess := false
			switch op {
			case 0:
				_, err = h.broker.ApproveRequest(ctx, request.ID, "alice", "", "", broker.ApproveOptions{})
				wantSuccess = canDecide
				if wantSuccess {
					state, approved, grantExpiry = store.AccessRequestStatusApproved, true, step+2
					wantAudit[broker.AuditEventRequestApproved]++
				}
			case 1:
				_, err = h.broker.DenyRequest(ctx, request.ID, "alice", "", "", broker.DenyOptions{})
				wantSuccess = canDecide
				if wantSuccess {
					state = store.AccessRequestStatusDenied
					wantAudit[broker.AuditEventRequestDenied]++
				}
			case 2:
				step++
				h.clock.Advance(30 * time.Second)
				wantSuccess = true
			case 3:
				values, redeemErr := h.broker.RedeemRequest(ctx, other, request.ID, "")
				_, completeErr := h.broker.CompleteRequest(ctx, other, request.ID, broker.CompleteRequestInput{
					ExitCode: &code, DurationMS: &duration,
				})
				if values != nil || !errors.Is(redeemErr, broker.ErrNotFound) || !errors.Is(completeErr, broker.ErrNotFound) {
					t.Fatalf("different Agent accessed the Access Request: %v, %v", redeemErr, completeErr)
				}
				wantSuccess = true
			case 4, 5:
				if op == 4 {
					h.provider.SetError(errors.New("provider unavailable"))
				}
				var values map[string]string
				values, err = h.broker.RedeemRequest(ctx, agent, request.ID, "")
				h.provider.SetError(nil)
				wantSuccess = op == 5 && state == store.AccessRequestStatusApproved && step < grantExpiry
				if wantSuccess {
					state, consumed = store.AccessRequestStatusConsumed, true
					wantAudit[broker.AuditEventGrantRedeemed]++
					if len(values) != 1 || values["prod/KEY"] != "fixture-value" {
						t.Fatal("redemption returned the wrong Secret References or values")
					}
				} else if values != nil {
					t.Fatal("failed redemption returned values")
				}
			case 6:
				_, err = h.broker.CompleteRequest(ctx, agent, request.ID, broker.CompleteRequestInput{ExitCode: &code, DurationMS: &duration})
				wantSuccess = approved && !completed
				if wantSuccess {
					completed = true
					wantAudit[broker.AuditEventCommandCompleted]++
				}
			}
			if (err == nil) != wantSuccess {
				t.Fatalf("step %d (%d) after %v: success=%t, err=%v", i, op, trace[:i], wantSuccess, err)
			}
			ar, err := h.store.GetAccessRequest(ctx, request.ID)
			if err != nil {
				t.Fatal(err)
			}
			if ar.Status != state || (ar.CompletedAt != nil) != completed || (ar.LatestGrant != nil) != approved {
				t.Fatalf("step %d (%d): state=%s, completed=%t, grant=%t", i, op, ar.Status, ar.CompletedAt != nil, ar.LatestGrant != nil)
			}
			if g := ar.LatestGrant; g != nil {
				if g.MaxUses != 1 || (g.ConsumedAt != nil) != consumed || (!consumed && g.RemainingUses != 1) ||
					(consumed && g.RemainingUses != 0) {
					t.Fatalf("step %d (%d): Grant use counts differ from the model", i, op)
				}
			}
		}
		audit, err := h.store.QueryAuditEvents(ctx, store.AuditQueryFilter{RequestID: request.ID, Limit: 20})
		if err != nil {
			t.Fatal(err)
		}
		for _, event := range audit.Events {
			wantAudit[event.EventType]--
		}
		for event, missing := range wantAudit {
			if missing != 0 {
				t.Fatalf("event %s count differs by %d", event, missing)
			}
		}
		chain, err := h.store.VerifyAuditChain(ctx)
		if err != nil || !chain.Valid {
			t.Fatalf("invalid Audit Event hash chain: %+v, %v", chain, err)
		}
	})
}
