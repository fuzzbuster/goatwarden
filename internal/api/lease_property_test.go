package api_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/store"
)

func FuzzInterpreterLeaseArgumentBoundaries(f *testing.F) {
	f.Add("reports", "daily.py")
	f.Add("a", "b")
	f.Fuzz(func(t *testing.T, left, right string) {
		if len(left)+len(right) > 100 || strings.Trim(left+right, "abcdefghijklmnopqrstuvwxyz0123456789._") != "" {
			t.Skip()
		}
		const leasePolicy = `
policy:
  rules:
    - name: "prod-approval"
      secret_refs: ["prod/*"]
      allow_lease: true
      effect: "require_approval"`
		ctx := context.Background()
		h, _ := newLeaseHarness(t, leasePolicy)
		agentID, _ := h.createAgent("interpreter", "ops")
		agent, err := h.store.GetAgentByID(ctx, agentID)
		if err != nil {
			t.Fatal(err)
		}
		input := broker.CreateRequestInput{
			SecretRefs: []string{"prod/DB_PASS"}, Mode: "cli", Command: []string{"python3", left + " " + right},
		}
		origin, err := h.broker.CreateRequest(ctx, agent, input)
		if err != nil || origin.Status != "pending" {
			t.Fatalf("create source request: %v", err)
		}
		grant, err := h.broker.ApproveRequest(ctx, origin.ID, "alice", "", "", broker.ApproveOptions{GrantMode: "lease"})
		if err != nil || grant.Grant == nil {
			t.Fatalf("approve source Lease Grant: %v", err)
		}
		repeat, err := h.broker.CreateRequest(ctx, agent, input)
		if err != nil || repeat.Grant == nil || repeat.Grant.ID != grant.Grant.ID {
			t.Fatalf("the same argv must match the Lease Grant: %v", err)
		}
		input.Command = []string{"python3", left, right}
		different, err := h.broker.CreateRequest(ctx, agent, input)
		if err != nil || different.Status != "pending" || different.Grant != nil {
			t.Fatalf("different argv with identical display text must require approval: %v", err)
		}

		// Emulate an Access Request that had already matched under the old joined-text rule.
		now := h.clock.Now()
		legacy, err := h.store.CreateAccessRequest(ctx, store.CreateAccessRequestParams{
			ID: "legacy-match", AgentID: agent.ID, Mode: store.AccessRequestModeCLI,
			Command: input.Command, SecretRefs: input.SecretRefs, Status: store.AccessRequestStatusApproved,
			CreatedAt: now, ExpiresAt: now.Add(time.Minute), MatchedGrantID: &grant.Grant.ID,
		})
		if err != nil {
			t.Fatal(err)
		}
		values, err := h.broker.RedeemRequest(ctx, agent, legacy.ID, "")
		if values != nil || !errors.Is(err, broker.ErrGrantNotRedeemable) {
			t.Fatalf("legacy ambiguous match redeemed: %v", err)
		}
		stored, err := h.store.GetGrantByID(ctx, grant.Grant.ID)
		if err != nil || stored.RemainingUses != stored.MaxUses {
			t.Fatalf("legacy ambiguous match changed Grant uses: %v", err)
		}
		if values, err := h.broker.RedeemRequest(ctx, agent, repeat.ID, ""); err != nil || len(values) != 1 {
			t.Fatalf("matching argv failed redemption: %v", err)
		}
	})
}
