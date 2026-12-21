package entstore

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/store"
)

func BenchmarkQueryAuditByExactSecretRef(b *testing.B) {
	const events = 20_000
	ctx := context.Background()
	st, _ := newRequestListStore(b)
	want := make([]string, 0, 20)
	if err := st.RunInTx(ctx, func(ctx context.Context, tx store.Repository) error {
		for i := range events {
			id := fmt.Sprintf("ev-%05d", i)
			refs := []string{"prod/MOSTLY_USED", "prod/COMMON"}
			if i%1000 == 0 {
				refs = []string{"prod/RARE", "prod/COMMON", "prod/RARE"}
				want = append(want, id)
			}
			if _, err := tx.CreateAuditEvent(ctx, store.CreateAuditEventParams{
				ID: id, EventType: "grant.redeemed", ActorType: store.AuditActorTypeAgent,
				ActorID: "automation", SecretRefs: refs,
				Metadata:  map[string]any{"source": "api", "result": "success"},
				CreatedAt: requestListNow.Add(time.Duration(i) * time.Second),
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	filter := store.AuditQueryFilter{SecretRef: "prod/RARE", Limit: 10, Offset: 3}
	for b.Loop() {
		result, err := st.QueryAuditEvents(ctx, filter)
		if err != nil {
			b.Fatal(err)
		}
		if result.Total != len(want) || len(result.Events) != filter.Limit {
			b.Fatalf("total=%d page=%d", result.Total, len(result.Events))
		}
		for i, event := range result.Events {
			if event.ID != want[len(want)-1-filter.Offset-i] || event.EventHash == "" {
				b.Fatalf("unexpected event %s or missing hash", event.ID)
			}
		}
	}
}

func BenchmarkAppendAuditEvent(b *testing.B) {
	ctx := context.Background()
	st, _ := newRequestListStore(b)
	p := store.CreateAuditEventParams{
		EventType: "grant.redeemed", ActorType: store.AuditActorTypeAgent, ActorID: "automation",
		SecretRefs: []string{"prod/COMMON", "prod/RARE"}, CreatedAt: requestListNow,
		Metadata: map[string]any{"source": "api", "result": "success"},
	}
	b.ReportAllocs()
	seq := int64(0)
	for b.Loop() {
		seq++
		p.ID = fmt.Sprintf("event-%d", seq)
		event, err := st.CreateAuditEvent(ctx, p)
		if err != nil {
			b.Fatal(err)
		}
		if event.Seq == nil || *event.Seq != seq || event.EventHash == "" {
			b.Fatal("append did not extend the chain")
		}
	}
}
