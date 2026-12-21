package entstore

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/goatwarden/goatwarden/internal/store"
)

func FuzzAuditExactSecretReference(f *testing.F) {
	f.Add("prod/KEY", "prod/KEY_OTHER", uint8(0), uint8(2))
	f.Add("prod/nested/𝓐\"\\", "prod/nested/𝓐", uint8(1), uint8(1))
	f.Add("prod/A\x00B", "prod/A", uint8(0), uint8(3))
	f.Add("prod/A", "prod/A\x00B", uint8(0), uint8(3))
	f.Fuzz(func(t *testing.T, ref, other string, rawOffset, rawLimit uint8) {
		if len(ref) == 0 || len(ref)+len(other) > 512 || !utf8.ValidString(ref) || !utf8.ValidString(other) || strings.Contains(ref, "*") {
			t.Skip()
		}
		ctx := context.Background()
		st, _ := newRequestListStore(t)
		input := [][]string{{ref, ref}, {other}, nil, {ref, other}}
		var want []string
		for i, refs := range input {
			id := string(rune('a' + i))
			if _, err := st.CreateAuditEvent(ctx, store.CreateAuditEventParams{
				ID: id, EventType: "fixture", ActorType: store.AuditActorTypeSystem, ActorID: "broker",
				SecretRefs: refs, CreatedAt: requestListNow.Add(time.Duration(i/2) * time.Second),
			}); err != nil {
				t.Fatal(err)
			}
			if slices.Contains(refs, ref) {
				want = append(want, id)
			}
		}
		slices.Reverse(want)
		offset, limit := int(rawOffset%6), int(rawLimit%6)
		result, err := st.QueryAuditEvents(ctx, store.AuditQueryFilter{SecretRef: ref, Limit: limit, Offset: offset})
		if err != nil {
			t.Fatal(err)
		}
		start, end := min(offset, len(want)), min(offset+limit, len(want))
		if result.Total != len(want) || len(result.Events) != end-start {
			t.Fatalf("total or page differs for %q: %+v, want IDs %v and total %d", ref, result, want[start:end], len(want))
		}
		for i, event := range result.Events {
			if event.ID != want[start+i] {
				t.Fatalf("wrong page order: got ID %q, want %q", event.ID, want[start+i])
			}
		}
	})
}

func FuzzAuditIntegerMetadataRoundTrip(f *testing.F) {
	f.Add(int64(42))
	f.Add(int64(1<<53 + 1))
	f.Add(int64(1<<63 - 1))
	f.Fuzz(func(t *testing.T, number int64) {
		ctx := context.Background()
		st, _ := newRequestListStore(t)
		p := store.CreateAuditEventParams{ID: "stable-id", EventType: "fixture", ActorID: "broker",
			ActorType: store.AuditActorTypeSystem, Metadata: map[string]any{"value": number}, CreatedAt: requestListNow}
		first, err := st.CreateAuditEvent(ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		again, err := st.CreateAuditEvent(ctx, p)
		if err != nil || again.EventHash != first.EventHash {
			t.Fatalf("identical replay must preserve the audit hash: %v", err)
		}
		check, err := st.VerifyAuditChain(ctx)
		if err != nil || !check.Valid || check.TotalEvents != 1 {
			t.Fatalf("Audit Event integer %d failed round trip: %+v, %v", number, check, err)
		}
	})
}
