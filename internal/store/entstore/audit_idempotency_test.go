package entstore_test

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/goatwarden/goatwarden/internal/store/entstore"
)

func TestStableAuditIDReplayDoesNotAppendChain(t *testing.T) {
	ctx := context.Background()
	st, err := entstore.OpenSQLite(ctx, filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	p := store.CreateAuditEventParams{ID: "operation-stable-1", EventType: "secret.created", ActorType: store.AuditActorTypeApprover, ActorID: "alice", SecretRefs: []string{"prod/KEY"}, Metadata: map[string]any{"operation_id": "operation-stable", "version": int64(1), "result": "created"}, CreatedAt: time.Now().UTC()}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := st.CreateAuditEvent(ctx, p); err != nil {
				t.Errorf("replay: %v", err)
			}
		})
	}
	wg.Wait()
	check, err := st.VerifyAuditChain(ctx)
	if err != nil || !check.Valid || check.TotalEvents != 1 {
		t.Fatalf("replay altered chain: %+v %v", check, err)
	}
	changed := p
	changed.EventType = "secret.deleted"
	if _, err := st.CreateAuditEvent(ctx, changed); err == nil {
		t.Fatal("same ID different payload accepted")
	}
	check, err = st.VerifyAuditChain(ctx)
	if err != nil || !check.Valid || check.TotalEvents != 1 {
		t.Fatalf("rejected replay altered chain: %+v %v", check, err)
	}
}
