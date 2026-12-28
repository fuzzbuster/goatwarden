package entstore

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/goatwarden/goatwarden/internal/api"
	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/ent"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/store"
)

var requestListNow = time.Date(2026, 12, 13, 10, 0, 0, 123456789, time.UTC)

type requestListSQLCounts struct {
	queries, execs, errors, extras, matched, revoked, maxSupplementArgs int
}

type requestListSQLCounter struct {
	*sql.DB
	counts    requestListSQLCounts
	failKind  string
	maxArgs   int
	trace     []string
	keepTrace bool
}

var errRequestListQuery = errors.New("injected request list query error")

func requestListQueryKind(query string) string {
	q := strings.ToLower(strings.ReplaceAll(query, "`", ""))
	q = strings.ReplaceAll(q, "\"", "")
	switch {
	case strings.Contains(q, "risk_reasons") && strings.Contains(q, "select"):
		return "extras"
	case strings.Contains(q, "select id, revoked_at from grants"):
		return "revoked"
	case strings.Contains(q, "from grants") && strings.Contains(q, "where grants.id"):
		return "matched"
	default:
		return "other"
	}
}

func (c *requestListSQLCounter) countQuery(query string, args []any) error {
	c.counts.queries++
	kind := requestListQueryKind(query)
	switch kind {
	case "extras":
		c.counts.extras++
	case "matched":
		c.counts.matched++
	case "revoked":
		c.counts.revoked++
	}
	if kind != "other" {
		c.counts.maxSupplementArgs = max(c.counts.maxSupplementArgs, len(args))
	}
	if c.keepTrace {
		c.trace = append(c.trace, fmt.Sprintf("%s args=%d %s", kind, len(args), query))
	}
	if kind == c.failKind || (kind != "other" && c.maxArgs > 0 && len(args) > c.maxArgs) {
		c.counts.errors++
		if kind == "extras" && kind == c.failKind {
			return context.Canceled
		}
		return errRequestListQuery
	}
	return nil
}

func (c *requestListSQLCounter) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	if err := c.countQuery(query, args); err != nil {
		return nil, err
	}
	rows, err := c.DB.QueryContext(ctx, query, args...)
	if err != nil {
		c.counts.errors++
	}
	return rows, err
}

func (c *requestListSQLCounter) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	if c.countQuery(query, args) != nil {
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		ctx = cancelled
	}
	return c.DB.QueryRowContext(ctx, query, args...)
}

func (c *requestListSQLCounter) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	c.counts.execs++
	res, err := c.DB.ExecContext(ctx, query, args...)
	if err != nil {
		c.counts.errors++
	}
	return res, err
}

func newRequestListStore(tb testing.TB) (*Store, *requestListSQLCounter) {
	tb.Helper()
	st, err := OpenSQLite(context.Background(), filepath.Join(tb.TempDir(), "requests.db"))
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = st.Close() })
	counter := &requestListSQLCounter{DB: st.sqlDB}
	drv := entsql.NewDriver(dialect.SQLite, entsql.Conn{ExecQuerier: counter})
	client := ent.NewClient(ent.Driver(drv))
	st.repo = newRepo(client, counter, st, false)
	return st, counter
}

func requestListExec(tb testing.TB, exec sqlExecer, query string, args ...any) {
	tb.Helper()
	if _, err := exec.ExecContext(context.Background(), query, args...); err != nil {
		tb.Fatalf("fixture SQL: %v", err)
	}
}

func requestListAgent(tb testing.TB, exec sqlExecer) *store.Agent {
	tb.Helper()
	requestListExec(tb, exec, `INSERT INTO agents (id, name, tags, key_prefix, key_hash, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`, "agent-list", "list-agent", `["prod","ci"]`, "gw_list", "list-key-hash", requestListNow)
	return &store.Agent{ID: "agent-list", Name: "list-agent", Tags: []string{"prod", "ci"}, KeyPrefix: "gw_list", KeyHash: "list-key-hash", CreatedAt: requestListNow}
}

func requestListInsert(tb testing.TB, exec sqlExecer, ag *store.Agent, id string, status store.AccessRequestStatus, riskLevel, reasons string, matched *string) *store.AccessRequest {
	tb.Helper()
	requestListExec(tb, exec, `INSERT INTO access_requests
		(id, agent_id, secret_refs, mode, command, status, client_ip, expires_at, created_at, risk_level, risk_reasons, matched_grant_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, ag.ID, `["prod/KEY","prod/OTHER"]`, "cli", `["echo","hello"]`, string(status), "127.0.0.1", requestListNow.Add(time.Hour), requestListNow, riskLevel, reasons, matched)
	return &store.AccessRequest{ID: id, AgentID: ag.ID, Agent: ag, SecretRefs: []string{"prod/KEY", "prod/OTHER"}, Mode: store.AccessRequestModeCLI,
		Command: []string{"echo", "hello"}, Status: status, ClientIP: "127.0.0.1", ExpiresAt: requestListNow.Add(time.Hour), CreatedAt: requestListNow}
}

func requestListGrant(tb testing.TB, exec sqlExecer, ag *store.Agent, id, requestID string, createdAt time.Time, revokedAt *time.Time) *store.Grant {
	tb.Helper()
	var storedRevocation any
	if revokedAt != nil {
		storedRevocation = revokedAt.UTC()
	}
	requestListExec(tb, exec, `INSERT INTO grants
		(id, request_id, agent_id, mode, scope_secret_refs, scope_command_pattern, max_uses, remaining_uses, expires_at, consumed_at, created_at, revoked_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, id, requestID, ag.ID, "lease", `["prod/KEY","prod/OTHER"]`, "cmd:echo", 10, 7,
		requestListNow.Add(time.Hour), requestListNow.Add(-time.Minute), createdAt, storedRevocation)
	pattern := "cmd:echo"
	consumedAt := requestListNow.Add(-time.Minute)
	g := &store.Grant{ID: id, RequestID: requestID, AgentID: ag.ID, Mode: store.GrantModeLease, ScopeSecretRefs: []string{"prod/KEY", "prod/OTHER"},
		ScopeCommandPattern: &pattern, MaxUses: 10, RemainingUses: 7, ExpiresAt: requestListNow.Add(time.Hour), ConsumedAt: &consumedAt, CreatedAt: createdAt}
	if revokedAt != nil {
		revokedUTC := revokedAt.UTC()
		g.RevokedAt = &revokedUTC
	}
	return g
}

func TestListAccessRequestsBehaviorPin(t *testing.T) {
	st, counter := newRequestListStore(t)
	ag := requestListAgent(t, st.sqlDB)
	leaseID, missingID, emptyID := "grant-source", "missing-grant", ""
	statuses := []store.AccessRequestStatus{store.AccessRequestStatusPending, store.AccessRequestStatusApproved, store.AccessRequestStatusDenied,
		store.AccessRequestStatusPending, store.AccessRequestStatusConsumed, store.AccessRequestStatusApproved}
	levels := []string{"low", "", " ", "high", "critical", "medium"}
	reasons := []string{"null", "", "[]", "{broken", `["shell","prod"]`, `["first",42]`}
	matched := []*string{nil, &emptyID, nil, &missingID, &leaseID, &leaseID}
	want := make([]*store.AccessRequest, len(statuses))
	for i := range want {
		want[i] = requestListInsert(t, st.sqlDB, ag, fmt.Sprintf("req-%02d", i), statuses[i], levels[i], reasons[i], matched[i])
		want[i].RiskLevel = levels[i]
		// Migration 7 backfills a 1-hour report wait on every existing row.
		want[i].ReportWait = time.Hour
	}
	want[1].RiskLevel = "low"
	want[2].RiskReasons = []string{}
	want[3].MatchedGrantID = &missingID
	want[4].RiskReasons = []string{"shell", "prod"}
	want[4].MatchedGrantID = &leaseID
	want[5].MatchedGrantID = &leaseID
	lease := requestListGrant(t, st.sqlDB, ag, leaseID, want[0].ID, requestListNow.Add(-time.Hour), nil)
	want[0].LatestGrant = lease
	matchedLease := *lease
	matchedLease.AgentName = ag.Name
	want[4].LatestGrant = &matchedLease
	requestListGrant(t, st.sqlDB, ag, "grant-old", want[5].ID, requestListNow.Add(-time.Hour), nil)
	revokedAt := requestListNow.Add(-2 * time.Minute).In(time.FixedZone("fixture-offset", 8*60*60))
	want[5].LatestGrant = requestListGrant(t, st.sqlDB, ag, "grant-new", want[5].ID, requestListNow, &revokedAt)
	completedAt := requestListNow.Add(-time.Minute).In(time.FixedZone("fixture-offset", 8*60*60))
	completedUTC := completedAt.UTC()
	want[4].CompletedAt = &completedUTC
	action, reason, approver, note := "read", "", "alice", "approved after review"
	want[2].Mode, want[2].Command, want[2].Action, want[2].Reason = store.AccessRequestModeAPI, nil, &action, &reason
	want[5].ApproverID, want[5].DecisionNote, want[5].DecidedAt = &approver, &note, &requestListNow
	requestListExec(t, st.sqlDB, `UPDATE access_requests SET completed_at = ? WHERE id = ?`, completedUTC, want[4].ID)
	requestListExec(t, st.sqlDB, `UPDATE access_requests SET mode = 'api', command = '[]', action = ?, reason = ? WHERE id = ?`, action, reason, want[2].ID)
	requestListExec(t, st.sqlDB, `UPDATE access_requests SET approver_id = ?, decision_note = ?, decided_at = ? WHERE id = ?`, approver, note, requestListNow, want[5].ID)
	want[0].CreatedAt = requestListNow.Add(time.Second)
	requestListExec(t, st.sqlDB, `UPDATE access_requests SET created_at = ? WHERE id = ?`, want[0].CreatedAt, want[0].ID)
	slices.SortFunc(want, func(a, b *store.AccessRequest) int {
		if c := b.CreatedAt.Compare(a.CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(b.ID, a.ID)
	})
	for _, filter := range []string{"all", "pending", "approved", "denied", "expired", "consumed"} {
		t.Run(filter, func(t *testing.T) {
			var status *store.AccessRequestStatus
			if filter != "all" {
				value := store.AccessRequestStatus(filter)
				status = &value
			}
			expected := make([]*store.AccessRequest, 0)
			for _, ar := range want {
				if status == nil || ar.Status == *status {
					expected = append(expected, ar)
				}
			}
			counter.counts, counter.trace, counter.keepTrace = requestListSQLCounts{}, nil, true
			got, err := st.ListAccessRequests(context.Background(), status)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, expected) {
				t.Fatalf("list differs\ngot:  %#v\nwant: %#v", got, expected)
			}
			t.Logf("SQL counts: %+v; trace: %v", counter.counts, counter.trace)
		})
	}
}

func TestListAccessRequestsErrorPin(t *testing.T) {
	for _, tc := range []struct {
		name, failKind string
		direct         bool
		wantError      error
	}{
		{name: "extras_error", failKind: "extras", wantError: context.Canceled},
		{name: "direct_revoked_error", failKind: "revoked", direct: true, wantError: errRequestListQuery},
		{name: "matched_query_error_is_ignored", failKind: "matched"},
		{name: "matched_revoked_error_is_ignored", failKind: "revoked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, counter := newRequestListStore(t)
			ag := requestListAgent(t, st.sqlDB)
			requestListInsert(t, st.sqlDB, ag, "source", store.AccessRequestStatusApproved, "low", "null", nil)
			grantID := "grant-source"
			requestListInsert(t, st.sqlDB, ag, "selected", store.AccessRequestStatusPending, "low", "null", &grantID)
			grantRequestID := "source"
			if tc.direct {
				grantRequestID = "selected"
			}
			requestListGrant(t, st.sqlDB, ag, grantID, grantRequestID, requestListNow, nil)
			counter.failKind = tc.failKind
			status := store.AccessRequestStatusPending
			got, err := st.ListAccessRequests(context.Background(), &status)
			if tc.wantError != nil {
				if got != nil || !errors.Is(err, tc.wantError) {
					t.Fatalf("want query failure and nil result, got %v, %v", got, err)
				}
				return
			}
			if err != nil || len(got) != 1 || got[0].LatestGrant != nil || got[0].MatchedGrantID == nil || *got[0].MatchedGrantID != grantID {
				t.Fatalf("want request with matched ID and no grant, got %v, %v", got, err)
			}
		})
	}
}

func seedRequestListBenchmark(tb testing.TB, st *Store, size int) []*store.AccessRequest {
	tb.Helper()
	tx, err := st.sqlDB.BeginTx(context.Background(), nil)
	if err != nil {
		tb.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	ag := requestListAgent(tb, tx)
	want := make([]*store.AccessRequest, 0, size)
	var sourceGrant *store.Grant
	sourceID := "grant-000000"
	for i := 0; i < size; i++ {
		id := fmt.Sprintf("request-%06d", i)
		status, reasons, level := store.AccessRequestStatusPending, "null", "low"
		var matchedID *string
		switch i % 3 {
		case 0:
			status, reasons, level = store.AccessRequestStatusApproved, `["policy"]`, "medium"
		case 2:
			status, reasons, level = store.AccessRequestStatusConsumed, `["policy"]`, "medium"
			matchedID = &sourceID
		}
		ar := requestListInsert(tb, tx, ag, id, status, level, reasons, matchedID)
		ar.RiskLevel = level
		ar.ReportWait = time.Hour // migration 7 backfill
		if i%3 != 1 {
			ar.RiskReasons = []string{"policy"}
		}
		switch i % 3 {
		case 0:
			var revokedAt *time.Time
			if i%2 == 0 {
				ts := requestListNow.Add(-time.Minute)
				revokedAt = &ts
			}
			requestListGrant(tb, tx, ag, fmt.Sprintf("old-grant-%06d", i), id, requestListNow.Add(-time.Hour), nil)
			ar.LatestGrant = requestListGrant(tb, tx, ag, fmt.Sprintf("grant-%06d", i), id, requestListNow, revokedAt)
			if i == 0 {
				sourceGrant = ar.LatestGrant
			}
		case 2:
			matchedGrant := *sourceGrant
			matchedGrant.AgentName = ag.Name
			ar.LatestGrant, ar.MatchedGrantID = &matchedGrant, &sourceID
			completed := requestListNow.Add(-time.Minute)
			ar.CompletedAt = &completed
			requestListExec(tb, tx, `UPDATE access_requests SET completed_at = ? WHERE id = ?`, completed, id)
		}
		want = append(want, ar)
	}
	if err := tx.Commit(); err != nil {
		tb.Fatal(err)
	}
	slices.Reverse(want)
	return want
}

func TestListAccessRequestsScalePin(t *testing.T) {
	for _, size := range []int{0, 1, 100, 1201} {
		t.Run(fmt.Sprintf("rows=%d", size), func(t *testing.T) {
			st, counter := newRequestListStore(t)
			want := seedRequestListBenchmark(t, st, size)
			counter.counts = requestListSQLCounts{}
			counter.maxArgs = 500
			got, err := st.ListAccessRequests(context.Background(), nil)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("list size %d differs: err=%v", size, err)
			}
			t.Logf("rows=%d actual SQL counts=%+v", len(got), counter.counts)
		})
	}
}

func TestListAccessRequestsManyMatchedGrantsPin(t *testing.T) {
	const size = 1201
	st, counter := newRequestListStore(t)
	tx, err := st.sqlDB.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	ag := requestListAgent(t, tx)
	requestListInsert(t, tx, ag, "source", store.AccessRequestStatusApproved, "low", "null", nil)
	want := make([]*store.AccessRequest, 0, size)
	for i := 0; i < size; i++ {
		grantID := fmt.Sprintf("grant-%06d", i)
		ar := requestListInsert(t, tx, ag, fmt.Sprintf("selected-%06d", i), store.AccessRequestStatusPending, "low", "[]", &grantID)
		ar.RiskLevel, ar.RiskReasons, ar.MatchedGrantID = "low", []string{}, &grantID
		ar.ReportWait = time.Hour // migration 7 backfill
		var revokedAt *time.Time
		if i%2 == 0 {
			revoked := requestListNow.Add(-time.Minute)
			revokedAt = &revoked
		}
		ar.LatestGrant = requestListGrant(t, tx, ag, grantID, "source", requestListNow.Add(time.Duration(i)*time.Second), revokedAt)
		ar.LatestGrant.AgentName = ag.Name
		want = append(want, ar)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	slices.Reverse(want)
	counter.counts, counter.maxArgs = requestListSQLCounts{}, 500
	status := store.AccessRequestStatusPending
	got, err := st.ListAccessRequests(context.Background(), &status)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("many matched grants differ: err=%v", err)
	}
	t.Logf("rows=%d actual SQL counts=%+v", len(got), counter.counts)
}

func TestListAccessRequestsMalformedMatchedGrantPin(t *testing.T) {
	st, _ := newRequestListStore(t)
	ag := requestListAgent(t, st.sqlDB)
	requestListInsert(t, st.sqlDB, ag, "source", store.AccessRequestStatusApproved, "low", "null", nil)
	badID, goodID := "bad-grant", "good-grant"
	bad := requestListInsert(t, st.sqlDB, ag, "selected-bad", store.AccessRequestStatusPending, "low", "null", &badID)
	good := requestListInsert(t, st.sqlDB, ag, "selected-good", store.AccessRequestStatusPending, "low", "null", &goodID)
	bad.RiskLevel, bad.MatchedGrantID, bad.ReportWait = "low", &badID, time.Hour
	good.RiskLevel, good.MatchedGrantID, good.ReportWait = "low", &goodID, time.Hour
	requestListGrant(t, st.sqlDB, ag, badID, "source", requestListNow, nil)
	good.LatestGrant = requestListGrant(t, st.sqlDB, ag, goodID, "source", requestListNow, nil)
	good.LatestGrant.AgentName = ag.Name
	requestListExec(t, st.sqlDB, `UPDATE grants SET scope_secret_refs = ? WHERE id = ?`, "{broken", badID)
	status := store.AccessRequestStatusPending
	got, err := st.ListAccessRequests(context.Background(), &status)
	if err != nil || !reflect.DeepEqual(got, []*store.AccessRequest{good, bad}) {
		t.Fatalf("malformed match must be ignored without losing valid matches: %v", err)
	}
}

func newRequestListBroker(tb testing.TB, st *Store) *broker.Service {
	tb.Helper()
	svc, err := broker.New(broker.Options{Store: st, Provider: provider.NewMemoryProvider(nil), Clock: clock.NewFake(requestListNow), Namespaces: []string{"prod"}})
	if err != nil {
		tb.Fatal(err)
	}
	return svc
}

func requestListApprovalExpectations(requests []*store.AccessRequest) []broker.AccessRequestView {
	views := make([]broker.AccessRequestView, 0, len(requests))
	for _, ar := range requests {
		view := broker.AccessRequestView{ID: ar.ID, AgentID: ar.AgentID, AgentName: "list-agent", AgentTags: []string{"prod", "ci"},
			SecretRefs: []string{"prod/KEY", "prod/OTHER"}, Mode: "cli", Command: []string{"echo", "hello"}, Status: string(ar.Status), ClientIP: "127.0.0.1",
			RiskLevel: ar.RiskLevel, RiskReasons: ar.RiskReasons, ExpiresAt: requestListNow.Add(time.Hour), CreatedAt: requestListNow}
		if ar.LatestGrant != nil {
			g := ar.LatestGrant
			view.Grant = &broker.GrantSummary{ID: g.ID, Mode: "lease", ScopeSecretRefs: []string{"prod/KEY", "prod/OTHER"}, ScopeCommandPattern: g.ScopeCommandPattern,
				MaxUses: 10, RemainingUses: 7, ExpiresAt: requestListNow.Add(time.Hour), ConsumedAt: g.ConsumedAt, RevokedAt: g.RevokedAt, CreatedAt: g.CreatedAt}
		}
		views = append(views, view)
	}
	return views
}

func TestListApprovalsBehaviorPin(t *testing.T) {
	for _, size := range []int{0, 1, 100} {
		t.Run(fmt.Sprintf("rows=%d", size), func(t *testing.T) {
			st, _ := newRequestListStore(t)
			requests := seedRequestListBenchmark(t, st, size)
			svc := newRequestListBroker(t, st)
			got, err := svc.ListApprovals(context.Background(), "all")
			if err != nil || !reflect.DeepEqual(got, requestListApprovalExpectations(requests)) {
				t.Fatalf("approval views differ for %d rows: %v", size, err)
			}
		})
	}
}

func reportRequestListSQL(b *testing.B, counter *requestListSQLCounter) {
	b.Helper()
	counts := counter.counts
	b.ReportMetric(float64(counts.queries)/float64(b.N), "queries/op")
	b.ReportMetric(float64(counts.execs)/float64(b.N), "execs/op")
	b.ReportMetric(float64(counts.errors)/float64(b.N), "query-errors/op")
	b.ReportMetric(float64(counts.extras)/float64(b.N), "extras-queries/op")
	b.ReportMetric(float64(counts.matched)/float64(b.N), "matched-queries/op")
	b.ReportMetric(float64(counts.revoked)/float64(b.N), "revoked-queries/op")
	b.ReportMetric(float64(counts.maxSupplementArgs), "max-supplement-args")
}

func BenchmarkListAccessRequests(b *testing.B) {
	for _, size := range []int{0, 1, 100} {
		b.Run(fmt.Sprintf("rows=%d", size), func(b *testing.B) {
			st, counter := newRequestListStore(b)
			want := seedRequestListBenchmark(b, st, size)
			ctx := context.Background()
			preflight, err := st.ListAccessRequests(ctx, nil)
			if err != nil || !reflect.DeepEqual(preflight, want) {
				b.Fatalf("preflight output differs: %v", err)
			}
			counter.counts = requestListSQLCounts{}
			b.ReportAllocs()
			b.ResetTimer()
			grants, reasons, completed := 0, 0, 0
			for i := 0; i < b.N; i++ {
				got, err := st.ListAccessRequests(ctx, nil)
				if err != nil {
					b.Fatalf("list failed at iteration %d: %v", i, err)
				}
				if len(got) != len(want) {
					b.Fatalf("returned %d rows, expected %d", len(got), len(want))
				}
				for j, ar := range got {
					expected := want[j]
					if ar.ID != expected.ID || ar.RiskLevel != expected.RiskLevel || !slices.Equal(ar.RiskReasons, expected.RiskReasons) ||
						(ar.LatestGrant == nil) != (expected.LatestGrant == nil) || (ar.CompletedAt == nil) != (expected.CompletedAt == nil) {
						b.Fatalf("incorrect row %d at iteration %d", j, i)
					}
					if ar.LatestGrant != nil {
						if ar.LatestGrant.ID != expected.LatestGrant.ID || !reflect.DeepEqual(ar.LatestGrant.RevokedAt, expected.LatestGrant.RevokedAt) {
							b.Fatalf("incorrect grant at row %d iteration %d", j, i)
						}
						grants++
					}
					if ar.CompletedAt != nil {
						completed++
					}
					reasons += len(ar.RiskReasons)
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(size), "rows/op")
			b.ReportMetric(float64(grants)/float64(b.N), "grants/op")
			b.ReportMetric(float64(reasons)/float64(b.N), "reasons/op")
			b.ReportMetric(float64(completed)/float64(b.N), "completed/op")
			b.ReportMetric(0, "errors/op")
			reportRequestListSQL(b, counter)
		})
	}
}

func BenchmarkListApprovals(b *testing.B) {
	for _, size := range []int{0, 1, 100} {
		b.Run(fmt.Sprintf("rows=%d", size), func(b *testing.B) {
			st, counter := newRequestListStore(b)
			requests := seedRequestListBenchmark(b, st, size)
			svc := newRequestListBroker(b, st)
			want := requestListApprovalExpectations(requests)
			ctx := context.Background()
			preflight, err := svc.ListApprovals(ctx, "all")
			if err != nil || !reflect.DeepEqual(preflight, want) {
				b.Fatalf("preflight output differs: %v", err)
			}
			counter.counts = requestListSQLCounts{}
			b.ReportAllocs()
			b.ResetTimer()
			grants := 0
			for i := 0; i < b.N; i++ {
				got, err := svc.ListApprovals(ctx, "all")
				if err != nil {
					b.Fatalf("approvals failed at iteration %d: %v", i, err)
				}
				if len(got) != len(want) {
					b.Fatalf("returned %d views, expected %d", len(got), len(want))
				}
				for j, view := range got {
					expected := want[j]
					if view.ID != expected.ID || view.AgentName != expected.AgentName || view.Status != expected.Status || view.RiskLevel != expected.RiskLevel ||
						!slices.Equal(view.RiskReasons, expected.RiskReasons) || (view.Grant == nil) != (expected.Grant == nil) {
						b.Fatalf("incorrect approval view %d at iteration %d", j, i)
					}
					if view.Grant != nil {
						if view.Grant.ID != expected.Grant.ID || !reflect.DeepEqual(view.Grant.RevokedAt, expected.Grant.RevokedAt) {
							b.Fatalf("incorrect grant at view %d iteration %d", j, i)
						}
						grants++
					}
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(size), "rows/op")
			b.ReportMetric(float64(grants)/float64(b.N), "grants/op")
			b.ReportMetric(0, "errors/op")
			reportRequestListSQL(b, counter)
		})
	}
}

func BenchmarkListApprovalsHTTP(b *testing.B) {
	for _, size := range []int{0, 1, 100} {
		b.Run(fmt.Sprintf("rows=%d", size), func(b *testing.B) {
			st, counter := newRequestListStore(b)
			requests := seedRequestListBenchmark(b, st, size)
			svc, err := broker.New(broker.Options{Store: st, Provider: provider.NewMemoryProvider(nil), Clock: clock.NewFake(requestListNow),
				Approvers: []config.ApproverConfig{{ID: "bench-approver", Token: "bench-approver-token"}}})
			if err != nil {
				b.Fatal(err)
			}
			server, err := api.New(svc, api.Options{})
			if err != nil {
				b.Fatal(err)
			}
			want, err := json.Marshal(struct {
				Approvals []broker.AccessRequestView `json:"approvals"`
			}{requestListApprovalExpectations(requests)})
			if err != nil {
				b.Fatal(err)
			}
			want = append(want, '\n')
			counter.counts = requestListSQLCounts{}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				request := httptest.NewRequest(http.MethodGet, "/v1/approvals?status=all", nil)
				request.Header.Set("Authorization", "Bearer bench-approver-token")
				response := httptest.NewRecorder()
				server.Handler().ServeHTTP(response, request)
				if response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), want) {
					b.Fatalf("HTTP result at iteration %d: status=%d body=%s", i, response.Code, response.Body.String())
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(size), "rows/op")
			b.ReportMetric(float64(len(want)), "response-bytes/op")
			b.ReportMetric(0, "errors/op")
			reportRequestListSQL(b, counter)
		})
	}
}
