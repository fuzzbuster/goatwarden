package entstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/goatwarden/goatwarden/internal/ent"
	"github.com/goatwarden/goatwarden/internal/ent/accessrequest"
	"github.com/goatwarden/goatwarden/internal/ent/agent"
	"github.com/goatwarden/goatwarden/internal/ent/auditevent"
	"github.com/goatwarden/goatwarden/internal/ent/grant"
	"github.com/goatwarden/goatwarden/internal/store"
)

type repo struct {
	agents         *ent.AgentClient
	accessRequests *ent.AccessRequestClient
	grants         *ent.GrantClient
	auditEvents    *ent.AuditEventClient
	sqlExec        sqlExecer
	root           *Store
	inTx           bool
}

var _ store.Repository = (*repo)(nil)

func newRepo(c *ent.Client, sqlExec sqlExecer, root *Store, inTx bool) repo {
	return repo{
		agents:         c.Agent,
		accessRequests: c.AccessRequest,
		grants:         c.Grant,
		auditEvents:    c.AuditEvent,
		sqlExec:        sqlExec,
		root:           root,
		inTx:           inTx,
	}
}

func (r *repo) CreateAgent(ctx context.Context, p store.CreateAgentParams) (*store.Agent, error) {
	tags := p.Tags
	if tags == nil {
		tags = []string{}
	}
	row, err := r.agents.Create().
		SetID(p.ID).
		SetName(p.Name).
		SetTags(tags).
		SetKeyPrefix(p.KeyPrefix).
		SetKeyHash(p.KeyHash).
		SetCreatedAt(p.CreatedAt).
		Save(ctx)
	if err != nil {
		if ent.IsConstraintError(err) {
			return nil, fmt.Errorf("%w: %v", store.ErrConflict, err)
		}
		return nil, err
	}
	return toStoreAgent(row), nil
}

func (r *repo) GetAgentByID(ctx context.Context, id string) (*store.Agent, error) {
	row, err := r.agents.Get(ctx, id)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	return toStoreAgent(row), nil
}

func (r *repo) GetAgentByKeyHash(ctx context.Context, keyHash string) (*store.Agent, error) {
	row, err := r.agents.Query().Where(agent.KeyHashEQ(keyHash)).Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	return toStoreAgent(row), nil
}

func (r *repo) ListAgents(ctx context.Context) ([]*store.Agent, error) {
	rows, err := r.agents.Query().
		Order(ent.Asc(agent.FieldCreatedAt)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*store.Agent, 0, len(rows))
	for _, row := range rows {
		out = append(out, toStoreAgent(row))
	}
	return out, nil
}

func (r *repo) RevokeAgent(ctx context.Context, id string, revokedAt time.Time) (*store.Agent, bool, error) {
	row, err := r.agents.Get(ctx, id)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, false, store.ErrNotFound
		}
		return nil, false, err
	}
	if row.RevokedAt != nil {
		return toStoreAgent(row), false, nil
	}
	row, err = r.agents.UpdateOne(row).SetRevokedAt(revokedAt).Save(ctx)
	if err != nil {
		return nil, false, err
	}
	return toStoreAgent(row), true, nil
}

func (r *repo) CreateAccessRequest(ctx context.Context, p store.CreateAccessRequestParams) (*store.AccessRequest, error) {
	b := r.accessRequests.Create().
		SetID(p.ID).
		SetAgentID(p.AgentID).
		SetSecretRefs(p.SecretRefs).
		SetMode(accessrequest.Mode(p.Mode)).
		SetStatus(accessrequest.Status(p.Status)).
		SetClientIP(p.ClientIP).
		SetExpiresAt(p.ExpiresAt).
		SetCreatedAt(p.CreatedAt)

	if len(p.Command) > 0 {
		b.SetCommand(p.Command)
	}
	if p.Action != nil && *p.Action != "" {
		b.SetAction(*p.Action)
	}
	if p.Reason != nil {
		b.SetReason(*p.Reason)
	}
	if p.ApproverID != nil {
		b.SetApproverID(*p.ApproverID)
	}
	if p.DecidedAt != nil {
		b.SetDecidedAt(*p.DecidedAt)
	}

	row, err := b.Save(ctx)
	if err != nil {
		return nil, err
	}
	return toStoreAccessRequest(row), nil
}

func (r *repo) GetAccessRequest(ctx context.Context, id string) (*store.AccessRequest, error) {
	row, err := r.accessRequests.Query().
		Where(accessrequest.IDEQ(id)).
		WithAgent().
		WithGrants(func(gq *ent.GrantQuery) {
			gq.Order(ent.Desc(grant.FieldCreatedAt))
		}).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	ar := toStoreAccessRequest(row)
	if err := r.populateCompletedAt(ctx, ar); err != nil {
		return nil, err
	}
	return ar, nil
}

func (r *repo) GetOwnedAccessRequest(ctx context.Context, id, agentID string) (*store.AccessRequest, error) {
	row, err := r.accessRequests.Query().
		Where(
			accessrequest.IDEQ(id),
			accessrequest.AgentIDEQ(agentID),
		).
		WithAgent().
		WithGrants(func(gq *ent.GrantQuery) {
			gq.Order(ent.Desc(grant.FieldCreatedAt))
		}).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	ar := toStoreAccessRequest(row)
	if err := r.populateCompletedAt(ctx, ar); err != nil {
		return nil, err
	}
	return ar, nil
}

func (r *repo) populateCompletedAt(ctx context.Context, ar *store.AccessRequest) error {
	var raw sql.NullTime
	if err := r.sqlExec.QueryRowContext(
		ctx,
		`SELECT completed_at FROM access_requests WHERE id = ?`,
		ar.ID,
	).Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	if raw.Valid {
		ts := raw.Time.UTC()
		ar.CompletedAt = &ts
	}
	return nil
}

func (r *repo) ListAccessRequests(ctx context.Context, status *store.AccessRequestStatus) ([]*store.AccessRequest, error) {
	q := r.accessRequests.Query().
		WithAgent().
		WithGrants(func(gq *ent.GrantQuery) {
			gq.Order(ent.Desc(grant.FieldCreatedAt))
		})
	if status != nil {
		q = q.Where(accessrequest.StatusEQ(accessrequest.Status(*status)))
	}
	rows, err := q.
		Order(ent.Desc(accessrequest.FieldCreatedAt), ent.Desc(accessrequest.FieldID)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*store.AccessRequest, 0, len(rows))
	for _, row := range rows {
		out = append(out, toStoreAccessRequest(row))
	}
	return out, nil
}

func (r *repo) ListDuePendingRequestIDs(ctx context.Context, now time.Time) ([]string, error) {
	return r.accessRequests.Query().
		Where(
			accessrequest.StatusEQ(accessrequest.StatusPending),
			accessrequest.ExpiresAtLTE(now),
		).
		IDs(ctx)
}

func (r *repo) CountPendingAccessRequestsByAgent(ctx context.Context, agentID string, now time.Time) (int, error) {
	return r.accessRequests.Query().
		Where(
			accessrequest.AgentIDEQ(agentID),
			accessrequest.StatusEQ(accessrequest.StatusPending),
			accessrequest.ExpiresAtGT(now),
		).
		Count(ctx)
}

func (r *repo) CASExpireAccessRequest(ctx context.Context, id string, now time.Time) (bool, error) {
	affected, err := r.accessRequests.Update().
		Where(
			accessrequest.IDEQ(id),
			accessrequest.StatusEQ(accessrequest.StatusPending),
			accessrequest.ExpiresAtLTE(now),
		).
		SetStatus(accessrequest.StatusExpired).
		SetDecidedAt(now).
		Save(ctx)
	if err != nil {
		return false, err
	}
	return affected == 1, nil
}

func (r *repo) CASDecideAccessRequest(
	ctx context.Context,
	id string,
	targetStatus store.AccessRequestStatus,
	approverID string,
	note *string,
	now time.Time,
) (bool, error) {
	upd := r.accessRequests.Update().
		Where(
			accessrequest.IDEQ(id),
			accessrequest.StatusEQ(accessrequest.StatusPending),
			accessrequest.ExpiresAtGT(now),
		).
		SetStatus(accessrequest.Status(targetStatus)).
		SetApproverID(approverID).
		SetDecidedAt(now)
	if note != nil && *note != "" {
		upd.SetDecisionNote(*note)
	}
	affected, err := upd.Save(ctx)
	if err != nil {
		return false, err
	}
	return affected == 1, nil
}

func (r *repo) CASConsumeAccessRequest(ctx context.Context, id string) (bool, error) {
	affected, err := r.accessRequests.Update().
		Where(
			accessrequest.IDEQ(id),
			accessrequest.StatusEQ(accessrequest.StatusApproved),
		).
		SetStatus(accessrequest.StatusConsumed).
		Save(ctx)
	if err != nil {
		return false, err
	}
	return affected == 1, nil
}

func (r *repo) CASMarkAccessRequestCompleted(ctx context.Context, id, agentID string, completedAt time.Time) (bool, error) {
	res, err := r.sqlExec.ExecContext(
		ctx,
		`UPDATE access_requests
		 SET completed_at = ?
		 WHERE id = ? AND agent_id = ? AND status IN ('approved', 'consumed') AND completed_at IS NULL`,
		completedAt.UTC(), id, agentID,
	)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected == 1, nil
}

func (r *repo) CreateGrant(ctx context.Context, p store.CreateGrantParams) (*store.Grant, error) {
	b := r.grants.Create().
		SetID(p.ID).
		SetRequestID(p.RequestID).
		SetAgentID(p.AgentID).
		SetMode(grant.Mode(p.Mode)).
		SetScopeSecretRefs(p.ScopeSecretRefs).
		SetMaxUses(p.MaxUses).
		SetRemainingUses(p.RemainingUses).
		SetExpiresAt(p.ExpiresAt).
		SetCreatedAt(p.CreatedAt)
	if p.ScopeCommandPattern != nil {
		b.SetScopeCommandPattern(*p.ScopeCommandPattern)
	}
	row, err := b.Save(ctx)
	if err != nil {
		return nil, err
	}
	return toStoreGrant(row), nil
}

func (r *repo) GetLatestGrantForRequest(ctx context.Context, requestID, agentID string) (*store.Grant, error) {
	q := r.grants.Query().Where(grant.RequestIDEQ(requestID))
	if agentID != "" {
		q = q.Where(grant.AgentIDEQ(agentID))
	}
	row, err := q.Order(ent.Desc(grant.FieldCreatedAt)).First(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	return toStoreGrant(row), nil
}

func (r *repo) CASConsumeOneShotGrant(ctx context.Context, grantID string, now time.Time) (bool, error) {
	updated, err := r.grants.Update().
		Where(
			grant.IDEQ(grantID),
			grant.ModeEQ(grant.ModeOneShot),
			grant.RemainingUsesEQ(1),
			grant.ConsumedAtIsNil(),
			grant.ExpiresAtGT(now),
			grant.HasAgentWith(agent.RevokedAtIsNil()),
		).
		SetRemainingUses(0).
		SetConsumedAt(now).
		Save(ctx)
	if err != nil {
		return false, err
	}
	return updated == 1, nil
}

func (r *repo) CreateAuditEvent(ctx context.Context, p store.CreateAuditEventParams) (*store.AuditEvent, error) {
	if !r.inTx && r.root != nil {
		var created *store.AuditEvent
		if err := r.root.RunInTx(ctx, func(ctx context.Context, tx store.Repository) error {
			var err error
			created, err = tx.CreateAuditEvent(ctx, p)
			return err
		}); err != nil {
			return nil, err
		}
		return created, nil
	}

	b := r.auditEvents.Create().
		SetID(p.ID).
		SetEventType(p.EventType).
		SetActorType(auditevent.ActorType(p.ActorType)).
		SetActorID(p.ActorID).
		SetCreatedAt(p.CreatedAt.UTC())

	if p.RequestID != nil {
		b.SetRequestID(*p.RequestID)
	}
	if p.GrantID != nil {
		b.SetGrantID(*p.GrantID)
	}
	if len(p.SecretRefs) > 0 {
		b.SetSecretRefs(p.SecretRefs)
	}
	if p.CommandOrAction != nil {
		b.SetCommandOrAction(*p.CommandOrAction)
	}
	if p.Reason != nil {
		b.SetReason(*p.Reason)
	}
	if p.Decision != nil {
		b.SetDecision(*p.Decision)
	}
	if p.ExitCode != nil {
		b.SetExitCode(*p.ExitCode)
	}
	if p.DurationMS != nil {
		b.SetDurationMs(*p.DurationMS)
	}
	if p.ClientIP != nil && *p.ClientIP != "" {
		b.SetClientIP(*p.ClientIP)
	}
	if len(p.Metadata) > 0 {
		b.SetMetadata(p.Metadata)
	}

	row, err := b.Save(ctx)
	if err != nil {
		return nil, err
	}

	var (
		lastSeq  sql.NullInt64
		lastHash sql.NullString
	)
	err = r.sqlExec.QueryRowContext(
		ctx,
		`SELECT seq, event_hash FROM audit_events WHERE seq IS NOT NULL ORDER BY seq DESC LIMIT 1`,
	).Scan(&lastSeq, &lastHash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("read audit chain head: %w", err)
	}

	nextSeq := int64(1)
	prevHash := store.GenesisAuditHash
	if lastSeq.Valid {
		nextSeq = lastSeq.Int64 + 1
		prevHash = lastHash.String
	}

	ev := toStoreAuditEvent(row)
	ev.Seq = &nextSeq
	ev.PrevHash = prevHash
	eventHash, err := store.ComputeAuditEventHash(ev)
	if err != nil {
		return nil, fmt.Errorf("compute audit event hash: %w", err)
	}
	ev.EventHash = eventHash

	if _, err := r.sqlExec.ExecContext(
		ctx,
		`UPDATE audit_events SET seq = ?, prev_hash = ?, event_hash = ? WHERE id = ?`,
		nextSeq, prevHash, eventHash, ev.ID,
	); err != nil {
		return nil, fmt.Errorf("stamp audit event hash chain: %w", err)
	}

	return ev, nil
}

func (r *repo) QueryAuditEvents(ctx context.Context, filter store.AuditQueryFilter) (*store.AuditQueryResult, error) {
	q := r.auditEvents.Query()
	if len(filter.EventTypes) == 1 {
		q = q.Where(auditevent.EventTypeEQ(filter.EventTypes[0]))
	} else if len(filter.EventTypes) > 1 {
		q = q.Where(auditevent.EventTypeIn(filter.EventTypes...))
	}
	if filter.RequestID != "" {
		q = q.Where(auditevent.RequestIDEQ(filter.RequestID))
	}
	if filter.From != nil {
		q = q.Where(auditevent.CreatedAtGTE(filter.From.UTC()))
	}
	if filter.To != nil {
		q = q.Where(auditevent.CreatedAtLTE(filter.To.UTC()))
	}

	if filter.Agent == "" && filter.SecretRef == "" {
		total, err := q.Clone().Count(ctx)
		if err != nil {
			return nil, fmt.Errorf("count audit events: %w", err)
		}
		rows, err := q.
			Order(ent.Desc(auditevent.FieldCreatedAt), ent.Desc(auditevent.FieldID)).
			Limit(filter.Limit).
			Offset(filter.Offset).
			All(ctx)
		if err != nil {
			return nil, fmt.Errorf("query audit events: %w", err)
		}
		out := make([]*store.AuditEvent, 0, len(rows))
		for _, row := range rows {
			out = append(out, toStoreAuditEvent(row))
		}
		if err := r.enrichAuditChainFields(ctx, out); err != nil {
			return nil, err
		}
		return &store.AuditQueryResult{
			Events: out,
			Total:  total,
		}, nil
	}

	// Resolve Agent ID / Name aliases so filtering by either ID or name matches all related events.
	agentAliases := make(map[string]struct{})
	if filter.Agent != "" {
		agentAliases[filter.Agent] = struct{}{}
		matchedAgents, err := r.agents.Query().
			Where(agent.Or(agent.IDEQ(filter.Agent), agent.NameEQ(filter.Agent))).
			All(ctx)
		if err != nil {
			return nil, fmt.Errorf("resolve agent filter %q: %w", filter.Agent, err)
		}
		for _, ag := range matchedAgents {
			agentAliases[ag.ID] = struct{}{}
			agentAliases[ag.Name] = struct{}{}
		}
	}

	allRows, err := q.
		Order(ent.Desc(auditevent.FieldCreatedAt), ent.Desc(auditevent.FieldID)).
		All(ctx)
	if err != nil {
		return nil, fmt.Errorf("query audit events: %w", err)
	}

	matched := make([]*ent.AuditEvent, 0, len(allRows))
	for _, row := range allRows {
		if len(agentAliases) > 0 && !auditEventMatchesAgent(row, agentAliases) {
			continue
		}
		if filter.SecretRef != "" && !auditEventMatchesSecretRef(row, filter.SecretRef) {
			continue
		}
		matched = append(matched, row)
	}

	total := len(matched)
	start := min(filter.Offset, total)
	end := min(start+filter.Limit, total)

	pageRows := matched[start:end]
	out := make([]*store.AuditEvent, 0, len(pageRows))
	for _, row := range pageRows {
		out = append(out, toStoreAuditEvent(row))
	}
	if err := r.enrichAuditChainFields(ctx, out); err != nil {
		return nil, err
	}
	return &store.AuditQueryResult{
		Events: out,
		Total:  total,
	}, nil
}

type auditChainMeta struct {
	seq       *int64
	prevHash  string
	eventHash string
}

func (r *repo) enrichAuditChainFields(ctx context.Context, events []*store.AuditEvent) error {
	if len(events) == 0 {
		return nil
	}
	placeholders := make([]string, len(events))
	args := make([]any, len(events))
	for i, ev := range events {
		placeholders[i] = "?"
		args[i] = ev.ID
	}
	query := fmt.Sprintf(
		`SELECT id, seq, prev_hash, event_hash FROM audit_events WHERE id IN (%s)`,
		strings.Join(placeholders, ","),
	)
	rows, err := r.sqlExec.QueryContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("load audit chain metadata: %w", err)
	}
	defer rows.Close()

	byID := make(map[string]auditChainMeta, len(events))
	for rows.Next() {
		var (
			id        string
			seq       sql.NullInt64
			prevHash  string
			eventHash string
		)
		if err := rows.Scan(&id, &seq, &prevHash, &eventHash); err != nil {
			return fmt.Errorf("scan audit chain metadata: %w", err)
		}
		meta := auditChainMeta{
			prevHash:  prevHash,
			eventHash: eventHash,
		}
		if seq.Valid {
			v := seq.Int64
			meta.seq = &v
		}
		byID[id] = meta
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, ev := range events {
		if m, ok := byID[ev.ID]; ok {
			ev.Seq = m.seq
			ev.PrevHash = m.prevHash
			ev.EventHash = m.eventHash
		}
	}
	return nil
}

func (r *repo) VerifyAuditChain(ctx context.Context) (*store.AuditChainVerification, error) {
	type chainRow struct {
		id        string
		seq       sql.NullInt64
		prevHash  string
		eventHash string
	}
	rows, err := r.sqlExec.QueryContext(
		ctx,
		`SELECT id, seq, prev_hash, event_hash FROM audit_events ORDER BY COALESCE(seq, 0) ASC, rowid ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("query audit chain: %w", err)
	}
	var ordered []chainRow
	for rows.Next() {
		var cr chainRow
		if err := rows.Scan(&cr.id, &cr.seq, &cr.prevHash, &cr.eventHash); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scan audit chain row: %w", err)
		}
		ordered = append(ordered, cr)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	if len(ordered) == 0 {
		return &store.AuditChainVerification{
			Valid:         true,
			TotalEvents:   0,
			CheckedEvents: 0,
			HeadHash:      store.GenesisAuditHash,
		}, nil
	}

	entRows, err := r.auditEvents.Query().All(ctx)
	if err != nil {
		return nil, fmt.Errorf("load audit events for verification: %w", err)
	}
	byID := make(map[string]*ent.AuditEvent, len(entRows))
	for _, er := range entRows {
		byID[er.ID] = er
	}

	expectedPrev := store.GenesisAuditHash
	for i, cr := range ordered {
		expectedSeq := int64(i + 1)
		if !cr.seq.Valid || cr.seq.Int64 != expectedSeq {
			gotSeq := int64(0)
			if cr.seq.Valid {
				gotSeq = cr.seq.Int64
			}
			return &store.AuditChainVerification{
				Valid:         false,
				TotalEvents:   len(ordered),
				CheckedEvents: i,
				HeadHash:      expectedPrev,
				BrokenEventID: cr.id,
				BrokenSeq:     gotSeq,
				Reason:        fmt.Sprintf("sequence gap or mismatch: expected seq %d, got %d", expectedSeq, gotSeq),
			}, nil
		}
		if cr.prevHash != expectedPrev {
			return &store.AuditChainVerification{
				Valid:         false,
				TotalEvents:   len(ordered),
				CheckedEvents: i,
				HeadHash:      expectedPrev,
				BrokenEventID: cr.id,
				BrokenSeq:     cr.seq.Int64,
				Reason:        "prev_hash does not match previous event_hash",
			}, nil
		}
		entRow, ok := byID[cr.id]
		if !ok {
			return &store.AuditChainVerification{
				Valid:         false,
				TotalEvents:   len(ordered),
				CheckedEvents: i,
				HeadHash:      expectedPrev,
				BrokenEventID: cr.id,
				BrokenSeq:     cr.seq.Int64,
				Reason:        "audit event missing from table",
			}, nil
		}
		ev := toStoreAuditEvent(entRow)
		seqVal := cr.seq.Int64
		ev.Seq = &seqVal
		ev.PrevHash = cr.prevHash
		expectedHash, err := store.ComputeAuditEventHash(ev)
		if err != nil {
			return nil, fmt.Errorf("compute expected hash for %s: %w", cr.id, err)
		}
		if cr.eventHash != expectedHash {
			return &store.AuditChainVerification{
				Valid:         false,
				TotalEvents:   len(ordered),
				CheckedEvents: i,
				HeadHash:      expectedPrev,
				BrokenEventID: cr.id,
				BrokenSeq:     cr.seq.Int64,
				Reason:        "event_hash mismatch (record content was modified)",
			}, nil
		}
		expectedPrev = cr.eventHash
	}

	return &store.AuditChainVerification{
		Valid:         true,
		TotalEvents:   len(ordered),
		CheckedEvents: len(ordered),
		HeadHash:      expectedPrev,
	}, nil
}

func auditEventMatchesAgent(ev *ent.AuditEvent, aliases map[string]struct{}) bool {
	if ev.ActorType == auditevent.ActorTypeAgent {
		if _, ok := aliases[ev.ActorID]; ok {
			return true
		}
	}
	if ev.Metadata != nil {
		if idVal, ok := ev.Metadata["agent_id"].(string); ok {
			if _, hit := aliases[idVal]; hit {
				return true
			}
		}
		if nameVal, ok := ev.Metadata["agent_name"].(string); ok {
			if _, hit := aliases[nameVal]; hit {
				return true
			}
		}
	}
	return false
}

func auditEventMatchesSecretRef(ev *ent.AuditEvent, filter string) bool {
	if !strings.Contains(filter, "*") {
		return slices.Contains(ev.SecretRefs, filter)
	}
	for _, ref := range ev.SecretRefs {
		if matched, err := doublestar.Match(filter, ref); err == nil && matched {
			return true
		}
	}
	return false
}

func toStoreAgent(row *ent.Agent) *store.Agent {
	if row == nil {
		return nil
	}
	tags := row.Tags
	if tags == nil {
		tags = []string{}
	}
	return &store.Agent{
		ID:        row.ID,
		Name:      row.Name,
		Tags:      append([]string(nil), tags...),
		KeyPrefix: row.KeyPrefix,
		KeyHash:   row.KeyHash,
		RevokedAt: row.RevokedAt,
		CreatedAt: row.CreatedAt,
	}
}

func toStoreGrant(row *ent.Grant) *store.Grant {
	if row == nil {
		return nil
	}
	return &store.Grant{
		ID:                  row.ID,
		RequestID:           row.RequestID,
		AgentID:             row.AgentID,
		Mode:                store.GrantMode(row.Mode),
		ScopeSecretRefs:     append([]string(nil), row.ScopeSecretRefs...),
		ScopeCommandPattern: row.ScopeCommandPattern,
		MaxUses:             row.MaxUses,
		RemainingUses:       row.RemainingUses,
		ExpiresAt:           row.ExpiresAt,
		ConsumedAt:          row.ConsumedAt,
		CreatedAt:           row.CreatedAt,
	}
}

func toStoreAccessRequest(row *ent.AccessRequest) *store.AccessRequest {
	if row == nil {
		return nil
	}
	out := &store.AccessRequest{
		ID:           row.ID,
		AgentID:      row.AgentID,
		SecretRefs:   append([]string(nil), row.SecretRefs...),
		Mode:         store.AccessRequestMode(row.Mode),
		Command:      append([]string(nil), row.Command...),
		Action:       row.Action,
		Reason:       row.Reason,
		Status:       store.AccessRequestStatus(row.Status),
		ApproverID:   row.ApproverID,
		DecisionNote: row.DecisionNote,
		ClientIP:     row.ClientIP,
		ExpiresAt:    row.ExpiresAt,
		DecidedAt:    row.DecidedAt,
		CreatedAt:    row.CreatedAt,
	}
	if row.Edges.Agent != nil {
		out.Agent = toStoreAgent(row.Edges.Agent)
	}
	if len(row.Edges.Grants) > 0 {
		out.LatestGrant = toStoreGrant(row.Edges.Grants[0])
	}
	return out
}

func toStoreAuditEvent(row *ent.AuditEvent) *store.AuditEvent {
	if row == nil {
		return nil
	}
	return &store.AuditEvent{
		ID:              row.ID,
		EventType:       row.EventType,
		ActorType:       store.AuditActorType(row.ActorType),
		ActorID:         row.ActorID,
		RequestID:       row.RequestID,
		GrantID:         row.GrantID,
		SecretRefs:      append([]string(nil), row.SecretRefs...),
		CommandOrAction: row.CommandOrAction,
		Reason:          row.Reason,
		Decision:        row.Decision,
		ExitCode:        row.ExitCode,
		DurationMS:      row.DurationMs,
		ClientIP:        row.ClientIP,
		Metadata:        row.Metadata,
		CreatedAt:       row.CreatedAt,
	}
}
