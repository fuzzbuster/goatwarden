package entstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	entsql "entgo.io/ent/dialect/sql"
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
	ar := toStoreAccessRequest(row)
	riskLevel := strings.TrimSpace(p.RiskLevel)
	if riskLevel == "" {
		riskLevel = "low"
	}
	reasonsJSON, err := json.Marshal(p.RiskReasons)
	if err != nil {
		return nil, fmt.Errorf("marshal risk_reasons: %w", err)
	}
	var matchedGrantArg any
	if p.MatchedGrantID != nil && *p.MatchedGrantID != "" {
		matchedGrantArg = *p.MatchedGrantID
		mg := *p.MatchedGrantID
		ar.MatchedGrantID = &mg
	}
	if _, err := r.sqlExec.ExecContext(
		ctx,
		`UPDATE access_requests SET matched_grant_id = ?, risk_level = ?, risk_reasons = ?, approval_source = ? WHERE id = ?`,
		matchedGrantArg, riskLevel, string(reasonsJSON), p.ApprovalSource, ar.ID,
	); err != nil {
		return nil, fmt.Errorf("set access request extras: %w", err)
	}
	ar.RiskLevel = riskLevel
	ar.ApprovalSource = p.ApprovalSource
	ar.RiskReasons = append([]string(nil), p.RiskReasons...)
	return ar, nil
}

func (r *repo) GetAccessRequest(ctx context.Context, id string) (*store.AccessRequest, error) {
	row, err := r.accessRequests.Query().
		Where(accessrequest.IDEQ(id)).
		WithAgent().
		WithGrants(func(gq *ent.GrantQuery) {
			gq.Order(latestIssuedGrant)
		}).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	ar := toStoreAccessRequest(row)
	if err := r.populateRequestExtras(ctx, ar); err != nil {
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
			gq.Order(latestIssuedGrant)
		}).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	ar := toStoreAccessRequest(row)
	if err := r.populateRequestExtras(ctx, ar); err != nil {
		return nil, err
	}
	return ar, nil
}

const requestExtraColumns = `id, completed_at, matched_grant_id, risk_level, risk_reasons, approval_source,
	redeemed_at, report_wait_ns, report_exit_code, report_duration_ms`

type requestExtras struct {
	id                     string
	completed, redeemed    sql.NullTime
	matched, risk, reasons sql.NullString
	source                 store.ApprovalSource
	wait                   time.Duration
	exit, duration         sql.NullInt64
}

func scanRequestExtras(row interface{ Scan(...any) error }) (requestExtras, error) {
	var x requestExtras
	err := row.Scan(&x.id, &x.completed, &x.matched, &x.risk, &x.reasons, &x.source,
		&x.redeemed, &x.wait, &x.exit, &x.duration)
	return x, err
}

func (r *repo) populateRequestExtras(ctx context.Context, ar *store.AccessRequest) error {
	x, err := scanRequestExtras(r.sqlExec.QueryRowContext(ctx,
		"SELECT "+requestExtraColumns+" FROM access_requests WHERE id = ?", ar.ID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	x.apply(ar)
	if x.matched.Valid && x.matched.String != "" {
		if ar.LatestGrant == nil {
			if g, err := r.GetGrantByID(ctx, x.matched.String); err == nil {
				ar.LatestGrant = g
			}
		}
	}
	if ar.LatestGrant != nil {
		if err := r.enrichGrantsRevokedAt(ctx, []*store.Grant{ar.LatestGrant}); err != nil {
			return err
		}
	}
	return nil
}

func (x requestExtras) apply(ar *store.AccessRequest) {
	ar.ApprovalSource = x.source
	ar.ReportWait = x.wait
	if x.redeemed.Valid {
		at := x.redeemed.Time.UTC()
		ar.RedeemedAt = &at
	}
	if x.exit.Valid {
		code := int(x.exit.Int64)
		ar.ExitCode = &code
	}
	if x.duration.Valid {
		ar.DurationMS = &x.duration.Int64
	}
	if x.completed.Valid {
		ts := x.completed.Time.UTC()
		ar.CompletedAt = &ts
	}
	if x.risk.Valid && x.risk.String != "" {
		ar.RiskLevel = x.risk.String
	} else {
		ar.RiskLevel = "low"
	}
	if x.reasons.Valid && x.reasons.String != "" && x.reasons.String != "null" {
		var parsed []string
		if err := json.Unmarshal([]byte(x.reasons.String), &parsed); err == nil {
			ar.RiskReasons = parsed
		}
	}
	if x.matched.Valid && x.matched.String != "" {
		mg := x.matched.String
		ar.MatchedGrantID = &mg
	}
}

func (r *repo) ListAccessRequests(ctx context.Context, status *store.AccessRequestStatus) ([]*store.AccessRequest, error) {
	q := r.accessRequests.Query().
		WithAgent().
		WithGrants(func(gq *ent.GrantQuery) {
			gq.Order(latestIssuedGrant)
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
	if err := r.populateRequestListExtras(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

// Stay below SQLite's variable limit even on databases with the older 999 limit.
const requestListBatchSize = 500

func (r *repo) populateRequestListExtras(ctx context.Context, requests []*store.AccessRequest) error {
	loaded := make(map[string]bool, len(requests))
	for batch := range slices.Chunk(requests, requestListBatchSize) {
		args := make([]any, len(batch))
		byID := make(map[string]*store.AccessRequest, len(batch))
		for i, ar := range batch {
			args[i] = ar.ID
			byID[ar.ID] = ar
		}
		query := `SELECT ` + requestExtraColumns + ` FROM access_requests WHERE id IN (` + strings.TrimSuffix(strings.Repeat("?,", len(batch)), ",") + `)`
		rows, err := r.sqlExec.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			x, err := scanRequestExtras(rows)
			if err != nil {
				_ = rows.Close()
				return err
			}
			loaded[x.id] = true
			x.apply(byID[x.id])
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return err
		}
	}

	matched := r.loadReadableMatchedGrants(ctx, requests)

	grants := make([]*store.Grant, 0, len(requests))
	for _, ar := range requests {
		if !loaded[ar.ID] {
			continue
		}
		if ar.LatestGrant == nil && ar.MatchedGrantID != nil {
			if g := matched[*ar.MatchedGrantID]; g != nil {
				matchedGrant := *g
				matchedGrant.ScopeSecretRefs = slices.Clone(g.ScopeSecretRefs)
				ar.LatestGrant = &matchedGrant
			}
		}
		if ar.LatestGrant != nil {
			grants = append(grants, ar.LatestGrant)
		}
	}
	for batch := range slices.Chunk(grants, requestListBatchSize) {
		if err := r.enrichGrantsRevokedAt(ctx, batch); err != nil {
			return err
		}
	}
	return nil
}

func (r *repo) loadReadableMatchedGrants(ctx context.Context, requests []*store.AccessRequest) map[string]*store.Grant {
	matchedIDs := make([]string, 0)
	matched := make(map[string]*store.Grant)
	for _, ar := range requests {
		if ar.LatestGrant == nil && ar.MatchedGrantID != nil {
			id := *ar.MatchedGrantID
			if _, seen := matched[id]; !seen {
				matchedIDs = append(matchedIDs, id)
				matched[id] = nil
			}
		}
	}
	for ids := range slices.Chunk(matchedIDs, requestListBatchSize) {
		rows, err := r.grants.Query().Where(grant.IDIn(ids...)).WithAgent().All(ctx)
		grants := make([]*store.Grant, 0, len(rows))
		if err == nil {
			for _, row := range rows {
				grants = append(grants, toStoreGrant(row))
			}
			err = r.enrichGrantsRevokedAt(ctx, grants)
		}
		if err != nil {
			for _, id := range ids {
				if g, err := r.GetGrantByID(ctx, id); err == nil {
					matched[id] = g
				}
			}
			continue
		}
		for _, g := range grants {
			matched[g.ID] = g
		}
	}

	return matched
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
	if err := accessrequest.StatusValidator(accessrequest.Status(targetStatus)); err != nil {
		return false, err
	}
	var source store.ApprovalSource
	if targetStatus == store.AccessRequestStatusApproved {
		source = store.ApprovalHuman
	}
	var decisionNote *string
	if note != nil && *note != "" {
		decisionNote = note
	}
	res, err := r.sqlExec.ExecContext(ctx, `UPDATE access_requests
		SET status = ?, approver_id = ?, decided_at = ?, decision_note = COALESCE(?, decision_note), approval_source = ?
		WHERE id = ? AND status = 'pending' AND expires_at > ?`,
		targetStatus, approverID, now.UTC(), decisionNote, source, id, now.UTC())
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	return affected == 1, err
}

func (r *repo) CASReopenPolicyApproval(ctx context.Context, id string) (bool, error) {
	res, err := r.sqlExec.ExecContext(ctx, `UPDATE access_requests SET status = 'pending',
		approval_source = '', approver_id = NULL, decided_at = NULL, decision_note = NULL
		WHERE id = ? AND status = 'approved' AND approval_source = 'policy'`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (r *repo) CASConsumeAccessRequest(ctx context.Context, id string, now time.Time, reportWait time.Duration) (bool, error) {
	res, err := r.sqlExec.ExecContext(ctx, `UPDATE access_requests
		SET status = 'consumed', redeemed_at = ?, report_wait_ns = ? WHERE id = ? AND status = 'approved'`,
		now.UTC(), int64(reportWait), id)
	if err != nil {
		return false, err
	}
	count, err := res.RowsAffected()
	return count == 1, err
}

func (r *repo) CASMarkAccessRequestCompleted(ctx context.Context, id, agentID string, completedAt time.Time, exitCode int, durationMS int64) (bool, error) {
	res, err := r.sqlExec.ExecContext(
		ctx,
		`UPDATE access_requests
		 SET completed_at = ?, report_exit_code = ?, report_duration_ms = ?
		 WHERE id = ? AND agent_id = ? AND status IN ('approved', 'consumed') AND completed_at IS NULL`,
		completedAt.UTC(), exitCode, durationMS, id, agentID,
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

func (r *repo) GetGrantByID(ctx context.Context, grantID string) (*store.Grant, error) {
	row, err := r.grants.Query().
		Where(grant.IDEQ(grantID)).
		WithAgent().
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	g := toStoreGrant(row)
	if err := r.enrichGrantsRevokedAt(ctx, []*store.Grant{g}); err != nil {
		return nil, err
	}
	return g, nil
}

// Issuance transactions are serialized. Row order also distinguishes two decisions
// at the same clock tick, or separated by a backwards clock adjustment.
func latestIssuedGrant(s *entsql.Selector) {
	s.OrderBy(entsql.Desc(s.C("rowid")))
}

func (r *repo) GetLatestGrantForRequest(ctx context.Context, requestID, agentID string) (*store.Grant, error) {
	q := r.grants.Query().Where(grant.RequestIDEQ(requestID)).WithAgent()
	if agentID != "" {
		q = q.Where(grant.AgentIDEQ(agentID))
	}
	row, err := q.Order(latestIssuedGrant).First(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	g := toStoreGrant(row)
	if err := r.enrichGrantsRevokedAt(ctx, []*store.Grant{g}); err != nil {
		return nil, err
	}
	return g, nil
}

func (r *repo) ListActiveLeaseGrantsByAgent(ctx context.Context, agentID string, now time.Time) ([]*store.Grant, error) {
	rows, err := r.grants.Query().
		Where(
			grant.AgentIDEQ(agentID),
			grant.ModeEQ(grant.ModeLease),
			grant.RemainingUsesGT(0),
			grant.ExpiresAtGT(now.UTC()),
		).
		WithAgent().
		Order(ent.Desc(grant.FieldCreatedAt)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	candidates := make([]*store.Grant, 0, len(rows))
	for _, row := range rows {
		candidates = append(candidates, toStoreGrant(row))
	}
	if err := r.enrichGrantsRevokedAt(ctx, candidates); err != nil {
		return nil, err
	}
	active := make([]*store.Grant, 0, len(candidates))
	for _, g := range candidates {
		if g.RevokedAt == nil {
			active = append(active, g)
		}
	}
	return active, nil
}

func (r *repo) ListLeaseGrants(ctx context.Context, filter store.LeaseFilter) ([]*store.Grant, error) {
	q := r.grants.Query().
		Where(grant.ModeEQ(grant.ModeLease)).
		WithAgent()

	if agentFilter := strings.TrimSpace(filter.Agent); agentFilter != "" {
		q = q.Where(grant.HasAgentWith(agent.Or(agent.IDEQ(agentFilter), agent.NameEQ(agentFilter))))
	}
	if filter.ActiveOnly {
		now := filter.Now.UTC()
		q = q.Where(
			grant.RemainingUsesGT(0),
			grant.ExpiresAtGT(now),
		)
	}

	rows, err := q.Order(ent.Desc(grant.FieldCreatedAt), ent.Desc(grant.FieldID)).All(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*store.Grant, 0, len(rows))
	for _, row := range rows {
		out = append(out, toStoreGrant(row))
	}
	if err := r.enrichGrantsRevokedAt(ctx, out); err != nil {
		return nil, err
	}
	if !filter.ActiveOnly {
		return out, nil
	}
	filtered := make([]*store.Grant, 0, len(out))
	for _, g := range out {
		if g.RevokedAt == nil {
			filtered = append(filtered, g)
		}
	}
	return filtered, nil
}

func (r *repo) enrichGrantsRevokedAt(ctx context.Context, grants []*store.Grant) error {
	if len(grants) == 0 {
		return nil
	}
	placeholders := make([]string, len(grants))
	args := make([]any, len(grants))
	for i, g := range grants {
		placeholders[i] = "?"
		args[i] = g.ID
	}
	query := fmt.Sprintf(`SELECT id, revoked_at FROM grants WHERE id IN (%s)`, strings.Join(placeholders, ","))
	rows, err := r.sqlExec.QueryContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("load grants revoked_at: %w", err)
	}
	defer rows.Close()

	byID := make(map[string]*time.Time, len(grants))
	for rows.Next() {
		var (
			id  string
			raw sql.NullTime
		)
		if err := rows.Scan(&id, &raw); err != nil {
			return fmt.Errorf("scan grant revoked_at: %w", err)
		}
		if raw.Valid {
			ts := raw.Time.UTC()
			byID[id] = &ts
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, g := range grants {
		if ts, ok := byID[g.ID]; ok {
			g.RevokedAt = ts
		}
	}
	return nil
}

func (r *repo) CASConsumeGrantUse(ctx context.Context, grantID string, now time.Time) (bool, error) {
	nowUTC := now.UTC()
	res, err := r.sqlExec.ExecContext(
		ctx,
		`UPDATE grants
		 SET remaining_uses = remaining_uses - 1,
		     consumed_at = CASE WHEN remaining_uses - 1 = 0 THEN ? ELSE consumed_at END
		 WHERE id = ?
		   AND remaining_uses > 0
		   AND revoked_at IS NULL
		   AND expires_at > ?
		   AND EXISTS (
		     SELECT 1 FROM agents WHERE agents.id = grants.agent_id AND agents.revoked_at IS NULL
		   )`,
		nowUTC, grantID, nowUTC,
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

func (r *repo) CASRevokeGrant(ctx context.Context, grantID string, revokedAt time.Time) (*store.Grant, bool, error) {
	g, err := r.GetGrantByID(ctx, grantID)
	if err != nil {
		return nil, false, err
	}
	if g.RevokedAt != nil {
		return g, false, nil
	}
	nowUTC := revokedAt.UTC()
	res, err := r.sqlExec.ExecContext(
		ctx,
		`UPDATE grants SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`,
		nowUTC, grantID,
	)
	if err != nil {
		return nil, false, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, false, err
	}
	g.RevokedAt = &nowUTC
	return g, affected == 1, nil
}

func (r *repo) RecordNotificationMessage(ctx context.Context, msg store.NotificationMessage) error {
	_, err := r.sqlExec.ExecContext(
		ctx,
		`INSERT INTO notification_messages (id, request_id, channel, target_id, message_id, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		msg.ID, msg.RequestID, msg.Channel, msg.TargetID, msg.MessageID, msg.CreatedAt.UTC(),
	)
	return err
}

func (r *repo) ListNotificationMessagesByRequest(ctx context.Context, requestID string) ([]*store.NotificationMessage, error) {
	rows, err := r.sqlExec.QueryContext(
		ctx,
		`SELECT id, request_id, channel, target_id, message_id, created_at
		 FROM notification_messages
		 WHERE request_id = ?
		 ORDER BY created_at ASC`,
		requestID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*store.NotificationMessage
	for rows.Next() {
		var m store.NotificationMessage
		if err := rows.Scan(&m.ID, &m.RequestID, &m.Channel, &m.TargetID, &m.MessageID, &m.CreatedAt); err != nil {
			return nil, err
		}
		m.CreatedAt = m.CreatedAt.UTC()
		out = append(out, &m)
	}
	return out, rows.Err()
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
	if existing, err := r.auditEvents.Get(ctx, p.ID); err == nil {
		ev := toStoreAuditEvent(existing)
		if err := r.enrichAuditChainFields(ctx, []*store.AuditEvent{ev}); err != nil {
			return nil, err
		}
		candidate := &store.AuditEvent{
			ID: p.ID, EventType: p.EventType, ActorType: p.ActorType, ActorID: p.ActorID,
			RequestID: p.RequestID, GrantID: p.GrantID, SecretRefs: p.SecretRefs,
			CommandOrAction: p.CommandOrAction, Reason: p.Reason, Decision: p.Decision,
			ExitCode: p.ExitCode, DurationMS: p.DurationMS, ClientIP: p.ClientIP,
			Metadata: p.Metadata, CreatedAt: p.CreatedAt, Seq: ev.Seq, PrevHash: ev.PrevHash,
		}
		hash, err := store.ComputeAuditEventHash(candidate)
		if err != nil || hash != ev.EventHash {
			return nil, fmt.Errorf("audit event id already exists with different content")
		}
		return ev, nil
	} else if !ent.IsNotFound(err) {
		return nil, err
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

	tieBreak := ent.Desc(auditevent.FieldID)
	if filter.RequestID != "" {
		// Decisions under one request must keep issuance order at equal timestamps.
		tieBreak = func(s *entsql.Selector) { s.OrderBy(entsql.Desc(s.C("seq"))) }
	}
	exactRef := filter.SecretRef != "" && !strings.Contains(filter.SecretRef, "*")
	if exactRef {
		ref := filter.SecretRef
		q.Where(func(s *entsql.Selector) {
			index := entsql.Table("audit_secret_refs")
			matches := entsql.Select(index.C("event_id")).From(index).Where(entsql.EQ(index.C("ref"), ref))
			s.Where(entsql.In(s.C(auditevent.FieldID), matches))
		})
		filter.SecretRef = ""
	}
	if filter.Agent == "" && filter.SecretRef == "" {
		total, err := q.Clone().Count(ctx)
		if err != nil {
			return nil, fmt.Errorf("count audit events: %w", err)
		}
		if exactRef && filter.Limit == 0 {
			return &store.AuditQueryResult{Events: []*store.AuditEvent{}, Total: total}, nil
		}
		rows, err := q.
			Order(ent.Desc(auditevent.FieldCreatedAt), tieBreak).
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
		Order(ent.Desc(auditevent.FieldCreatedAt), tieBreak).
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
	agentName := ""
	if row.Edges.Agent != nil {
		agentName = row.Edges.Agent.Name
	}
	return &store.Grant{
		ID:                  row.ID,
		RequestID:           row.RequestID,
		AgentID:             row.AgentID,
		AgentName:           agentName,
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
