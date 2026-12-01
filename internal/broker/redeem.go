package broker

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/goatwarden/goatwarden/internal/ent"
	"github.com/goatwarden/goatwarden/internal/ent/accessrequest"
	"github.com/goatwarden/goatwarden/internal/ent/auditevent"
	"github.com/goatwarden/goatwarden/internal/ent/grant"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/labstack/echo/v4"
)

type redeemResponse struct {
	Secrets map[string]string `json:"secrets"`
}

func (b *Broker) handleRedeemRequest(c echo.Context) error {
	ag := agentFromContext(c)
	reqID := strings.TrimSpace(c.Param("id"))
	if reqID == "" {
		return writeError(c, http.StatusBadRequest, "invalid_request", "request id is required")
	}

	ctx := c.Request().Context()
	now := b.clock.Now().UTC()
	clientIP := c.RealIP()

	ar, err := b.db.AccessRequest.Query().
		Where(
			accessrequest.IDEQ(reqID),
			accessrequest.AgentIDEQ(ag.ID),
		).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return writeError(c, http.StatusNotFound, "not_found", "access request not found")
		}
		b.logger.Error("load access request failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to load access request")
	}

	if ar.Status == accessrequest.StatusPending && !ar.ExpiresAt.After(now) {
		_, _ = b.expireRequestIfDue(ctx, ar.ID, now)
	}

	if ar.Status != accessrequest.StatusApproved {
		return writeError(c, http.StatusConflict, "grant_not_redeemable", "access request is not in approved state")
	}

	g, err := b.db.Grant.Query().
		Where(
			grant.RequestIDEQ(ar.ID),
			grant.AgentIDEQ(ag.ID),
		).
		Order(ent.Desc(grant.FieldCreatedAt)).
		First(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return writeError(c, http.StatusConflict, "grant_not_redeemable", "no grant available for access request")
		}
		b.logger.Error("load grant failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to load grant")
	}

	// Atomically reserve a single use via conditional UPDATE (CAS).
	// Ensures at most one concurrent caller succeeds and expired Grants are rejected.
	affected, err := b.db.Grant.Update().
		Where(
			grant.IDEQ(g.ID),
			grant.AgentIDEQ(ag.ID),
			grant.RemainingUsesGT(0),
			grant.ExpiresAtGT(now),
		).
		AddRemainingUses(-1).
		Save(ctx)
	if err != nil {
		b.logger.Error("atomic grant reservation failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to reserve grant")
	}
	if affected == 0 {
		return writeError(c, http.StatusConflict, "grant_not_redeemable", "grant is expired or already consumed")
	}

	// Fetch approved secrets just-in-time from the Secret Provider without holding a DB transaction open.
	secrets, err := b.fetchApprovedSecrets(ctx, g.ScopeSecretRefs)
	if err != nil {
		b.releaseReservedGrantUse(ctx, g.ID, g.MaxUses)
		b.logger.Warn("secret provider fetch failed during redemption; grant restored",
			"request_id", ar.ID,
			"grant_id", g.ID,
			"error", err,
		)
		return writeError(c, http.StatusBadGateway, "provider_error", "failed to fetch secrets from secret provider")
	}

	// Finalize Grant consumption, Access Request state, and immutable Audit Event.
	finalizeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	if err := b.finalizeRedemption(finalizeCtx, ar, g, ag, clientIP, now); err != nil {
		b.releaseReservedGrantUse(ctx, g.ID, g.MaxUses)
		b.logger.Error("finalize grant redemption failed", "request_id", ar.ID, "grant_id", g.ID, "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to finalize grant redemption")
	}

	c.Response().Header().Set("Cache-Control", "no-store")
	return c.JSON(http.StatusOK, redeemResponse{Secrets: secrets})
}

func (b *Broker) fetchApprovedSecrets(ctx context.Context, secretRefs []string) (map[string]string, error) {
	byNamespace := make(map[string][]string)
	nsOrder := make([]string, 0)
	for _, ref := range secretRefs {
		ns, key, err := provider.ParseSecretRef(ref)
		if err != nil {
			return nil, err
		}
		if _, exists := byNamespace[ns]; !exists {
			nsOrder = append(nsOrder, ns)
		}
		byNamespace[ns] = append(byNamespace[ns], key)
	}

	result := make(map[string]string, len(secretRefs))
	for _, ns := range nsOrder {
		keys := byNamespace[ns]
		fetched, err := b.provider.FetchSecrets(ctx, ns, keys)
		if err != nil {
			return nil, fmt.Errorf("fetch namespace %q: %w", ns, err)
		}
		for _, k := range keys {
			val, ok := fetched[k]
			if !ok {
				return nil, fmt.Errorf("%w: %s", provider.ErrSecretNotFound, provider.FormatSecretRef(ns, k))
			}
			result[provider.FormatSecretRef(ns, k)] = val
		}
	}
	return result, nil
}

func (b *Broker) releaseReservedGrantUse(parent context.Context, grantID string, maxUses int) {
	restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	defer cancel()
	_, err := b.db.Grant.Update().
		Where(
			grant.IDEQ(grantID),
			grant.RemainingUsesLT(maxUses),
		).
		AddRemainingUses(1).
		Save(restoreCtx)
	if err != nil {
		b.logger.Error("failed to restore reserved grant use after provider error",
			"grant_id", grantID,
			"error", err,
		)
	}
}

func (b *Broker) finalizeRedemption(
	ctx context.Context,
	ar *ent.AccessRequest,
	g *ent.Grant,
	ag *ent.Agent,
	clientIP string,
	now time.Time,
) error {
	tx, err := b.db.Tx(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Grant.Update().
		Where(grant.IDEQ(g.ID), grant.RemainingUsesEQ(0)).
		SetConsumedAt(now).
		Save(ctx); err != nil {
		return err
	}

	if g.Mode == grant.ModeOneShot {
		if _, err := tx.AccessRequest.Update().
			Where(accessrequest.IDEQ(ar.ID), accessrequest.StatusEQ(accessrequest.StatusApproved)).
			SetStatus(accessrequest.StatusConsumed).
			Save(ctx); err != nil {
			return err
		}
	}

	cmdOrAction := formatCommandOrAction(string(ar.Mode), ar.Command, derefString(ar.Action))
	if err := createAuditEvent(ctx, tx.AuditEvent, auditRecord{
		EventType:       AuditEventGrantRedeemed,
		ActorType:       auditevent.ActorTypeAgent,
		ActorID:         ag.ID,
		RequestID:       &ar.ID,
		GrantID:         &g.ID,
		SecretRefs:      g.ScopeSecretRefs,
		CommandOrAction: &cmdOrAction,
		Reason:          ar.Reason,
		ClientIP:        &clientIP,
		Metadata: map[string]any{
			"agent_id":   ag.ID,
			"agent_name": ag.Name,
		},
		CreatedAt: now,
	}); err != nil {
		return err
	}

	return tx.Commit()
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
