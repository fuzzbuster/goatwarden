package broker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/goatwarden/goatwarden/internal/ent"
	"github.com/goatwarden/goatwarden/internal/ent/accessrequest"
	"github.com/goatwarden/goatwarden/internal/ent/agent"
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
	ar, err := b.db.AccessRequest.Query().
		Where(accessrequest.IDEQ(reqID), accessrequest.AgentIDEQ(ag.ID)).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return writeError(c, http.StatusNotFound, "not_found", "access request not found")
		}
		b.logger.Error("load access request failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to load access request")
	}

	now := b.clock.Now().UTC()
	if ar.Status == accessrequest.StatusPending && !ar.ExpiresAt.After(now) {
		_, _ = b.expireRequestIfDue(ctx, ar.ID, now)
	}
	if ar.Status != accessrequest.StatusApproved {
		return writeError(c, http.StatusConflict, "grant_not_redeemable", "access request is not in approved state")
	}

	// Keep duplicate calls from fetching in parallel on this Broker. Only the
	// database transaction below decides who can receive secrets.
	if _, inFlight := b.redeeming.LoadOrStore(ar.ID, struct{}{}); inFlight {
		return writeError(c, http.StatusConflict, "grant_not_redeemable", "grant redemption is already in progress")
	}
	defer b.redeeming.Delete(ar.ID)

	g, err := b.db.Grant.Query().
		Where(grant.RequestIDEQ(ar.ID), grant.AgentIDEQ(ag.ID)).
		Order(ent.Desc(grant.FieldCreatedAt)).
		First(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return writeError(c, http.StatusConflict, "grant_not_redeemable", "no grant available for access request")
		}
		b.logger.Error("load grant failed", "error", err)
		return writeError(c, http.StatusInternalServerError, "internal_error", "failed to load grant")
	}
	if g.Mode != grant.ModeOneShot || g.RemainingUses != 1 || !g.ExpiresAt.After(b.clock.Now().UTC()) {
		return writeError(c, http.StatusConflict, "grant_not_redeemable", "grant is not an active one-shot grant")
	}

	// Fetch without holding a database transaction or persistently reserving a
	// use. A failed fetch or Broker restart here leaves the Grant untouched.
	secrets, err := b.fetchApprovedSecrets(ctx, g.ScopeSecretRefs)
	if err != nil {
		b.logger.Warn("secret provider fetch failed during redemption", "request_id", ar.ID, "grant_id", g.ID, "error", err)
		return writeError(c, http.StatusBadGateway, "provider_error", "failed to fetch secrets from secret provider")
	}
	defer clear(secrets)

	if err := b.finalizeRedemption(ctx, ar, g, ag, c.RealIP()); err != nil {
		if errors.Is(err, ErrConflict) {
			return writeError(c, http.StatusConflict, "grant_not_redeemable", "grant is no longer redeemable")
		}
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

func (b *Broker) finalizeRedemption(
	ctx context.Context,
	ar *ent.AccessRequest,
	g *ent.Grant,
	ag *ent.Agent,
	clientIP string,
) error {
	tx, err := b.db.Tx(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// Recheck expiration and revocation after the provider call. Commit the
	// one-shot use, request status and audit together, before writing the response.
	now := b.clock.Now().UTC()
	updated, err := tx.Grant.Update().
		Where(
			grant.IDEQ(g.ID),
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
		return err
	}
	if updated != 1 {
		return ErrConflict
	}

	updated, err = tx.AccessRequest.Update().
		Where(accessrequest.IDEQ(ar.ID), accessrequest.StatusEQ(accessrequest.StatusApproved)).
		SetStatus(accessrequest.StatusConsumed).
		Save(ctx)
	if err != nil {
		return err
	}
	if updated != 1 {
		return ErrConflict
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
