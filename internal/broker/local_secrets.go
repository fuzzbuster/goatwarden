package broker

import (
	"context"
	"net"
	"slices"

	"github.com/goatwarden/goatwarden/internal/provider/local"
	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/google/uuid"
)

func (s *Service) LocalSecretsEnabled() bool {
	_, ok := s.provider.(*local.Provider)
	return ok
}

func (s *Service) LocalNamespaces() []string {
	return slices.Clone(s.namespaces)
}

func (s *Service) localManager(ctx context.Context, actor local.Actor) (*local.Provider, local.Actor, error) {
	actor = normalizeLocalActor(actor)
	if actor.Type != store.AuditActorTypeApprover || !s.isConfiguredApprover(actor.ID) {
		if err := s.AuditLocalRejection(ctx, local.Actor{Type: store.AuditActorTypeSystem, ID: "anonymous", Source: actor.Source, ClientIP: actor.ClientIP}, "unauthorized"); err != nil {
			return nil, actor, err
		}
		return nil, actor, ErrUnauthorized
	}
	p, ok := s.provider.(*local.Provider)
	if !ok {
		return nil, actor, ErrProviderFailed
	}
	return p, actor, nil
}

func (s *Service) isConfiguredApprover(id string) bool {
	for _, approver := range s.approvers {
		if approver.id == id {
			return true
		}
	}
	return false
}

func normalizeLocalActor(actor local.Actor) local.Actor {
	if actor.Source != "web" && actor.Source != "api" && actor.Source != "system" {
		actor.Source = "api"
	}
	if net.ParseIP(actor.ClientIP) == nil {
		actor.ClientIP = ""
	}
	return actor
}

func (s *Service) ListLocalSecrets(ctx context.Context, actor local.Actor, namespace, query string) ([]local.Metadata, error) {
	p, actor, err := s.localManager(ctx, actor)
	if err != nil {
		return nil, err
	}
	return p.List(ctx, actor, namespace, query)
}

func (s *Service) GetLocalSecret(ctx context.Context, actor local.Actor, ref string) (local.Metadata, error) {
	p, actor, err := s.localManager(ctx, actor)
	if err != nil {
		return local.Metadata{}, err
	}
	return p.Get(ctx, actor, ref)
}

func (s *Service) SetLocalSecret(ctx context.Context, actor local.Actor, entry local.Entry) (local.Result, error) {
	p, actor, err := s.localManager(ctx, actor)
	if err != nil {
		return local.Result{}, err
	}
	return p.Set(ctx, actor, entry)
}

func (s *Service) DeleteLocalSecret(ctx context.Context, actor local.Actor, ref string, expected int64) (local.Result, error) {
	p, actor, err := s.localManager(ctx, actor)
	if err != nil {
		return local.Result{}, err
	}
	return p.Delete(ctx, actor, ref, expected)
}

func (s *Service) RevealLocalSecret(ctx context.Context, actor local.Actor, ref, purpose string) (local.RevealResult, error) {
	p, actor, err := s.localManager(ctx, actor)
	if err != nil {
		return local.RevealResult{}, err
	}
	return p.Reveal(ctx, actor, ref, purpose)
}

func (s *Service) ImportLocalSecrets(ctx context.Context, actor local.Actor, entries []local.Entry, dryRun bool) (local.BatchResult, error) {
	p, actor, err := s.localManager(ctx, actor)
	if err != nil {
		return local.BatchResult{}, err
	}
	return p.Import(ctx, actor, entries, dryRun)
}

func (s *Service) AuditLocalRejection(ctx context.Context, actor local.Actor, reason string) error {
	actor = normalizeLocalActor(actor)
	if !s.isConfiguredApprover(actor.ID) {
		actor.Type = store.AuditActorTypeSystem
		actor.ID = "anonymous"
	}
	switch reason {
	case "unauthorized", "csrf", "invalid_input", "invalid_json", "forbidden", "invalid_request", "unsupported_provider":
	default:
		reason = "invalid_input"
	}
	if p, ok := s.provider.(*local.Provider); ok {
		return p.Audit(ctx, actor, "secret.access_rejected", "", reason)
	}
	_, err := s.store.CreateAuditEvent(ctx, store.CreateAuditEventParams{
		ID: uuid.NewString(), EventType: "secret.access_rejected", ActorType: actor.Type, ActorID: actor.ID,
		ClientIP: &actor.ClientIP, Metadata: map[string]any{"source": actor.Source, "result": reason}, CreatedAt: s.clock.Now().UTC(),
	})
	if err != nil {
		return local.ErrAuditUnavailable
	}
	return nil
}

func (s *Service) attachLocalAudit(ctx context.Context) error {
	if p, ok := s.provider.(*local.Provider); ok {
		return p.AttachAudit(ctx, func(ctx context.Context, event store.CreateAuditEventParams) error {
			_, err := s.store.CreateAuditEvent(ctx, event)
			return err
		})
	}
	return nil
}
