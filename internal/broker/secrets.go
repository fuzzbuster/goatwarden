package broker

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	"github.com/goatwarden/goatwarden/internal/policy"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/store"
)

// DiscoveredSecretView exposes a Secret Reference visible to an Agent along with
// its effective Policy decision, never secret values.
type DiscoveredSecretView struct {
	SecretRef string `json:"secret_ref"`
	Namespace string `json:"namespace"`
	Key       string `json:"key"`
	Policy    string `json:"policy"`
}

// ListSecrets returns all Secret References across configured Namespaces that
// the given Agent is permitted to request under current Policy Rules.
func (s *Service) ListSecrets(ctx context.Context, ag *store.Agent) ([]DiscoveredSecretView, error) {
	agentCtx := policy.AgentContext{
		ID:   ag.ID,
		Name: ag.Name,
		Tags: ag.Tags,
	}

	items := make([]DiscoveredSecretView, 0)
	for _, ns := range s.namespaces {
		keys, err := s.provider.ListSecrets(ctx, ns)
		if err != nil {
			s.logger.Warn("list secrets from secret provider failed",
				"namespace", ns,
				"agent_id", ag.ID,
				"error", err,
			)
			return nil, fmt.Errorf("%w: list namespace %q: %v", ErrProviderFailed, ns, err)
		}
		for _, key := range keys {
			ref := provider.FormatSecretRef(ns, key)
			decision := s.policy.EvaluateDiscovery(agentCtx, ref)
			if decision != policy.DecisionAutoApprove && decision != policy.DecisionRequireApproval {
				continue
			}
			items = append(items, DiscoveredSecretView{
				SecretRef: ref,
				Namespace: ns,
				Key:       key,
				Policy:    string(decision),
			})
		}
	}

	slices.SortFunc(items, func(a, b DiscoveredSecretView) int {
		return cmp.Compare(a.SecretRef, b.SecretRef)
	})
	return items, nil
}
