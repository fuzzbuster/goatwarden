package broker

import (
	"cmp"
	"net/http"
	"slices"

	"github.com/goatwarden/goatwarden/internal/policy"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/labstack/echo/v4"
)

type discoveredSecretResponse struct {
	SecretRef string `json:"secret_ref"`
	Namespace string `json:"namespace"`
	Key       string `json:"key"`
	Policy    string `json:"policy"`
}

type listSecretsResponse struct {
	Secrets []discoveredSecretResponse `json:"secrets"`
}

func (b *Broker) handleListSecrets(c echo.Context) error {
	ag := agentFromContext(c)
	ctx := c.Request().Context()

	agentCtx := policy.AgentContext{
		ID:   ag.ID,
		Name: ag.Name,
		Tags: ag.Tags,
	}

	items := make([]discoveredSecretResponse, 0)
	for _, ns := range b.namespaces {
		keys, err := b.provider.ListSecrets(ctx, ns)
		if err != nil {
			b.logger.Warn("list secrets from secret provider failed",
				"namespace", ns,
				"agent_id", ag.ID,
				"error", err,
			)
			return writeError(c, http.StatusBadGateway, "provider_error", "failed to list secrets from secret provider")
		}
		for _, key := range keys {
			ref := provider.FormatSecretRef(ns, key)
			decision := b.policy.EvaluateDiscovery(agentCtx, ref)
			if decision != policy.DecisionAutoApprove && decision != policy.DecisionRequireApproval {
				continue
			}
			items = append(items, discoveredSecretResponse{
				SecretRef: ref,
				Namespace: ns,
				Key:       key,
				Policy:    string(decision),
			})
		}
	}

	slices.SortFunc(items, func(a, b discoveredSecretResponse) int {
		return cmp.Compare(a.SecretRef, b.SecretRef)
	})

	return c.JSON(http.StatusOK, listSecretsResponse{Secrets: items})
}
