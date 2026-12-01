package provider_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/goatwarden/goatwarden/internal/provider"
)

func TestParseSecretRef(t *testing.T) {
	valid := []struct {
		ref string
		ns  string
		key string
	}{
		{"prod/STRIPE_API_KEY", "prod", "STRIPE_API_KEY"},
		{"prod/billing/STRIPE_API_KEY", "prod/billing", "STRIPE_API_KEY"},
		{"a/b/c/KEY", "a/b/c", "KEY"},
	}
	for _, tc := range valid {
		ns, key, err := provider.ParseSecretRef(tc.ref)
		if err != nil {
			t.Fatalf("ParseSecretRef(%q) unexpected error: %v", tc.ref, err)
		}
		if ns != tc.ns || key != tc.key {
			t.Fatalf("ParseSecretRef(%q) = (%q, %q), want (%q, %q)", tc.ref, ns, key, tc.ns, tc.key)
		}
	}

	invalid := []string{"", "NO_SLASH", "/leading/KEY", "trailing/", "prod//KEY", "prod/../KEY", "./KEY"}
	for _, ref := range invalid {
		if _, _, err := provider.ParseSecretRef(ref); err == nil {
			t.Fatalf("ParseSecretRef(%q) expected error, got nil", ref)
		}
	}
}

func TestMemoryProviderListAndFetchSecrets(t *testing.T) {
	mem := provider.NewMemoryProvider(map[string]map[string]string{
		"prod/billing": {
			"STRIPE_KEY": "sk_1",
			"WEBHOOK":    "wh_2",
		},
	})

	keys, err := mem.ListSecrets(context.Background(), "prod/billing")
	if err != nil {
		t.Fatalf("ListSecrets failed: %v", err)
	}
	if !slices.Equal(keys, []string{"STRIPE_KEY", "WEBHOOK"}) {
		t.Fatalf("unexpected keys: %v", keys)
	}

	vals, err := mem.FetchSecrets(context.Background(), "prod/billing", []string{"STRIPE_KEY"})
	if err != nil {
		t.Fatalf("FetchSecrets failed: %v", err)
	}
	if len(vals) != 1 || vals["STRIPE_KEY"] != "sk_1" {
		t.Fatalf("unexpected fetched values: %v", vals)
	}

	if _, err := mem.FetchSecrets(context.Background(), "prod/billing", []string{"MISSING"}); !errors.Is(err, provider.ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound, got %v", err)
	}
	if _, err := mem.ListSecrets(context.Background(), "unknown"); !errors.Is(err, provider.ErrNamespaceNotFound) {
		t.Fatalf("expected ErrNamespaceNotFound, got %v", err)
	}
}
