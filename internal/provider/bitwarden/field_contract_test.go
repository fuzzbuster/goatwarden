package bitwarden_test

import (
	"fmt"
	"testing"

	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/provider/bitwarden"
)

func TestItemFieldContract(t *testing.T) {
	cases := []struct {
		name            string
		mode            string
		field           string
		wantConfigErr   string
		wantProviderErr string
	}{
		{name: "empty"},
		{name: "whitespace", field: " \t\n"},
		{name: "auto", field: "auto"},
		{name: "mixed case auto", field: " AUTO "},
		{name: "password", field: "password"},
		{name: "mixed case password", field: " PaSsWoRd\t"},
		{name: "username", field: "username"},
		{name: "mixed case username", field: " USERNAME "},
		{name: "notes", field: "notes"},
		{name: "mixed case notes", field: " NoTeS "},
		{name: "uri", field: "uri"},
		{name: "mixed case uri", field: " URI "},
		{name: "totp", field: "totp"},
		{name: "mixed case totp", field: " ToTp "},
		{name: "custom field", field: "field:API_TOKEN"},
		{name: "mixed case custom prefix", field: " FiElD: API_TOKEN \t"},
		{name: "lowercase custom name", field: "field:api_token"},
		{name: "colon in custom name", field: "field:token:part"},
		{name: "unicode custom name", field: "\u2003FIELD:\u2003密钥\u2003"},
		{name: "zero width custom name", field: "field:\u200b"},
		{
			name:            "missing custom name",
			field:           "field:",
			wantConfigErr:   `provider.namespaces["dev"].field: field: prefix requires a custom field name`,
			wantProviderErr: `namespace "dev": field: prefix requires a custom field name`,
		},
		{
			name:            "blank custom name",
			field:           " \tFiElD: \t\n",
			wantConfigErr:   `provider.namespaces["dev"].field: field: prefix requires a custom field name`,
			wantProviderErr: `namespace "dev": field: prefix requires a custom field name`,
		},
		{
			name:            "bare custom name",
			field:           "API_TOKEN",
			wantConfigErr:   `provider.namespaces["dev"].field: unsupported value "API_TOKEN" (expected auto, password, username, notes, uri, totp, or field:<name>)`,
			wantProviderErr: `namespace "dev": unsupported item field "API_TOKEN"`,
		},
		{
			name:            "unknown builtin",
			field:           "passwords",
			wantConfigErr:   `provider.namespaces["dev"].field: unsupported value "passwords" (expected auto, password, username, notes, uri, totp, or field:<name>)`,
			wantProviderErr: `namespace "dev": unsupported item field "passwords"`,
		},
		{
			name:            "unknown builtin with whitespace",
			field:           " \tpasswords\n",
			wantConfigErr:   `provider.namespaces["dev"].field: unsupported value " \tpasswords\n" (expected auto, password, username, notes, uri, totp, or field:<name>)`,
			wantProviderErr: `namespace "dev": unsupported item field "passwords"`,
		},
		{
			name:            "space before separator",
			field:           "field :API_TOKEN",
			wantConfigErr:   `provider.namespaces["dev"].field: unsupported value "field :API_TOKEN" (expected auto, password, username, notes, uri, totp, or field:<name>)`,
			wantProviderErr: `namespace "dev": unsupported item field "field :API_TOKEN"`,
		},
		{name: "fields mode empty", mode: "fields"},
		{name: "fields mode whitespace", mode: " FiElDs ", field: " \t\n"},
		{
			name:            "fields mode rejects selector",
			mode:            "fields",
			field:           "totp",
			wantConfigErr:   `provider.namespaces["dev"]: field is only supported when mode is "item"`,
			wantProviderErr: `namespace "dev": field is only valid for mode "item"`,
		},
		{
			name:            "fields mode validation precedes selector validation",
			mode:            "fields",
			field:           "field:",
			wantConfigErr:   `provider.namespaces["dev"]: field is only supported when mode is "item"`,
			wantProviderErr: `namespace "dev": field is only valid for mode "item"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("yaml", func(t *testing.T) {
				cfg, err := config.Parse([]byte(fmt.Sprintf(`
provider:
  type: bitwarden
  bitwarden:
    base_url: https://vaultwarden.internal
    client_id: user.1
    client_secret: client-secret
    master_password: master-password
  namespaces:
    dev:
      item_id: cipher-dev
      mode: %q
      field: %q
`, tc.mode, tc.field)))
				if tc.wantConfigErr != "" {
					if err == nil || err.Error() != tc.wantConfigErr {
						t.Fatalf("Parse field %q: error = %v, want %s", tc.field, err, tc.wantConfigErr)
					}
					return
				}
				if err != nil {
					t.Fatalf("Parse field %q: %v", tc.field, err)
				}
				if got := cfg.Provider.Namespaces["dev"].Field; got != tc.field {
					t.Fatalf("parsed field = %q, want original %q", got, tc.field)
				}
			})
			t.Run("constructor", func(t *testing.T) {
				p, err := bitwarden.New(bitwarden.Options{
					BaseURL:        "https://vaultwarden.internal",
					ClientID:       "user.1",
					ClientSecret:   "client-secret",
					MasterPassword: "master-password",
					Namespaces: map[string]bitwarden.NamespaceConfig{
						"dev": {ItemID: "cipher-dev", Mode: tc.mode, Field: tc.field},
					},
				})
				if tc.wantProviderErr != "" {
					if err == nil || err.Error() != tc.wantProviderErr {
						t.Fatalf("New field %q: error = %v, want %s", tc.field, err, tc.wantProviderErr)
					}
					return
				}
				if err != nil {
					t.Fatalf("New field %q: %v", tc.field, err)
				}
				if err := p.Close(); err != nil {
					t.Fatalf("Close: %v", err)
				}
			})
		})
	}
}
