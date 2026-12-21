package cli_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCLIAdminAuditListFiltersAndPagination(t *testing.T) {
	for _, jsonOutput := range []bool{false, true} {
		t.Run(map[bool]string{false: "text", true: "JSON"}[jsonOutput], func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/v1/audit" || r.Header.Get("Authorization") != "Bearer audit-token" {
					t.Error("wrong audit request")
				}
				for key, want := range map[string]string{"secret_ref": "prod/A", "event_type": "secret.created", "agent": "worker", "limit": "2", "offset": "4"} {
					if r.URL.Query().Get(key) != want {
						t.Errorf("wrong filter %s", key)
					}
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, secretJSON(map[string]any{"events": []any{map[string]any{"id": "audit-1", "event_type": "secret.created", "actor_type": "approver", "actor_id": "admin", "secret_refs": []string{"prod/A"}, "metadata": map[string]string{"result": "created"}, "created_at": "2026-12-21T12:00:00Z"}}, "total": 9, "limit": 2, "offset": 4, "has_more": true}))
			}))
			defer server.Close()
			args := []string{"admin", "audit", "list", "--url", server.URL, "--approver-token", "audit-token", "--secret-ref", "prod/A", "--event-type", "secret.created", "--agent", "worker", "--limit", "2", "--offset", "4"}
			if jsonOutput {
				args = append(args, "--json")
			}
			stdout, _, err := runSecretCLI("", args...)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"audit-1", "secret.created", "prod/A", "created"} {
				if !strings.Contains(stdout, want) {
					t.Fatalf("output missing %s", want)
				}
			}
			if jsonOutput && !strings.Contains(stdout, "\"has_more\": true") {
				t.Fatal("missing JSON pagination")
			}
			if !jsonOutput && !strings.Contains(stdout, "has_more=true") {
				t.Fatal("missing text pagination")
			}
		})
	}
}
