package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/goatwarden/goatwarden/internal/cli"
	"github.com/goatwarden/goatwarden/internal/secretinput"
)

const cliSecret = "cli-plaintext-sentinel-DO-NOT-PRINT"

func runSecretCLI(input string, args ...string) (string, string, error) {
	cmd := cli.NewRootCmd()
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetIn(strings.NewReader(input))
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(context.Background())
	return stdout.String(), stderr.String(), err
}

func secretJSON(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return string(data)
}

type secretHTTPRequest struct {
	Method, Path, Authorization string
	Query                       url.Values
	Body                        map[string]any
	Header                      http.Header
}

func TestCLIAdminSecretsHTTPPathsAndDefaultRedaction(t *testing.T) {
	file := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(file, []byte(cliSecret), 0600); err != nil {
		t.Fatal(err)
	}
	metadata := map[string]any{"secret_ref": "prod/A", "namespace": "prod", "key": "A", "kind": "secret", "version": 3, "updated_at": "2026-12-21T12:00:00Z", "value": cliSecret}
	result := map[string]any{"operation_id": "op-1", "secret_ref": "prod/A", "kind": "secret", "result": "updated", "previous_version": 3, "version": 4, "value": cliSecret}
	batch := map[string]any{"operation_id": "batch-1", "dry_run": true, "created": 1, "updated": 0, "unchanged": 0, "entries": []any{result}, "value": cliSecret}
	importEntry := map[string]any{"secret_ref": "prod/A", "kind": "secret", "value": cliSecret}
	cases := []struct {
		name, input, method, path, response, wantOutput string
		args                                            []string
		query                                           url.Values
		body                                            map[string]any
	}{
		{"list", "", "GET", "/v1/admin/secrets", secretJSON(map[string]any{"secrets": []any{metadata}}), "prod/A", []string{"list", "--namespace", "prod", "--query", "A"}, url.Values{"namespace": {"prod"}, "q": {"A"}}, nil},
		{"list JSON", "", "GET", "/v1/admin/secrets", secretJSON(map[string]any{"secrets": []any{metadata}}), "\"version\": 3", []string{"list", "--json"}, url.Values{"namespace": {""}, "q": {""}}, nil},
		{"show", "", "GET", "/v1/admin/secrets/item", secretJSON(metadata), "prod/A", []string{"show", "prod/A"}, url.Values{"ref": {"prod/A"}}, nil},
		{"set stdin create", cliSecret + "\n", "PUT", "/v1/admin/secrets/item", secretJSON(result), "version 3 -> 4", []string{"set", "prod/A", "--expected-version", "0"}, nil, map[string]any{"secret_ref": "prod/A", "kind": "secret", "value": cliSecret + "\n", "expected_version": float64(0)}},
		{"set file totp", "", "PUT", "/v1/admin/secrets/item", secretJSON(result), "op-1", []string{"set", "prod/A", "--expected-version", "3", "--kind", "totp", "--file", file}, nil, map[string]any{"secret_ref": "prod/A", "kind": "totp", "value": cliSecret, "expected_version": float64(3)}},
		{"delete", "", "DELETE", "/v1/admin/secrets/item", secretJSON(result), "op-1", []string{"delete", "prod/A", "--expected-version", "3"}, url.Values{"ref": {"prod/A"}, "expected_version": {"3"}}, nil},
		{"import JSON upsert", secretJSON(map[string]any{"entries": []any{importEntry}}), "POST", "/v1/admin/secrets/import", secretJSON(batch), "created=1", []string{"import", "--dry-run"}, nil, map[string]any{"entries": []any{importEntry}, "dry_run": true}},
		{"import env JSON output", "export A='" + cliSecret + "' # comment\n", "POST", "/v1/admin/secrets/import", secretJSON(batch), "\"operation_id\": \"batch-1\"", []string{"import", "--format", "env", "--namespace", "prod", "--json"}, nil, map[string]any{"entries": []any{importEntry}, "dry_run": false}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			seen := make(chan secretHTTPRequest, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body map[string]any
				data, _ := io.ReadAll(r.Body)
				if len(data) > 0 {
					if err := json.Unmarshal(data, &body); err != nil {
						t.Error("request is not JSON")
					}
				}
				seen <- secretHTTPRequest{r.Method, r.URL.Path, r.Header.Get("Authorization"), r.URL.Query(), body, r.Header.Clone()}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.response)
			}))
			defer server.Close()
			args := append([]string{"admin", "secrets", "--url", server.URL, "--approver-token", "approver-token"}, tc.args...)
			stdout, stderr, err := runSecretCLI(tc.input, args...)
			if err != nil {
				t.Fatalf("CLI failed: %v", err)
			}
			if !strings.Contains(stdout, tc.wantOutput) {
				t.Fatalf("output missing %q", tc.wantOutput)
			}
			if strings.Contains(stdout+stderr, cliSecret) {
				t.Fatal("default output leaked secret")
			}
			got := <-seen
			queryMatches := reflect.DeepEqual(got.Query, tc.query) || len(got.Query) == 0 && len(tc.query) == 0
			if got.Method != tc.method || got.Path != tc.path || !queryMatches || !reflect.DeepEqual(got.Body, tc.body) {
				t.Fatalf("incorrect method/path/query/body for %s", tc.name)
			}
			if got.Authorization != "Bearer approver-token" {
				t.Fatal("missing bearer authentication")
			}
			for key := range got.Header {
				if strings.Contains(strings.ToLower(key), "source") || strings.Contains(strings.ToLower(key), "provenance") {
					t.Fatalf("client spoofed provenance header %s", key)
				}
			}
		})
	}
}

func TestCLIAdminSecretsRevealReturnsCodeOnlyForTOTP(t *testing.T) {
	cases := []struct {
		name, kind, purpose string
		json                bool
	}{
		{"view value", "secret", "view", false}, {"copy JSON", "secret", "copy", true},
		{"totp text", "totp", "view", false}, {"totp JSON", "totp", "copy", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.URL.Path != "/v1/admin/secrets/reveal" {
					t.Error("wrong reveal endpoint")
				}
				var body map[string]string
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				if body["secret_ref"] != "prod/A" || body["purpose"] != tc.purpose || len(body) != 2 {
					t.Error("wrong reveal payload")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, secretJSON(map[string]any{"secret_ref": "prod/A", "kind": tc.kind, "version": 3, "value": cliSecret, "code": "123456", "valid_until": "2026-12-21T12:00:30Z"}))
			}))
			defer server.Close()
			args := []string{"admin", "secrets", "reveal", "prod/A", "--url", server.URL, "--approver-token", "a", "--purpose", tc.purpose}
			if tc.json {
				args = append(args, "--json")
			}
			stdout, stderr, err := runSecretCLI("", args...)
			if err != nil {
				t.Fatal(err)
			}
			if tc.kind == "totp" {
				if strings.Contains(stdout+stderr, cliSecret) || !strings.Contains(stdout, "123456") || !strings.Contains(stdout, "2026-12-21T12:00:30Z") {
					t.Fatal("TOTP response leaked value or missed code/expiry")
				}
			} else if !strings.Contains(stdout, cliSecret) {
				t.Fatal("explicit reveal did not return value")
			}
		})
	}
}

func TestCLIAdminSecretsRejectsInvalidInputBeforeHTTP(t *testing.T) {
	emptyEntry := map[string]any{"secret_ref": "prod/A", "kind": "secret", "value": ""}
	entry := map[string]any{"secret_ref": "prod/A", "kind": "secret", "value": cliSecret}
	cases := []struct {
		name, input string
		args        []string
	}{
		{"set missing version", cliSecret, []string{"set", "prod/A"}},
		{"delete missing version", "", []string{"delete", "prod/A"}},
		{"no value flag", "", []string{"set", "prod/A", "--expected-version", "0", "--value", cliSecret}},
		{"set empty", "", []string{"set", "prod/A", "--expected-version", "0"}},
		{"set negative version", cliSecret, []string{"set", "prod/A", "--expected-version", "-1"}},
		{"set invalid kind", cliSecret, []string{"set", "prod/A", "--expected-version", "0", "--kind", cliSecret}},
		{"set unreadable file", "", []string{"set", "prod/A", "--expected-version", "0", "--file", "/missing/" + cliSecret}},
		{"set oversized", strings.Repeat("x", secretinput.MaxBytes+1), []string{"set", "prod/A", "--expected-version", "0"}},
		{"invalid ref", cliSecret, []string{"set", cliSecret, "--expected-version", "0"}},
		{"reveal invalid purpose", "", []string{"reveal", "prod/A", "--purpose", cliSecret}},
		{"import malformed", "{\"entries\":[\"" + cliSecret, []string{"import"}},
		{"import empty", secretJSON(map[string]any{"entries": []any{emptyEntry}}), []string{"import"}},
		{"import duplicate", secretJSON(map[string]any{"entries": []any{entry, entry}}), []string{"import"}},
		{"import env duplicate", "A=" + cliSecret + "\nA=b", []string{"import", "--format", "env", "--namespace", "prod"}},
		{"import env missing namespace", "A=" + cliSecret, []string{"import", "--format", "env"}},
		{"import empty env", "A=''", []string{"import", "--format", "env", "--namespace", "prod"}},
		{"import oversized", strings.Repeat("x", secretinput.MaxBytes+1), []string{"import"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Error("invalid input reached HTTP transport")
				w.WriteHeader(500)
			}))
			defer server.Close()
			args := append([]string{"admin", "secrets", "--url", server.URL, "--approver-token", "a"}, tc.args...)
			stdout, stderr, err := runSecretCLI(tc.input, args...)
			if err == nil {
				t.Fatal("invalid input accepted")
			}
			if strings.Contains(stdout+stderr+err.Error(), cliSecret) {
				t.Fatal("invalid input leaked plaintext")
			}
		})
	}
}

func TestCLIAdminSecretsRedactsServerAndDecoderErrors(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 404, 409, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				if status == 200 {
					_, _ = io.WriteString(w, "{\"secret_ref\":\""+cliSecret)
				} else {
					_, _ = io.WriteString(w, secretJSON(map[string]any{"error": cliSecret, "message": cliSecret}))
				}
			}))
			defer server.Close()
			stdout, stderr, err := runSecretCLI(cliSecret, "admin", "secrets", "set", "prod/A", "--expected-version", "0", "--url", server.URL, "--approver-token", "a")
			if err == nil {
				t.Fatal("expected failed request")
			}
			if strings.Contains(stdout+stderr+err.Error(), cliSecret) {
				t.Fatal("server error leaked plaintext")
			}
			if status == 503 && !strings.Contains(err.Error(), "may have committed") {
				t.Fatal("audit failure omitted uncertain mutation state")
			}
		})
	}
}
