package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func varyASCIICase(s string, bits uint64) string {
	raw := []byte(strings.ToLower(s))
	for i, b := range raw {
		if b >= 'a' && b <= 'z' && bits&(1<<i) != 0 {
			raw[i] -= 'a' - 'A'
		}
	}
	return string(raw)
}

func FuzzChildEnvironmentOmitsBrokerCredentials(f *testing.F) {
	f.Add(uint64(0), "synthetic")
	f.Add(uint64(0xffef), "synthetic=with=equals")
	f.Fuzz(func(t *testing.T, bits uint64, value string) {
		if len(value) > 1024 {
			t.Skip()
		}
		agentKey := varyASCIICase(envAgentToken, bits)
		approverKey := varyASCIICase(envApproverToken, ^bits)
		base := []string{agentKey + "=" + value, approverKey + "=" + value, "MODE=inherited", "UNRELATED=kept"}
		plan := &envPlan{literalEnvs: map[string]string{"MODE": "overridden"}}
		env, err := buildChildEnviron(base, plan, nil)
		if err != nil || len(env) != 2 || env[0] != "MODE=overridden" || env[1] != "UNRELATED=kept" {
			t.Fatalf("unexpected child environment entries: %d, err=%v", len(env), err)
		}
		if validateEnvVarName(agentKey) == nil || validateEnvVarName(approverKey) == nil {
			t.Fatal("case variant of a Broker credential env name was accepted for configuration")
		}
	})
}

func FuzzPolicyDenialMessageAppearsOnce(f *testing.F) {
	f.Add(uint64(0), "  ", "\n")
	f.Add(uint64(0xabbc), "\t", "\r\n")
	f.Fuzz(func(t *testing.T, bits uint64, prefix, suffix string) {
		if len(prefix)+len(suffix) > 128 || strings.TrimSpace(prefix) != "" || strings.TrimSpace(suffix) != "" {
			t.Skip()
		}
		message := prefix + varyASCIICase(errPolicyDenied.Error(), bits) + suffix
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "policy_denied", "message": message})
		}))
		defer server.Close()
		_, err := newBrokerAPI(server.URL, "fixture-token").CreateAccessRequest(context.Background(), createAccessRequestPayload{})
		if !errors.Is(err, errPolicyDenied) || err.Error() != errPolicyDenied.Error() {
			t.Fatalf("policy denial must have one canonical message, got %v", err)
		}
	})
}
