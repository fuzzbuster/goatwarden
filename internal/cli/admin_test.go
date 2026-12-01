package cli_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestCLIAdminAgentsCreateListAndRevoke(t *testing.T) {
	env := newCLITestEnv(t, testBrokerOpts{})

	// 1. Create an Agent using GOATWARDEN_URL + GOATWARDEN_APPROVER_TOKEN env vars (human output).
	t.Setenv("GOATWARDEN_URL", env.server.URL)
	t.Setenv("GOATWARDEN_APPROVER_TOKEN", env.approverToken)

	stdout, stderr, err := runCLI(
		context.Background(),
		"admin", "agents", "create",
		"--name", "billing-bot",
		"--tag", "prod",
		"--tag", "finance",
	)
	if err != nil {
		t.Fatalf("admin agents create failed: %v (stderr=%q)", err, stderr)
	}
	for _, want := range []string{"billing-bot", "prod,finance", "gw_"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("create stdout missing %q:\n%s", want, stdout)
		}
	}

	// 2. Create a second Agent with --json and explicit flags overriding env vars.
	t.Setenv("GOATWARDEN_URL", "http://127.0.0.1:1")
	t.Setenv("GOATWARDEN_APPROVER_TOKEN", "wrong-approver-token")

	createJSONOut, createJSONErr, err := runCLI(
		context.Background(),
		"admin", "agents", "create",
		"--url", env.server.URL,
		"--approver-token", env.approverToken,
		"--name", "deploy-worker",
		"--tag", "ci",
		"--json",
	)
	if err != nil {
		t.Fatalf("admin agents create --json failed: %v (stderr=%q)", err, createJSONErr)
	}

	var created struct {
		ID        string   `json:"id"`
		Name      string   `json:"name"`
		Tags      []string `json:"tags"`
		KeyPrefix string   `json:"key_prefix"`
		APIKey    string   `json:"api_key"`
		RevokedAt *string  `json:"revoked_at"`
	}
	if err := json.Unmarshal([]byte(createJSONOut), &created); err != nil {
		t.Fatalf("unmarshal create --json output: %v\nraw=%s", err, createJSONOut)
	}
	if created.ID == "" || created.Name != "deploy-worker" {
		t.Fatalf("unexpected created agent: %+v", created)
	}
	if len(created.Tags) != 1 || created.Tags[0] != "ci" {
		t.Fatalf("unexpected tags: %v", created.Tags)
	}
	if !strings.HasPrefix(created.APIKey, "gw_") {
		t.Fatalf("expected plaintext gw_ API key on create, got %q", created.APIKey)
	}
	if created.KeyPrefix == "" || !strings.HasPrefix(created.APIKey, created.KeyPrefix) {
		t.Fatalf("expected key_prefix %q to prefix api_key %q", created.KeyPrefix, created.APIKey)
	}
	if created.RevokedAt != nil {
		t.Fatalf("expected new agent revoked_at to be nil, got %v", *created.RevokedAt)
	}

	// Verify the newly issued API key authenticates against the Broker immediately.
	if _, listErr, err := runCLI(
		context.Background(),
		"list",
		"--url", env.server.URL,
		"--token", created.APIKey,
	); err != nil {
		t.Fatalf("newly created Agent key failed to authenticate on goatwarden list: %v (stderr=%q)", err, listErr)
	}

	// 3. List Agents (human format): displays created Agents and NEVER leaks any plaintext API key.
	listHumanOut, listHumanErr, err := runCLI(
		context.Background(),
		"admin", "agents", "list",
		"--url", env.server.URL,
		"--approver-token", env.approverToken,
	)
	if err != nil {
		t.Fatalf("admin agents list failed: %v (stderr=%q)", err, listHumanErr)
	}
	for _, want := range []string{"billing-bot", "deploy-worker", created.ID, created.KeyPrefix, "active"} {
		if !strings.Contains(listHumanOut, want) {
			t.Fatalf("list human stdout missing %q:\n%s", want, listHumanOut)
		}
	}
	if strings.Contains(listHumanOut, created.APIKey) {
		t.Fatalf("list human stdout leaked plaintext API key %q:\n%s", created.APIKey, listHumanOut)
	}

	// 4. List Agents (--json): structured JSON with zero plaintext API keys.
	listJSONOut, listJSONErr, err := runCLI(
		context.Background(),
		"admin", "agents", "list",
		"--url", env.server.URL,
		"--approver-token", env.approverToken,
		"--json",
	)
	if err != nil {
		t.Fatalf("admin agents list --json failed: %v (stderr=%q)", err, listJSONErr)
	}
	if strings.Contains(listJSONOut, created.APIKey) {
		t.Fatalf("list --json leaked plaintext API key %q:\n%s", created.APIKey, listJSONOut)
	}
	var listed struct {
		Agents []struct {
			ID        string   `json:"id"`
			Name      string   `json:"name"`
			Tags      []string `json:"tags"`
			KeyPrefix string   `json:"key_prefix"`
			APIKey    string   `json:"api_key"`
			RevokedAt *string  `json:"revoked_at"`
		} `json:"agents"`
	}
	if err := json.Unmarshal([]byte(listJSONOut), &listed); err != nil {
		t.Fatalf("unmarshal list --json: %v\nraw=%s", err, listJSONOut)
	}
	foundDeploy := false
	for _, ag := range listed.Agents {
		if ag.APIKey != "" {
			t.Fatalf("list --json must never include api_key, got %q for %s", ag.APIKey, ag.Name)
		}
		if ag.ID == created.ID && ag.Name == "deploy-worker" {
			foundDeploy = true
		}
	}
	if !foundDeploy {
		t.Fatalf("list --json missing deploy-worker (%s): %+v", created.ID, listed.Agents)
	}

	// 5. Revoke deploy-worker and verify immediate revocation.
	revokeOut, revokeErr, err := runCLI(
		context.Background(),
		"admin", "agents", "revoke", created.ID,
		"--url", env.server.URL,
		"--approver-token", env.approverToken,
	)
	if err != nil {
		t.Fatalf("admin agents revoke failed: %v (stderr=%q)", err, revokeErr)
	}
	for _, want := range []string{created.ID, "deploy-worker", "revoked"} {
		if !strings.Contains(strings.ToLower(revokeOut), strings.ToLower(want)) {
			t.Fatalf("revoke stdout missing %q:\n%s", want, revokeOut)
		}
	}

	// Revoked Agent's API key must immediately fail authentication.
	if _, _, err := runCLI(
		context.Background(),
		"list",
		"--url", env.server.URL,
		"--token", created.APIKey,
	); err == nil {
		t.Fatalf("expected revoked Agent API key to be rejected on goatwarden list")
	}

	// Subsequent list reflects revoked status.
	afterListOut, _, err := runCLI(
		context.Background(),
		"admin", "agents", "list",
		"--url", env.server.URL,
		"--approver-token", env.approverToken,
	)
	if err != nil {
		t.Fatalf("admin agents list after revoke failed: %v", err)
	}
	if !strings.Contains(afterListOut, "revoked") {
		t.Fatalf("expected list output after revoke to show 'revoked':\n%s", afterListOut)
	}
}

func TestCLIAdminAgentsValidationAndAuthErrors(t *testing.T) {
	env := newCLITestEnv(t, testBrokerOpts{})

	// Missing --name on create.
	_, _, err := runCLI(
		context.Background(),
		"admin", "agents", "create",
		"--url", env.server.URL,
		"--approver-token", env.approverToken,
	)
	if err == nil {
		t.Fatalf("expected error when --name is omitted")
	}

	// Missing approver token.
	t.Setenv("GOATWARDEN_APPROVER_TOKEN", "")
	_, _, err = runCLI(
		context.Background(),
		"admin", "agents", "list",
		"--url", env.server.URL,
	)
	if err == nil {
		t.Fatalf("expected error when approver token is missing")
	}

	// Invalid approver token returns Broker 401 error.
	_, _, err = runCLI(
		context.Background(),
		"admin", "agents", "list",
		"--url", env.server.URL,
		"--approver-token", "invalid-token",
	)
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 error for invalid approver token, got: %v", err)
	}

	// Revoke unknown agent ID returns Broker 404 error.
	_, _, err = runCLI(
		context.Background(),
		"admin", "agents", "revoke", "non-existent-agent-id",
		"--url", env.server.URL,
		"--approver-token", env.approverToken,
	)
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("expected 404 error for unknown agent id, got: %v", err)
	}
}
