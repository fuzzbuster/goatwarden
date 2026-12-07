package api_test

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestRiskScoringMaxRiskPolicyEscalationAndLeaseBlocking(t *testing.T) {
	const riskPolicy = `
policy:
  rules:
    - name: "auto-low-only"
      secret_refs: ["prod/DB_PASS"]
      effect: "auto_approve"
      max_risk: "low"
    - name: "approval-up-to-medium"
      secret_refs: ["prod/STRIPE_API_KEY"]
      effect: "require_approval"
      max_risk: "medium"
    - name: "approval-unbounded-risk"
      secret_refs: ["prod/ROOT_TOKEN"]
      effect: "require_approval"
`
	h, _ := newLeaseHarness(t, riskPolicy)
	_, agentKey := h.createAgent("risk-agent", "ops")

	// 1. Low-risk command against auto_approve (max_risk: low) -> auto-approved.
	resp, body := h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"prod/DB_PASS"},
		"mode":        "cli",
		"command":     []string{"psql", "-h", "db.internal", "-c", "SELECT 1"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("low-risk auto_approve expected 201, got %d: %s", resp.StatusCode, string(body))
	}
	var lowReq struct {
		ID          string   `json:"id"`
		Status      string   `json:"status"`
		RiskLevel   string   `json:"risk_level"`
		RiskReasons []string `json:"risk_reasons"`
	}
	_ = json.Unmarshal(body, &lowReq)
	if lowReq.Status != "approved" || lowReq.RiskLevel != "low" || len(lowReq.RiskReasons) != 0 {
		t.Fatalf("expected low-risk auto-approved request, got %+v", lowReq)
	}

	// 2. Medium-risk command (curl) against auto_approve (max_risk: low) -> escalated to pending!
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"prod/DB_PASS"},
		"mode":        "cli",
		"command":     []string{"curl", "-s", "https://api.example.com/health"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("medium-risk escalated request expected 201, got %d: %s", resp.StatusCode, string(body))
	}
	var medReq struct {
		ID          string   `json:"id"`
		Status      string   `json:"status"`
		RiskLevel   string   `json:"risk_level"`
		RiskReasons []string `json:"risk_reasons"`
		AllowLease  bool     `json:"allow_lease"`
	}
	_ = json.Unmarshal(body, &medReq)
	if medReq.Status != "pending" || medReq.RiskLevel != "medium" || len(medReq.RiskReasons) == 0 || !medReq.AllowLease {
		t.Fatalf("expected medium-risk escalated pending request with allow_lease=true, got %+v", medReq)
	}

	// Verify persisted risk metadata is returned by GET /v1/approvals/:id.
	resp, body = h.doJSON(http.MethodGet, "/v1/approvals/"+medReq.ID, testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/approvals/%s expected 200, got %d: %s", medReq.ID, resp.StatusCode, string(body))
	}
	var fetched struct {
		RiskLevel   string   `json:"risk_level"`
		RiskReasons []string `json:"risk_reasons"`
	}
	_ = json.Unmarshal(body, &fetched)
	if fetched.RiskLevel != "medium" || len(fetched.RiskReasons) == 0 {
		t.Fatalf("expected persisted risk metadata on GET approval, got %+v", fetched)
	}

	// 3. High-risk command (sh -c printenv) against require_approval (max_risk: medium) -> 403 policy_denied!
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"prod/STRIPE_API_KEY"},
		"mode":        "cli",
		"command":     []string{"sh", "-c", "printenv"},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("high-risk exceeding max_risk=medium expected 403, got %d: %s", resp.StatusCode, string(body))
	}

	// Verify request.denied Audit Event records risk_level=high and risk_reasons.
	auditResp, auditBody := h.doJSON(http.MethodGet, "/v1/audit?event_type=request.denied", testApproverToken, nil)
	if auditResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/audit expected 200, got %d: %s", auditResp.StatusCode, string(auditBody))
	}
	var auditRes struct {
		Events []struct {
			EventType string         `json:"event_type"`
			Metadata  map[string]any `json:"metadata"`
		} `json:"events"`
	}
	_ = json.Unmarshal(auditBody, &auditRes)
	if len(auditRes.Events) == 0 || auditRes.Events[0].Metadata["risk_level"] != "high" {
		t.Fatalf("expected request.denied audit event with risk_level=high, got %+v", auditRes.Events)
	}

	// 4. High-risk command against rule without max_risk: enters pending with allow_lease=false,
	// rejects lease issuance, and never auto-matches an existing wildcard Lease.
	// First, issue an active wildcard (*) Lease on prod/ROOT_TOKEN via a low-risk command.
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"prod/ROOT_TOKEN"},
		"mode":        "cli",
		"command":     []string{"./deploy.sh", "--check"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("low-risk root token request expected 201, got %d: %s", resp.StatusCode, string(body))
	}
	var baseReq struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(body, &baseReq)
	resp, body = h.doJSON(http.MethodPost, "/v1/approvals/"+baseReq.ID+"/approve", testApproverToken, map[string]any{
		"grant_mode":            "lease",
		"lease_ttl":             "15m",
		"scope_command_pattern": "*",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve wildcard lease expected 200, got %d: %s", resp.StatusCode, string(body))
	}

	// Now submit a high-risk `env` command for the exact same secret -> MUST NOT auto-match the wildcard lease!
	resp, body = h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"prod/ROOT_TOKEN"},
		"mode":        "cli",
		"command":     []string{"env"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("high-risk env request expected 201, got %d: %s", resp.StatusCode, string(body))
	}
	var highReq struct {
		ID          string   `json:"id"`
		Status      string   `json:"status"`
		RiskLevel   string   `json:"risk_level"`
		RiskReasons []string `json:"risk_reasons"`
		AllowLease  bool     `json:"allow_lease"`
	}
	_ = json.Unmarshal(body, &highReq)
	if highReq.Status != "pending" || highReq.RiskLevel != "high" || len(highReq.RiskReasons) == 0 || highReq.AllowLease {
		t.Fatalf("expected high-risk pending request with allow_lease=false (bypassing wildcard lease), got %+v", highReq)
	}

	// Approving the high-risk request as a Lease must be rejected with 400.
	resp, body = h.doJSON(http.MethodPost, "/v1/approvals/"+highReq.ID+"/approve", testApproverToken, map[string]any{
		"grant_mode": "lease",
		"lease_ttl":  "15m",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting lease issuance for high-risk request, got %d: %s", resp.StatusCode, string(body))
	}

	// Approving it as one_shot succeeds.
	resp, body = h.doJSON(http.MethodPost, "/v1/approvals/"+highReq.ID+"/approve", testApproverToken, map[string]any{
		"grant_mode": "one_shot",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 approving high-risk request as one_shot, got %d: %s", resp.StatusCode, string(body))
	}
}
