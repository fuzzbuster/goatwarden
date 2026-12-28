package api_test

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
)

// 兑换后进入"等待执行回报"；超过等待时限未上报时审批端显示"执行结果未知"；
// 执行方随后上报退出码，结果被记录且重复上报只产生一条事件。
func TestExecutionReportLifecycle(t *testing.T) {
	h, clk := newHardeningHarness(t, broker.Options{CommandReportTimeout: 2 * time.Second})
	_, agentKey := h.createAgent("runner", "ops")

	resp, body := h.doJSON(http.MethodPost, "/v1/requests", agentKey, map[string]any{
		"secret_refs": []string{"dev/REDIS_URL"},
		"mode":        "cli",
		"command":     []string{"redis-cli", "ping"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create request: %d %s", resp.StatusCode, string(body))
	}
	var created broker.AccessRequestView
	_ = json.Unmarshal(body, &created)

	// defaultApprovalPolicyYAML auto-approves dev/*; redeem starts the wait window.
	resp, body = h.doJSON(http.MethodPost, "/v1/requests/"+created.ID+"/redeem", agentKey, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("redeem: %d %s", resp.StatusCode, string(body))
	}

	// Before the window closes the Approver sees "waiting".
	view := approvalView(t, h, created.ID)
	if view.ExecutionReport != "pending" {
		t.Fatalf("expected execution_report pending immediately after redemption, got %q", view.ExecutionReport)
	}

	// Window closes without a report: approver sees unknown.
	clk.Advance(3 * time.Second)
	view = approvalView(t, h, created.ID)
	if view.ExecutionReport != "unknown" {
		t.Fatalf("expected execution_report unknown after timeout, got %q", view.ExecutionReport)
	}

	// Late report is still recorded (it never reruns the command).
	resp, body = h.doJSON(http.MethodPost, "/v1/requests/"+created.ID+"/complete", agentKey, map[string]any{
		"exit_code":   17,
		"duration_ms": 842,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("late complete: %d %s", resp.StatusCode, string(body))
	}

	view = approvalView(t, h, created.ID)
	if view.ExecutionReport != "reported" || view.ReportedExitCode == nil || *view.ReportedExitCode != 17 {
		t.Fatalf("expected reported exit 17, got %+v", view)
	}

	// Retried report with the same payload is idempotent: no second event.
	resp, _ = h.doJSON(http.MethodPost, "/v1/requests/"+created.ID+"/complete", agentKey, map[string]any{
		"exit_code":   17,
		"duration_ms": 842,
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("retried complete expected 409 already_completed, got %d", resp.StatusCode)
	}
	if got := len(h.auditEventsAsc(broker.AuditEventCommandCompleted)); got != 1 {
		t.Fatalf("expected exactly 1 command.completed event, got %d", got)
	}
}

func approvalView(t *testing.T, h *approvalHarness, id string) broker.AccessRequestView {
	t.Helper()
	resp, body := h.doJSON(http.MethodGet, "/v1/approvals/"+id, testApproverToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get approval %s: %d %s", id, resp.StatusCode, string(body))
	}
	var view broker.AccessRequestView
	if err := json.Unmarshal(body, &view); err != nil {
		t.Fatalf("unmarshal approval: %v", err)
	}
	return view
}
