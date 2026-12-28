package cli_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/cli"
)

func TestCLIApproveAndAdminLeasesLifecycle(t *testing.T) {
	env := newCLITestEnv(t, testBrokerOpts{})
	t.Setenv("GOATWARDEN_URL", env.server.URL)
	t.Setenv("GOATWARDEN_TOKEN", env.agentKey)
	t.Setenv("GOATWARDEN_APPROVER_TOKEN", env.approverToken)

	runCtx, cancelRun := context.WithCancel(context.Background())
	t.Cleanup(cancelRun)

	// 1. Start a pending goatwarden run in background; inspect it via `approve list` & `approve show`,
	//    then approve with a 15m Lease via `approve allow --lease 15m --max-uses 3 --note ...`.
	type runRes struct {
		stdout string
		stderr string
		err    error
	}
	resCh := make(chan runRes, 1)
	args := []string{"run", "-s", "prod/STRIPE_API_KEY", "-r", "billing batch", "--"}
	args = append(args, helperCommand("dump-env-sha256", "STRIPE_API_KEY")...)
	go func() {
		out, errOut, err := runCLI(runCtx, args...)
		resCh <- runRes{stdout: out, stderr: errOut, err: err}
	}()

	pending := env.waitForPendingApproval(3 * time.Second)

	// `goatwarden approve list` (human table)
	listOut, listErrOut, err := runCLI(context.Background(), "approve", "list")
	if err != nil {
		t.Fatalf("approve list failed: %v (stderr=%q)", err, listErrOut)
	}
	if !strings.Contains(listOut, pending.ID) || !strings.Contains(listOut, "cli-agent") || !strings.Contains(listOut, "LOW") {
		t.Fatalf("approve list missing expected columns:\n%s", listOut)
	}

	// `goatwarden approve list --json`
	listJSONOut, _, err := runCLI(context.Background(), "approve", "list", "--json")
	if err != nil {
		t.Fatalf("approve list --json failed: %v", err)
	}
	var listParsed struct {
		Approvals []struct {
			ID         string `json:"id"`
			Status     string `json:"status"`
			AllowLease bool   `json:"allow_lease"`
		} `json:"approvals"`
	}
	if err := json.Unmarshal([]byte(listJSONOut), &listParsed); err != nil {
		t.Fatalf("parse approve list json: %v", err)
	}
	if len(listParsed.Approvals) != 1 || listParsed.Approvals[0].ID != pending.ID || !listParsed.Approvals[0].AllowLease {
		t.Fatalf("unexpected approve list json: %+v", listParsed.Approvals)
	}

	// `goatwarden approve show <id>`
	showOut, _, err := runCLI(context.Background(), "approve", "show", pending.ID)
	if err != nil {
		t.Fatalf("approve show failed: %v", err)
	}
	if !strings.Contains(showOut, "billing batch") || !strings.Contains(showOut, "Allow Lease:") || !strings.Contains(showOut, "yes") {
		t.Fatalf("approve show missing expected details:\n%s", showOut)
	}

	// Validation: --max-uses without --lease must fail cleanly.
	if _, _, err := runCLI(context.Background(), "approve", "allow", pending.ID, "--max-uses", "5"); err == nil {
		t.Fatalf("expected error when --max-uses is used without --lease")
	}

	// `goatwarden approve allow <id> --lease 15m --max-uses 3 --note "ok for batch"`
	allowOut, allowErrOut, err := runCLI(
		context.Background(),
		"approve", "allow", pending.ID,
		"--lease", "15m",
		"--max-uses", "3",
		"--note", "ok for batch",
	)
	if err != nil {
		t.Fatalf("approve allow --lease failed: %v (stderr=%q)", err, allowErrOut)
	}
	if !strings.Contains(allowOut, "Lease Grant") || !strings.Contains(allowOut, "remaining 3/3") {
		t.Fatalf("unexpected approve allow output:\n%s", allowOut)
	}

	// Background run should immediately wake up over SSE, log lease approval, and run.
	firstRun := <-resCh
	if firstRun.err != nil {
		t.Fatalf("first goatwarden run failed: %v (stderr=%q)", firstRun.err, firstRun.stderr)
	}
	if !strings.Contains(firstRun.stdout, sha256Hex("sk_live_super_secret_stripe_key")) {
		t.Fatalf("first run missing injected secret hash: %q", firstRun.stdout)
	}
	firstReceipt := decodeRunReceipt(t, firstRun.stdout)
	if firstReceipt.RequestID != pending.ID || firstReceipt.ApprovalSource != "human" || firstReceipt.GrantMode != "lease" {
		t.Fatalf("wrong source for first lease use: %+v", firstReceipt)
	}
	if !strings.Contains(firstRun.stderr, "approved with lease") || !strings.Contains(firstRun.stderr, "remaining before redeem: 3/3") {
		t.Fatalf("first run stderr missing lease approval summary: %q", firstRun.stderr)
	}

	// 2. Run the same command a second time -> automatically matched by active Lease without blocking!
	secondOut, secondErrOut, err := runCLI(context.Background(), args...)
	if err != nil {
		t.Fatalf("second goatwarden run under active lease failed: %v (stderr=%q)", err, secondErrOut)
	}
	if !strings.Contains(secondOut, sha256Hex("sk_live_super_secret_stripe_key")) {
		t.Fatalf("second run missing injected secret hash: %q", secondOut)
	}
	reused := decodeRunReceipt(t, secondOut)
	if reused.RequestID == firstReceipt.RequestID || reused.ApprovalSource != "lease_reuse" || reused.GrantMode != "lease" {
		t.Fatalf("wrong source for lease reuse: %+v", reused)
	}
	if !strings.Contains(secondErrOut, "approved via active lease") || !strings.Contains(secondErrOut, "remaining before redeem: 2/3") {
		t.Fatalf("second run stderr missing active lease summary: %q", secondErrOut)
	}

	// 3. `goatwarden admin leases list --active` (human & --json)
	leasesOut, _, err := runCLI(context.Background(), "admin", "leases", "list", "--active", "--agent", "cli-agent")
	if err != nil {
		t.Fatalf("admin leases list failed: %v", err)
	}
	if !strings.Contains(leasesOut, "REMAINING") || !strings.Contains(leasesOut, "cli-agent") || !strings.Contains(leasesOut, "active") || !strings.Contains(leasesOut, "1/3") {
		t.Fatalf("admin leases list missing expected row:\n%s", leasesOut)
	}

	leasesJSON, _, err := runCLI(context.Background(), "admin", "leases", "list", "--active", "--json")
	if err != nil {
		t.Fatalf("admin leases list --json failed: %v", err)
	}
	var leasesParsed struct {
		Leases []struct {
			ID            string `json:"id"`
			RemainingUses int    `json:"remaining_uses"`
			Active        bool   `json:"active"`
		} `json:"leases"`
	}
	if err := json.Unmarshal([]byte(leasesJSON), &leasesParsed); err != nil {
		t.Fatalf("parse admin leases list json: %v", err)
	}
	if len(leasesParsed.Leases) != 1 || leasesParsed.Leases[0].RemainingUses != 1 || !leasesParsed.Leases[0].Active {
		t.Fatalf("unexpected leases json: %+v", leasesParsed.Leases)
	}
	leaseID := leasesParsed.Leases[0].ID

	// 4. `goatwarden admin leases revoke <id>`
	revokeOut, _, err := runCLI(context.Background(), "admin", "leases", "revoke", leaseID)
	if err != nil {
		t.Fatalf("admin leases revoke failed: %v", err)
	}
	if !strings.Contains(revokeOut, leaseID) || !strings.Contains(revokeOut, "revoked") {
		t.Fatalf("unexpected admin leases revoke output:\n%s", revokeOut)
	}

	// Verify active list is now empty.
	emptyOut, _, err := runCLI(context.Background(), "admin", "leases", "list", "--active")
	if err != nil {
		t.Fatalf("admin leases list --active after revoke failed: %v", err)
	}
	if !strings.Contains(emptyOut, "No Lease Grants found.") {
		t.Fatalf("expected empty active leases output, got:\n%s", emptyOut)
	}

	// 5. High-risk command displays risk signals on `goatwarden run` stderr & `approve show`,
	//    and `goatwarden approve deny <id> --note ...` exits 77 with structured denial diagnostics.
	highCh := make(chan runRes, 1)
	go func() {
		out, errOut, err := runCLI(
			runCtx,
			"run", "-s", "prod/STRIPE_API_KEY", "--", "sh", "-c", "printenv",
		)
		highCh <- runRes{stdout: out, stderr: errOut, err: err}
	}()

	var highPending broker.AccessRequestView
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		items, _ := env.broker.ListApprovals(context.Background(), "pending")
		if len(items) > 0 {
			highPending = items[0]
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if highPending.ID == "" {
		t.Fatalf("timed out waiting for high-risk pending request")
	}

	highShowOut, _, err := runCLI(context.Background(), "approve", "show", highPending.ID)
	if err != nil {
		t.Fatalf("approve show high-risk failed: %v", err)
	}
	if !strings.Contains(highShowOut, "HIGH") || !strings.Contains(highShowOut, "Risk Signals:") || !strings.Contains(highShowOut, "Allow Lease:\tno") && !strings.Contains(highShowOut, "Allow Lease:") {
		t.Fatalf("approve show missing risk signals:\n%s", highShowOut)
	}

	denyOut, _, err := runCLI(context.Background(), "approve", "deny", highPending.ID, "--note", "shell env dump blocked")
	if err != nil {
		t.Fatalf("approve deny failed: %v", err)
	}
	if !strings.Contains(denyOut, "Denied Access Request") || !strings.Contains(denyOut, "shell env dump blocked") {
		t.Fatalf("unexpected approve deny output:\n%s", denyOut)
	}

	highRes := <-highCh
	if cli.ExitCode(highRes.err) != cli.ExitCodeDenied {
		t.Fatalf("high-risk denied exit code = %d, want %d (err=%v, stderr=%q)", cli.ExitCode(highRes.err), cli.ExitCodeDenied, highRes.err, highRes.stderr)
	}
	if !strings.Contains(highRes.stderr, "[risk=high:") ||
		!strings.Contains(highRes.stderr, "denied by approver-1") ||
		!strings.Contains(highRes.stderr, "shell env dump blocked") {
		t.Fatalf("expected risk & approver denial diagnostics on stderr, got:\n%s", highRes.stderr)
	}
}
