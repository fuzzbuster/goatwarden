package cli_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/cli"
)

type mcpRPCResp struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  struct {
		Token string            `json:"progressToken"`
		Meta  map[string]string `json:"_meta"`
	} `json:"params"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type mcpToolResp struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	StructuredContent map[string]any `json:"structuredContent"`
	IsError           bool           `json:"isError"`
}

func TestCLIMCPServerStdioProtocolToolsScrubbingAndStructuredErrors(t *testing.T) {
	env := newCLITestEnv(t, testBrokerOpts{})
	t.Setenv("GOATWARDEN_URL", env.server.URL)
	t.Setenv("GOATWARDEN_TOKEN", env.agentKey)
	t.Setenv("GOATWARDEN_APPROVER_TOKEN", env.approverToken)

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var errBuf bytes.Buffer

	ctx, cancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() {
		root := cli.NewRootCmd()
		root.SetIn(inR)
		root.SetOut(outW)
		root.SetErr(&errBuf)
		root.SetArgs([]string{"mcp"})
		err := root.ExecuteContext(ctx)
		_ = outW.Close()
		srvDone <- err
	}()
	t.Cleanup(func() {
		cancel()
		_ = inW.Close()
		_ = outR.Close()
		<-srvDone
	})

	scanner := bufio.NewScanner(outR)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	sendRaw := func(line string) {
		t.Helper()
		if _, err := io.WriteString(inW, line+"\n"); err != nil {
			t.Fatalf("write mcp stdin: %v", err)
		}
	}
	readResp := func() mcpRPCResp {
		t.Helper()
		if !scanner.Scan() {
			t.Fatalf("unexpected EOF reading mcp stdout (err=%v, stderr=%q)", scanner.Err(), errBuf.String())
		}
		var r mcpRPCResp
		if err := json.Unmarshal(scanner.Bytes(), &r); err != nil {
			t.Fatalf("unmarshal mcp response %q: %v", scanner.Text(), err)
		}
		return r
	}
	callRPC := func(id int, method string, params any) mcpRPCResp {
		t.Helper()
		req := map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  method,
		}
		if params != nil {
			req["params"] = params
		}
		raw, _ := json.Marshal(req)
		sendRaw(string(raw))
		return readResp()
	}
	callTool := func(id int, name string, args map[string]any) (mcpToolResp, string) {
		t.Helper()
		rpc := callRPC(id, "tools/call", map[string]any{
			"name":      name,
			"arguments": args,
		})
		if rpc.Error != nil {
			t.Fatalf("unexpected JSON-RPC error calling tool %s: %+v", name, rpc.Error)
		}
		var tr mcpToolResp
		if err := json.Unmarshal(rpc.Result, &tr); err != nil {
			t.Fatalf("unmarshal tool result %s: %v", string(rpc.Result), err)
		}
		return tr, string(rpc.Result)
	}

	// 1. Handshake: initialize + notifications/initialized + ping + tools/list.
	initResp := callRPC(1, "initialize", map[string]any{
		"protocolVersion": "2025-03-26",
		"clientInfo":      map[string]any{"name": "test-agent", "version": "1.0"},
	})
	if initResp.Error != nil || !strings.Contains(string(initResp.Result), `"goatwarden"`) {
		t.Fatalf("unexpected initialize response: %+v (%s)", initResp.Error, string(initResp.Result))
	}
	sendRaw(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)

	pingResp := callRPC(2, "ping", nil)
	if pingResp.Error != nil {
		t.Fatalf("ping failed: %+v", pingResp.Error)
	}

	toolsResp := callRPC(3, "tools/list", nil)
	if toolsResp.Error != nil {
		t.Fatalf("tools/list failed: %+v", toolsResp.Error)
	}
	for _, toolName := range []string{"goatwarden_list_secrets", "goatwarden_list_leases", "goatwarden_check_request", "goatwarden_run_command"} {
		if !strings.Contains(string(toolsResp.Result), toolName) {
			t.Fatalf("tools/list missing %q: %s", toolName, string(toolsResp.Result))
		}
	}

	// Unknown method returns JSON-RPC -32601; invalid JSON returns -32700.
	unknownResp := callRPC(4, "nonexistent/method", nil)
	if unknownResp.Error == nil || unknownResp.Error.Code != -32601 {
		t.Fatalf("expected -32601 for unknown method, got %+v", unknownResp.Error)
	}
	sendRaw(`{not valid json`)
	parseErrResp := readResp()
	if parseErrResp.Error == nil || parseErrResp.Error.Code != -32700 {
		t.Fatalf("expected -32700 parse error, got %+v", parseErrResp.Error)
	}

	// 2. goatwarden_list_secrets (with namespace filter, zero secret values leaked).
	listRes, rawList := callTool(5, "goatwarden_list_secrets", map[string]any{"namespace": "prod"})
	if listRes.IsError {
		t.Fatalf("goatwarden_list_secrets returned error: %s", rawList)
	}
	if !strings.Contains(rawList, "prod/STRIPE_API_KEY") || strings.Contains(rawList, "dev/REDIS_URL") {
		t.Fatalf("unexpected filtered secrets response: %s", rawList)
	}
	if strings.Contains(rawList, "sk_live_super_secret_stripe_key") {
		t.Fatalf("secret value leaked in list_secrets: %s", rawList)
	}

	// 3. goatwarden_run_command on auto_approve secret scrubs raw, URL-encoded, and Base64 variants.
	devSecret := "redis://dev-secret-value-999"
	runAutoRes, rawAuto := callTool(6, "goatwarden_run_command", map[string]any{
		"secrets": []string{"COMPLEX_SECRET=dev/REDIS_URL"},
		"command": helperCommand("leak-variants", "0"),
		"reason":  "verify mcp scrubbing",
	})
	if runAutoRes.IsError {
		t.Fatalf("auto_approve mcp run failed: %s", rawAuto)
	}
	if runAutoRes.StructuredContent["approval_source"] != "policy" || runAutoRes.StructuredContent["grant_mode"] != "one_shot" || runAutoRes.StructuredContent["exit_code"] != float64(0) {
		t.Fatalf("unexpected auto_approve structured content: %+v", runAutoRes.StructuredContent)
	}
	for _, forbidden := range []string{
		devSecret,
		url.QueryEscape(devSecret),
		base64.StdEncoding.EncodeToString([]byte(devSecret)),
		base64.RawStdEncoding.EncodeToString([]byte(devSecret)),
	} {
		if strings.Contains(rawAuto, forbidden) {
			t.Fatalf("secret variant %q leaked in MCP response: %s", forbidden, rawAuto)
		}
	}
	if !strings.Contains(rawAuto, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in scrubbed MCP output: %s", rawAuto)
	}

	// 4. goatwarden_run_command on require_approval secret -> human approves with 15m Lease over CLI ->
	//    MCP wakes via SSE, executes, exposes lease in goatwarden_list_leases, and auto-reuses it!
	type asyncTool struct {
		res mcpToolResp
		raw string
	}
	pendingDone := make(chan asyncTool, 1)
	go func() {
		res, raw := callTool(7, "goatwarden_run_command", map[string]any{
			"secrets": []string{"prod/STRIPE_API_KEY"},
			"command": helperCommand("dump-env-sha256", "STRIPE_API_KEY"),
			"reason":  "mcp lease flow",
		})
		pendingDone <- asyncTool{res: res, raw: raw}
	}()

	pending := env.waitForPendingApproval(3 * time.Second)
	if _, _, err := runCLI(context.Background(), "approve", "allow", pending.ID, "--lease", "15m", "--max-uses", "3"); err != nil {
		t.Fatalf("CLI approve allow --lease failed: %v", err)
	}

	approvedTool := <-pendingDone
	if approvedTool.res.IsError || approvedTool.res.StructuredContent["approval_source"] != "human" || approvedTool.res.StructuredContent["grant_mode"] != "lease" {
		t.Fatalf("expected lease-approved MCP run, got: %s", approvedTool.raw)
	}
	if !strings.Contains(approvedTool.raw, sha256Hex("sk_live_super_secret_stripe_key")) {
		t.Fatalf("MCP run stdout missing injected secret sha256: %s", approvedTool.raw)
	}
	if strings.Contains(approvedTool.raw, "sk_live_super_secret_stripe_key") {
		t.Fatalf("MCP run leaked raw secret: %s", approvedTool.raw)
	}

	// Inspect active leases via goatwarden_list_leases.
	leasesRes, rawLeases := callTool(8, "goatwarden_list_leases", map[string]any{})
	if leasesRes.IsError || leasesRes.StructuredContent["count"] != float64(1) {
		t.Fatalf("expected 1 active agent lease, got: %s", rawLeases)
	}

	// Second MCP run automatically reuses the active Lease without blocking!
	reuseRes, rawReuse := callTool(9, "goatwarden_run_command", map[string]any{
		"secrets": []string{"prod/STRIPE_API_KEY"},
		"command": helperCommand("dump-env-sha256", "STRIPE_API_KEY"),
		"reason":  "mcp lease reuse",
	})
	if reuseRes.IsError || reuseRes.StructuredContent["approval_source"] != "lease_reuse" || reuseRes.StructuredContent["grant_mode"] != "lease" {
		t.Fatalf("expected instant lease reuse on second MCP run, got: %s", rawReuse)
	}

	// Check request status via goatwarden_check_request.
	reqID, _ := reuseRes.StructuredContent["request_id"].(string)
	checkRes, rawCheck := callTool(10, "goatwarden_check_request", map[string]any{"request_id": reqID})
	if checkRes.IsError || checkRes.StructuredContent["id"] != reqID {
		t.Fatalf("unexpected check_request response: %s", rawCheck)
	}

	// 5. Structured error: policy denial.
	deniedPolicyRes, rawPolicyDeny := callTool(11, "goatwarden_run_command", map[string]any{
		"secrets": []string{"restricted/ROOT_KEY"},
		"command": helperCommand("dump-env-sha256", "ROOT_KEY"),
	})
	if !deniedPolicyRes.IsError || deniedPolicyRes.StructuredContent["error_code"] != "policy_denied" || deniedPolicyRes.StructuredContent["guidance"] == "" {
		t.Fatalf("expected structured policy_denied error with guidance, got: %s", rawPolicyDeny)
	}

	// 6. Structured error: high-risk command denied by Approver returns risk_level=high, risk_reasons, decision_note, guidance.
	highDenyDone := make(chan asyncTool, 1)
	go func() {
		res, raw := callTool(12, "goatwarden_run_command", map[string]any{
			"secrets": []string{"prod/STRIPE_API_KEY"},
			"command": []string{"sh", "-c", "printenv"},
			"reason":  "debug",
		})
		highDenyDone <- asyncTool{res: res, raw: raw}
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
		t.Fatalf("timed out waiting for high-risk MCP pending request")
	}
	env.decideApproval(highPending.ID, "deny", "no shell env dump")

	highDeny := <-highDenyDone
	if !highDeny.res.IsError ||
		highDeny.res.StructuredContent["error_code"] != "approver_denied" ||
		highDeny.res.StructuredContent["risk_level"] != "high" ||
		highDeny.res.StructuredContent["decision_note"] != "no shell env dump" {
		t.Fatalf("expected structured approver_denied with high risk details, got: %s", highDeny.raw)
	}

	// 7. Structured error: approval timeout.
	timeoutRes, rawTimeout := callTool(13, "goatwarden_run_command", map[string]any{
		"secrets":         []string{"prod/MAIN_DB_PASS"},
		"command":         helperCommand("dump-env-sha256", "MAIN_DB_PASS"),
		"timeout_seconds": 1,
	})
	if !timeoutRes.IsError || (timeoutRes.StructuredContent["error_code"] != "approval_timeout" && timeoutRes.StructuredContent["error_code"] != "request_expired") {
		t.Fatalf("expected structured timeout/expired error, got: %s", rawTimeout)
	}

	// 8. MCP working_dir resolves relative env_files and relative executable path, and rejects invalid dir.
	workDir := t.TempDir()
	envFile := filepath.Join(workDir, ".env.gw")
	if err := os.WriteFile(envFile, []byte("APP_MODE=from-workdir\nMY_REDIS=gw://dev/REDIS_URL\n"), 0o600); err != nil {
		t.Fatalf("write env file: %v", err)
	}
	scriptPath := filepath.Join(workDir, "check.sh")
	scriptBody := "#!/bin/sh\nprintf 'PWD=%s MODE=%s REDIS=%s\\n' \"$(pwd)\" \"$APP_MODE\" \"$MY_REDIS\"\n"
	if err := os.WriteFile(scriptPath, []byte(scriptBody), 0o755); err != nil {
		t.Fatalf("write script: %v", err)
	}
	wdRes, rawWD := callTool(14, "goatwarden_run_command", map[string]any{
		"env_files":   []string{".env.gw"},
		"command":     []string{"./check.sh"},
		"working_dir": workDir,
		"reason":      "verify working_dir resolution",
	})
	if wdRes.IsError {
		t.Fatalf("expected working_dir MCP run to succeed, got: %s", rawWD)
	}
	wdStdout, _ := wdRes.StructuredContent["stdout"].(string)
	if !strings.Contains(wdStdout, "MODE=from-workdir") || !strings.Contains(wdStdout, "REDIS=[REDACTED]") {
		t.Fatalf("unexpected working_dir stdout: %q", wdStdout)
	}
	if strings.Contains(rawWD, "redis://secret-dev-password@127.0.0.1:6379/0") {
		t.Fatalf("working_dir MCP run leaked secret: %s", rawWD)
	}

	badWDRes, rawBadWD := callTool(15, "goatwarden_run_command", map[string]any{
		"secrets":     []string{"dev/REDIS_URL"},
		"command":     []string{"true"},
		"working_dir": filepath.Join(workDir, "does-not-exist"),
	})
	if !badWDRes.IsError || badWDRes.StructuredContent["error_code"] != "invalid_arguments" {
		t.Fatalf("expected invalid_arguments for nonexistent working_dir, got: %s", rawBadWD)
	}

	// 9. Missing secrets message uses MCP parameter names (not CLI flags).
	noSecRes, rawNoSec := callTool(16, "goatwarden_run_command", map[string]any{
		"command": []string{"true"},
	})
	noSecMsg, _ := noSecRes.StructuredContent["message"].(string)
	if !noSecRes.IsError || strings.Contains(noSecMsg, "-s") || strings.Contains(noSecMsg, "--env-file") {
		t.Fatalf("expected MCP-native missing secrets message, got: %s", rawNoSec)
	}

	for i, code := range []int{0, 42} {
		result, raw := callTool(17+i, "goatwarden_run_command", map[string]any{
			"secrets": []string{"dev/REDIS_URL"},
			"command": helperCommand("exit", strconv.Itoa(code), "complete stdout", "complete stderr"),
		})
		if result.IsError != (code != 0) || result.StructuredContent["exit_code"] != float64(code) ||
			result.StructuredContent["stdout"] != "complete stdout\n" || result.StructuredContent["stderr"] != "complete stderr\n" {
			t.Fatalf("unexpected execution result for exit %d: %s", code, raw)
		}
		if code != 0 && (result.StructuredContent["error_code"] != "command_failed" || result.StructuredContent["message"] != "command exited with status 42") {
			t.Fatalf("unexpected failure message: %s", raw)
		}
		events, _ := env.queryAudit("command.completed")
		requestID := result.StructuredContent["request_id"]
		matches := 0
		for _, event := range events {
			if event.RequestID != nil && *event.RequestID == requestID {
				matches++
				if event.ExitCode == nil || *event.ExitCode != code {
					t.Fatalf("completion exit code: %+v", event)
				}
			}
		}
		if matches != 1 {
			t.Fatalf("completion count = %d, want 1", matches)
		}
	}

	sendRun := func(id any, ref string, argv []string, token string) {
		params := map[string]any{"name": "goatwarden_run_command", "arguments": map[string]any{
			"secrets": []string{ref}, "command": argv, "timeout_seconds": 5,
		}}
		if token != "" {
			params["_meta"] = map[string]string{"progressToken": token}
		}
		raw, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params})
		if err != nil {
			t.Fatal(err)
		}
		sendRaw(string(raw))
	}
	readTool := func(id string) mcpToolResp {
		t.Helper()
		resp := readResp()
		var result mcpToolResp
		if string(resp.ID) != id || resp.Error != nil || json.Unmarshal(resp.Result, &result) != nil {
			t.Fatalf("unexpected response for %s: %+v", id, resp)
		}
		return result
	}
	// Keep a pending command open while another request runs in the very same session.
	sendRun("waiting", "prod/MAIN_DB_PASS", helperCommand("exit", "0"), "approval-progress")
	progress := readResp()
	pendingID := progress.Params.Meta["goatwarden/request_id"]
	if progress.Method != "notifications/progress" || progress.Params.Token != "approval-progress" || pendingID == "" {
		t.Fatalf("missing live request ID: %+v", progress)
	}
	status, _ := callTool(31, "goatwarden_check_request", map[string]any{"request_id": pendingID})
	if status.StructuredContent["status"] != "pending" {
		t.Fatalf("unexpected pending status: %+v", status)
	}
	other, _ := callTool(32, "goatwarden_run_command", map[string]any{"secrets": []string{"dev/REDIS_URL"}, "command": helperCommand("exit", "0")})
	if other.IsError || other.StructuredContent["exit_code"] != float64(0) {
		t.Fatalf("independent task did not finish: %+v", other)
	}
	sendRaw(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"waiting"}}`)
	stopped := readTool(`"waiting"`)
	if !stopped.IsError || stopped.StructuredContent["status"] != "cancelled" || stopped.StructuredContent["request_id"] != pendingID {
		t.Fatalf("pending cancellation did not address its own request: %+v", stopped)
	}
	env.decideApproval(pendingID, "approve", "late approval")
	status, _ = callTool(33, "goatwarden_check_request", map[string]any{"request_id": pendingID})
	if status.StructuredContent["status"] != "approved" {
		t.Fatalf("cancelled waiter consumed its grant: %+v", status)
	}

	// Explicit cancellation of a running command reports the child's actual exit status.
	markers := t.TempDir()
	ready := filepath.Join(markers, "started")
	otherReady, releaseOther := filepath.Join(markers, "other-started"), filepath.Join(markers, "release-other")
	sendRun(34, "dev/REDIS_URL", helperCommand("trap-signal", ready), "")
	sendRun(36, "dev/REDIS_URL", helperCommand("wait-for-release", otherReady, releaseOther), "")
	deadline = time.Now().Add(5 * time.Second)
	for {
		_, firstErr := os.Stat(ready)
		_, otherErr := os.Stat(otherReady)
		if firstErr == nil && otherErr == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("child failed to start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if resp := callRPC(35, "ping", nil); resp.Error != nil || string(resp.ID) != "35" {
		t.Fatalf("ping during execution: %+v", resp)
	}
	sendRaw(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":34}}`)
	stopped = readTool("34")
	exit, hasExit := stopped.StructuredContent["exit_code"].(float64)
	output, _ := stopped.StructuredContent["stdout"].(string)
	if !hasExit || (runtime.GOOS != "windows" && (exit != 99 || !strings.Contains(output, "CAUGHT:"))) {
		t.Fatalf("did not report the signal-handling child's actual exit: %+v", stopped)
	}
	if err := os.WriteFile(releaseOther, nil, 0600); err != nil {
		t.Fatal(err)
	}
	survivor := readTool("36")
	if survivor.IsError || survivor.StructuredContent["exit_code"] != float64(0) {
		t.Fatalf("cancelling call 34 also affected call 36: %+v", survivor)
	}
	events, _ := env.queryAudit("command.completed")
	found := false
	for _, event := range events {
		if event.RequestID != nil && *event.RequestID == stopped.StructuredContent["request_id"] && event.ExitCode != nil && *event.ExitCode == int(exit) {
			found = true
		}
	}
	if !found {
		t.Fatal("cancelled child missing its actual completion audit")
	}
}
