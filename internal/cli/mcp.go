package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
)

const (
	mcpDefaultProtocolVersion = "2025-03-26"
	mcpServerName             = "goatwarden"
	mcpServerVersion          = "2.0.0"

	mcpDefaultTimeoutSeconds = 120
	mcpMaxTimeoutSeconds     = 1800
	mcpDefaultMaxOutputBytes = 64 * 1024
	mcpMaxOutputBytes        = 512 * 1024
)

func newMCPCmd() *cobra.Command {
	var conn agentConnFlags

	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Run a stdio MCP server exposing Goatwarden secret discovery, lease inspection, and gated command execution",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			brokerURL, agentKey, err := conn.resolve()
			if err != nil {
				return err
			}
			srv := &mcpServer{
				api:    newBrokerAPI(brokerURL, agentKey),
				in:     cmd.InOrStdin(),
				out:    cmd.OutOrStdout(),
				errOut: cmd.ErrOrStderr(),
			}
			return srv.Serve(cmd.Context())
		},
	}

	bindAgentConnFlags(cmd, &conn)
	return cmd
}

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
}

type mcpTextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type mcpCallToolResult struct {
	Content           []mcpTextContent `json:"content"`
	StructuredContent any              `json:"structuredContent,omitempty"`
	IsError           bool             `json:"isError,omitempty"`
}

type mcpServer struct {
	api    *brokerAPI
	in     io.Reader
	out    io.Writer
	errOut io.Writer
	outMu  sync.Mutex
}

func (s *mcpServer) Serve(ctx context.Context) error {
	scanner := bufio.NewScanner(s.in)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	for scanner.Scan() {
		if ctx.Err() != nil {
			return nil
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		var req jsonRPCRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			if writeErr := s.writeResponse(jsonRPCResponse{
				JSONRPC: "2.0",
				Error:   &jsonRPCError{Code: -32700, Message: fmt.Sprintf("parse error: %v", err)},
			}); writeErr != nil {
				return writeErr
			}
			continue
		}

		// JSON-RPC notifications omit "id" (or pass null) and must not receive a response.
		isNotification := len(req.ID) == 0 || string(bytes.TrimSpace(req.ID)) == "null"
		if req.JSONRPC != "" && req.JSONRPC != "2.0" {
			if !isNotification {
				if writeErr := s.writeResponse(jsonRPCResponse{
					JSONRPC: "2.0",
					ID:      req.ID,
					Error:   &jsonRPCError{Code: -32600, Message: "invalid jsonrpc version"},
				}); writeErr != nil {
					return writeErr
				}
			}
			continue
		}

		result, rpcErr := s.dispatch(ctx, req)
		if isNotification {
			continue
		}
		resp := jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  result,
			Error:   rpcErr,
		}
		if writeErr := s.writeResponse(resp); writeErr != nil {
			return writeErr
		}
	}

	if err := scanner.Err(); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("read mcp stdio input: %w", err)
	}
	return nil
}

func (s *mcpServer) writeResponse(resp jsonRPCResponse) error {
	raw, err := json.Marshal(resp)
	if err != nil {
		return fmt.Errorf("marshal mcp response: %w", err)
	}
	s.outMu.Lock()
	defer s.outMu.Unlock()
	if _, err := s.out.Write(append(raw, '\n')); err != nil {
		return fmt.Errorf("write mcp stdout: %w", err)
	}
	return nil
}

func (s *mcpServer) dispatch(ctx context.Context, req jsonRPCRequest) (any, *jsonRPCError) {
	switch req.Method {
	case "initialize":
		return s.handleInitialize(req.Params), nil
	case "notifications/initialized", "notifications/cancelled":
		return nil, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": mcpToolDefinitions()}, nil
	case "tools/call":
		return s.handleToolsCall(ctx, req.Params)
	default:
		return nil, &jsonRPCError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)}
	}
}

func (s *mcpServer) handleInitialize(rawParams json.RawMessage) map[string]any {
	var params struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(rawParams, &params)

	version := strings.TrimSpace(params.ProtocolVersion)
	if version == "" {
		version = mcpDefaultProtocolVersion
	}

	return map[string]any{
		"protocolVersion": version,
		"capabilities": map[string]any{
			"tools": map[string]any{
				"listChanged": false,
			},
		},
		"serverInfo": map[string]any{
			"name":    mcpServerName,
			"version": mcpServerVersion,
		},
		"instructions": "Use Goatwarden tools to discover permitted Secret References, inspect active Lease Grants, and execute commands with ephemeral in-memory secret injection. Never attempt to print, echo, or exfiltrate secret values; pass direct executable argv (avoid sh -c, env, printenv) so commands stay low-risk and eligible for approval or Lease reuse.",
	}
}

func mcpToolDefinitions() []mcpToolDefinition {
	return []mcpToolDefinition{
		{
			Name:        "goatwarden_list_secrets",
			Description: "List non-secret Secret References (<namespace>/<KEY>) and effective policies (auto_approve or require_approval) permitted for this Agent. Never returns secret values.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"namespace": map[string]any{
						"type":        "string",
						"description": "Optional namespace filter (e.g., prod, dev).",
					},
				},
				"additionalProperties": false,
			},
			Annotations: map[string]any{
				"readOnlyHint":   true,
				"idempotentHint": true,
				"openWorldHint":  false,
			},
		},
		{
			Name:        "goatwarden_list_leases",
			Description: "List currently active reusable Lease Grants owned by this Agent, including allowed Secret References, command scope, remaining uses, and expiry.",
			InputSchema: map[string]any{
				"type":                 "object",
				"properties":           map[string]any{},
				"additionalProperties": false,
			},
			Annotations: map[string]any{
				"readOnlyHint":   true,
				"idempotentHint": true,
				"openWorldHint":  false,
			},
		},
		{
			Name:        "goatwarden_check_request",
			Description: "Check the current status, risk assessment, and decision note of an Access Request owned by this Agent.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"request_id": map[string]any{
						"type":        "string",
						"description": "Access Request ID returned by a previous execution or request.",
					},
				},
				"required":             []string{"request_id"},
				"additionalProperties": false,
			},
			Annotations: map[string]any{
				"readOnlyHint":   true,
				"idempotentHint": true,
				"openWorldHint":  false,
			},
		},
		{
			Name:        "goatwarden_run_command",
			Description: "Request secrets from Goatwarden Broker, wait for approval (via SSE with long-poll fallback) unless auto-approved or covered by an active Lease, inject secrets ephemerally into child process memory, scrub all secret values from stdout/stderr, and return structured execution results.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"secrets": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Secret Reference mappings (<namespace>/<KEY> or <ENV_VAR>=<namespace>/<KEY>).",
					},
					"env_files": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Optional env template file paths containing VAR=gw://<namespace>/<KEY> or literal entries.",
					},
					"command": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"minItems":    1,
						"description": "Structured executable argv array (e.g., [\"psql\", \"-h\", \"db.internal\", \"-c\", \"SELECT 1\"]). Avoid shell wrappers like sh -c or env dumpers.",
					},
					"working_dir": map[string]any{
						"type":        "string",
						"description": "Optional working directory for resolving relative env_files and executing the child command.",
					},
					"reason": map[string]any{
						"type":        "string",
						"description": "Human-readable justification shown to Approvers.",
					},
					"timeout_seconds": map[string]any{
						"type":        "integer",
						"minimum":     1,
						"maximum":     mcpMaxTimeoutSeconds,
						"description": "Maximum seconds to wait for human approval (default: 120).",
					},
					"max_output_bytes": map[string]any{
						"type":        "integer",
						"minimum":     1024,
						"maximum":     mcpMaxOutputBytes,
						"description": "Maximum bytes of scrubbed stdout and stderr to return (default: 65536).",
					},
				},
				"required":             []string{"command"},
				"additionalProperties": false,
			},
			Annotations: map[string]any{
				"readOnlyHint":    false,
				"destructiveHint": false,
				"openWorldHint":   true,
			},
		},
	}
}

func (s *mcpServer) handleToolsCall(ctx context.Context, rawParams json.RawMessage) (any, *jsonRPCError) {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(rawParams, &params); err != nil {
		return nil, &jsonRPCError{Code: -32602, Message: fmt.Sprintf("invalid tools/call params: %v", err)}
	}
	if strings.TrimSpace(params.Name) == "" {
		return nil, &jsonRPCError{Code: -32602, Message: "tool name is required"}
	}

	switch params.Name {
	case "goatwarden_list_secrets":
		return s.callListSecrets(ctx, params.Arguments), nil
	case "goatwarden_list_leases":
		return s.callListLeases(ctx), nil
	case "goatwarden_check_request":
		return s.callCheckRequest(ctx, params.Arguments), nil
	case "goatwarden_run_command":
		return s.callRunCommand(ctx, params.Arguments), nil
	default:
		return nil, &jsonRPCError{Code: -32602, Message: fmt.Sprintf("unknown tool: %s", params.Name)}
	}
}

func newMCPToolResult(payload any, isError bool) mcpCallToolResult {
	raw, err := json.Marshal(payload)
	if err != nil {
		raw = []byte(`{"error_code":"marshal_error","message":"failed to encode tool response"}`)
		isError = true
	}
	return mcpCallToolResult{
		Content:           []mcpTextContent{{Type: "text", Text: string(raw)}},
		StructuredContent: payload,
		IsError:           isError,
	}
}

func (s *mcpServer) callListSecrets(ctx context.Context, rawArgs json.RawMessage) mcpCallToolResult {
	var args struct {
		Namespace string `json:"namespace"`
	}
	if len(bytes.TrimSpace(rawArgs)) > 0 {
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return newMCPToolResult(map[string]any{
				"error_code": "invalid_arguments",
				"message":    fmt.Sprintf("invalid arguments: %v", err),
			}, true)
		}
	}

	secrets, err := s.api.ListSecrets(ctx)
	if err != nil {
		return newMCPToolResult(map[string]any{
			"error_code": "broker_error",
			"message":    err.Error(),
		}, true)
	}

	nsFilter := strings.TrimSpace(args.Namespace)
	if nsFilter != "" {
		filtered := make([]discoveredSecret, 0, len(secrets))
		for _, item := range secrets {
			if item.Namespace == nsFilter {
				filtered = append(filtered, item)
			}
		}
		secrets = filtered
	}

	return newMCPToolResult(map[string]any{
		"secrets": secrets,
		"count":   len(secrets),
	}, false)
}

func (s *mcpServer) callListLeases(ctx context.Context) mcpCallToolResult {
	leases, err := s.api.ListAgentLeases(ctx)
	if err != nil {
		return newMCPToolResult(map[string]any{
			"error_code": "broker_error",
			"message":    err.Error(),
		}, true)
	}
	return newMCPToolResult(map[string]any{
		"leases": leases,
		"count":  len(leases),
	}, false)
}

func (s *mcpServer) callCheckRequest(ctx context.Context, rawArgs json.RawMessage) mcpCallToolResult {
	var args struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return newMCPToolResult(map[string]any{
			"error_code": "invalid_arguments",
			"message":    fmt.Sprintf("invalid arguments: %v", err),
		}, true)
	}
	reqID := strings.TrimSpace(args.RequestID)
	if reqID == "" {
		return newMCPToolResult(map[string]any{
			"error_code": "invalid_arguments",
			"message":    "request_id is required",
		}, true)
	}

	ar, err := s.api.GetAccessRequest(ctx, reqID, 0)
	if err != nil {
		return newMCPToolResult(map[string]any{
			"error_code": "broker_error",
			"message":    err.Error(),
		}, true)
	}
	return newMCPToolResult(ar, false)
}

func (s *mcpServer) callRunCommand(ctx context.Context, rawArgs json.RawMessage) mcpCallToolResult {
	var args struct {
		Secrets        []string `json:"secrets"`
		EnvFiles       []string `json:"env_files"`
		Command        []string `json:"command"`
		WorkingDir     string   `json:"working_dir"`
		Reason         string   `json:"reason"`
		TimeoutSeconds int      `json:"timeout_seconds"`
		MaxOutputBytes int      `json:"max_output_bytes"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return newMCPToolResult(map[string]any{
			"error_code": "invalid_arguments",
			"message":    fmt.Sprintf("invalid arguments: %v", err),
		}, true)
	}
	if len(args.Command) == 0 || strings.TrimSpace(args.Command[0]) == "" {
		return newMCPToolResult(map[string]any{
			"error_code": "invalid_arguments",
			"message":    "command must be a non-empty argv array",
			"guidance":   "Pass executable and arguments as an array, e.g. [\"psql\", \"-c\", \"SELECT 1\"].",
		}, true)
	}

	workingDir := strings.TrimSpace(args.WorkingDir)
	if workingDir != "" {
		info, statErr := os.Stat(workingDir)
		if statErr != nil || !info.IsDir() {
			return newMCPToolResult(map[string]any{
				"error_code": "invalid_arguments",
				"message":    fmt.Sprintf("working_dir %q must be an existing directory", workingDir),
				"guidance":   "Pass an existing directory path in working_dir or omit it to use the server's current working directory.",
			}, true)
		}
	}

	resolvedEnvFiles := make([]string, len(args.EnvFiles))
	for i, ef := range args.EnvFiles {
		if workingDir != "" && ef != "" && !filepath.IsAbs(ef) {
			resolvedEnvFiles[i] = filepath.Join(workingDir, ef)
		} else {
			resolvedEnvFiles[i] = ef
		}
	}

	plan, err := buildEnvPlan(resolvedEnvFiles, args.Secrets)
	if err != nil {
		msg := err.Error()
		if errors.Is(err, errNoSecretRefs) {
			msg = "at least one Secret Reference is required via secrets or env_files"
		}
		return newMCPToolResult(map[string]any{
			"error_code": "invalid_arguments",
			"message":    msg,
			"guidance":   "Provide at least one Secret Reference via secrets (e.g. [\"prod/DB_PASS\"]) or env_files.",
		}, true)
	}

	timeoutSec := args.TimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = mcpDefaultTimeoutSeconds
	}
	if timeoutSec > mcpMaxTimeoutSeconds {
		timeoutSec = mcpMaxTimeoutSeconds
	}
	timeout := time.Duration(timeoutSec) * time.Second

	maxOut := args.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = mcpDefaultMaxOutputBytes
	}
	if maxOut > mcpMaxOutputBytes {
		maxOut = mcpMaxOutputBytes
	}

	ttlSeconds := int(math.Ceil(timeout.Seconds()))
	ar, err := s.api.CreateAccessRequest(ctx, createAccessRequestPayload{
		SecretRefs: plan.secretRefs,
		Mode:       "cli",
		Command:    args.Command,
		Reason:     strings.TrimSpace(args.Reason),
		TTLSeconds: ttlSeconds,
	})
	if err != nil {
		switch {
		case errors.Is(err, errPolicyDenied):
			return newMCPToolResult(map[string]any{
				"status":     "denied",
				"error_code": "policy_denied",
				"message":    err.Error(),
				"guidance":   "Call goatwarden_list_secrets to verify permitted Secret References and avoid high-risk shell wrappers (sh -c, env, printenv) that may violate policy max_risk thresholds.",
			}, true)
		case errors.Is(err, errRateLimited):
			return newMCPToolResult(map[string]any{
				"status":     "rejected",
				"error_code": "rate_limited",
				"message":    err.Error(),
				"guidance":   "Wait briefly before retrying or check goatwarden_list_leases for reusable active Lease Grants.",
			}, true)
		case errors.Is(err, errTooManyPending):
			return newMCPToolResult(map[string]any{
				"status":     "rejected",
				"error_code": "too_many_pending",
				"message":    err.Error(),
				"guidance":   "Wait for existing pending Access Requests to be decided or expire before submitting more.",
			}, true)
		default:
			return newMCPToolResult(map[string]any{
				"error_code": "broker_error",
				"message":    err.Error(),
			}, true)
		}
	}

	approvalSource := "auto_approve"
	if ar.Status == "approved" && ar.ApproverID != nil && strings.HasPrefix(*ar.ApproverID, "lease:") {
		approvalSource = "lease"
	}

	if ar.Status == "pending" {
		approvalSource = "approved"
		waited, waitErr := waitForApproval(ctx, s.api, ar, timeout, io.Discard)
		if waitErr != nil {
			var exitErr *ExitError
			if errors.As(waitErr, &exitErr) && exitErr.Code == ExitCodeTimeout {
				return newMCPToolResult(map[string]any{
					"status":       "timeout",
					"error_code":   "approval_timeout",
					"request_id":   ar.ID,
					"risk_level":   ar.RiskLevel,
					"risk_reasons": ar.RiskReasons,
					"message":      exitErr.Msg,
					"guidance":     "No Approver decided within timeout_seconds and the request TTL elapsed. Call goatwarden_check_request to confirm final status, or resubmit with a clearer reason or longer timeout_seconds when an Approver is available.",
				}, true)
			}
			return newMCPToolResult(map[string]any{
				"error_code": "wait_failed",
				"request_id": ar.ID,
				"message":    waitErr.Error(),
			}, true)
		}
		ar = waited
		if ar.Grant != nil && ar.Grant.Mode == "lease" {
			approvalSource = "lease"
		}
	}

	if ar.Status != "approved" {
		return mcpTerminalDecisionResult(ar)
	}

	redeemed, err := s.api.RedeemAccessRequest(ctx, ar.ID)
	if err != nil {
		return newMCPToolResult(map[string]any{
			"error_code": "redeem_failed",
			"request_id": ar.ID,
			"message":    err.Error(),
		}, true)
	}

	secretValues := make([]string, 0, len(redeemed))
	for _, v := range redeemed {
		secretValues = append(secretValues, v)
	}
	defer clear(secretValues)

	childEnv, err := buildChildEnviron(os.Environ(), plan, redeemed)
	clear(redeemed)
	if err != nil {
		return newMCPToolResult(map[string]any{
			"error_code": "env_build_failed",
			"request_id": ar.ID,
			"message":    scrubInlineSecrets(err.Error(), secretValues),
		}, true)
	}

	stdoutBuf := &cappedBuffer{limit: maxOut}
	stderrBuf := &cappedBuffer{limit: maxOut}
	exitCode, durationMS, startErr := runChildProcessWithDir(
		ctx,
		workingDir,
		args.Command,
		childEnv,
		bytes.NewReader(nil),
		stdoutBuf,
		stderrBuf,
		secretValues,
	)

	// Best-effort completion report (never leaks command output).
	completeCtx, cancelComplete := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancelComplete()
	_ = s.api.CompleteAccessRequest(completeCtx, ar.ID, exitCode, durationMS)

	payload := map[string]any{
		"status":           "completed",
		"request_id":       ar.ID,
		"approval_source":  approvalSource,
		"risk_level":       ar.RiskLevel,
		"risk_reasons":     ar.RiskReasons,
		"exit_code":        exitCode,
		"duration_ms":      durationMS,
		"stdout":           stdoutBuf.String(),
		"stderr":           stderrBuf.String(),
		"stdout_truncated": stdoutBuf.truncated,
		"stderr_truncated": stderrBuf.truncated,
	}
	if ar.Grant != nil && ar.Grant.Mode == "lease" {
		payload["lease_id"] = ar.Grant.ID
		payload["lease_expires_at"] = ar.Grant.ExpiresAt.UTC().Format(time.RFC3339)
	}

	if startErr != nil {
		payload["status"] = "failed"
		payload["error_code"] = "exec_failed"
		payload["message"] = scrubInlineSecrets(startErr.Error(), secretValues)
		return newMCPToolResult(payload, true)
	}
	if exitCode != 0 {
		payload["error_code"] = "command_failed"
		payload["message"] = fmt.Sprintf("command exited with status %d", exitCode)
		return newMCPToolResult(payload, true)
	}
	return newMCPToolResult(payload, false)
}

func mcpTerminalDecisionResult(ar *accessRequestResponse) mcpCallToolResult {
	payload := map[string]any{
		"status":       ar.Status,
		"request_id":   ar.ID,
		"risk_level":   ar.RiskLevel,
		"risk_reasons": ar.RiskReasons,
	}
	if ar.ApproverID != nil && strings.TrimSpace(*ar.ApproverID) != "" {
		payload["approver_id"] = strings.TrimSpace(*ar.ApproverID)
	}
	if ar.DecisionNote != nil && strings.TrimSpace(*ar.DecisionNote) != "" {
		payload["decision_note"] = strings.TrimSpace(*ar.DecisionNote)
	}

	switch ar.Status {
	case "denied":
		payload["error_code"] = "approver_denied"
		msg := fmt.Sprintf("access request %s denied", ar.ID)
		if note, ok := payload["decision_note"].(string); ok {
			msg = fmt.Sprintf("%s: %s", msg, note)
		}
		payload["message"] = msg
		guidance := "Review decision_note and risk_reasons before adjusting your command or asking the operator."
		if strings.EqualFold(ar.RiskLevel, "high") {
			guidance = "Command was flagged HIGH risk. Replace shell wrappers or env dumpers with a direct narrow executable command and resubmit."
		}
		payload["guidance"] = guidance
	case "expired":
		payload["error_code"] = "request_expired"
		payload["message"] = fmt.Sprintf("access request %s expired before approval", ar.ID)
		payload["guidance"] = "Resubmit the command when an Approver is available."
	default:
		payload["error_code"] = "unexpected_status"
		payload["message"] = fmt.Sprintf("access request %s entered unexpected status %q", ar.ID, ar.Status)
	}
	return newMCPToolResult(payload, true)
}

type cappedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.limit <= 0 {
		return len(p), nil
	}
	remaining := c.limit - c.buf.Len()
	if remaining <= 0 {
		if len(p) > 0 {
			c.truncated = true
		}
		return len(p), nil
	}
	if len(p) > remaining {
		_, _ = c.buf.Write(p[:remaining])
		c.truncated = true
		return len(p), nil
	}
	_, _ = c.buf.Write(p)
	return len(p), nil
}

func (c *cappedBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

func scrubInlineSecrets(s string, secrets []string) string {
	out := s
	for _, secret := range secrets {
		if len(secret) >= 6 {
			out = strings.ReplaceAll(out, secret, "[REDACTED]")
		}
	}
	return out
}
