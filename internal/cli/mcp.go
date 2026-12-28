package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
				api: newBrokerAPI(brokerURL, agentKey),
				in:  cmd.InOrStdin(),
				out: cmd.OutOrStdout(),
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
	api     *brokerAPI
	in      io.Reader
	out     io.Writer
	outMu   sync.Mutex
	callsMu sync.Mutex
	calls   map[string]context.CancelFunc
	workers sync.WaitGroup
}

func (s *mcpServer) Serve(parent context.Context) error {
	ctx, stop := context.WithCancelCause(parent)
	s.calls = make(map[string]context.CancelFunc)
	stopRead := context.AfterFunc(ctx, func() {
		if input, ok := s.in.(io.Closer); ok {
			_ = input.Close()
		}
	})
	defer func() {
		stopRead()
		stop(context.Canceled)
		s.workers.Wait()
	}()
	scanner := bufio.NewScanner(s.in)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	for scanner.Scan() {
		if ctx.Err() != nil {
			break
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		var req jsonRPCRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			if writeErr := s.writeMessage(jsonRPCResponse{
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
				if writeErr := s.writeMessage(jsonRPCResponse{
					JSONRPC: "2.0",
					ID:      req.ID,
					Error:   &jsonRPCError{Code: -32600, Message: "invalid jsonrpc version"},
				}); writeErr != nil {
					return writeErr
				}
			}
			continue
		}

		if isNotification {
			if req.Method == "notifications/cancelled" {
				var p struct {
					RequestID json.RawMessage `json:"requestId"`
				}
				if json.Unmarshal(req.Params, &p) == nil {
					s.callsMu.Lock()
					cancel := s.calls[rpcCallKey(p.RequestID)]
					s.callsMu.Unlock()
					if cancel != nil {
						cancel()
					}
				}
			}
			continue
		}
		if req.Method == "tools/call" {
			if err := s.startTool(ctx, req, stop); err != nil {
				return err
			}
			continue
		}
		result, rpcErr := s.dispatch(req)
		resp := jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  result,
			Error:   rpcErr,
		}
		if writeErr := s.writeMessage(resp); writeErr != nil {
			return writeErr
		}
	}

	if parent.Err() != nil {
		return nil
	}
	if err := context.Cause(ctx); err != nil {
		return err
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read mcp stdio input: %w", err)
	}
	return nil
}

// Numeric and string IDs are distinct. Decode strings so equivalent JSON
// escapes in a cancellation notification address the same call.
func rpcCallKey(id json.RawMessage) string {
	id = bytes.TrimSpace(id)
	if len(id) == 0 {
		return ""
	}
	if id[0] == '"' {
		var value string
		if json.Unmarshal(id, &value) != nil {
			return ""
		}
		return "s:" + value
	}
	if id[0] == '-' || id[0] >= '0' && id[0] <= '9' {
		return "n:" + string(id)
	}
	return ""
}

func (s *mcpServer) startTool(ctx context.Context, req jsonRPCRequest, fail context.CancelCauseFunc) error {
	key := rpcCallKey(req.ID)
	s.callsMu.Lock()
	if _, exists := s.calls[key]; exists || key == "" {
		s.callsMu.Unlock()
		return s.writeMessage(jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Error: &jsonRPCError{Code: -32600, Message: "invalid or duplicate active request ID"}})
	}
	callCtx, cancel := context.WithCancel(ctx)
	s.calls[key] = cancel
	s.callsMu.Unlock()
	s.workers.Go(func() {
		defer cancel()
		result, rpcErr := s.handleToolsCall(callCtx, req.Params)
		s.callsMu.Lock()
		delete(s.calls, key)
		s.callsMu.Unlock()
		if err := s.writeMessage(jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: result, Error: rpcErr}); err != nil {
			fail(err)
		}
	})
	return nil
}

func (s *mcpServer) writeMessage(resp any) error {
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

func (s *mcpServer) dispatch(req jsonRPCRequest) (any, *jsonRPCError) {
	switch req.Method {
	case "initialize":
		return s.handleInitialize(req.Params), nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": mcpToolDefinitions()}, nil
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
		Meta      struct {
			ProgressToken json.RawMessage `json:"progressToken"`
		} `json:"_meta"`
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
		return s.callRunCommand(ctx, params.Arguments, params.Meta.ProgressToken), nil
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

func (s *mcpServer) callRunCommand(ctx context.Context, rawArgs, progressToken json.RawMessage) mcpCallToolResult {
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
		maxOut = defaultReceiptOutputBytes
	}
	if maxOut > mcpMaxOutputBytes {
		maxOut = mcpMaxOutputBytes
	}

	run := commandRun{
		plan: plan, reason: args.Reason, timeout: timeout, progress: io.Discard,
		captureLimit: maxOut,
		child:        childCommand{argv: args.Command, workingDir: workingDir, stdin: bytes.NewReader(nil)},
	}
	if rpcCallKey(progressToken) != "" {
		run.onPending = func(id string) error {
			return s.writeMessage(map[string]any{
				"jsonrpc": "2.0", "method": "notifications/progress",
				"params": map[string]any{"progressToken": progressToken, "progress": 0,
					"message": "Waiting for approval of request " + id,
					"_meta":   map[string]string{"goatwarden/request_id": id}},
			})
		}
	}
	receipt, runErr := s.api.runCommand(ctx, run)
	return newMCPToolResult(receipt, runErr != nil)
}
