package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/goatwarden/goatwarden/internal/scrub"
	"github.com/spf13/cobra"
)

type runOptions struct {
	conn     agentConnFlags
	secrets  []string
	envFiles []string
	reason   string
	timeout  time.Duration
	stream   bool
}

func newRunCmd() *cobra.Command {
	var opts runOptions

	cmd := &cobra.Command{
		Use:   "run [flags] -- <command> [args...]",
		Short: "Request secrets and run a command with ephemeral in-memory environment injection",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return executeRun(cmd, args, &opts)
		},
	}

	bindAgentConnFlags(cmd, &opts.conn)
	cmd.Flags().StringArrayVarP(&opts.secrets, "secret", "s", nil, "Secret Reference mapping (<namespace>/<KEY> or <ENV>=<namespace>/<KEY>)")
	cmd.Flags().StringArrayVar(&opts.envFiles, "env-file", nil, "Path to env template file containing VAR=gw://<namespace>/<KEY> or literal entries")
	cmd.Flags().StringVarP(&opts.reason, "reason", "r", "", "Optional human-readable reason for the Access Request")
	cmd.Flags().DurationVar(&opts.timeout, "timeout", 0, "Maximum time to wait for approval (e.g., 5m, 30s)")

	cmd.Flags().BoolVar(&opts.stream, "stream", false, "Stream scrubbed child output directly instead of a JSON receipt")
	return cmd
}

func executeRun(cmd *cobra.Command, args []string, opts *runOptions) error {
	dashIdx := cmd.ArgsLenAtDash()
	if dashIdx < 0 {
		return fmt.Errorf("target command must be specified after \"--\"")
	}
	if dashIdx > 0 {
		return fmt.Errorf("unexpected positional arguments before \"--\": %s", strings.Join(args[:dashIdx], " "))
	}
	commandArgv := args[dashIdx:]
	if len(commandArgv) == 0 || strings.TrimSpace(commandArgv[0]) == "" {
		return fmt.Errorf("target command is required after \"--\"")
	}
	if opts.timeout < 0 {
		return fmt.Errorf("--timeout must not be negative")
	}

	plan, err := buildEnvPlan(opts.envFiles, opts.secrets)
	if err != nil {
		return err
	}

	brokerURL, agentKey, err := opts.conn.resolve()
	if err != nil {
		return err
	}

	api := newBrokerAPI(brokerURL, agentKey)
	run := commandRun{
		plan: plan, reason: opts.reason, timeout: opts.timeout, progress: cmd.ErrOrStderr(),
		child: childCommand{argv: commandArgv, stdin: cmd.InOrStdin(), stdout: cmd.OutOrStdout(), stderr: cmd.ErrOrStderr()},
	}
	if !opts.stream {
		run.captureLimit = defaultReceiptOutputBytes
	}
	receipt, runErr := api.runCommand(cmd.Context(), run)
	if opts.stream {
		return runErr
	}
	if err := json.NewEncoder(cmd.OutOrStdout()).Encode(receipt); err != nil {
		return fmt.Errorf("write execution receipt: %w", err)
	}
	if runErr != nil {
		return &ExitError{Code: ExitCode(runErr), Err: runErr, Silent: true}
	}
	return nil
}

type childCommand struct {
	argv       []string
	workingDir string
	stdin      io.Reader
	stdout     io.Writer
	stderr     io.Writer
}

type commandResult struct {
	exitCode   int
	durationMS int64
	startErr   error
	reportErr  error
	errorText  string
}

func runRedeemedCommand(ctx context.Context, api *brokerAPI, requestID string, plan *envPlan, redeemed map[string]string, command childCommand) (commandResult, error) {
	secretValues := make([]string, 0, len(redeemed))
	for _, value := range redeemed {
		secretValues = append(secretValues, value)
	}
	defer clear(secretValues)

	childEnv, err := buildChildEnviron(os.Environ(), plan, redeemed)
	clear(redeemed)
	if err != nil {
		return commandResult{errorText: scrubInlineSecrets(err.Error(), secretValues)}, err
	}
	result := commandResult{}
	result.exitCode, result.durationMS, result.startErr = runChildProcessWithDir(
		ctx, command.workingDir, command.argv, childEnv, command.stdin, command.stdout, command.stderr, secretValues,
	)
	if result.startErr != nil {
		result.errorText = scrubInlineSecrets(result.startErr.Error(), secretValues)
	}

	completeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	// The command itself already finished. Report failure must not change the
	// reported exit code; it is surfaced separately in the receipt so the Agent
	// knows the Approver may later see "执行结果未知".
	result.reportErr = api.CompleteAccessRequest(completeCtx, requestID, result.exitCode, result.durationMS)
	return result, nil
}

func waitForApproval(
	parentCtx context.Context,
	api *brokerAPI,
	initial *accessRequestResponse,
	timeout time.Duration,
	stderr io.Writer,
) (*accessRequestResponse, error) {
	riskSuffix := formatRiskContext(initial.RiskLevel, initial.RiskReasons)
	if riskSuffix != "" {
		_, _ = fmt.Fprintf(
			stderr,
			"goatwarden: access request %s pending approval %s (expires at %s)...\n",
			initial.ID,
			riskSuffix,
			initial.ExpiresAt.UTC().Format(time.RFC3339),
		)
	} else {
		_, _ = fmt.Fprintf(
			stderr,
			"goatwarden: access request %s pending approval (expires at %s)...\n",
			initial.ID,
			initial.ExpiresAt.UTC().Format(time.RFC3339),
		)
	}

	waitCtx := parentCtx
	var cancel context.CancelFunc
	if timeout > 0 {
		waitCtx, cancel = context.WithTimeout(parentCtx, timeout)
		defer cancel()
	}

	current := initial

	// Prefer real-time SSE streaming; automatically degrade to ?wait=20s long-polling
	// when the Broker or intermediate proxy does not support SSE or drops the stream.
	if streamed, err := api.StreamAccessRequest(waitCtx, current.ID); err == nil {
		current = streamed
	} else if !errors.Is(err, errSSEFallback) {
		if timeout > 0 && errors.Is(waitCtx.Err(), context.DeadlineExceeded) {
			msg := fmt.Sprintf("access request %s timed out waiting for approval", current.ID)
			_, _ = fmt.Fprintf(stderr, "goatwarden: %s\n", msg)
			return nil, &ExitError{Code: ExitCodeTimeout, Msg: msg, Err: context.DeadlineExceeded, Silent: true}
		}
		return nil, err
	}

	for current.Status == "pending" {
		next, err := api.GetAccessRequest(waitCtx, current.ID, defaultPollWait)
		if err != nil {
			if timeout > 0 && errors.Is(waitCtx.Err(), context.DeadlineExceeded) {
				msg := fmt.Sprintf("access request %s timed out waiting for approval", current.ID)
				_, _ = fmt.Fprintf(stderr, "goatwarden: %s\n", msg)
				return nil, &ExitError{Code: ExitCodeTimeout, Msg: msg, Err: context.DeadlineExceeded, Silent: true}
			}
			return nil, err
		}
		current = next
	}

	if current.Status == "approved" {
		if current.Grant != nil && current.Grant.Mode == "lease" {
			_, _ = fmt.Fprintf(
				stderr,
				"goatwarden: access request %s approved with lease %s (remaining before redeem: %d/%d, expires %s)\n",
				current.ID,
				current.Grant.ID,
				current.Grant.RemainingUses,
				current.Grant.MaxUses,
				current.Grant.ExpiresAt.UTC().Format(time.RFC3339),
			)
		} else {
			_, _ = fmt.Fprintf(stderr, "goatwarden: access request %s approved\n", current.ID)
		}
	}
	return current, nil
}

func formatRiskContext(level string, reasons []string) string {
	lvl := strings.ToLower(strings.TrimSpace(level))
	if lvl != "medium" && lvl != "high" {
		return ""
	}
	if len(reasons) > 0 {
		return fmt.Sprintf("[risk=%s: %s]", lvl, strings.Join(reasons, "; "))
	}
	return fmt.Sprintf("[risk=%s]", lvl)
}

func handleTerminalDecision(ar *accessRequestResponse, stderr io.Writer) error {
	switch ar.Status {
	case "denied":
		msg := fmt.Sprintf("access request %s denied", ar.ID)
		if ar.ApproverID != nil && strings.TrimSpace(*ar.ApproverID) != "" {
			msg = fmt.Sprintf("%s by %s", msg, strings.TrimSpace(*ar.ApproverID))
		}
		if ar.DecisionNote != nil && strings.TrimSpace(*ar.DecisionNote) != "" {
			msg = fmt.Sprintf("%s: %s", msg, strings.TrimSpace(*ar.DecisionNote))
		}
		if riskCtx := formatRiskContext(ar.RiskLevel, ar.RiskReasons); riskCtx != "" {
			msg = fmt.Sprintf("%s %s", msg, riskCtx)
		}
		_, _ = fmt.Fprintf(stderr, "goatwarden: %s\n", msg)
		return &ExitError{Code: ExitCodeDenied, Msg: msg, Silent: true}
	case "expired":
		msg := fmt.Sprintf("access request %s expired before approval", ar.ID)
		_, _ = fmt.Fprintf(stderr, "goatwarden: %s\n", msg)
		return &ExitError{Code: ExitCodeTimeout, Msg: msg, Silent: true}
	default:
		return fmt.Errorf("access request %s entered unexpected status %q", ar.ID, ar.Status)
	}
}

const childWaitDelay = 2 * time.Second

type childSignal struct{ os.Signal }

func (s childSignal) Error() string { return s.String() }

func runChildProcessWithDir(
	ctx context.Context,
	workingDir string,
	commandArgv []string,
	childEnv []string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
	secretValues []string,
) (exitCode int, durationMS int64, startErr error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	go func() {
		select {
		case sig := <-sigCh:
			cancel(childSignal{sig})
		case <-ctx.Done():
		}
	}()

	execPath := commandArgv[0]
	if workingDir != "" && !filepath.IsAbs(execPath) && strings.ContainsRune(execPath, os.PathSeparator) {
		execPath = filepath.Join(workingDir, execPath)
	}

	out := scrub.NewWriter(stdout, secretValues)
	errOut := scrub.NewWriter(stderr, secretValues)
	child := exec.CommandContext(ctx, execPath, commandArgv[1:]...)
	if workingDir != "" {
		child.Dir = workingDir
	}
	child.Env = childEnv
	child.Stdin, child.Stdout, child.Stderr = stdin, out, errOut
	child.Cancel = func() error {
		if sig, ok := context.Cause(ctx).(childSignal); ok {
			return child.Process.Signal(sig.Signal)
		}
		return child.Process.Signal(syscall.SIGTERM)
	}
	// Bound waits for an unresponsive child or output pipes left open by descendants.
	child.WaitDelay = childWaitDelay

	startTime := time.Now()
	err := child.Start()
	child.Env = nil
	clear(childEnv)
	if err != nil {
		return 127, time.Since(startTime).Milliseconds(), fmt.Errorf("start target command %q: %w", commandArgv[0], err)
	}

	waitErr := child.Wait()
	flushErr := errors.Join(out.Close(), errOut.Close())
	durationMS = time.Since(startTime).Milliseconds()

	if child.ProcessState != nil && child.ProcessState.Success() && errors.Is(waitErr, context.Canceled) {
		// A child may handle the stop request and exit cleanly.
		waitErr = nil
	}
	if waitErr == nil {
		if flushErr != nil {
			return 1, durationMS, fmt.Errorf("flush target command output: %w", flushErr)
		}
		return 0, durationMS, nil
	}

	var execExitErr *exec.ExitError
	if errors.As(waitErr, &execExitErr) {
		if ws, ok := execExitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal()), durationMS, nil
		}
		return execExitErr.ExitCode(), durationMS, nil
	}
	return 1, durationMS, waitErr
}

func scrubInlineSecrets(message string, secrets []string) string {
	var out strings.Builder
	w := scrub.NewWriter(&out, secrets)
	_, _ = io.WriteString(w, message)
	_ = w.Close()
	return out.String()
}
