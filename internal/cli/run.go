package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
)

type runOptions struct {
	conn     agentConnFlags
	secrets  []string
	envFiles []string
	reason   string
	timeout  time.Duration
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

	ctx := cmd.Context()
	stderr := cmd.ErrOrStderr()
	stdout := cmd.OutOrStdout()
	stdin := cmd.InOrStdin()

	api := newBrokerAPI(brokerURL, agentKey)

	ttlSeconds := 0
	if opts.timeout > 0 {
		ttlSeconds = int(math.Ceil(opts.timeout.Seconds()))
		if ttlSeconds < 1 {
			ttlSeconds = 1
		}
	}

	ar, err := api.CreateAccessRequest(ctx, createAccessRequestPayload{
		SecretRefs: plan.secretRefs,
		Mode:       "cli",
		Command:    commandArgv,
		Reason:     strings.TrimSpace(opts.reason),
		TTLSeconds: ttlSeconds,
	})
	if err != nil {
		if errors.Is(err, errPolicyDenied) {
			_, _ = fmt.Fprintf(stderr, "goatwarden: %s\n", err.Error())
			return &ExitError{Code: ExitCodeDenied, Msg: err.Error(), Err: err, Silent: true}
		}
		return err
	}

	if ar.Status == "pending" {
		ar, err = waitForApproval(ctx, api, ar, opts.timeout, stderr)
		if err != nil {
			return err
		}
	}

	if ar.Status != "approved" {
		return handleTerminalDecision(ar, stderr)
	}

	redeemed, err := api.RedeemAccessRequest(ctx, ar.ID)
	if err != nil {
		return err
	}

	secretValues := make([]string, 0, len(redeemed))
	for _, v := range redeemed {
		secretValues = append(secretValues, v)
	}

	childEnv, err := buildChildEnviron(os.Environ(), plan, redeemed)
	if err != nil {
		clear(redeemed)
		return err
	}
	clear(redeemed)

	exitCode, durationMS, startErr := runChildProcess(ctx, commandArgv, childEnv, stdin, stdout, stderr, secretValues)

	// Best-effort completion report (never overrides child exit code).
	completeCtx, cancelComplete := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancelComplete()
	_ = api.CompleteAccessRequest(completeCtx, ar.ID, exitCode, durationMS)

	if startErr != nil {
		return startErr
	}
	if exitCode != 0 {
		return &ExitError{
			Code:   exitCode,
			Msg:    fmt.Sprintf("command exited with status %d", exitCode),
			Silent: true,
		}
	}
	return nil
}

func waitForApproval(
	parentCtx context.Context,
	api *brokerAPI,
	initial *accessRequestResponse,
	timeout time.Duration,
	stderr io.Writer,
) (*accessRequestResponse, error) {
	_, _ = fmt.Fprintf(
		stderr,
		"goatwarden: access request %s pending approval (expires at %s)...\n",
		initial.ID,
		initial.ExpiresAt.UTC().Format(time.RFC3339),
	)

	waitCtx := parentCtx
	var cancel context.CancelFunc
	if timeout > 0 {
		waitCtx, cancel = context.WithTimeout(parentCtx, timeout)
		defer cancel()
	}

	current := initial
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
		_, _ = fmt.Fprintf(stderr, "goatwarden: access request %s approved\n", current.ID)
	}
	return current, nil
}

func handleTerminalDecision(ar *accessRequestResponse, stderr io.Writer) error {
	switch ar.Status {
	case "denied":
		msg := fmt.Sprintf("access request %s denied", ar.ID)
		if ar.DecisionNote != nil && strings.TrimSpace(*ar.DecisionNote) != "" {
			msg = fmt.Sprintf("%s: %s", msg, strings.TrimSpace(*ar.DecisionNote))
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

func runChildProcess(
	ctx context.Context,
	commandArgv []string,
	childEnv []string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
	secretValues []string,
) (exitCode int, durationMS int64, startErr error) {
	child := exec.Command(commandArgv[0], commandArgv[1:]...)
	child.Env = childEnv
	child.Stdin = stdin

	stdoutPipe, err := child.StdoutPipe()
	if err != nil {
		return 1, 0, fmt.Errorf("create child stdout pipe: %w", err)
	}
	stderrPipe, err := child.StderrPipe()
	if err != nil {
		return 1, 0, fmt.Errorf("create child stderr pipe: %w", err)
	}

	startTime := time.Now()
	if err := child.Start(); err != nil {
		return 127, time.Since(startTime).Milliseconds(), fmt.Errorf("start target command %q: %w", commandArgv[0], err)
	}

	// Forward OS signals (SIGINT, SIGTERM) and context cancellation to the child process.
	doneCh := make(chan struct{})
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		defer signal.Stop(sigCh)
		for {
			select {
			case <-doneCh:
				return
			case sig := <-sigCh:
				if child.Process != nil {
					_ = child.Process.Signal(sig)
				}
			case <-ctx.Done():
				if child.Process != nil {
					_ = child.Process.Signal(syscall.SIGTERM)
				}
				return
			}
		}
	}()

	var copyWG sync.WaitGroup
	copyWG.Add(2)
	go func() {
		defer copyWG.Done()
		_ = copyChildStream(stdout, stdoutPipe, secretValues)
	}()
	go func() {
		defer copyWG.Done()
		_ = copyChildStream(stderr, stderrPipe, secretValues)
	}()

	copyWG.Wait()
	waitErr := child.Wait()
	close(doneCh)
	durationMS = time.Since(startTime).Milliseconds()

	if waitErr == nil {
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

func copyChildStream(dst io.Writer, src io.Reader, secretValues []string) error {
	w, err := wrapChildOutputWriter(dst, secretValues)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(w, src)
	closeErr := w.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

type nopWriteCloser struct {
	io.Writer
}

func (nopWriteCloser) Close() error { return nil }

// wrapChildOutputWriter wraps child stdout/stderr before streaming bytes to the output destination.
// Streaming output scrubbing integrates at this seam.
func wrapChildOutputWriter(dst io.Writer, _ []string) (io.WriteCloser, error) {
	return nopWriteCloser{Writer: dst}, nil
}
