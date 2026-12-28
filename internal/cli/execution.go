package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"sync"
	"time"
)

const defaultReceiptOutputBytes = 64 * 1024

// commandRun supplies the frontend-specific I/O for the same Broker workflow.
// A positive captureLimit captures scrubbed output for a structured receipt.
type commandRun struct {
	plan         *envPlan
	child        childCommand
	reason       string
	timeout      time.Duration
	progress     io.Writer
	captureLimit int
	onPending    func(requestID string) error
}

type runReceipt struct {
	Status          string   `json:"status"`
	RequestID       string   `json:"request_id,omitempty"`
	ApprovalStatus  string   `json:"approval_status,omitempty"`
	ApprovalSource  string   `json:"approval_source,omitempty"`
	GrantMode       string   `json:"grant_mode,omitempty"`
	ApproverID      *string  `json:"approver_id,omitempty"`
	DecisionNote    *string  `json:"decision_note,omitempty"`
	RiskLevel       string   `json:"risk_level,omitempty"`
	RiskReasons     []string `json:"risk_reasons,omitempty"`
	LeaseID         string   `json:"lease_id,omitempty"`
	LeaseExpiresAt  string   `json:"lease_expires_at,omitempty"`
	ExitCode        *int     `json:"exit_code,omitempty"`
	DurationMS      *int64   `json:"duration_ms,omitempty"`
	Stdout          string   `json:"stdout"`
	Stderr          string   `json:"stderr"`
	StdoutTruncated bool     `json:"stdout_truncated"`
	StderrTruncated bool     `json:"stderr_truncated"`
	ErrorCode       string   `json:"error_code,omitempty"`
	Message         string   `json:"message,omitempty"`
	Guidance        string   `json:"guidance,omitempty"`
	// ReportStatus is "reported" once the Broker recorded this command's
	// outcome, or "report_failed" when every retry was lost. The exit code
	// stays the real command result; the Approver may later see it as unknown.
	ReportStatus string `json:"report_status,omitempty"`
}

func receiptFor(ar *accessRequestResponse) runReceipt {
	if ar == nil {
		return runReceipt{}
	}
	r := runReceipt{
		RequestID: ar.ID, ApprovalStatus: ar.Status, ApprovalSource: ar.ApprovalSource,
		ApproverID: ar.ApproverID, DecisionNote: ar.DecisionNote, RiskLevel: ar.RiskLevel, RiskReasons: ar.RiskReasons,
	}
	if g := ar.Grant; g != nil {
		r.GrantMode = g.Mode
		if g.Mode == "lease" {
			r.LeaseID = g.ID
			r.LeaseExpiresAt = g.ExpiresAt.UTC().Format(time.RFC3339)
		}
	}
	return r
}

func (r runReceipt) failure(status, code, guidance string, err error) (runReceipt, error) {
	r.Status, r.ErrorCode, r.Guidance, r.Message = status, code, guidance, err.Error()
	return r, err
}

func (api *brokerAPI) runCommand(ctx context.Context, run commandRun) (runReceipt, error) {
	approvalCtx := ctx
	if run.timeout > 0 {
		var cancel context.CancelFunc
		approvalCtx, cancel = context.WithTimeout(ctx, run.timeout)
		defer cancel()
	}
	ar, err := api.CreateAccessRequest(approvalCtx, createAccessRequestPayload{
		SecretRefs: run.plan.secretRefs, Mode: "cli", Command: run.child.argv,
		Reason: strings.TrimSpace(run.reason), TTLSeconds: int(math.Ceil(run.timeout.Seconds())),
	})
	r := receiptFor(ar)
	if err != nil {
		switch {
		case errors.Is(err, errPolicyDenied):
			_, _ = fmt.Fprintf(run.progress, "goatwarden: %s\n", err)
			return r.failure("denied", "policy_denied", "Review the request and its policy with the Approver.", &ExitError{Code: ExitCodeDenied, Err: err, Silent: true})
		case errors.Is(err, errRateLimited):
			return r.failure("rejected", "rate_limited", "Retry after the delay specified by the Broker.", err)
		case errors.Is(err, errTooManyPending):
			return r.failure("rejected", "too_many_pending", "Wait for pending requests to be decided before submitting more.", err)
		default:
			return r.failure("failed", "broker_error", "", err)
		}
	}

	var values map[string]string
	for {
		r = receiptFor(ar)
		if ar.Status == "pending" {
			if run.onPending != nil {
				if err := run.onPending(ar.ID); err != nil {
					return r.failure("failed", "progress_failed", "", err)
				}
			}
			ar, err = waitForApproval(approvalCtx, api, ar, run.timeout, run.progress)
			if err != nil {
				if errors.Is(err, context.Canceled) {
					return r.failure("cancelled", "cancelled", "", err)
				}
				if ExitCode(err) == ExitCodeTimeout {
					return r.failure("timeout", "approval_timeout", "Check the request ID for the final Broker decision.", err)
				}
				return r.failure("failed", "wait_failed", "", err)
			}
			r = receiptFor(ar)
		} else if ar.ApprovalSource == "lease_reuse" && ar.Grant != nil {
			_, _ = fmt.Fprintf(run.progress, "goatwarden: access request %s approved via active lease %s (remaining before redeem: %d/%d, expires %s)\n",
				ar.ID, ar.Grant.ID, ar.Grant.RemainingUses, ar.Grant.MaxUses, ar.Grant.ExpiresAt.UTC().Format(time.RFC3339))
		}
		if ar.Status != "approved" {
			err = handleTerminalDecision(ar, run.progress)
			switch ar.Status {
			case "denied":
				return r.failure("denied", "approver_denied", "Review the decision note and risk reasons with the Approver.", err)
			case "expired":
				return r.failure("expired", "request_expired", "Resubmit when an Approver is available.", err)
			default:
				return r.failure(ar.Status, "unexpected_status", "", err)
			}
		}
		values, err = api.RedeemAccessRequest(approvalCtx, ar.ID)
		if errors.Is(err, errReapprovalRequired) {
			ar, err = api.GetAccessRequest(approvalCtx, r.RequestID, 0)
			if err == nil {
				continue
			}
		}
		if errors.Is(err, errPolicyDenied) {
			return r.failure("denied", "policy_denied", "Review the current policy with the Approver.", &ExitError{Code: ExitCodeDenied, Err: err})
		}
		if err != nil {
			return r.failure("failed", "redeem_failed", "", err)
		}
		break
	}

	out, errOut := cappedBuffer{limit: run.captureLimit}, cappedBuffer{limit: run.captureLimit}
	if run.captureLimit > 0 {
		run.child.stdout, run.child.stderr = &out, &errOut
	}
	result, err := runRedeemedCommand(ctx, api, ar.ID, run.plan, values, run.child)
	if err != nil {
		return r.failure("failed", "env_build_failed", "", errors.New(result.errorText))
	}
	r.DurationMS = &result.durationMS
	r.Stdout, r.Stderr = out.String(), errOut.String()
	r.StdoutTruncated, r.StderrTruncated = out.truncated, errOut.truncated
	if result.startErr != nil {
		return r.failure("failed", "exec_failed", "", errors.New(result.errorText))
	}
	r.Status = "completed"
	r.ExitCode = &result.exitCode
	if result.reportErr != nil {
		// The command result is real and unchanged; only the Broker report
		// was lost. Retry is bounded and already attempted in CompleteAccessRequest.
		r.ReportStatus = "report_failed"
	} else {
		r.ReportStatus = "reported"
	}
	if result.exitCode != 0 {
		err := &ExitError{Code: result.exitCode, Msg: fmt.Sprintf("command exited with status %d", result.exitCode), Silent: true}
		return r.failure("completed", "command_failed", "", err)
	}
	return r, nil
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
