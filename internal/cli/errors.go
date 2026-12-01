package cli

import "errors"

const (
	// ExitCodeDenied is returned when an Access Request is denied by Policy Rule or Approver.
	ExitCodeDenied = 77
	// ExitCodeTimeout is returned when an Access Request expires or CLI approval wait times out.
	ExitCodeTimeout = 124
)

// ExitError carries a deterministic process exit code from a CLI subcommand.
// When Silent is true, the CLI entrypoint exits with Code without printing an extra error line.
type ExitError struct {
	Code   int
	Msg    string
	Err    error
	Silent bool
}

func (e *ExitError) Error() string {
	if e.Msg != "" {
		return e.Msg
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return ""
}

func (e *ExitError) Unwrap() error {
	return e.Err
}

// ExitCode maps an error returned by NewRootCmd().Execute() to its process exit code.
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *ExitError
	if errors.As(err, &exitErr) {
		return exitErr.Code
	}
	return 1
}
