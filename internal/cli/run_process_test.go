package cli

import (
	"context"
	"io"
	"runtime"
	"syscall"
	"testing"
	"time"
)

type cancelOnOutput struct{ cancel context.CancelFunc }

func (w cancelOnOutput) Write(p []byte) (int, error) {
	w.cancel()
	return len(p), nil
}

func TestRunChildProcessCancellationStopsUnresponsiveChild(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX signals and /bin/sh")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	exitCode, _, err := runChildProcessWithDir(ctx, "",
		[]string{"/bin/sh", "-c", `trap '' TERM; printf 'ready\n'; exec sleep 12`},
		nil, nil, cancelOnOutput{cancel}, io.Discard, nil,
	)
	if err != nil || exitCode != 128+int(syscall.SIGKILL) {
		t.Fatalf("expected child to be killed after the grace period, exit=%d err=%v", exitCode, err)
	}
	if elapsed := time.Since(start); elapsed > 6*time.Second {
		t.Fatalf("cancellation took %v", elapsed)
	}
}
