package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/goatwarden/goatwarden/internal/version"
)

func TestVersionCommand(t *testing.T) {
	origVersion, origCommit, origDate := version.Version, version.Commit, version.Date
	t.Cleanup(func() {
		version.Version, version.Commit, version.Date = origVersion, origCommit, origDate
	})

	version.Version = "v0.1.0"
	version.Commit = "1234abc"
	version.Date = "2026-12-08T05:45:00Z"

	t.Run("default text output", func(t *testing.T) {
		var out bytes.Buffer
		cmd := NewRootCmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs([]string{"version"})

		if err := cmd.Execute(); err != nil {
			t.Fatalf("execute version: %v", err)
		}
		got := strings.TrimSpace(out.String())
		if !strings.Contains(got, "goatwarden v0.1.0") || !strings.Contains(got, "commit: 1234abc") {
			t.Fatalf("unexpected output: %q", got)
		}
	})

	t.Run("short output", func(t *testing.T) {
		var out bytes.Buffer
		cmd := NewRootCmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs([]string{"version", "--short"})

		if err := cmd.Execute(); err != nil {
			t.Fatalf("execute version --short: %v", err)
		}
		if got := strings.TrimSpace(out.String()); got != "v0.1.0" {
			t.Fatalf("output = %q, want %q", got, "v0.1.0")
		}
	})

	t.Run("json output", func(t *testing.T) {
		var out bytes.Buffer
		cmd := NewRootCmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs([]string{"version", "--json"})

		if err := cmd.Execute(); err != nil {
			t.Fatalf("execute version --json: %v", err)
		}
		var info version.Info
		if err := json.Unmarshal(out.Bytes(), &info); err != nil {
			t.Fatalf("unmarshal json: %v (raw=%q)", err, out.String())
		}
		if info.Version != "v0.1.0" || info.Commit != "1234abc" || info.Date != "2026-12-08T05:45:00Z" {
			t.Fatalf("unexpected info: %+v", info)
		}
	})

	t.Run("root --version flag", func(t *testing.T) {
		var out bytes.Buffer
		cmd := NewRootCmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs([]string{"--version"})

		if err := cmd.Execute(); err != nil {
			t.Fatalf("execute --version: %v", err)
		}
		got := strings.TrimSpace(out.String())
		if !strings.Contains(got, "goatwarden v0.1.0") {
			t.Fatalf("unexpected --version output: %q", got)
		}
	})

	t.Run("mutually exclusive flags", func(t *testing.T) {
		var out bytes.Buffer
		cmd := NewRootCmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs([]string{"version", "--json", "--short"})

		if err := cmd.Execute(); err == nil {
			t.Fatal("expected error when both --json and --short are set")
		}
	})
}
