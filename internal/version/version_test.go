package version

import (
	"runtime/debug"
	"strings"
	"testing"
)

func TestCurrentUsesInjectedValues(t *testing.T) {
	origVersion, origCommit, origDate := Version, Commit, Date
	t.Cleanup(func() {
		Version, Commit, Date = origVersion, origCommit, origDate
	})

	Version = "v0.1.0"
	Commit = "abc1234"
	Date = "2026-12-08T05:00:00Z"

	got := Current()
	if got.Version != "v0.1.0" {
		t.Fatalf("Version = %q, want %q", got.Version, "v0.1.0")
	}
	if got.Commit != "abc1234" {
		t.Fatalf("Commit = %q, want %q", got.Commit, "abc1234")
	}
	if got.Date != "2026-12-08T05:00:00Z" {
		t.Fatalf("Date = %q, want %q", got.Date, "2026-12-08T05:00:00Z")
	}
	if got.GoVersion == "" || got.OS == "" || got.Arch == "" {
		t.Fatalf("runtime fields missing: %+v", got)
	}

	line := got.String()
	for _, want := range []string{"goatwarden v0.1.0", "commit: abc1234", "built: 2026-12-08T05:00:00Z"} {
		if !strings.Contains(line, want) {
			t.Fatalf("String() = %q, missing %q", line, want)
		}
	}
}

func TestApplyBuildInfoFallback(t *testing.T) {
	origVersion := Version
	t.Cleanup(func() { Version = origVersion })
	Version = "dev"

	info := Info{
		Version: "dev",
		Commit:  "none",
		Date:    "unknown",
	}
	bi := &debug.BuildInfo{
		Main: debug.Module{Version: "v0.2.0"},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "deadbeef1234"},
			{Key: "vcs.time", Value: "2026-12-08T06:00:00Z"},
			{Key: "vcs.modified", Value: "true"},
		},
	}

	applyBuildInfo(&info, bi)

	if info.Version != "v0.2.0" {
		t.Fatalf("Version = %q, want %q", info.Version, "v0.2.0")
	}
	if info.Commit != "deadbeef1234-dirty" {
		t.Fatalf("Commit = %q, want %q", info.Commit, "deadbeef1234-dirty")
	}
	if info.Date != "2026-12-08T06:00:00Z" {
		t.Fatalf("Date = %q, want %q", info.Date, "2026-12-08T06:00:00Z")
	}
}
