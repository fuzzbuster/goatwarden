package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
)

// Build-time metadata injected via -ldflags.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// Info describes the Goatwarden build and runtime environment.
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	Date      string `json:"date"`
	GoVersion string `json:"go_version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
}

// Current returns build metadata, falling back to Go module/VCS build info
// when -ldflags values were not injected at compile time.
func Current() Info {
	info := Info{
		Version:   Version,
		Commit:    Commit,
		Date:      Date,
		GoVersion: runtime.Version(),
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
	}

	if bi, ok := debug.ReadBuildInfo(); ok {
		applyBuildInfo(&info, bi)
	}
	return info
}

func applyBuildInfo(info *Info, bi *debug.BuildInfo) {
	if bi == nil {
		return
	}
	if (info.Version == "" || info.Version == "dev") && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		info.Version = bi.Main.Version
	}
	var modified bool
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			if (info.Commit == "" || info.Commit == "none") && s.Value != "" {
				info.Commit = s.Value
			}
		case "vcs.time":
			if (info.Date == "" || info.Date == "unknown") && s.Value != "" {
				info.Date = s.Value
			}
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if modified && info.Commit != "" && info.Commit != "none" && Version == "dev" {
		info.Commit += "-dirty"
	}
}

// String formats build metadata as a single human-readable line.
func (i Info) String() string {
	return fmt.Sprintf("goatwarden %s (commit: %s, built: %s, go: %s, %s/%s)",
		i.Version, i.Commit, i.Date, i.GoVersion, i.OS, i.Arch)
}
