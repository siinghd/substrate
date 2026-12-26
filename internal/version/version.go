// Package version identifies a build. Release builds stamp it:
//
//	go build -ldflags "-X github.com/substrate-sh/substrate/internal/version.Version=v1.2.3"
package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
)

// Set by -ldflags. Left alone, Commit and Date come from the VCS data the Go
// toolchain embeds.
var (
	Version = "dev"
	Commit  = ""
	Date    = ""
)

func init() {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	Version = moduleVersion(Version, bi)
	Commit, Date = fallback(Commit, Date, bi.Settings)
}

// moduleVersion covers `go install module@version`, which records the version
// without any flags. A build from a checkout has VCS data instead and stays "dev".
func moduleVersion(stamped string, bi *debug.BuildInfo) string {
	if stamped != "dev" || bi.Main.Version == "" || bi.Main.Version == "(devel)" {
		return stamped
	}
	for _, s := range bi.Settings {
		if s.Key == "vcs.revision" {
			return stamped
		}
	}
	return bi.Main.Version
}

func fallback(commit, date string, settings []debug.BuildSetting) (string, string) {
	vcs := map[string]string{}
	for _, s := range settings {
		vcs[s.Key] = s.Value
	}
	if commit == "" {
		commit = vcs["vcs.revision"]
		if commit != "" && vcs["vcs.modified"] == "true" {
			commit += "-dirty"
		}
	}
	if date == "" {
		date = vcs["vcs.time"]
	}
	return commit, date
}

// String is the one line every binary prints for --version.
func String(binary string) string {
	s := fmt.Sprintf("%s %s", binary, Version)
	if Commit != "" {
		s += " commit " + Commit
	}
	if Date != "" {
		s += " built " + Date
	}
	return fmt.Sprintf("%s %s %s/%s", s, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}
