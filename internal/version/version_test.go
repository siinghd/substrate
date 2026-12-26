package version

import (
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

func TestFallbackKeepsStampedValues(t *testing.T) {
	vcs := []debug.BuildSetting{
		{Key: "vcs.revision", Value: "abc"}, {Key: "vcs.modified", Value: "true"}, {Key: "vcs.time", Value: "2026-01-01"},
	}
	if c, d := fallback("", "", vcs); c != "abc-dirty" || d != "2026-01-01" {
		t.Errorf("fallback = %q, %q", c, d)
	}
	if c, d := fallback("stamped", "today", vcs); c != "stamped" || d != "today" {
		t.Errorf("stamped values were replaced: %q, %q", c, d)
	}
}

func TestModuleVersion(t *testing.T) {
	installed := &debug.BuildInfo{Main: debug.Module{Version: "v1.2.3"}}
	checkout := &debug.BuildInfo{Main: debug.Module{Version: "v0.0.0-2026+dirty"}, Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abc"}}}
	for _, tc := range []struct {
		stamped string
		bi      *debug.BuildInfo
		want    string
	}{
		{"dev", installed, "v1.2.3"},
		{"v9.0.0", installed, "v9.0.0"},
		{"dev", checkout, "dev"},
		{"dev", &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}, "dev"},
		{"dev", &debug.BuildInfo{}, "dev"},
	} {
		if got := moduleVersion(tc.stamped, tc.bi); got != tc.want {
			t.Errorf("%s, %+v: %s, want %s", tc.stamped, tc.bi.Main, got, tc.want)
		}
	}
}

// The -X paths in the Makefile are plain strings: a rename of this package
// would leave every release calling itself "dev" without any build error.
func TestLdflagsStampABinary(t *testing.T) {
	const pkg = "github.com/substrate-sh/substrate/internal/version"
	bin := filepath.Join(t.TempDir(), "templates-build")
	build := exec.Command("go", "build", "-o", bin,
		"-ldflags", "-X "+pkg+".Version=v9.8.7 -X "+pkg+".Commit=c0ffee -X "+pkg+".Date=2026-01-02",
		"github.com/substrate-sh/substrate/cmd/templates-build")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	out, err := exec.Command(bin, "--version").CombinedOutput()
	if err != nil {
		t.Fatalf("--version: %v\n%s", err, out)
	}
	if !strings.HasPrefix(string(out), "templates-build v9.8.7 commit c0ffee built 2026-01-02 ") {
		t.Errorf("--version = %q", out)
	}
}
