package process

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/substrate-sh/substrate/internal/vmm"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "(" + err.Error() + ")"
	}
	return string(b)
}

func exists(path string) bool { _, err := os.Lstat(path); return err == nil }

// TestSeedOnlyOnce: every start copied the image over the sandbox's files.
func TestSeedOnlyOnce(t *testing.T) {
	dir := t.TempDir()
	image, work := filepath.Join(dir, "images", "demo"), filepath.Join(dir, "sandboxes", "sb_seed000000001")
	write(t, filepath.Join(image, "app.conf"), "image")
	write(t, filepath.Join(image, "unwanted"), "image")
	d := NewDriver("", WithTemplateRoots(filepath.Join(dir, "images")))
	seed := func() {
		t.Helper()
		if err := d.seed(vmm.Spec{WorkDir: work, Template: vmm.TemplateSpec{RootfsPath: image}}); err != nil {
			t.Fatal(err)
		}
	}
	// What a crash in the middle of an earlier copy left behind.
	write(t, filepath.Join(work+seedingExt, "half-a-file"), "x")

	seed()
	if read(filepath.Join(work, "app.conf")) != "image" || exists(filepath.Join(work, "half-a-file")) || exists(work+seedingExt) {
		t.Fatal("the image was not copied cleanly")
	}
	write(t, filepath.Join(work, "app.conf"), "edited")
	if err := os.Remove(filepath.Join(work, "unwanted")); err != nil {
		t.Fatal(err)
	}
	seed()
	if got := read(filepath.Join(work, "app.conf")); got != "edited" {
		t.Errorf("the tenant's edit became %q", got)
	}
	if exists(filepath.Join(work, "unwanted")) {
		t.Error("a deleted file came back")
	}
}

func TestSweep(t *testing.T) {
	root := t.TempDir()
	const kept, gone, stubborn = "sb_kept000000001", "sb_gone000000001", "sb_gone000000002"
	for _, name := range []string{kept, gone, stubborn + "/locked", kept + seedingExt, gone + seedingExt, "lost+found", "sb_x"} {
		write(t, filepath.Join(root, name, "f"), "x")
	}
	// A sandbox can make its directories read-only, and noded need not be root.
	if err := os.Chmod(filepath.Join(root, stubborn, "locked"), 0); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "precious")
	write(t, outside, "x")
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(root, gone, "link")); err != nil {
		t.Fatal(err)
	}

	if err := NewDriver("").Sweep(t.Context(), nil); err != nil || !exists(filepath.Join(root, gone)) {
		t.Fatalf("a driver without a root swept: %v", err)
	}
	if err := NewDriver("", WithSandboxRoot(filepath.Join(root, "missing"))).Sweep(t.Context(), nil); err != nil {
		t.Fatalf("a fresh node: %v", err)
	}
	if err := NewDriver("", WithSandboxRoot(root)).Sweep(t.Context(), map[string]bool{kept: true}); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{kept: true, "lost+found": true, "sb_x": true,
		gone: false, stubborn: false, kept + seedingExt: false, gone + seedingExt: false} {
		if exists(filepath.Join(root, name)) != want {
			t.Errorf("%s exists: %v, want %v", name, !want, want)
		}
	}
	if !exists(outside) {
		t.Error("the sweep followed a symlink")
	}
}
