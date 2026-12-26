package pathguard

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestResolve(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "roots")
	inside := filepath.Join(root, "tpl")
	sibling := filepath.Join(base, "roots-evil")
	for _, d := range []string{inside, sibling} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	escape := filepath.Join(root, "escape")
	if err := os.Symlink(sibling, escape); err != nil {
		t.Fatal(err)
	}
	roots := []string{root}

	if got, err := Resolve(inside, roots); err != nil || got == "" {
		t.Fatalf("inside: got %q, %v", got, err)
	}
	for name, p := range map[string]string{
		"root itself": root, "host root": "/", "sibling sharing the prefix": sibling,
		"symlink out": escape, "dot-dot": inside + "/../../roots-evil",
	} {
		if _, err := Resolve(p, roots); !errors.Is(err, ErrOutsideRoots) {
			t.Errorf("%s: want ErrOutsideRoots, got %v", name, err)
		}
	}
	if _, err := Resolve("relative", roots); err == nil {
		t.Error("relative path accepted")
	}
	if _, err := Resolve(inside, nil); !errors.Is(err, ErrOutsideRoots) {
		t.Errorf("no roots must refuse everything, got %v", err)
	}
}
