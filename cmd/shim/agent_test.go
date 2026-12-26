package main

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/vmm"
)

// The behaviour shared with guestd is tested by internal/vmm/conformance. Here
// are the parts that only this agent has, and the tables both are tested with.

func loadVectors(t *testing.T, name string, into any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("../../internal/proto/testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, into); err != nil {
		t.Fatal(err)
	}
}

func TestSignalVectors(t *testing.T) {
	var vectors map[string]int
	loadVectors(t, "signals.json", &vectors)
	for name, want := range vectors {
		if got := int(signalNum(name)); got != want {
			t.Errorf("signalNum(%q) = %d, want %d", name, got, want)
		}
	}
}

func TestListenerVectors(t *testing.T) {
	var vectors []struct {
		Name, Table string
		Ports       []uint16
	}
	loadVectors(t, "listeners.json", &vectors)
	for _, v := range vectors {
		if got := parseListening(v.Table); !slices.Equal(got, v.Ports) {
			t.Errorf("%s: %v, want %v", v.Name, got, v.Ports)
		}
	}
}

// TestResolveMissingBelowSymlink: only one missing level was looked through, so
// "/link/a/b" with link pointing outside was created outside.
func TestResolveMissingBelowSymlink(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	s := &server{root: abs(root)}
	if got := s.resolve("/link/a/b/c"); got != "" {
		t.Errorf("resolved to %q, want refusal", got)
	}
	if got, want := s.resolve("/a/b/c"), filepath.Join(s.root, "a/b/c"); got != want {
		t.Errorf("resolved to %q, want %q", got, want)
	}
	if got := s.resolveParent("/link"); got != filepath.Join(s.root, "link") {
		t.Errorf("the link itself resolved to %q", got)
	}
}

func TestDescendants(t *testing.T) {
	// A child that has a child of its own.
	cmd := exec.Command("sh", "-c", "sleep 300 & echo; wait")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := out.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if got := descendants(os.Getpid()); len(got) != 2 || !slices.Contains(got, cmd.Process.Pid) {
		t.Errorf("descendants = %v, want %d and its child", got, cmd.Process.Pid)
	}
	killDescendants()
	cmd.Wait()
	if got := descendants(os.Getpid()); len(got) != 0 {
		t.Errorf("still running: %v", got)
	}
}

// TestConnectMode covers the transport of the gVisor tier: the agent dials out,
// must not impose its own umask on the tenant, and outlives its connection.
func TestConnectMode(t *testing.T) {
	dir := t.TempDir()
	bin, sock, token := filepath.Join(dir, "shim"), filepath.Join(dir, "s"), filepath.Join(dir, "token")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if err := os.WriteFile(token, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	root := filepath.Join(dir, "root")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", `umask 077; exec "$0" "$@"`, bin, "--connect", sock, "--token-file", token, "--root", root)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()

	for i := range 2 {
		ln.(*net.UnixListener).SetDeadline(time.Now().Add(10 * time.Second))
		conn, err := ln.Accept()
		if err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		s := vmm.NewGuestSession(conn)
		h, err := s.Hello(10 * time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if h.Token != "secret" {
			t.Errorf("connection %d: token %q", i, h.Token)
		}
		e, err := s.Exec(t.Context(), vmm.ExecSpec{Argv: []string{"sh", "-c", "umask"}})
		if err != nil {
			t.Fatal(err)
		}
		if out, _ := io.ReadAll(e.Stdout); string(out) != "0022\n" {
			t.Errorf("umask %q", out)
		}
		if err := s.Fs().Write(t.Context(), "/f", []byte("x"), false); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(filepath.Join(root, "f")); err != nil || fi.Mode() != 0o644 {
			t.Errorf("written file: %v, %v", fi, err)
		}
		// Much sooner than the next regular report.
		cmd.Process.Signal(syscall.SIGWINCH)
		if !vmm.WaitFor(5*time.Second, 5*time.Millisecond, func() bool { _, ok := s.LatestMetrics(); return ok }) {
			t.Error("the agent did not check its connection when told to")
		}
		s.Close()
	}
	if _, err := os.Stat(token); err == nil {
		t.Error("the token file is still there")
	}
}
