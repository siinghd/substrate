package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/substrate-sh/substrate/internal/logging"
)

// TestMain doubles as the web server that the end-to-end test runs inside a
// sandbox: no other program can be assumed to exist there.
func TestMain(m *testing.M) {
	if addr := os.Getenv("NODED_TEST_SERVE"); addr != "" {
		err := http.ListenAndServe(addr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, "hello from the sandbox")
		}))
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func testLog() *logging.Logger { return logging.New("error") }

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil { // whatever the umask
		t.Fatal(err)
	}
}

// Each of these used to start a full node with the unisolated tier (F126, F50).
func TestBadCommandLinesDoNotStartANode(t *testing.T) {
	t.Setenv("SUBSTRATE_INSECURE_DEV", "1")
	dir := t.TempDir()
	// Would boot if the bad argument were ignored.
	t.Setenv("SUBSTRATE_DATA_DIR", filepath.Join(dir, "data"))
	cellCfg := filepath.Join(dir, "cell.yaml")
	writeFile(t, cellCfg, "mode: cell\ncell:\n  database_url: postgres://x\n  listen_http: 127.0.0.1:8081\n", 0o600)

	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"--confg", "x.yaml"}, 2},
		{[]string{"stray"}, 2},
		{[]string{"--config=" + dir + "/missing.yaml"}, 1},
		{[]string{"--config", cellCfg}, 1},
		{[]string{"--version"}, 0},
		{[]string{"restore"}, 2},
		{[]string{"backup"}, 2},
		{[]string{"backup", "a", "b"}, 2},
		{[]string{"backup", ""}, 2},
		{[]string{"backup", filepath.Join(dir, "copy.db")}, 1}, // no database yet
		{[]string{"restore", "a", "b"}, 2},
	} {
		if code := command(tc.args); code != tc.code {
			t.Errorf("noded %v exited with %d, want %d", tc.args, code, tc.code)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "data")); err == nil {
		t.Error("a refused command line still created the data directory")
	}
}

func TestTakeFlag(t *testing.T) {
	in := []string{"--config", "a", "--allow-newer-schema"}
	rest, ok := takeFlag(in, "--allow-newer-schema")
	if !ok || len(rest) != 2 || in[2] != "--allow-newer-schema" {
		t.Fatalf("rest %v, found %v, input now %v", rest, ok, in)
	}
	if rest, ok := takeFlag(rest, "--allow-newer-schema"); ok || len(rest) != 2 {
		t.Fatalf("found a flag that is not there: %v", rest)
	}
}
