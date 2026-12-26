package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/config"
	metrics "github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/reconcile"
	"github.com/substrate-sh/substrate/internal/store"
)

func timeNow() time.Time { return time.Now() }

func authHashKey(k string) string { return auth.HashKey(k) }

// shimDir holds the one shim binary all tests share. Its path is unique to this
// test run, which is how TestMain recognises processes the tests left behind.
var shimDir string

var buildShim = sync.OnceValues(func() (string, error) {
	bin := filepath.Join(shimDir, "shim")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/shim")
	cmd.Dir = "../.."
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("build shim: %w\n%s", err, out)
	}
	return bin, nil
})

func buildShimForTest(t *testing.T) string {
	t.Helper()
	bin, err := buildShim()
	if err != nil {
		t.Fatal(err)
	}
	return bin
}

// TestMain fails the run if a test leaves a shim running: each one is a sandbox
// nobody will ever stop.
func TestMain(m *testing.M) {
	os.Exit(runTests(m))
}

func runTests(m *testing.M) int {
	var err error
	if shimDir, err = os.MkdirTemp("", "substrate-api-test-*"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer os.RemoveAll(shimDir)
	code := m.Run()

	left := shimPIDs()
	for deadline := time.Now().Add(5 * time.Second); len(left) > 0 && time.Now().Before(deadline); left = shimPIDs() {
		time.Sleep(50 * time.Millisecond)
	}
	for _, pid := range left {
		fmt.Fprintf(os.Stderr, "FAIL: a test left shim process %d running\n", pid)
		_ = syscall.Kill(pid, syscall.SIGKILL)
		code = 1
	}
	return code
}

func shimPIDs() []int {
	var pids []int
	links, _ := filepath.Glob("/proc/[0-9]*/exe")
	for _, link := range links {
		if exe, err := os.Readlink(link); err == nil && strings.HasPrefix(exe, shimDir+"/") {
			if pid, err := strconv.Atoi(filepath.Base(filepath.Dir(link))); err == nil {
				pids = append(pids, pid)
			}
		}
	}
	return pids
}

// stopServer ends everything a test started, in the order noded does.
func stopServer(srv *Server, sup *reconcile.Supervisor) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sup.Shutdown(ctx)
	_ = srv.Wait(ctx)
	sup.Shutdown(ctx) // a start that was already under way may have finished since
}

func sleepMS(ms int) { time.Sleep(time.Duration(ms) * time.Millisecond) }

func execShim(shimBin, sock, root string) *exec.Cmd {
	return exec.Command(shimBin, "--unix", sock, "--root", root)
}

func newRequest(method, path, body string) (*http.Request, *stringsReader) {
	rd := stringsReader{body}
	req := httptest.NewRequest(method, path, &rd)
	return req, &rd
}

type stringsReader struct{ s string }

func (r *stringsReader) Read(p []byte) (int, error) {
	if len(r.s) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.s)
	r.s = r.s[n:]
	return n, nil
}

func recRecorder() *httptest.ResponseRecorder { return httptest.NewRecorder() }

func extractJSON(body, key string) string {
	var m map[string]any
	if jsonUnmarshalStr(body, &m) != nil {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func mintTokenForTest(secret, sandboxID string) string {
	tok, _ := auth.MintSandboxToken(secret, "substrate", sandboxID, []string{"exec"}, time.Hour)
	return tok
}

func forgeTokenWithSecret(secret, sandboxID string) string {
	return mintTokenForTest(secret, sandboxID)
}

func urlQueryEscape(s string) string { return url.QueryEscape(s) }

// helpers for pass-3 security tests
func configValidateForTest(cfg *config.Config) error { return config.ValidateForTest(cfg) }
func requestIDMiddlewareForTest(next http.Handler) http.Handler {
	return metrics.RequestIDMiddleware(next)
}
func requestIDFromCtx(ctx context.Context) string { return metrics.RequestIDFrom(ctx) }

func (s *Server) resolveProjectForTest(ctx context.Context, principal any, requested string) (*store.Project, bool) {
	req := httptest.NewRequest("POST", "/v1/sandboxes", nil)
	req = req.WithContext(context.WithValue(req.Context(), principalKey, principal))
	rec := httptest.NewRecorder()
	return s.resolveProject(rec, req, requested)
}

func containsStr(s, sub string) bool { return strings.Contains(s, sub) }

func DefaultCfgForTest() *config.Config {
	cfg := config.Defaults()
	cfg.API.JWTSecret = strings.Repeat("s", 32)
	cfg.Log.Level = "error"
	return cfg
}

func contextWithPrincipal(ctx context.Context, p *auth.Principal) context.Context {
	return context.WithValue(ctx, principalKey, p)
}

func substrateIdempotencyReplays() float64 {
	return testutil.ToFloat64(metrics.IdempotencyReplays)
}

func (e *attackEnv) doIdemRaw(method, path, body string) (int, string) {
	req, _ := newRequest(method, path, body)
	req.Header.Set("Authorization", "Bearer "+e.apiKey)
	req.Header.Set("Idempotency-Key", "poison-raw-"+method+"-"+path)
	rec := recRecorder()
	e.srv.Routes().ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// revokeAfterRead revokes a sandbox's tokens after its row was read a number of
// times, as a request running at the same time would.
type revokeAfterRead struct {
	store.Store
	id    string
	reads int
}

func (s *revokeAfterRead) GetSandbox(ctx context.Context, id string) (*store.Sandbox, error) {
	sb, err := s.Store.GetSandbox(ctx, id)
	if s.reads--; s.reads == 0 && err == nil {
		err = s.Store.RevokeSandboxTokens(ctx, s.id)
	}
	return sb, err
}
