package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/version"
)

// TestMain lets the test binary act as subctl itself, to check the exit
// status of a real process.
func TestMain(m *testing.M) {
	if os.Getenv("SUBCTL_TEST_AS_MAIN") == "1" {
		main()
	}
	os.Exit(m.Run())
}

type server struct {
	t      *testing.T
	url    string
	mu     sync.Mutex
	calls  []string // "METHOD path?query"
	keys   []string // Idempotency-Key of each mutation
	bodies []string
	stdin  bytes.Buffer
	closed bool
	files  map[string][]byte
	killed bool

	log     string // exec output
	exit    string // exec exit event; empty means it never exits
	replies map[string]string
}

func newServer(t *testing.T) *server {
	s := &server{t: t, files: map[string][]byte{}, exit: `{"exit_code":0,"state":"exited"}`, replies: map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})
	s.url = srv.URL
	return s
}

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.calls = append(s.calls, r.Method+" "+r.URL.RequestURI())
	if r.Method != "GET" {
		key := r.Header.Get("Idempotency-Key")
		if key == "" {
			s.t.Errorf("%s %s without an Idempotency-Key", r.Method, r.URL)
		}
		s.keys = append(s.keys, key)
		s.bodies = append(s.bodies, string(body))
	}
	reply, scripted := s.replies[r.Method+" "+r.URL.Path]
	log, exit := s.log, s.exit
	s.mu.Unlock()
	if want := "Bearer sk_test"; strings.HasPrefix(r.URL.Path, "/v1/admin/") {
		if r.Header.Get("Authorization") != "Bearer ak_test" {
			s.t.Error("admin route called without the admin key")
		}
	} else if r.Header.Get("Authorization") != want {
		s.t.Error("tenant route called without the tenant key")
	}

	_, file, isFile := strings.Cut(r.URL.Path, "/fs/")
	switch {
	case scripted:
		if status, rest, ok := strings.Cut(reply, " "); ok && len(status) == 3 {
			var code int
			fmt.Sscan(status, &code)
			w.WriteHeader(code)
			reply = rest
		}
		io.WriteString(w, reply)
	case isFile && r.Method == "PUT":
		s.mu.Lock()
		defer s.mu.Unlock()
		if r.URL.Query().Get("append") == "true" {
			body = append(s.files[file], body...)
		}
		s.files[file] = body
	case isFile && r.Method == "GET":
		var offset, length int
		fmt.Sscan(r.URL.Query().Get("offset"), &offset)
		fmt.Sscan(r.URL.Query().Get("length"), &length)
		s.mu.Lock()
		defer s.mu.Unlock()
		data := s.files[file][offset:]
		w.Write(data[:min(length, len(data))])
	case strings.HasSuffix(r.URL.Path, "/exec"):
		io.WriteString(w, `{"exec_id":"ex_1"}`)
	case strings.HasSuffix(r.URL.Path, "/stdin"):
		s.mu.Lock()
		defer s.mu.Unlock()
		s.stdin.Write(body)
		s.closed = s.closed || r.URL.Query().Get("close") == "1"
		io.WriteString(w, `{}`)
	case strings.HasSuffix(r.URL.Path, "/stream"):
		if r.URL.Query().Get("encoding") != "base64" {
			s.t.Error("stream requested without base64")
		}
		if r.URL.Query().Get("offset") == "0" && log != "" {
			fmt.Fprintf(w, "event: output.b64\nid: %d\ndata: %s\n\n", len(log), base64.StdEncoding.EncodeToString([]byte(log)))
		}
		if exit == "" {
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		fmt.Fprintf(w, "event: exit\ndata: %s\n\n", exit)
	case r.Method == "DELETE" && r.URL.Path == "/v1/execs/ex_1":
		s.mu.Lock()
		s.killed = true
		s.mu.Unlock()
		io.WriteString(w, `{"state":"killing"}`)
	default:
		w.WriteHeader(404)
		fmt.Fprintf(w, `{"code":"not_found","message":"no %s %s"}`, r.Method, r.URL.Path)
	}
}

// seen copies what arrived so far. The stdin request may still be in flight
// when a command returns, so the fields must not be read directly.
func (s *server) seen() (calls, keys, bodies []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls), slices.Clone(s.keys), slices.Clone(s.bodies)
}

func (s *server) wasKilled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.killed
}

func (s *server) env(name string) string {
	return map[string]string{"SUBSTRATE_URL": s.url, "SUBSTRATE_KEY": "sk_test", "SUBSTRATE_ADMIN_KEY": "ak_test"}[name]
}

type result struct {
	code           int
	stdout, stderr string
}

func (s *server) run(ctx context.Context, stdin string, args ...string) result {
	var out, errOut bytes.Buffer
	c := &cli{ctx: ctx, stdin: strings.NewReader(stdin), stdout: &out, stderr: &errOut, getenv: s.env}
	code := c.main(args)
	return result{code, out.String(), errOut.String()}
}

func TestExecExitStatus(t *testing.T) {
	for _, tc := range []struct {
		exit string
		want int
	}{
		{`{"exit_code":0,"state":"exited"}`, 0},
		{`{"exit_code":3,"state":"exited"}`, 3},
		{`{"exit_code":255,"state":"exited"}`, 255},
		{`{"exit_code":256,"state":"exited"}`, 125}, // must not wrap around to 0
		{`{"exit_code":-1,"state":"killed"}`, 137},
		{`{"exit_code":0,"state":"killed"}`, 137},
		{`{"exit_code":143,"state":"killed"}`, 143},
		{`{"exit_code":0,"state":"failed"}`, 125},
	} {
		s := newServer(t)
		s.exit = tc.exit
		if got := s.run(context.Background(), "", "exec", "sb_1", "--", "sh", "-c", "x"); got.code != tc.want {
			t.Errorf("%s: exit status %d (%s), want %d", tc.exit, got.code, got.stderr, tc.want)
		}
	}
}

func TestProcessExitStatus(t *testing.T) {
	s := newServer(t)
	s.mu.Lock() // the race detector cannot see the ordering through another process
	s.exit = `{"exit_code":7,"state":"exited"}`
	s.mu.Unlock()
	cmd := exec.Command(os.Args[0], "exec", "sb_1", "--", "false")
	cmd.Env = append(os.Environ(), "SUBCTL_TEST_AS_MAIN=1", "SUBSTRATE_URL="+s.url, "SUBSTRATE_KEY=sk_test")
	out, _ := cmd.CombinedOutput()
	if code := cmd.ProcessState.ExitCode(); code != 7 {
		t.Fatalf("exit status %d, output %s", code, out)
	}
}

func TestExecOutputIsUntouched(t *testing.T) {
	for _, log := range []string{"a\rb", `C:\new\readme`, "\x00\xff\n\n", strings.Repeat("\n", 30000) + "END"} {
		s := newServer(t)
		s.log = log
		if got := s.run(context.Background(), "", "exec", "sb_1", "x"); got.stdout != log || got.code != 0 {
			t.Errorf("wrote %d bytes %.40q, want %d", len(got.stdout), got.stdout, len(log))
		}
	}
}

func TestExecArguments(t *testing.T) {
	for _, tc := range []struct {
		args string
		body string
	}{
		{"sb_1 -- ls --all", `{"argv":["ls","--all"]}`},
		{"sb_1 ls --timeout 5", `{"argv":["ls","--timeout","5"]}`},
		{"--cwd /w sb_1 --env A=b=c --tty -- env", `{"argv":["env"],"cwd":"/w","env":{"A":"b=c"},"tty":true}`},
	} {
		s := newServer(t)
		got := s.run(context.Background(), "", append([]string{"exec"}, strings.Fields(tc.args)...)...)
		if _, _, bodies := s.seen(); got.code != 0 || bodies[0] != tc.body {
			t.Errorf("%s: %+v, sent %s", tc.args, got, bodies)
		}
	}
}

func TestExecStdin(t *testing.T) {
	for flag, want := range map[string]string{"-i": "hello", "--tty": ""} {
		s := newServer(t)
		s.exit = ""
		done := make(chan result, 1)
		ctx, cancel := context.WithCancel(context.Background())
		go func() { done <- s.run(ctx, "hello", "exec", flag, "sb_1", "cat") }()
		deadline := time.Now().Add(5 * time.Second)
		for closed := false; !closed && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			s.mu.Lock()
			closed = s.closed
			s.mu.Unlock()
		}
		cancel()
		<-done
		s.mu.Lock()
		if !s.closed || s.stdin.String() != want {
			t.Errorf("%s: sent %q, closed %v", flag, s.stdin.String(), s.closed)
		}
		s.mu.Unlock()
	}
}

func TestExecTimeoutAndInterruptKill(t *testing.T) {
	s := newServer(t)
	s.exit = ""
	if got := s.run(context.Background(), "", "exec", "--timeout", "200ms", "sb_1", "sleep"); got.code != 124 || !s.wasKilled() {
		t.Errorf("timeout: %+v, killed %v", got, s.wasKilled())
	}
	s = newServer(t)
	s.exit = ""
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if got := s.run(ctx, "", "exec", "sb_1", "sleep"); got.code != 130 || !s.wasKilled() {
		t.Errorf("interrupt: %+v, killed %v", got, s.wasKilled())
	}
}

func TestExecFailuresAreNotTheCommands(t *testing.T) {
	s := newServer(t)
	s.replies["POST /v1/sandboxes/sb_1/exec"] = `404 {"code":"not_found","message":"no such sandbox"}`
	if got := s.run(context.Background(), "", "exec", "sb_1", "x"); got.code != 125 || !strings.Contains(got.stderr, "no such sandbox") {
		t.Errorf("%+v", got)
	}
}

func TestWrongCommandLinesSendNothing(t *testing.T) {
	for _, line := range []string{
		"", "frobnicate", "sandboxes", "sandboxes frobnicate", "sandboxes get", "sandboxes get a b", "sandboxes get ..",
		"sandboxes list --bogus", "sandboxes create", "sandboxes create --template t --env NOVALUE",
		"sandboxes create --template t --isolatoin hv", "sandboxes create --template t extra",
		"fs mv sb_1 /x", "fs rm sb_1", "ports open sb_1 80", "ports expose sb_1", "ports expose sb_1 80x",
		"ports close sb_1 0", "ports expose sb_1 70000", "ports expose sb_1 80 --pubic", "tokens revoke", "tokens frobnicate sb_1",
		"tokens mint", "templates delete", "templates create", "templates create --name t --mem-mib 5x",
		"events --limit 0", "events a b", "usage --from yesterday", "invoice --to 5", "execs", "execs restart ex_1",
		"admin", "admin orgs", "admin orgs create", "admin projects list", "admin keys revoke", "version --bogus",
		"admin keys create", "admin keys create --org org_1 --expires soon", "admin images delete",
		"admin plans", "admin plans create --id pro", "admin plans create --id pro --currency usd --price egress_gb",
		"admin plans create --id pro --currency usd --price =5", "admin plans show", "admin plans assign org_1",
		"admin plans assign --plan pro", "admin quotas set org_1", "admin quotas set --egress-bytes 5",
		"admin quotas set org_1 --egress-bytes 5GB", "admin audit extra", "admin audit --limit 0",
		"admin enroll-tokens create", "admin enroll-tokens create --org org_1 --shared",
		"admin enroll-tokens create --shared --ttl 0", "admin enroll-tokens delete",
		"admin nodes drain", "admin nodes resume", "admin nodes remove", "admin nodes remove ..",
		// The admin key would be visible in ps and the shell history.
		"admin orgs list --admin-key ak_test", "admin --admin-key ak_test orgs list", "--admin-key ak_test admin orgs list",
	} {
		s := newServer(t)
		got := s.run(context.Background(), "", strings.Fields(line)...)
		if calls, _, _ := s.seen(); got.code != 2 || got.stdout != "" || len(calls) != 0 {
			t.Errorf("%q: %+v after %v", line, got, calls)
		}
	}
	for _, line := range []string{"exec", "exec sb_1", "exec sb_1 --", "exec --bogus sb_1 x", "exec sb_1 --bogus -- x"} {
		s := newServer(t)
		got := s.run(context.Background(), "", strings.Fields(line)...)
		if calls, _, _ := s.seen(); got.code != 125 || len(calls) != 0 {
			t.Errorf("%q: %+v after %v", line, got, calls)
		}
	}
}

func TestCommandsCallTheRightRoute(t *testing.T) {
	for _, tc := range []struct{ line, call, body string }{
		{"sandboxes get sb_1", "GET /v1/sandboxes/sb_1", ""},
		{"sandboxes destroy sb_1", "DELETE /v1/sandboxes/sb_1", ""},
		{"sandboxes pause sb_1", "POST /v1/sandboxes/sb_1/pause", "{}"},
		{"sandboxes resume sb_1", "POST /v1/sandboxes/sb_1/resume", "{}"},
		{"sandboxes snapshot sb_1", "POST /v1/sandboxes/sb_1/snapshots", "{}"},
		{"sandboxes list --user a+b@x.io", "GET /v1/sandboxes?external_user_id=a%2Bb%40x.io&limit=500", ""},
		{"execs status ex_1", "GET /v1/execs/ex_1", ""},
		{"execs kill ex_1", "DELETE /v1/execs/ex_1", ""},
		{"fs rm sb_1 /x#1", "DELETE /v1/sandboxes/sb_1/fs/x%231", ""},
		{"ports expose sb_1 8080 --public", "POST /v1/sandboxes/sb_1/ports", `{"port":8080,"public":true}`},
		{"ports close sb_1 8080", "DELETE /v1/sandboxes/sb_1/ports/8080", ""},
		{"tokens mint sb_1 --scopes exec --ttl 60", "POST /v1/sandboxes/sb_1/tokens", `{"scopes":["exec"],"ttl_secs":60}`},
		{"tokens revoke sb_1", "DELETE /v1/sandboxes/sb_1/tokens", ""},
		{"templates create --name t --image base", "POST /v1/templates", `{"name":"t","image":"base","mem_mib":512,"vcpus":1}`},
		{"templates delete tpl_1", "DELETE /v1/templates/tpl_1", ""},
		{"events sb_1 --after 2026-01-02T00:00:00Z --limit 5", "GET /v1/events?after=1767312000000&limit=5&sandbox_id=sb_1", ""},
		{"usage", "GET /v1/usage?group_by=external_user_id&limit=500", ""},
		{"invoice --from 2026-01-02T00:00:00Z", "GET /v1/usage/invoice?from=2026-01-02T00%3A00%3A00Z", ""},
		{"admin orgs list", "GET /v1/admin/orgs?limit=500", ""},
		{"admin orgs create --name acme", "POST /v1/admin/orgs", `{"name":"acme"}`},
		{"admin orgs suspend org_1 --reason abuse", "POST /v1/admin/orgs/org_1/suspend", `{"reason":"abuse","suspended":true}`},
		{"admin orgs unsuspend org_1", "POST /v1/admin/orgs/org_1/suspend", `{"suspended":false}`},
		{"admin projects create --org org_1 --name p", "POST /v1/admin/projects", `{"max_sandboxes":0,"name":"p","org_id":"org_1"}`},
		{"admin keys list --org org_1", "GET /v1/admin/keys?limit=500&org_id=org_1", ""},
		{"admin keys create --org org_1 --project p", "POST /v1/admin/keys", `{"org_id":"org_1","project_id":"p"}`},
		{"admin keys revoke key_1", "DELETE /v1/admin/keys/key_1", ""},
		{"admin images create --name base --rootfs /r", "POST /v1/admin/images", `{"kernel_path":"","name":"base","rootfs_path":"/r"}`},
		{"admin images list", "GET /v1/admin/images?limit=500", ""},
		{"admin images delete img_1", "DELETE /v1/admin/images/img_1", ""},
		{"admin keys create --org org_1 --label ci --expires 2026-01-02T00:00:00Z", "POST /v1/admin/keys",
			`{"expires_at":"2026-01-02T00:00:00Z","label":"ci","org_id":"org_1","project_id":""}`},
		{"admin plans list", "GET /v1/admin/plans?limit=500", ""},
		{"admin plans create --id pro --name Pro --currency usd --price cpu_second=1000000 --price egress_gb=5 --minimum-cents 500", "POST /v1/admin/plans",
			`{"currency":"usd","egress_quota_bytes":0,"id":"pro","included_cents":0,"minimum_cents":500,"name":"Pro",` +
				`"prices":[{"unit":"cpu_second","nano_cents":1000000},{"unit":"egress_gb","nano_cents":5}]}`},
		{"admin plans show org_1", "GET /v1/admin/orgs/org_1/plan", ""},
		{"admin plans assign org_1 --plan pro --version 2 --from 2026-02-01T00:00:00Z", "PUT /v1/admin/orgs/org_1/plan",
			`{"effective_from":"2026-02-01T00:00:00Z","plan_id":"pro","plan_version":2}`},
		{"admin plans assign org_1 --plan pro", "PUT /v1/admin/orgs/org_1/plan", `{"plan_id":"pro","plan_version":0}`},
		{"admin quotas set org_1 --egress-bytes 0", "PUT /v1/admin/orgs/org_1/quota", `{"egress_quota_bytes":0}`},
		{"admin quotas set org_1 --egress-bytes=-1", "PUT /v1/admin/orgs/org_1/quota", `{"egress_quota_bytes":-1}`},
		{"admin audit --org org_1 --limit 5", "GET /v1/admin/audit?limit=5&org_id=org_1", ""},
		{"admin enroll-tokens list", "GET /v1/admin/enroll-tokens?limit=500", ""},
		{"admin enroll-tokens create --shared --node node_1 --ttl 60", "POST /v1/admin/enroll-tokens", `{"node_id":"node_1","shared":true,"ttl_secs":60}`},
		{"admin enroll-tokens create --org org_1", "POST /v1/admin/enroll-tokens", `{"org_id":"org_1"}`},
		{"admin enroll-tokens delete et_1", "DELETE /v1/admin/enroll-tokens/et_1", ""},
		{"admin nodes list", "GET /v1/admin/nodes?limit=500", ""},
		{"admin nodes drain node_1", "POST /v1/admin/nodes/node_1/drain", `{"draining":true}`},
		{"admin nodes resume node_1", "POST /v1/admin/nodes/node_1/drain", `{"draining":false}`},
		{"admin nodes remove node_1", "DELETE /v1/admin/nodes/node_1", ""},
		{"admin nodes remove node_1 --force", "DELETE /v1/admin/nodes/node_1?force=true", ""},
	} {
		s := newServer(t)
		method, rest, _ := strings.Cut(tc.call, " ")
		path, _, _ := strings.Cut(rest, "?")
		s.replies[method+" "+strings.ReplaceAll(path, "%23", "#")] = `{"ok":1}`
		got := s.run(context.Background(), "", strings.Fields(tc.line)...)
		if got.code != 0 || len(s.calls) != 1 || s.calls[0] != tc.call {
			t.Errorf("%q: %+v called %v", tc.line, got, s.calls)
		}
		if tc.body != "" && s.bodies[0] != tc.body {
			t.Errorf("%q: sent %s", tc.line, s.bodies[0])
		}
	}
}

// A minted secret is shown once, on stdout, and --quiet leaves only the secret.
func TestMintedSecretsGoToStdoutOnce(t *testing.T) {
	for _, tc := range []struct{ line, route, answer, secret string }{
		{"admin keys create --org org_1", "POST /v1/admin/keys", `{"id":"key_1","key":"sk_new"}`, "sk_new"},
		{"admin enroll-tokens create --shared", "POST /v1/admin/enroll-tokens", `{"id":"et_1","token":"set_new"}`, "set_new"},
	} {
		s := newServer(t)
		s.replies[tc.route] = tc.answer
		args := strings.Fields(tc.line)
		got := s.run(context.Background(), "", args...)
		if got.code != 0 || got.stderr != "" || strings.Count(got.stdout, tc.secret) != 1 {
			t.Errorf("%s: %+v", tc.line, got)
		}
		if got := s.run(context.Background(), "", append(args, "--quiet")...); got != (result{0, tc.secret + "\n", ""}) {
			t.Errorf("%s --quiet: %+v", tc.line, got)
		}
		// A script must not take an empty line for a key.
		s.replies[tc.route] = `{"id":"x"}`
		if got := s.run(context.Background(), "", append(args, "--quiet")...); got.code == 0 || got.stdout != "" {
			t.Errorf("%s --quiet without a secret: %+v", tc.line, got)
		}
	}
}

// From an unset shell variable; both would widen what the secret may do.
func TestEmptyScopeIsRefused(t *testing.T) {
	for _, args := range [][]string{
		{"admin", "keys", "create", "--org", "org_1", "--project", ""},
		{"admin", "enroll-tokens", "create", "--shared", "--node", ""},
	} {
		s := newServer(t)
		if got := s.run(context.Background(), "", args...); got.code != 2 || len(s.calls) != 0 {
			t.Errorf("%v: %+v after %v", args, got, s.calls)
		}
	}
}

func TestAdminNeedsItsOwnKey(t *testing.T) {
	s := newServer(t)
	for _, line := range []string{"admin nodes list", "admin audit", "admin keys create --org org_1", "admin nodes remove node_1"} {
		var out, errOut bytes.Buffer
		c := &cli{ctx: context.Background(), stdin: strings.NewReader(""), stdout: &out, stderr: &errOut, getenv: func(name string) string {
			if name == "SUBSTRATE_ADMIN_KEY" {
				return ""
			}
			return s.env(name)
		}}
		if code := c.main(strings.Fields(line)); code == 0 || !strings.Contains(errOut.String(), "SUBSTRATE_ADMIN_KEY is not set") {
			t.Errorf("%s: %d %s", line, code, errOut.String())
		}
	}
	if len(s.calls) != 0 {
		t.Errorf("sent %v", s.calls)
	}
}

// A node of a fleet has a certificate from its cell's private CA.
func TestPrivateCA(t *testing.T) {
	calls := 0
	node := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		io.WriteString(w, `{"id":"img_1"}`)
	}))
	node.Config.ErrorLog = log.New(io.Discard, "", 0) // the refused handshakes
	node.StartTLS()
	defer node.Close()
	dir := t.TempDir()
	file := func(name string, content []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	ca := file("ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: node.Certificate().Raw}))

	for _, tc := range []struct {
		name, ca string
		code     int
		stderr   string
	}{
		{"unknown CA", "", 1, "certificate"},
		{"no such file", filepath.Join(dir, "missing"), 1, "SUBSTRATE_CA_CERT"},
		{"not a certificate", file("node-ca.key", []byte("not a certificate")), 1, "holds no PEM certificate"},
		{"the node's CA", ca, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls = 0
			env := map[string]string{"SUBSTRATE_URL": node.URL, "SUBSTRATE_ADMIN_KEY": "ak_test", "SUBSTRATE_CA_CERT": tc.ca}
			var out, errOut bytes.Buffer
			c := &cli{ctx: t.Context(), stdin: strings.NewReader(""), stdout: &out, stderr: &errOut,
				getenv: func(name string) string { return env[name] }}
			code := c.main(strings.Fields("admin images create --name a --rootfs /images/a"))
			if code != tc.code || !strings.Contains(errOut.String(), tc.stderr) || (calls == 1) != (tc.code == 0) {
				t.Errorf("exit %d after %d requests: %s", code, calls, errOut.String())
			}
		})
	}
}

func TestEachInvocationIsANewOperation(t *testing.T) {
	s := newServer(t)
	s.replies["POST /v1/sandboxes"] = `{"id":"sb_1","state":"running"}`
	create := []string{"sandboxes", "create", "--template", "demo"}
	s.run(context.Background(), "", create...)
	s.run(context.Background(), "", create...)
	s.run(context.Background(), "", append(create, "--idempotency-key", "mine")...)
	if len(s.keys) != 3 || s.keys[0] == s.keys[1] || s.keys[2] != "mine" {
		t.Fatalf("keys %q", s.keys)
	}
}

func TestCreateWaitsAndReportsFailedStart(t *testing.T) {
	s := newServer(t)
	s.replies["POST /v1/sandboxes"] = `{"id":"sb_1","state":"creating"}`
	s.replies["GET /v1/sandboxes/sb_1"] = `{"id":"sb_1","state":"running","later_field":1}`
	got := s.run(context.Background(), "", "sandboxes", "create", "--template", "demo")
	if got.code != 0 || !strings.Contains(got.stdout, `"running"`) || !strings.Contains(got.stdout, "later_field") {
		t.Fatalf("%+v", got)
	}
	s.replies["GET /v1/sandboxes/sb_1"] = `{"id":"sb_1","state":"error","error":"boom"}`
	got = s.run(context.Background(), "", "sandboxes", "create", "--template", "demo")
	if got.code != 1 || !strings.Contains(got.stderr, "boom") {
		t.Fatalf("%+v", got)
	}
}

func TestFileTransfer(t *testing.T) {
	s := newServer(t)
	dir := t.TempDir()
	local := filepath.Join(dir, "in")
	want := bytes.Repeat([]byte("0123456789abcdef"), (fileChunk+16)/16) // two chunks
	if err := os.WriteFile(local, want, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := s.run(context.Background(), "", "fs", "put", "sb_1", local, "/w/f"); got.code != 0 {
		t.Fatalf("%+v", got)
	}
	if !bytes.Equal(s.files["w/f"], want) {
		t.Fatalf("uploaded %d bytes, want %d", len(s.files["w/f"]), len(want))
	}
	out := filepath.Join(dir, "out")
	if got := s.run(context.Background(), "", "fs", "get", "sb_1", "/w/f", out); got.code != 0 {
		t.Fatalf("%+v", got)
	}
	if b, err := os.ReadFile(out); err != nil || !bytes.Equal(b, want) {
		t.Fatalf("downloaded %d bytes, %v", len(b), err)
	}

	// A failed download must leave the old file alone and no litter behind.
	s.replies["GET /v1/sandboxes/sb_1/fs/gone"] = `404 {"code":"fs_error","message":"gone"}`
	if got := s.run(context.Background(), "", "fs", "get", "sb_1", "/gone", out); got.code != 1 {
		t.Fatalf("%+v", got)
	}
	if fi, err := os.Stat(out); err != nil || fi.Size() != int64(len(want)) {
		t.Fatalf("the existing file was damaged: %v, %v", fi, err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Fatalf("left behind: %v", entries)
	}
	if got := s.run(context.Background(), "piped", "fs", "put", "sb_1", "-", "/p"); got.code != 0 || string(s.files["p"]) != "piped" {
		t.Fatalf("%+v", got)
	}
	if got := s.run(context.Background(), "", "fs", "get", "sb_1", "/p", "-"); got.stdout != "piped" {
		t.Fatalf("%+v", got)
	}
}

func TestVersionAndHelp(t *testing.T) {
	s := newServer(t)
	for _, arg := range []string{"version", "--version"} {
		if got := s.run(context.Background(), "", arg); got.code != 0 || got.stdout != version.String("subctl")+"\n" {
			t.Errorf("%s: %+v", arg, got)
		}
	}
	if got := s.run(context.Background(), "", "help"); got.code != 0 || got.stdout != usage {
		t.Errorf("help: %+v", got)
	}
}

// The SDK copy under internal/ must be the SDK.
func TestVendoredSDKIsCurrent(t *testing.T) {
	const original, copied = "../../sdk/go/substrate", "internal/substrate"
	entries, err := os.ReadDir(original)
	if err != nil {
		t.Skip("not running inside the repository")
	}
	count := 0
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		count++
		want, err1 := os.ReadFile(filepath.Join(original, e.Name()))
		got, err2 := os.ReadFile(filepath.Join(copied, e.Name()))
		if err1 != nil || err2 != nil || !bytes.Equal(want, got) {
			t.Errorf("%s differs from the SDK; run `go generate ./cmd/subctl`", e.Name())
		}
	}
	if have, _ := os.ReadDir(copied); len(have) != count {
		t.Errorf("%s holds %d files, the SDK %d", copied, len(have), count)
	}
}

// Every tenant route must be reachable from the command line.
func TestParity(t *testing.T) {
	raw, err := os.ReadFile("../../sdk/parity.json")
	if err != nil {
		t.Skip("not running inside the repository")
	}
	var mapping map[string]map[string]string
	if err := json.Unmarshal(raw, &mapping); err != nil {
		t.Fatal(err)
	}
	s := newServer(t)
	for route, langs := range mapping {
		// With a flag nobody knows, an existing command complains about the
		// flag and a missing one about its name.
		words := strings.Fields(langs["subctl"])
		got := s.run(context.Background(), "", append(words, "--no-such-flag")...)
		if !regexp.MustCompile(`not defined: -+no-such-flag`).MatchString(got.stderr) {
			t.Errorf("%s: subctl %s: %s", route, langs["subctl"], got.stderr)
		}
	}
	if len(s.calls) != 0 {
		t.Errorf("sent %v", s.calls)
	}
}

// TestLive is a conformance test against a real server. Opt-in: set
// SUBSTRATE_URL, SUBSTRATE_KEY and optionally SUBSTRATE_TEMPLATE.
func TestLive(t *testing.T) {
	if os.Getenv("SUBSTRATE_URL") == "" || os.Getenv("SUBSTRATE_KEY") == "" {
		t.Skip("set SUBSTRATE_URL and SUBSTRATE_KEY")
	}
	template := os.Getenv("SUBSTRATE_TEMPLATE")
	if template == "" {
		template = "demo"
	}
	subctl := func(t *testing.T, stdin string, args ...string) result {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		var out, errOut bytes.Buffer
		c := &cli{ctx: ctx, stdin: strings.NewReader(stdin), stdout: &out, stderr: &errOut, getenv: os.Getenv}
		code := c.main(args)
		return result{code, out.String(), errOut.String()}
	}
	created := func(t *testing.T) string {
		got := subctl(t, "", "sandboxes", "create", "--template", template)
		var sb struct{ ID string }
		if json.Unmarshal([]byte(got.stdout), &sb); got.code != 0 || sb.ID == "" {
			t.Fatalf("create: %+v", got)
		}
		return sb.ID
	}
	first, id := created(t), created(t)
	if first == id {
		t.Error("two creates returned the same sandbox")
	}
	defer func() {
		for _, sb := range []string{first, id} {
			if got := subctl(t, "", "sandboxes", "destroy", sb); got.code != 0 {
				t.Errorf("destroy: %+v", got)
			}
		}
	}()

	t.Run("exec", func(t *testing.T) {
		got := subctl(t, "", "exec", id, "--", "sh", "-c", `printf '\000\377\r\n'; printf '%s' 'C:\new\readme'; exit 3`)
		if got.code != 3 || got.stdout != "\x00\xff\r\n"+`C:\new\readme` {
			t.Fatalf("%+v", got)
		}
	})
	t.Run("stdin", func(t *testing.T) {
		if got := subctl(t, "hello", "exec", "-i", "--timeout", "20s", id, "wc", "-c"); strings.TrimSpace(got.stdout) != "5" {
			t.Fatalf("%+v", got)
		}
	})
	t.Run("files", func(t *testing.T) {
		big := strings.Repeat("0123456789abcdef", (fileChunk+16)/16)
		if got := subctl(t, big, "fs", "put", id, "-", "/tmp/conf/a b"); got.code != 0 {
			t.Fatalf("%+v", got)
		}
		if got := subctl(t, "", "fs", "get", id, "/tmp/conf/a b", "-"); got.stdout != big {
			t.Fatalf("exit %d, %d bytes back, want %d: %s", got.code, len(got.stdout), len(big), got.stderr)
		}
		if got := subctl(t, "", "fs", "ls", id, "/tmp/conf"); !strings.Contains(got.stdout, "a b") {
			t.Fatalf("%+v", got)
		}
		if got := subctl(t, "", "fs", "rm", id, "/tmp/conf"); got.code != 0 {
			t.Fatalf("%+v", got)
		}
	})
	t.Run("ports and tokens", func(t *testing.T) {
		for _, args := range [][]string{{"ports", "expose", id, "8000"}, {"ports", "close", id, "8000"}, {"tokens", "mint", id}} {
			if got := subctl(t, "", args...); got.code != 0 {
				t.Fatalf("%v: %+v", args, got)
			}
		}
	})
	t.Run("list", func(t *testing.T) {
		if got := subctl(t, "", "sandboxes", "list"); !strings.Contains(got.stdout, first) || !strings.Contains(got.stdout, id) {
			t.Fatalf("%+v", got)
		}
	})
}
