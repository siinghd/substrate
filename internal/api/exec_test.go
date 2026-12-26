package api

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
)

func exitEvent(t *testing.T, events []sseEvent) sseEvent {
	t.Helper()
	if len(events) == 0 || events[len(events)-1].name != "exit" {
		t.Fatalf("stream did not end with an exit event: %+v", events)
	}
	return events[len(events)-1]
}

// TestStreamOfFinishedExecIsImmediate: it used to wait out a 5s tick first.
func TestStreamOfFinishedExecIsImmediate(t *testing.T) {
	e := newAttackEnv(t)
	id := e.exec(e.sandbox(""), "echo done; exit 3")
	e.waitExec(id)

	start := time.Now()
	events := e.stream(e.serve()+"/v1/execs/"+id+"/stream?encoding=base64", nil, nil)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %s", d)
	}
	if got := decodeOutput(t, events); got != "done\n" {
		t.Fatalf("output %q", got)
	}
	if exit := exitEvent(t, events); exit.data != `{"exit_code":3,"state":"exited"}` || exit.id != 5 {
		t.Fatalf("exit event %+v", exit)
	}
}

// TestStreamIsLive: output arrives when it is written, not at the next tick.
func TestStreamIsLive(t *testing.T) {
	e := newAttackEnv(t)
	id := e.exec(e.sandbox(""), "echo first; sleep 30")
	start := time.Now()
	e.stream(e.serve()+"/v1/execs/"+id+"/stream?encoding=base64", nil, func(ev sseEvent) bool { return ev.name == "output.b64" })
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("first output after %s", d)
	}
	wantStatus(t, e.call("DELETE", "/v1/execs/"+id, "", e.apiKey, nil), 202, "")
	if state, _ := e.waitExec(id); state == "running" {
		t.Fatal("kill had no effect")
	}
}

// TestStreamCarriesEveryByte: the exit event used to overtake the last output,
// and the old encoding cannot tell a newline from a backslash and an n.
func TestStreamCarriesEveryByte(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")
	var all [256]byte
	for i := range all {
		all[i] = byte(i)
	}
	want := append(append(bytes.Repeat(all[:], 1000), `literal \n and \r`...), "\nend"...)
	wantStatus(t, e.call("PUT", "/v1/sandboxes/"+sb+"/fs/in.bin", string(want), e.apiKey, nil), 201, "")

	base := e.serve()
	for i := range 5 {
		id := e.exec(sb, "cat in.bin 2>/dev/null || cat /in.bin")
		events := e.stream(base+"/v1/execs/"+id+"/stream?encoding=base64", nil, nil)
		if got := decodeOutput(t, events); got != string(want) {
			t.Fatalf("run %d: got %d bytes, want %d, or they differ", i, len(got), len(want))
		}
		if exit := exitEvent(t, events); exit.id != int64(len(want)) {
			t.Fatalf("exit at offset %d, want %d", exit.id, len(want))
		}
	}
}

func TestStreamResumes(t *testing.T) {
	e := newAttackEnv(t)
	id := e.exec(e.sandbox(""), "printf 0123456789")
	e.waitExec(id)
	url := e.serve() + "/v1/execs/" + id + "/stream?encoding=base64"

	if got := decodeOutput(t, e.stream(url+"&offset=4", nil, nil)); got != "456789" {
		t.Errorf("offset=4 gave %q", got)
	}
	// A reconnecting EventSource repeats the URL; its header is the newer one.
	if got := decodeOutput(t, e.stream(url+"&offset=4", hdr{"Last-Event-ID": "8"}, nil)); got != "89" {
		t.Errorf("Last-Event-ID 8 gave %q", got)
	}
	for _, bad := range []string{"offset=-1", "offset=x", "offset=99999999999999999999", "encoding=hex", "follow=maybe"} {
		if rec := e.call("GET", "/v1/execs/"+id+"/stream?"+bad, "", e.apiKey, nil); rec.Code != 400 {
			t.Errorf("%s: %d", bad, rec.Code)
		}
	}
}

func TestStreamWithoutFollowReturnsWhatThereIs(t *testing.T) {
	e := newAttackEnv(t)
	id := e.exec(e.sandbox(""), "echo now; sleep 30")
	url := e.serve() + "/v1/execs/" + id + "/stream?encoding=base64&follow=false"
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		events := e.stream(url, nil, nil)
		if decodeOutput(t, events) == "now\n" {
			if last := events[len(events)-1]; last.name == "exit" {
				t.Fatalf("exit event for a running exec: %+v", last)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no output: %+v", events)
		}
	}
}

func TestStreamPingsWhileSilent(t *testing.T) {
	old := streamPingEvery
	streamPingEvery = 30 * time.Millisecond
	t.Cleanup(func() { streamPingEvery = old }) // registered first, so it runs after the server stopped
	e := newAttackEnv(t)
	id := e.exec(e.sandbox(""), "sleep 30")
	got := e.stream(e.serve()+"/v1/execs/"+id+"/stream", nil, func(ev sseEvent) bool { return ev.name == ":ping" })
	if len(got) == 0 || got[len(got)-1].name != ":ping" {
		t.Fatalf("no ping: %+v", got)
	}
}

// TestLegacyStreamFormatUnchanged: old clients do not send encoding.
func TestLegacyStreamFormatUnchanged(t *testing.T) {
	e := newAttackEnv(t)
	id := e.exec(e.sandbox(""), `printf 'a\nb'`)
	e.waitExec(id)
	body := e.call("GET", "/v1/execs/"+id+"/stream", "", e.apiKey, nil).Body.String()
	want := "id: 3\nevent: output\ndata: a\\nb\n\nid: 3\nevent: exit\ndata: {\"exit_code\":0,\"state\":\"exited\"}\n\n"
	if body != want {
		t.Fatalf("got %q, want %q", body, want)
	}
}

// TestExecLeftByCrashEnds: a row that says running with nothing behind it used
// to keep its readers waiting for 30 minutes.
func TestExecLeftByCrashEnds(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")
	log := filepath.Join(t.TempDir(), "x.log")
	if err := os.WriteFile(log, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"ex_orphan1", "ex_orphan2"} {
		if err := e.st.CreateExec(t.Context(), &store.Exec{ID: id, SandboxID: sb, Argv: []string{"x"}, State: "running", LogPath: log, CreatedAt: timeNow()}); err != nil {
			t.Fatal(err)
		}
	}
	events := e.stream(e.serve()+"/v1/execs/ex_orphan1/stream?encoding=base64", nil, nil)
	if decodeOutput(t, events) != "partial" || exitEvent(t, events).data != `{"exit_code":-1,"state":"failed"}` {
		t.Fatalf("events %+v", events)
	}
	if state, code := e.waitExec("ex_orphan2"); state != "error" || code != -1 {
		t.Fatalf("GET shows %s %d", state, code)
	}
}

func TestStreamOfPrunedOutput(t *testing.T) {
	e := newAttackEnv(t)
	id := e.exec(e.sandbox(""), "echo x")
	e.waitExec(id)
	if n, err := e.srv.PruneExecLogs(t.Context(), 0); err != nil || n != 1 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	wantStatus(t, e.call("GET", "/v1/execs/"+id+"/stream", "", e.apiKey, nil), 410, "output_gone")
}

// ---- stdin ----

func TestStdinClose(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")

	id := e.exec(sb, "wc -c | tr -d ' '")
	wantStatus(t, e.call("POST", "/v1/execs/"+id+"/stdin?close=1", "hello", e.apiKey, nil), 200, "")
	if state, code := e.waitExec(id); state != "exited" || code != 0 {
		t.Fatalf("%s %d", state, code)
	}
	out := decodeOutput(t, e.stream(e.serve()+"/v1/execs/"+id+"/stream?encoding=base64", nil, nil))
	if out != "5\n" {
		t.Fatalf("wc saw %q", out)
	}

	// Closing with an empty body, and a signal after the close.
	id = e.exec(sb, "cat >/dev/null; sleep 60")
	wantStatus(t, e.call("POST", "/v1/execs/"+id+"/stdin?close=1", "", e.apiKey, nil), 200, "")
	wantStatus(t, e.call("POST", "/v1/execs/"+id+"/stdin", "more", e.apiKey, nil), 409, "stdin_closed")
	start := time.Now()
	wantStatus(t, e.call("DELETE", "/v1/execs/"+id, "", e.apiKey, nil), 202, "")
	e.waitExec(id)
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("kill after stdin close took %s", d)
	}
	wantStatus(t, e.call("POST", "/v1/execs/"+id+"/stdin", "x", e.apiKey, nil), 409, "exec_finished")
}

func TestExecWithoutStdin(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")
	rec := e.call("POST", "/v1/sandboxes/"+sb+"/exec", `{"argv":["cat"],"stdin":false}`, e.apiKey, nil)
	wantStatus(t, rec, 201, "")
	if state, code := e.waitExec(extractJSON(rec.Body.String(), "exec_id")); state != "exited" || code != 0 {
		t.Fatalf("cat ended %s %d", state, code)
	}
}

func TestStdinTooLargeIsRefused(t *testing.T) {
	e := newAttackEnv(t)
	id := e.exec(e.sandbox(""), "wc -c")
	// It used to be cut at 1MiB and answered with 200.
	wantStatus(t, e.call("POST", "/v1/execs/"+id+"/stdin", strings.Repeat("x", maxStdinWrite+1), e.apiKey, nil), 413, "body_too_large")
}

// ---- env, limits ----

func TestSandboxEnvReachesExecs(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox(`,"env":{"A":"from-create","B":"from-create"}`)
	rec := e.call("POST", "/v1/sandboxes/"+sb+"/exec", `{"argv":["sh","-c","echo $A $B"],"env":{"B":"from-exec"}}`, e.apiKey, nil)
	wantStatus(t, rec, 201, "")
	out := decodeOutput(t, e.stream(e.serve()+"/v1/execs/"+extractJSON(rec.Body.String(), "exec_id")+"/stream?encoding=base64", nil, nil))
	if out != "from-create from-exec\n" {
		t.Fatalf("exec saw %q", out)
	}
}

func TestEnvIsValidated(t *testing.T) {
	many := map[string]string{}
	for i := range maxEnvEntries + 1 {
		many[fmt.Sprint("K", i)] = "v"
	}
	for name, env := range map[string]map[string]string{
		"empty name": {"": "v"}, "equals sign": {"A=B": "v"}, "too many": many,
		"too large": {"A": strings.Repeat("x", maxEnvBytes)}, "NUL": {"A": "\x00"},
	} {
		if validateEnv(env) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if e := validateEnv(map[string]string{"PATH": "/bin", "x": "a=b"}); e != nil {
		t.Errorf("valid env refused: %v", e)
	}
}

func TestRunningExecsAreLimited(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")
	for i := range maxRunningExecs {
		if !e.srv.reserveExec(sb, fmt.Sprint("ex_", i)) {
			t.Fatalf("exec %d refused", i)
		}
	}
	wantStatus(t, e.call("POST", "/v1/sandboxes/"+sb+"/exec", execBody("true"), e.apiKey, nil), 429, "too_many_execs")
	e.srv.releaseExec("ex_0")
	e.exec(sb, "true")
}

func TestExecRefusedWhenDiskIsLow(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")
	e.srv.execLogs.minFree = 1 << 62
	wantStatus(t, e.call("POST", "/v1/sandboxes/"+sb+"/exec", execBody("true"), e.apiKey, nil), 507, "insufficient_storage")
}

// ---- idempotency of execs ----

// TestExecKeyReuseNeverHidesACommand: a reused key with another command used to
// answer 201 with the old exec, and the new command never ran.
func TestExecKeyReuseNeverHidesACommand(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")
	path, key := "/v1/sandboxes/"+sb+"/exec", hdr{"Idempotency-Key": "one"}
	first := e.call("POST", path, execBody("echo 1"), e.apiKey, key)
	wantStatus(t, first, 201, "")
	wantStatus(t, e.call("POST", path, execBody("echo 2"), e.apiKey, key), 422, "idempotency_key_reused")
	if again := e.call("POST", path, execBody("echo 1"), e.apiKey, key); again.Body.String() != first.Body.String() {
		t.Fatalf("retry got %s, first %s", again.Body, first.Body)
	}
}

// TestExecIsNotRepeatedAfterACrash: the exec row outlives a claim whose holder
// died before it could store the response.
func TestExecIsNotRepeatedAfterACrash(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")
	path, key := "/v1/sandboxes/"+sb+"/exec", hdr{"Idempotency-Key": "crash"}
	first := e.call("POST", path, execBody("echo 1"), e.apiKey, key)
	wantStatus(t, first, 201, "")
	if err := e.st.DeleteIdempotency(t.Context(), "project:org_1:prj_1::crash", path); err != nil {
		t.Fatal(err)
	}
	again := e.call("POST", path, execBody("echo 1"), e.apiKey, key)
	wantStatus(t, again, 201, "")
	if a, b := extractJSON(first.Body.String(), "exec_id"), extractJSON(again.Body.String(), "exec_id"); a != b {
		t.Fatalf("the command ran twice: %s and %s", a, b)
	}
	// Without a key there is nothing to replay: end users' tokens may omit it.
	tok := mintTokenForTest(e.cfg.API.JWTSecret, sb)
	x := e.call("POST", path, execBody("echo 1"), tok, hdr{"Idempotency-Key": ""})
	y := e.call("POST", path, execBody("echo 1"), tok, hdr{"Idempotency-Key": ""})
	if extractJSON(x.Body.String(), "exec_id") == extractJSON(y.Body.String(), "exec_id") {
		t.Fatalf("two requests without a key shared an exec: %s", x.Body)
	}
}

// ---- log storage ----

func TestExecLogsArePrivateAndBounded(t *testing.T) {
	dir := t.TempDir()
	l := execLogs{dir: func() string { return dir }}
	none := func(string) bool { return false }
	grow := func(id string, size int64, age time.Duration) string {
		f, err := l.create("sb_1", id, func(string) bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := f.Truncate(size); err != nil { // sparse: costs no disk
			t.Fatal(err)
		}
		when := time.Now().Add(-age)
		if err := os.Chtimes(f.Name(), when, when); err != nil {
			t.Fatal(err)
		}
		return f.Name()
	}
	oldest := grow("ex_a", maxSandboxLogBytes/2, 3*time.Hour)
	newer := grow("ex_b", maxSandboxLogBytes/2-1, time.Hour)
	if fi, _ := os.Stat(oldest); fi.Mode().Perm() != 0o600 {
		t.Errorf("log mode %o", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Dir(oldest)); fi.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %o", fi.Mode().Perm())
	}
	grow("ex_c", 1, 0)

	// Full now. While everything still runs nothing may be removed.
	if _, err := l.create("sb_1", "ex_d", func(string) bool { return true }); err != errLogFull {
		t.Fatalf("err = %v, want errLogFull", err)
	}
	f, err := l.create("sb_1", "ex_d", none)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := os.Stat(oldest); !os.IsNotExist(err) {
		t.Error("the oldest log is still there")
	}
	if _, err := os.Stat(newer); err != nil {
		t.Error("more than necessary was removed")
	}
}

func TestPruneExecLogs(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")
	root := e.srv.execLogs.dir()
	put := func(rel string, age time.Duration) string {
		p := filepath.Join(root, rel)
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		when := time.Now().Add(-age)
		os.Chtimes(p, when, when)
		return p
	}
	day := 24 * time.Hour
	gone := []string{put("ex_legacy.log", 40*day), put(sb+"/ex_old.log", 40*day), put("sb_unknown/ex_1.log", 2*time.Hour)}
	kept := []string{put("ex_legacy2.log", day), put(sb+"/ex_new.log", day), put("sb_unknown/ex_2.log", time.Minute)}
	n, err := e.srv.PruneExecLogs(t.Context(), 30*day)
	if err != nil || n != len(gone) {
		t.Fatalf("removed %d, %v; want %d", n, err, len(gone))
	}
	for _, p := range gone {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s was kept", p)
		}
	}
	for _, p := range kept {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s was removed", p)
		}
	}
}

// TestCopyExecOutputSurvivesWriteErrors: a full disk must not block the process
// whose output is being recorded.
func TestCopyExecOutputSurvivesWriteErrors(t *testing.T) {
	src := &countingEOFReader{chunk: bytes.Repeat([]byte("x"), 1024), max: 100}
	n, truncated := copyExecOutput(failingWriter{}, src, 1<<20)
	if n != 0 || !truncated || src.seen != 100 {
		t.Fatalf("wrote %d, truncated %v, read %d of 100 chunks", n, truncated, src.seen)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errDiskLow }

// TestStreamsPerCredentialAreLimited: a stream costs one request and then stays
// open, so the rate limit does not bound how many there are.
func TestStreamsPerCredentialAreLimited(t *testing.T) {
	old := maxStreamsPerKey
	maxStreamsPerKey = 1
	t.Cleanup(func() { maxStreamsPerKey = old })
	e := newAttackEnv(t)
	id := e.exec(e.sandbox(""), "echo hi; sleep 30")
	path := "/v1/execs/" + id + "/stream"
	url := e.serve() + path
	e.stream(url, nil, func(sseEvent) bool {
		wantStatus(t, e.call("GET", path, "", e.apiKey, nil), 429, "too_many_streams")
		return true
	})
	// The first one is closed now, which the server notices at its next write.
	for deadline := time.Now().Add(10 * time.Second); !e.srv.streams.Acquire("project:org_1:prj_1:", 1); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a closed stream still counts")
		}
	}
	e.srv.streams.Release("project:org_1:prj_1:")
	e.call("DELETE", "/v1/execs/"+id, "", e.apiKey, nil)
}
