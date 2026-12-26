package substrate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

var ctx = context.Background()

func run(t *testing.T, f *fake, c *Client, ex *fakeExec, o ExecOptions) (*ExecResult, error) {
	t.Helper()
	f.mu.Lock()
	if f.sandbox("sb_1") == nil {
		f.sandboxes = append(f.sandboxes, map[string]any{"id": "sb_1", "state": "running"})
	}
	f.nextExec = func() *fakeExec { return ex }
	f.mu.Unlock()
	return c.Run(ctx, "sb_1", []string{"x"}, o)
}

func TestCreateWaitExecFlow(t *testing.T) {
	f, c := newFake(t)
	f.newState = "creating"
	time.AfterFunc(150*time.Millisecond, func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.sandboxes[0]["state"] = "running"
	})
	sb, err := c.Sandboxes().Create(ctx, CreateOptions{TemplateName: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	if sb.ID != "sb_1" || sb.State != "running" || !strings.Contains(string(sb.Raw), `"extra":"kept"`) {
		t.Fatalf("sandbox: %+v", sb)
	}
	f.nextExec = func() *fakeExec { return &fakeExec{log: []byte("hello\n")} }
	var streamed string
	res, err := c.Exec(ctx, sb.ID, []string{"echo", "hi"}, nil, func(s string) { streamed += s })
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK() || res.Output != "hello\n" || streamed != "hello\n" {
		t.Fatalf("exec result: %+v, streamed %q", res, streamed)
	}
}

func TestExecOutputIsLossless(t *testing.T) {
	everyByte := make([]byte, 768)
	for i := range everyByte {
		everyByte[i] = byte(i)
	}
	for name, log := range map[string][]byte{
		"every byte":      everyByte,
		"literal escapes": []byte(`{"a":"x\ny\r"} C:\new\readme \\n`),
		"split multibyte": []byte("a" + strings.Repeat("\u00e9", 40000)),
		"newlines":        []byte(strings.Repeat("\n", 100000) + "END"),
		"empty":           nil,
	} {
		t.Run(name, func(t *testing.T) {
			f, c := newFake(t)
			var streamed bytes.Buffer
			res, err := run(t, f, c, &fakeExec{log: log}, ExecOptions{
				OnOutput: func(b []byte) error { streamed.Write(b); return nil }})
			if err != nil {
				t.Fatal(err)
			}
			if res.Output != string(log) || streamed.String() != string(log) {
				t.Fatalf("got %d bytes and %d streamed, want %d", len(res.Output), streamed.Len(), len(log))
			}
		})
	}
}

func TestExecCutAtEveryByteLosesAndRepeatsNothing(t *testing.T) {
	log := []byte("first\nsecond \xff\\n")
	f, c := newFake(t)
	for cut := range 240 { // longer than the whole stream
		res, err := run(t, f, c, &fakeExec{log: log, exitCode: 3, chunk: 9, cuts: []int{cut}}, ExecOptions{})
		if err != nil || res.Output != string(log) || res.ExitCode != 3 {
			t.Fatalf("cut at %d: %+v, %v", cut, res, err)
		}
	}
}

func TestEventParserAcceptsAnySplit(t *testing.T) {
	input := []byte(": ping\r\n\r\nid: 7\nevent: a\ndata: x\ndata:y\n\nevent: b\n\ndata: unfinished")
	for size := 1; size <= len(input); size++ {
		var p eventParser
		var got []string
		for i := 0; i < len(input); i += size {
			err := p.feed(input[i:min(len(input), i+size)], func(e event) error {
				got = append(got, fmt.Sprintf("%s|%s|%s", e.name, e.data, e.id))
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		if want := []string{"a|x\ny|7", "b||"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("split %d: got %q, want %q", size, got, want)
		}
	}
}

func TestExecExitStates(t *testing.T) {
	f, c := newFake(t)
	res, err := run(t, f, c, &fakeExec{exitCode: 3}, ExecOptions{})
	if err != nil || res.ExitCode != 3 || res.OK() {
		t.Fatalf("%+v, %v", res, err)
	}
	res, err = run(t, f, c, &fakeExec{state: "killed"}, ExecOptions{})
	if err != nil || res.State != "killed" || res.OK() {
		t.Fatalf("%+v, %v", res, err)
	}
}

func TestExecAgainstServerWithoutBase64(t *testing.T) {
	f, c := newFake(t)
	f.legacy = true
	res, err := run(t, f, c, &fakeExec{log: []byte("hi\nthere\n")}, ExecOptions{})
	if err != nil || res.Output != "hi\nthere\n" {
		t.Fatalf("%+v, %v", res, err)
	}
}

func TestExecTimeoutKills(t *testing.T) {
	for _, leave := range []bool{false, true} {
		f, c := newFake(t)
		ex := &fakeExec{log: []byte("partial"), finishAfter: 20 * time.Second}
		started := time.Now()
		_, err := run(t, f, c, ex, ExecOptions{Timeout: 300 * time.Millisecond, LeaveRunning: leave})
		var te *ExecTimeoutError
		if !errors.As(err, &te) || !errors.Is(err, ErrTimeout) {
			t.Fatalf("got %v", err)
		}
		if te.Output != "partial" || te.Offset != 7 || te.Killed == leave || te.ExecID != "ex_1" {
			t.Fatalf("%+v", te)
		}
		if took := time.Since(started); took > 3*time.Second {
			t.Fatalf("took %s", took)
		}
		if n := len(f.calls("DELETE", "/v1/execs/ex_1")); (n == 0) != leave {
			t.Fatalf("leave=%v: %d kill requests", leave, n)
		}
	}
}

func TestExecSilenceIsNotAnError(t *testing.T) {
	f, c := newFake(t)
	c.Timeout = 200 * time.Millisecond
	res, err := run(t, f, c, &fakeExec{log: []byte("x\n"), finishAfter: 900 * time.Millisecond}, ExecOptions{})
	if err != nil || res.Output != "x\n" {
		t.Fatalf("%+v, %v", res, err)
	}
}

func TestExecRefusedStream(t *testing.T) {
	f, c := newFake(t)
	res, err := run(t, f, c, &fakeExec{statuses: []int{401, 401, 401}}, ExecOptions{})
	if !errors.Is(err, ErrAuthentication) || res == nil || res.ExecID != "ex_1" {
		t.Fatalf("%+v, %v", res, err)
	}
	if n := len(f.calls("GET", "/v1/execs/ex_1/stream")); n != 1 {
		t.Fatalf("%d stream requests", n)
	}
}

func TestExecBusyStreamBacksOff(t *testing.T) {
	f, c := newFake(t)
	started := time.Now()
	res, err := run(t, f, c, &fakeExec{log: []byte("ok"), statuses: []int{429}, retryAfter: "1"}, ExecOptions{})
	if err != nil || res.Output != "ok" || time.Since(started) < time.Second {
		t.Fatalf("%+v, %v after %s", res, err, time.Since(started))
	}
}

func TestExecCallbackErrorIsFinal(t *testing.T) {
	f, c := newFake(t)
	// It must not be retried even if it looks like one of our own errors.
	mine := fmt.Errorf("mine: %w", ErrConnection)
	_, err := run(t, f, c, &fakeExec{log: []byte("x")}, ExecOptions{OnOutput: func([]byte) error { return mine }})
	if err != mine {
		t.Fatalf("got %v", err)
	}
}

func TestExecStdin(t *testing.T) {
	f, c := newFake(t)
	size := stdinChunk + 5
	res, err := run(t, f, c, &fakeExec{wantsStdin: true}, ExecOptions{Stdin: strings.NewReader(strings.Repeat("z", size))})
	if err != nil || res.Output != fmt.Sprintln(size) {
		t.Fatalf("%+v, %v", res, err)
	}
	// Input to a process that already ended is not an error.
	if res, err = run(t, f, c, &fakeExec{}, ExecOptions{Stdin: strings.NewReader("unread")}); err != nil || !res.OK() {
		t.Fatalf("%+v, %v", res, err)
	}
}

func TestExecHandle(t *testing.T) {
	f, c := newFake(t)
	f.sandboxes = append(f.sandboxes, map[string]any{"id": "sb_1"})
	f.nextExec = func() *fakeExec { return &fakeExec{wantsStdin: true} }
	e, err := c.StartExec(ctx, "sb_1", []string{"wc", "-c"}, ExecOptions{Cwd: "/w", TTY: true, Env: map[string]string{"A": "b"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"argv":["wc","-c"],"cwd":"/w","env":{"A":"b"},"tty":true}`; string(f.last().body) != want {
		t.Fatalf("sent %s", f.last().body)
	}
	if info, err := e.Status(ctx); err != nil || info.State != "running" {
		t.Fatalf("%+v, %v", info, err)
	}
	if err := e.WriteStdin(ctx, []byte("hello"), true); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if n, err := e.Stream(ctx, 0, func(b []byte) error { out.Write(b); return nil }); err != nil || n != 2 || out.String() != "5\n" {
		t.Fatalf("%d %q %v", n, out.String(), err)
	}
	if err := e.Kill(ctx); err != nil { // already finished: not an error
		t.Fatal(err)
	}
}

func TestLostResponseIsRetriedWithTheSameKey(t *testing.T) {
	f, c := newFake(t)
	f.faultTimes(1, "POST", "/v1/sandboxes", func(w http.ResponseWriter, r request) {
		id := r.header.Get("Idempotency-Key") + " " + r.path
		f.replays[id], f.bodies[id] = f.mutate(r), r.body
		drop(w, r)
	})
	if _, err := c.Sandboxes().Create(ctx, CreateOptions{TemplateName: "demo"}); err != nil {
		t.Fatal(err)
	}
	calls := f.calls("POST", "/v1/sandboxes")
	if len(f.sandboxes) != 1 || len(calls) != 2 {
		t.Fatalf("%d sandboxes after %d calls", len(f.sandboxes), len(calls))
	}
	if a, b := calls[0].header.Get("Idempotency-Key"), calls[1].header.Get("Idempotency-Key"); a != b {
		t.Fatalf("keys %q and %q", a, b)
	}
	// A separate call is a separate sandbox, unless the caller says otherwise.
	for range 2 {
		if _, err := c.Sandboxes().Create(ctx, CreateOptions{TemplateName: "demo", IdempotencyKey: "mine"}); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.sandboxes) != 2 {
		t.Fatalf("%d sandboxes", len(f.sandboxes))
	}
}

func TestRetryPolicy(t *testing.T) {
	respond := func(status int, code, retryAfter string) func(http.ResponseWriter, request) {
		return func(w http.ResponseWriter, _ request) {
			if retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			send(w, apiErr(status, code, "m"))
		}
	}
	const path = "/v1/sandboxes/sb_1/fs/log"
	for _, tc := range []struct {
		name     string
		times    int
		action   func(http.ResponseWriter, request)
		append   bool
		requests int
		want     error
	}{
		{"503 twice", 2, respond(503, "busy", ""), false, 3, nil},
		{"503 too often", 9, respond(503, "busy", ""), false, 3, &APIError{}},
		{"500 is final", 9, respond(500, "internal", ""), false, 1, &APIError{}},
		{"Retry-After too long", 9, respond(429, "slow", "3600"), false, 1, ErrRateLimited},
		{"in progress outlasts the retries", 5, respond(409, "idempotency_in_progress", "0"), false, 6, nil},
		{"dropped write", 1, drop, false, 2, nil},
		{"dropped append", 1, drop, true, 1, ErrConnection},
		{"refused append", 1, respond(503, "busy", ""), true, 2, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c := newFake(t)
			f.sandboxes = append(f.sandboxes, map[string]any{"id": "sb_1"})
			f.faultTimes(tc.times, "PUT", path, tc.action)
			write := c.FsWrite
			if tc.append {
				write = c.FsAppend
			}
			err := write(ctx, "sb_1", "/log", []byte("x"))
			if _, any := tc.want.(*APIError); any {
				var ae *APIError
				if !errors.As(err, &ae) {
					t.Fatalf("got %v", err)
				}
			} else if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if n := len(f.calls("PUT", path)); n != tc.requests {
				t.Fatalf("%d requests, want %d", n, tc.requests)
			}
		})
	}
}

func TestStalledBodyHitsTheTimeout(t *testing.T) {
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("{"))
		w.(http.Flusher).Flush()
		<-stop
	}))
	defer srv.Close()
	defer close(stop)
	c, _ := New(srv.URL, "sk")
	c.Timeout, c.MaxRetries = 100*time.Millisecond, 0
	if _, err := c.Templates(ctx, ""); !errors.Is(err, ErrTimeout) {
		t.Fatalf("got %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.Templates(cancelled, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestErrorTypes(t *testing.T) {
	sentinels := []error{ErrAuthentication, ErrPermissionDenied, ErrNotFound, ErrConflict, ErrQuotaExceeded, ErrRateLimited}
	for _, tc := range []struct {
		status int
		body   string
		want   error
	}{
		{401, `{"code":"unauthorized","message":"m"}`, ErrAuthentication},
		{402, `{"code":"quota_exceeded","message":"m"}`, ErrQuotaExceeded},
		{403, `{"code":"forbidden","message":"m"}`, ErrPermissionDenied},
		{404, `{"code":"not_found","message":"m"}`, ErrNotFound},
		{409, `{"code":"x","message":"m"}`, ErrConflict},
		{429, `{"code":"rate_limited","message":"m"}`, ErrRateLimited},
		{429, `{"code":"quota_exceeded","message":"m"}`, ErrQuotaExceeded},
		{500, `<html>m</html>`, nil},
		{500, `[1]`, nil},
		{500, ``, nil},
		{302, ``, nil},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Request-Id", "req_1")
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(tc.status)
			w.Write([]byte(tc.body))
		}))
		c, _ := New(srv.URL, "sk")
		c.MaxRetries = 0
		_, err := c.Templates(ctx, "")
		srv.Close()
		var ae *APIError
		if !errors.As(err, &ae) || ae.Status != tc.status || ae.Message == "" || ae.Code == "" || ae.RequestID != "req_1" {
			t.Fatalf("%d %s: got %#v", tc.status, tc.body, err)
		}
		for _, s := range sentinels {
			if errors.Is(err, s) != (s == tc.want) {
				t.Errorf("%d %s: errors.Is(%v) = %v", tc.status, tc.body, s, errors.Is(err, s))
			}
		}
	}
}

func TestCreateSendsEverythingAndChecksIsolation(t *testing.T) {
	f, c := newFake(t)
	f.isolation = "hv"
	_, err := c.Sandboxes().Create(ctx, CreateOptions{TemplateID: "tpl_1", Isolation: "hv", ProjectID: "p",
		TTLAbsoluteSecs: 60, Region: "eu", TTLIdleSecs: 5, MemMiB: 256, VCPUs: 2, Env: map[string]string{"A": "b"}})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"env":{"A":"b"},"isolation":"hv","mem_mib":256,"project_id":"p","region":"eu","template_id":"tpl_1",` +
		`"ttl_absolute_secs":60,"ttl_idle_secs":5,"vcpus":2}`
	if got := string(f.last().body); got != want {
		t.Fatalf("sent %s", got)
	}
	f.isolation = "process"
	if _, err := c.Sandboxes().Create(ctx, CreateOptions{TemplateName: "demo", Isolation: "hv"}); err == nil {
		t.Fatal("a downgraded sandbox was accepted")
	}
	if f.sandboxes[1]["state"] != "destroyed" {
		t.Fatal("the downgraded sandbox was left running")
	}
}

func TestFailedStartIsReportedAtOnce(t *testing.T) {
	f, c := newFake(t)
	f.newState, f.newError = "error", "boom"
	started := time.Now()
	sb, err := c.Sandboxes().Create(ctx, CreateOptions{TemplateName: "demo"})
	var se *StartError
	if !errors.As(err, &se) || se.Reason != "boom" || sb == nil || time.Since(started) > 2*time.Second {
		t.Fatalf("%+v, %v", sb, err)
	}
	if err := c.Sandboxes().Wait(ctx, "sb_1", nil, 5*time.Second); !errors.As(err, &se) {
		t.Fatalf("got %v", err)
	}
	if err := c.Sandboxes().Wait(ctx, "sb_9", nil, 5*time.Second); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	f.sandboxes[0]["state"] = "creating"
	if err := c.Sandboxes().Wait(ctx, "sb_1", nil, 200*time.Millisecond); !errors.Is(err, ErrTimeout) {
		t.Fatalf("got %v", err)
	}
}

func TestListsFollowCursors(t *testing.T) {
	f, c := newFake(t)
	f.pageCap = 2
	for _, user := range []string{"a+b@x.io", "bob smith", "x&state=running", "\u00e9", "e"} {
		if _, err := c.Sandboxes().Create(ctx, CreateOptions{TemplateName: "demo", ExternalUserID: user}); err != nil {
			t.Fatal(err)
		}
		if got, err := c.Sandboxes().List(ctx, user, ""); err != nil || len(got) != 1 {
			t.Fatalf("%q: %d rows, %v", user, len(got), err)
		}
	}
	if all, err := c.Sandboxes().List(ctx, "", ""); err != nil || len(all) != 5 {
		t.Fatalf("%d rows, %v", len(all), err)
	}
	if ev, err := c.Events(ctx, EventOptions{}); err != nil || len(ev) != 3 {
		t.Fatalf("%d events, %v", len(ev), err)
	}
	if ev, err := c.Events(ctx, EventOptions{Limit: 1}); err != nil || len(ev) != 1 {
		t.Fatalf("%d events, %v", len(ev), err)
	}
	if rows, err := c.Usage(ctx, UsageOptions{GroupBy: "sandbox_id"}); err != nil || len(rows) != 3 {
		t.Fatalf("%d rows, %v", len(rows), err)
	}
	from := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	if inv, err := c.Invoice(ctx, from, time.Time{}); err != nil || !inv.PeriodStart.Equal(from) || inv.TotalCents != 12 {
		t.Fatalf("%+v, %v", inv, err)
	}
}

func TestFiles(t *testing.T) {
	f, c := newFake(t)
	f.sandboxes = append(f.sandboxes, map[string]any{"id": "sb_1"})
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(c.FsWrite(ctx, "sb_1", "/d#1/what?.txt", []byte("ab")))
	must(c.FsAppend(ctx, "sb_1", "/d#1/what?.txt", []byte("c")))
	if b, err := c.FsRead(ctx, "sb_1", "/d#1/what?.txt"); err != nil || string(b) != "abc" {
		t.Fatalf("%q, %v", b, err)
	}
	if b, err := c.FsReadRange(ctx, "sb_1", "/d#1/what?.txt", 1, 1); err != nil || string(b) != "b" {
		t.Fatalf("%q, %v", b, err)
	}
	must(c.FsRemove(ctx, "sb_1", "/d#1/what?.txt"))
	must(c.FsWrite(ctx, "sb_1", "/empty", nil))

	for i := range 7 {
		must(c.FsWrite(ctx, "sb_1", fmt.Sprintf("/d/f%d", i), []byte("x")))
	}
	f.pageCap = 3
	if l, err := c.FsList(ctx, "sb_1", "/d"); err != nil || len(l.Entries) != 7 || l.Truncated || l.Total != 7 {
		t.Fatalf("%+v, %v", l, err)
	}
	f.fsPaging = false // an older server repeats page one forever
	if l, err := c.FsList(ctx, "sb_1", "/d/"); err != nil || len(l.Entries) != 3 || !l.Truncated || l.Total != 7 {
		t.Fatalf("%+v, %v", l, err)
	}

	before := len(f.requests)
	for _, p := range []string{"relative", "", "/a/../b", "/..", "/dir/"} {
		if err := c.FsRemove(ctx, "sb_1", p); err == nil {
			t.Errorf("path %q was accepted", p)
		}
	}
	if err := c.Sandboxes().Delete(ctx, ".."); err == nil {
		t.Error("id .. was accepted")
	}
	if len(f.requests) != before {
		t.Error("a bad path or id reached the server")
	}
}

func TestOtherMutations(t *testing.T) {
	f, c := newFake(t)
	sb, err := c.Sandboxes().Create(ctx, CreateOptions{TemplateName: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	if p, err := c.ExposePort(ctx, sb.ID, 8000, false); err != nil || p["token"] != "pt_1" {
		t.Fatalf("%v, %v", p, err)
	}
	if tok, err := c.MintToken(ctx, sb.ID, []string{"exec"}, 60); err != nil || tok != "tok_1" {
		t.Fatalf("%q, %v", tok, err)
	}
	if s, err := c.Sandboxes().Snapshot(ctx, sb.ID); err != nil || s.ID != "snap_1" {
		t.Fatalf("%v, %v", s, err)
	}
	if tpl, err := c.CreateTemplate(ctx, TemplateOptions{Name: "t", Image: "base"}); err != nil || tpl.Image != "base" {
		t.Fatalf("%v, %v", tpl, err)
	}
	if _, err := c.CreateTemplate(ctx, TemplateOptions{Name: "t", RootfsPath: "/etc"}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("got %v", err)
	}
	for name, err := range map[string]error{
		"close port":    c.ClosePort(ctx, sb.ID, 8000),
		"revoke tokens": c.RevokeTokens(ctx, sb.ID),
		"pause":         c.Sandboxes().Pause(ctx, sb.ID),
		"resume":        c.Sandboxes().Resume(ctx, sb.ID),
		"delete":        c.Sandboxes().Delete(ctx, sb.ID),
		"template":      c.DeleteTemplate(ctx, "tpl_1"),
	} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := c.DeleteTemplate(ctx, "tpl_9"); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting an unknown template: %v", err)
	}
	if err := c.DeleteTemplate(ctx, ".."); err == nil {
		t.Error("an id that leads to another route was accepted")
	}
	if ua := f.last().header.Get("User-Agent"); ua != "substrate-go/"+Version {
		t.Errorf("User-Agent %q", ua)
	}
	if raw, err := c.Do(ctx, Request{Method: "GET", Path: "/v1/templates"}); err != nil || !json.Valid(raw) {
		t.Errorf("Do: %s, %v", raw, err)
	}
	if _, err := New("localhost:8080", "sk"); err == nil {
		t.Error("a base URL without a scheme was accepted")
	}
}
