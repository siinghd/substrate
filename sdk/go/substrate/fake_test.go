package substrate

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeExec scripts one exec of the fake server.
type fakeExec struct {
	log         []byte
	exitCode    int
	state       string // default "exited"
	chunk       int    // default 32 KiB
	cuts        []int  // cut connection N after cuts[N] bytes
	statuses    []int  // answers before streaming
	retryAfter  string // sent with statuses
	finishAfter time.Duration
	wantsStdin  bool

	stdin []byte
	done  bool
	start time.Time
}

func (e *fakeExec) finished() bool {
	if !e.wantsStdin && time.Since(e.start) >= e.finishAfter {
		e.done = true
	}
	return e.done
}

type request struct {
	method, path string
	query        map[string]string
	header       http.Header
	body         []byte
}

type answer struct {
	status int
	body   any // []byte is sent as is
}

// fake is an in-process server for the API contract. It is deliberately
// strict: mutating calls without an Idempotency-Key are refused and replays
// are answered from a cache, as a real server does.
type fake struct {
	t   *testing.T
	srv *httptest.Server

	mu        sync.Mutex
	sandboxes []map[string]any
	execs     map[string]*fakeExec
	files     map[string][]byte
	replays   map[string]answer
	bodies    map[string][]byte
	requests  []request
	fault     func(w http.ResponseWriter, r request) bool // true when handled
	nextExec  func() *fakeExec
	isolation string
	newState  string
	newError  string
	pageCap   int
	fsPaging  bool
	legacy    bool
}

func newFake(t *testing.T) (*fake, *Client) {
	f := &fake{
		t: t, execs: map[string]*fakeExec{}, files: map[string][]byte{}, replays: map[string]answer{},
		bodies: map[string][]byte{}, isolation: "process", newState: "running", pageCap: 500, fsPaging: true,
		nextExec: func() *fakeExec { return &fakeExec{} },
	}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(func() {
		f.srv.CloseClientConnections()
		f.srv.Close()
	})
	c, err := New(f.srv.URL, "sk_test")
	if err != nil {
		t.Fatal(err)
	}
	c.retryBase = 10 * time.Millisecond
	return f, c
}

func (f *fake) calls(method, path string) []request {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []request
	for _, r := range f.requests {
		if r.method == method && r.path == path {
			out = append(out, r)
		}
	}
	return out
}

func (f *fake) last() request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests[len(f.requests)-1]
}

// drop resets the connection, as a crashing proxy would.
func drop(http.ResponseWriter, request) { panic(http.ErrAbortHandler) }

// faultTimes runs action instead of the next n matching requests.
func (f *fake) faultTimes(n int, method, path string, action func(http.ResponseWriter, request)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fault = func(w http.ResponseWriter, r request) bool {
		if n == 0 || r.method != method || r.path != path {
			return false
		}
		n--
		action(w, r)
		return true
	}
}

func apiErr(status int, code, msg string) answer {
	return answer{status, map[string]any{"code": code, "message": msg}}
}

func send(w http.ResponseWriter, a answer) {
	raw, ok := a.body.([]byte)
	if !ok {
		raw, _ = json.Marshal(a.body)
	}
	w.WriteHeader(a.status)
	w.Write(raw)
}

func (f *fake) serve(w http.ResponseWriter, hr *http.Request) {
	r := request{method: hr.Method, path: hr.URL.Path, query: map[string]string{}, header: hr.Header}
	r.body, _ = io.ReadAll(hr.Body)
	for k, v := range hr.URL.Query() {
		r.query[k] = v[0]
	}
	if strings.HasSuffix(r.path, "/stream") {
		f.stream(w, hr, r)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r)
	if f.fault != nil && f.fault(w, r) {
		return
	}
	if r.method == "GET" {
		send(w, f.get(r))
		return
	}
	key := r.header.Get("Idempotency-Key")
	if key == "" {
		send(w, apiErr(400, "idempotency_key_required", "send an Idempotency-Key"))
		return
	}
	id := key + " " + r.path
	prior, seen := f.replays[id]
	if seen && !bytes.Equal(f.bodies[id], r.body) {
		send(w, apiErr(422, "idempotency_key_reused", "same key, different body"))
		return
	}
	if !seen {
		prior = f.mutate(r)
		if prior.status < 300 {
			f.replays[id], f.bodies[id] = prior, r.body
		}
	}
	send(w, prior)
}

func (f *fake) sandbox(id string) map[string]any {
	for _, sb := range f.sandboxes {
		if sb["id"] == id {
			return sb
		}
	}
	return nil
}

func (f *fake) mutate(r request) answer {
	missing := apiErr(404, "not_found", "no "+r.method+" "+r.path)
	var js map[string]any
	if strings.HasPrefix(string(r.body), "{") {
		json.Unmarshal(r.body, &js)
	}
	parts := strings.Split(r.path, "/")[2:]
	switch {
	case r.method == "POST" && r.path == "/v1/sandboxes":
		sb := map[string]any{"id": fmt.Sprintf("sb_%d", len(f.sandboxes)+1), "state": f.newState, "error": f.newError,
			"isolation": f.isolation, "external_user_id": js["external_user_id"], "extra": "kept"}
		f.sandboxes = append(f.sandboxes, sb)
		return answer{201, sb}
	case r.method == "POST" && r.path == "/v1/templates":
		if js["rootfs_path"] != nil || js["kernel_path"] != nil {
			return apiErr(403, "host_path_forbidden", "use image")
		}
		js["id"] = "tpl_1"
		return answer{201, js}
	case r.method == "DELETE" && parts[0] == "templates":
		if parts[1] != "tpl_1" {
			return missing
		}
		return answer{204, nil}
	case parts[0] == "execs":
		ex := f.execs[parts[1]]
		if ex == nil {
			return missing
		}
		if ex.finished() {
			return apiErr(409, "exec_finished", "exec already finished")
		}
		if r.method == "DELETE" {
			ex.state, ex.exitCode, ex.done = "killed", 137, true
			return answer{202, map[string]any{}}
		}
		ex.stdin = append(ex.stdin, r.body...)
		if r.query["close"] == "1" {
			ex.log = []byte(fmt.Sprintf("%d\n", len(ex.stdin)))
			ex.done = true
		}
		return answer{200, map[string]any{"written": len(r.body)}}
	}
	sb := f.sandbox(parts[1])
	if parts[0] != "sandboxes" || sb == nil {
		return missing
	}
	if len(parts) == 2 {
		sb["state"] = "destroyed"
		return answer{202, map[string]any{}}
	}
	switch parts[2] {
	case "exec":
		id := fmt.Sprintf("ex_%d", len(f.execs)+1)
		ex := f.nextExec()
		ex.start = time.Now()
		f.execs[id] = ex
		return answer{201, map[string]any{"exec_id": id}}
	case "fs":
		_, name, _ := strings.Cut(r.path, "/fs")
		if r.method == "DELETE" {
			if _, ok := f.files[name]; !ok {
				return missing
			}
			delete(f.files, name)
			return answer{200, map[string]any{}}
		}
		var old []byte
		if r.query["append"] == "true" {
			old = f.files[name]
		}
		f.files[name] = append(old[:len(old):len(old)], r.body...)
		return answer{201, map[string]any{}}
	case "ports":
		return answer{200, map[string]any{"url": "http://preview", "token": "pt_1"}}
	case "tokens":
		if r.method == "DELETE" {
			return answer{204, nil}
		}
		return answer{201, map[string]any{"token": "tok_1"}}
	case "pause", "resume":
		return answer{200, sb}
	case "snapshots":
		return answer{201, map[string]any{"id": "snap_1"}}
	}
	return missing
}

func (f *fake) page(field string, rows []any, r request) answer {
	start, _ := strconv.Atoi(r.query["cursor"])
	limit, _ := strconv.Atoi(r.query["limit"])
	if limit == 0 {
		limit = 100
	}
	end := min(len(rows), start+min(limit, f.pageCap))
	out := map[string]any{field: rows[start:end]}
	if end < len(rows) {
		out["next_cursor"] = strconv.Itoa(end)
	}
	return answer{200, out}
}

func (f *fake) get(r request) answer {
	missing := apiErr(404, "not_found", "no GET "+r.path)
	parts := strings.Split(r.path, "/")[2:]
	switch r.path {
	case "/v1/sandboxes":
		rows := []any{}
		for _, sb := range f.sandboxes {
			if u := r.query["external_user_id"]; u == "" || sb["external_user_id"] == u {
				rows = append(rows, sb)
			}
		}
		return f.page("sandboxes", rows, r)
	case "/v1/events":
		return f.page("events", []any{map[string]any{"id": "a"}, map[string]any{"id": "b"}, map[string]any{"id": "c"}}, r)
	case "/v1/usage":
		return f.page("rows", []any{map[string]any{"group": "a"}, map[string]any{"group": "b"}, map[string]any{"group": "c"}}, r)
	case "/v1/templates":
		return f.page("templates", []any{map[string]any{"id": "tpl_1", "name": "demo"}}, r)
	case "/v1/usage/invoice":
		return answer{200, map[string]any{"total_cents": 12, "period_start": r.query["from"]}}
	}
	if parts[0] == "execs" {
		ex := f.execs[parts[1]]
		if ex == nil {
			return missing
		}
		state := "running"
		if ex.finished() {
			state = "exited"
		}
		return answer{200, map[string]any{"id": parts[1], "state": state, "exit_code": ex.exitCode}}
	}
	sb := f.sandbox(parts[1])
	if parts[0] != "sandboxes" || sb == nil {
		return missing
	}
	if len(parts) == 2 {
		return answer{200, sb}
	}
	_, name, _ := strings.Cut(r.path, "/fs")
	if r.query["list"] == "true" {
		prefix := strings.TrimSuffix(name, "/") + "/"
		var names []string
		for file := range f.files {
			if rest, ok := strings.CutPrefix(file, prefix); ok {
				names = append(names, rest)
			}
		}
		sort.Strings(names)
		entries := []DirEntry{}
		left := 0
		for _, n := range names {
			if f.fsPaging && n <= r.query["after"] {
				continue
			}
			left++
			if len(entries) < f.pageCap {
				entries = append(entries, DirEntry{Name: n, Size: 1})
			}
		}
		return answer{200, map[string]any{"entries": entries, "truncated": left > len(entries), "count": len(names)}}
	}
	data, ok := f.files[name]
	if !ok {
		return missing
	}
	offset, _ := strconv.Atoi(r.query["offset"])
	data = data[min(offset, len(data)):]
	if n, _ := strconv.Atoi(r.query["length"]); n > 0 {
		data = data[:min(n, len(data))]
	}
	return answer{200, data}
}

func (f *fake) stream(w http.ResponseWriter, hr *http.Request, r request) {
	f.mu.Lock()
	f.requests = append(f.requests, r)
	ex := f.execs[strings.Split(r.path, "/")[3]]
	if len(ex.statuses) > 0 {
		status := ex.statuses[0]
		ex.statuses = ex.statuses[1:]
		f.mu.Unlock()
		if ex.retryAfter != "" {
			w.Header().Set("Retry-After", ex.retryAfter)
		}
		send(w, apiErr(status, "refused", "stream refused"))
		return
	}
	budget := 1 << 40
	if len(ex.cuts) > 0 {
		budget, ex.cuts = ex.cuts[0], ex.cuts[1:]
	}
	f.mu.Unlock()

	flush := func() { w.(http.Flusher).Flush() }
	w.WriteHeader(200)
	flush()
	// emit reports whether the connection is still open.
	emit := func(event string) bool {
		if len(event) < budget {
			budget -= len(event)
			io.WriteString(w, event)
			flush()
			return true
		}
		io.WriteString(w, event[:budget])
		flush()
		if budget%2 == 1 { // odd cuts reset the connection, even ones close it cleanly
			panic(http.ErrAbortHandler)
		}
		return false
	}
	offset, _ := strconv.Atoi(r.query["offset"])
	chunk := ex.chunk
	if chunk == 0 {
		chunk = 32 << 10
	}
	for live := true; live; {
		f.mu.Lock()
		live = !ex.finished() // read before the log, so nothing after it is missed
		log, code, state, ready := ex.log, ex.exitCode, ex.state, !ex.wantsStdin || ex.done
		f.mu.Unlock()
		for ready && offset < len(log) {
			raw := log[offset:min(len(log), offset+chunk)]
			offset += len(raw)
			ev := fmt.Sprintf(": ping\n\nevent: output.b64\nid: %d\ndata: %s\n\n", offset, base64.StdEncoding.EncodeToString(raw))
			if f.legacy {
				ev = fmt.Sprintf("id: %d\nevent: output\ndata: %s\n\n", offset, strings.ReplaceAll(string(raw), "\n", `\n`))
			}
			if !emit(ev) {
				return
			}
		}
		if live {
			select {
			case <-hr.Context().Done():
				return
			case <-time.After(10 * time.Millisecond):
			}
			continue
		}
		if state == "" {
			state = "exited"
		}
		emit(fmt.Sprintf("id: %d\nevent: exit\ndata: {\"exit_code\":%d,\"state\":%q}\n\n", offset, code, state))
	}
}
