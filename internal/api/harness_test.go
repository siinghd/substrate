package api

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
)

type hdr map[string]string

// call sends one request with a fresh idempotency key unless headers has one.
func (e *attackEnv) call(method, path, body, token string, headers hdr) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Idempotency-Key", fmt.Sprintf("call-%d", freshSeq.Add(1)))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.srv.Routes().ServeHTTP(rec, req)
	return rec
}

func wantStatus(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status || code != "" && extractJSON(rec.Body.String(), "code") != code {
		t.Fatalf("got %d %s; want %d %s", rec.Code, rec.Body, status, code)
	}
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("%v in %s", err, rec.Body)
	}
	return v
}

func (e *attackEnv) template(name string) string {
	e.t.Helper()
	id := "tpl_" + name
	err := e.st.PutTemplate(e.t.Context(), &store.Template{ID: id, ProjectID: "prj_1", Name: name, MemMiB: 512, VCPUs: 1, CreatedAt: timeNow()})
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

// sandbox starts a sandbox and waits until it runs.
func (e *attackEnv) sandbox(extra string) string {
	e.t.Helper()
	rec := e.call("POST", "/v1/sandboxes", `{"template_id":"`+e.template("t")+`"`+extra+`}`, e.apiKey, nil)
	if rec.Code != 201 && rec.Code != 202 {
		e.t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	id := extractJSON(rec.Body.String(), "id")
	waitRunningAttack(e, id)
	return id
}

func execBody(script string) string {
	b, _ := json.Marshal(map[string]any{"argv": []string{"sh", "-c", script}})
	return string(b)
}

func (e *attackEnv) exec(sandboxID, script string) string {
	e.t.Helper()
	rec := e.call("POST", "/v1/sandboxes/"+sandboxID+"/exec", execBody(script), e.apiKey, nil)
	wantStatus(e.t, rec, 201, "")
	return extractJSON(rec.Body.String(), "exec_id")
}

// waitExec waits for the end of an exec and returns its state and exit code.
func (e *attackEnv) waitExec(id string) (string, int) {
	e.t.Helper()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		ex := decode[struct {
			State    string `json:"state"`
			ExitCode int    `json:"exit_code"`
		}](e.t, e.call("GET", "/v1/execs/"+id, "", e.apiKey, nil))
		if ex.State != "running" {
			return ex.State, ex.ExitCode
		}
	}
	e.t.Fatalf("exec %s never finished", id)
	return "", 0
}

func (e *attackEnv) serve() string {
	ts := httptest.NewServer(e.srv.Routes())
	e.t.Cleanup(ts.Close)
	return ts.URL
}

type sseEvent struct {
	name, data string
	id         int64
}

// stream reads events until the stream ends or stop returns true.
func (e *attackEnv) stream(url string, headers hdr, stop func(sseEvent) bool) []sseEvent {
	e.t.Helper()
	req, _ := http.NewRequestWithContext(e.t.Context(), "GET", url, nil)
	req.Header.Set("Authorization", "Bearer "+e.apiKey)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		e.t.Fatalf("stream: %d", resp.StatusCode)
	}
	var events []sseEvent
	var ev sseEvent
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		field, value, _ := strings.Cut(sc.Text(), ": ")
		switch {
		case sc.Text() == "":
			events = append(events, ev)
			if stop != nil && stop(ev) {
				return events
			}
			ev = sseEvent{}
		case field == "event":
			ev.name = value
		case field == "data":
			ev.data = value
		case field == "id":
			ev.id, _ = strconv.ParseInt(value, 10, 64)
		case field == "":
			ev.name = ":" + value
		}
	}
	return events
}

func decodeOutput(t *testing.T, events []sseEvent) string {
	t.Helper()
	var out []byte
	for _, ev := range events {
		if ev.name != "output.b64" {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(ev.data)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b...)
	}
	return string(out)
}
