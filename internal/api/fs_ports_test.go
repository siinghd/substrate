package api

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
)

func TestFsReadRanges(t *testing.T) {
	e := newAttackEnv(t)
	base := "/v1/sandboxes/" + e.sandbox("") + "/fs/"
	wantStatus(t, e.call("PUT", base+"f", "0123456789", e.apiKey, nil), 201, "")
	for q, want := range map[string]string{
		"": "0123456789", "?offset=4": "456789", "?offset=4&length=3": "456", "?length=2": "01",
		"?offset=10": "", "?offset=99": "",
		// Past 1GiB this used to fall back to 0 and return the wrong bytes.
		"?offset=" + strconv.Itoa(3<<30): "",
	} {
		rec := e.call("GET", base+"f"+q, "", e.apiKey, nil)
		if rec.Code != 200 || rec.Body.String() != want {
			t.Errorf("%q: %d %q, want %q", q, rec.Code, rec.Body, want)
		}
		if h := rec.Header(); h.Get("X-Substrate-File-Size") != "10" || h.Get("X-Substrate-Truncated") != "false" {
			t.Errorf("%q: headers %v", q, h)
		}
	}
	for _, q := range []string{"offset=-1", "offset=x", "length=-1", "length=1.5", "offset=99999999999999999999"} {
		wantStatus(t, e.call("GET", base+"f?"+q, "", e.apiKey, nil), 400, "bad_request")
	}
	wantStatus(t, e.call("GET", base+"missing", "", e.apiKey, nil), 404, "fs_error")
	wantStatus(t, e.call("GET", base+"dir%2F..", "", e.apiKey, nil), 400, "is_directory")

	// Uploads are held in memory only while the agent takes them.
	e.srv.fsBytes = &byteBudget{max: 5}
	wantStatus(t, e.call("GET", base+"f", "", e.apiKey, nil), 503, "busy")
	wantStatus(t, e.call("PUT", base+"g", "123456", e.apiKey, nil), 503, "busy")
	wantStatus(t, e.call("PUT", base+"g", "12345", e.apiKey, nil), 201, "")
	if e.srv.fsBytes.used != 0 {
		t.Fatalf("%d bytes never released", e.srv.fsBytes.used)
	}
}

// TestSlowReadersDoNotBlockOthers: file contents used to stay in the shared
// budget until the client had taken them, however long that took.
func TestSlowReadersDoNotBlockOthers(t *testing.T) {
	old := fsSendGrace
	fsSendGrace = time.Second
	t.Cleanup(func() { fsSendGrace = old })
	e := newAttackEnv(t)
	const size, budget = 24 << 20, 160 << 20 // more than socket buffers take
	e.srv.fsBytes = sharedBudget(budget)
	sb := e.sandbox("")
	path := "/v1/sandboxes/" + sb + "/fs/big"
	wantStatus(t, e.call("PUT", path, strings.Repeat("x", size), e.apiKey, nil), 201, "")

	addr := strings.TrimPrefix(e.serve(), "http://")
	for range 10 {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\n\r\n", path, e.apiKey)
	}
	for deadline := time.Now().Add(10 * time.Second); e.srv.fsBytes.inUse() == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no read ever started")
		}
	}
	if held := e.srv.fsBytes.inUse(); held > budget/4 {
		t.Fatalf("one organisation holds %d of %d bytes", held, budget)
	}
	for deadline := time.Now().Add(20 * time.Second); e.srv.fsBytes.inUse() > 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("stalled readers still hold %d bytes", e.srv.fsBytes.inUse())
		}
	}

	// A client that does read gets everything, and can use its connection again.
	for range 2 {
		req, _ := http.NewRequest("GET", "http://"+addr+path, nil)
		req.Header.Set("Authorization", "Bearer "+e.apiKey)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		n, err := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if err != nil || n != size {
			t.Fatalf("read %d bytes, %v", n, err)
		}
	}
}

func TestByteBudgetPerOwner(t *testing.T) {
	b := sharedBudget(100)
	if !b.acquire("a", 25) || b.acquire("a", 1) {
		t.Fatal("one owner may have a quarter")
	}
	if !b.acquire("b", 25) {
		t.Fatal("another owner was refused")
	}
	b.release("a", 25)
	if !b.acquire("a", 25) {
		t.Fatal("released bytes cannot be used again")
	}
}

// TestPaceDeadline: bytes sent quickly must not buy a pause of hours.
func TestPaceDeadline(t *testing.T) {
	now := time.Now()
	if d := time.Until(paceDeadline(now, 64<<20, time.Minute)); d > time.Minute {
		t.Errorf("a client may pause for %s", d)
	}
	if d := time.Until(paceDeadline(now.Add(-time.Hour), bodyMinRate, time.Minute)); d > 0 {
		t.Errorf("a trickle may go on for another %s", d)
	}
}

func TestFsAgentTimeout(t *testing.T) {
	e := newAttackEnv(t)
	path := "/v1/sandboxes/" + e.sandbox("") + "/fs/f"
	wantStatus(t, e.call("PUT", path, "abc", e.apiKey, nil), 201, "")
	old := fsAgentTimeout
	fsAgentTimeout = time.Nanosecond
	t.Cleanup(func() { fsAgentTimeout = old })
	wantStatus(t, e.call("GET", path, "", e.apiKey, nil), 504, "agent_timeout")
	wantStatus(t, e.call("PUT", path, "abc", e.apiKey, nil), 504, "agent_timeout")
	if used := e.srv.fsBytes.inUse(); used != 0 {
		t.Errorf("%d bytes never released", used)
	}
}

func TestLargeFileReadSaysItIsTruncated(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")
	size := int64(maxFsRead + 1000)
	id := e.exec(sb, fmt.Sprintf("truncate -s %d big", size))
	if _, code := e.waitExec(id); code != 0 {
		t.Skip("no truncate(1) here")
	}
	path := "/v1/sandboxes/" + sb + "/fs/big"
	if rec := e.call("GET", path, "", e.apiKey, nil); rec.Code == 404 {
		path = "/v1/sandboxes/" + sb + "/fs/workspace/big"
	}
	rec := e.call("GET", path, "", e.apiKey, nil)
	if rec.Code != 200 || rec.Body.Len() != maxFsRead || rec.Header().Get("X-Substrate-Truncated") != "true" ||
		rec.Header().Get("X-Substrate-File-Size") != strconv.FormatInt(size, 10) {
		t.Fatalf("%d, %d bytes, %v", rec.Code, rec.Body.Len(), rec.Header())
	}
	rec = e.call("GET", path+"?offset="+strconv.Itoa(maxFsRead), "", e.apiKey, nil)
	if rec.Body.Len() != 1000 || rec.Header().Get("X-Substrate-Truncated") != "false" {
		t.Fatalf("rest: %d bytes, %v", rec.Body.Len(), rec.Header())
	}
}

func TestDirectoryListingPages(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")
	const n = 450
	id := e.exec(sb, fmt.Sprintf("i=0; while [ $i -lt %d ]; do : > f$(printf %%04d $i); i=$((i+1)); done; mkdir d; mv f* d; pwd", n))
	if _, code := e.waitExec(id); code != 0 {
		t.Fatal("could not create files")
	}
	dir := "/v1/sandboxes/" + sb + "/fs/d?list=true"
	if rec := e.call("GET", dir, "", e.apiKey, nil); rec.Code == 404 {
		dir = "/v1/sandboxes/" + sb + "/fs/workspace/d?list=true"
	}
	var names []string
	after := ""
	for range 10 {
		rec := e.call("GET", dir+"&after="+after, "", e.apiKey, nil)
		wantStatus(t, rec, 200, "")
		p := decode[struct {
			Entries   []struct{ Name string }
			Truncated bool
			Count     int
		}](t, rec)
		if p.Count != n {
			t.Fatalf("count %d, want the %d in the directory", p.Count, n)
		}
		for _, en := range p.Entries {
			names = append(names, en.Name)
		}
		if !p.Truncated {
			break
		}
		after = names[len(names)-1]
	}
	if len(names) != n {
		t.Fatalf("%d names, want %d", len(names), n)
	}
	for i, name := range names {
		if name != fmt.Sprintf("f%04d", i) {
			t.Fatalf("entry %d is %s", i, name)
		}
	}
}

// ---- ports ----

func TestSandboxShowsItsPorts(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")
	rec := e.call("POST", "/v1/sandboxes/"+sb+"/ports", `{"port":3000}`, e.apiKey, nil)
	wantStatus(t, rec, 201, "")
	token := extractJSON(rec.Body.String(), "token")
	get := e.call("GET", "/v1/sandboxes/"+sb, "", e.apiKey, nil)
	if token == "" || strings.Contains(get.Body.String(), token) {
		t.Fatalf("the access token is shown again: %s", get.Body)
	}
	view := decode[struct{ Ports []portView }](t, get)
	for _, p := range view.Ports {
		if p.Port == 3000 {
			if !p.Exposed || p.Public || p.URL != extractJSON(rec.Body.String(), "url") {
				t.Fatalf("port %+v", p)
			}
			return
		}
	}
	t.Fatalf("port 3000 missing: %s", get.Body)
}

func TestPreviewURL(t *testing.T) {
	for _, tc := range []struct{ public, listen, cert, want string }{
		{"", "127.0.0.1:8081", "", "http://80-sb_1.run.example:8081"},
		{"", ":80", "", "http://80-sb_1.run.example"},
		{"", ":443", "x.pem", "https://80-sb_1.run.example"},
		{"", ":8443", "x.pem", "https://80-sb_1.run.example:8443"},
		{"https://run.example", ":8081", "", "https://80-sb_1.run.example"},
		{"https://run.example:9443", ":8081", "", "https://80-sb_1.run.example:9443"},
	} {
		s := &Server{cfg: DefaultCfgForTest()}
		s.cfg.Gateway.PublicURL, s.cfg.Gateway.Listen, s.cfg.Gateway.TLSCert, s.cfg.Gateway.BaseDomain = tc.public, tc.listen, tc.cert, "run.example"
		if got := s.previewURL("sb_1", 80); got != tc.want {
			t.Errorf("%+v: %s", tc, got)
		}
	}
}

// ---- templates and images ----

func TestTemplatesNameImagesNotPaths(t *testing.T) {
	e := newAttackEnv(t)
	root := t.TempDir()
	e.cfg.Driver.TemplateRoots = []string{root}
	inside := filepath.Join(root, "base")
	outside := t.TempDir()
	if err := os.Mkdir(inside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"base": inside, "outside": outside, "escape": filepath.Join(root, "escape")} {
		if err := e.st.PutImage(t.Context(), &store.Image{ID: "img_" + name, Name: name, RootfsPath: path, CreatedAt: timeNow()}); err != nil {
			t.Fatal(err)
		}
	}
	put := func(fields string) string { return `{"name":"x"` + fields + `}` }
	rec := e.call("POST", "/v1/templates", put(`,"image":"base"`), e.apiKey, nil)
	wantStatus(t, rec, 201, "")
	if extractJSON(rec.Body.String(), "image") != "base" || strings.Contains(rec.Body.String(), root) {
		t.Fatalf("view %s", rec.Body)
	}
	tpl, err := e.st.GetTemplate(t.Context(), extractJSON(rec.Body.String(), "id"))
	if err != nil || tpl.RootfsPath != inside {
		t.Fatalf("stored %+v, %v", tpl, err)
	}

	for fields, want := range map[string][2]any{
		`,"image":"nope"`:                 {400, "bad_request"},
		`,"image":"outside"`:              {409, "image_unavailable"},
		`,"image":"escape"`:               {409, "image_unavailable"},
		`,"rootfs_path":"` + inside + `"`: {403, "host_path_forbidden"},
		`,"kernel_path":"/boot/k"`:        {403, "host_path_forbidden"},
		`,"id":"../../etc"`:               {400, "bad_request"},
		`,"mem_mib":-1`:                   {400, "bad_request"},
		`,"mem_mib":99999999`:             {400, "bad_request"},
		`,"vcpus":1000`:                   {400, "bad_request"},
	} {
		wantStatus(t, e.call("POST", "/v1/templates", put(fields), e.apiKey, nil), want[0].(int), want[1].(string))
	}
}
