package deploy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// `install.sh --role both` puts a node and a cell on one machine. An address in
// both examples, commented out or not, stops whichever service starts second.
func TestExampleConfigsShareNoAddress(t *testing.T) {
	address := regexp.MustCompile(`listen\w*: *([0-9.]+:\d+)`)
	seen := map[string]string{}
	for _, file := range []string{"systemd/substrate-noded.yaml.example", "systemd/substrate-cell.yaml.example"} {
		found := address.FindAllStringSubmatch(read(t, file), -1)
		if len(found) < 3 {
			t.Fatalf("%s: found only the addresses %v", file, found)
		}
		for _, m := range found {
			if other, taken := seen[m[1]]; taken {
				t.Errorf("%s is in %s and in %s", m[1], other, file)
			}
			seen[m[1]] = file
		}
	}
}

func nginxExample(t *testing.T) string {
	t.Helper()
	m := regexp.MustCompile("(?s)```nginx\n(.*?)```").FindStringSubmatch(read(t, "../docs/INSTALL.md"))
	if m == nil {
		t.Fatal("INSTALL.md has no nginx example")
	}
	return m[1]
}

// nginx's defaults refuse bodies above 1 MiB and collect whole requests and
// responses, so every location that forwards has to turn them off.
func TestNginxExampleStreams(t *testing.T) {
	proxied := 0
	for _, location := range strings.Split(nginxExample(t), "location ")[1:] {
		if !strings.Contains(location, "proxy_pass ") {
			continue
		}
		proxied++
		for _, want := range []string{"client_max_body_size 0;", "proxy_buffering off;", "proxy_request_buffering off;"} {
			if !strings.Contains(location, want) {
				t.Errorf("a location lacks %q:\n%s", want, location)
			}
		}
	}
	if proxied != 2 {
		t.Errorf("%d locations forward, want the API and the previews", proxied)
	}
}

// Runs the example in a real nginx of its own, with other ports and paths.
func TestNginxExample(t *testing.T) {
	for _, tool := range []string{"nginx", "openssl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	// With X-Early it leaves the response open after the first bytes, which arrive
	// only if nothing in between collects them.
	first := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Early") != "" {
			io.WriteString(w, "early")
			w.(http.Flusher).Flush()
			<-first
			return
		}
		n, _ := io.Copy(io.Discard, r.Body)
		fmt.Fprint(w, n)
	}))
	defer backend.Close()
	upstream := strings.TrimPrefix(backend.URL, "http://")

	dir := t.TempDir()
	cert, key, front := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), freeAddr(t)
	if out, err := exec.Command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
		"-nodes", "-subj", "/CN=test", "-days", "1", "-keyout", key, "-out", cert).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	site := replaceAll(t, nginxExample(t), [][2]string{
		{"listen 443 ssl", "listen " + front + " ssl"},
		{"127.0.0.1:8080", upstream}, {"127.0.0.1:8081", upstream},
		{"/etc/ssl/api.example.com/fullchain.pem", cert}, {"/etc/ssl/api.example.com/privkey.pem", key},
		{"/etc/ssl/run.example.com/fullchain.pem", cert}, {"/etc/ssl/run.example.com/privkey.pem", key},
	})
	var conf strings.Builder
	fmt.Fprintf(&conf, "daemon off; pid %s/pid; error_log stderr;\nevents {}\nhttp {\naccess_log off;\n", dir)
	for _, temp := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		fmt.Fprintf(&conf, "%s_temp_path %s/%s;\n", temp, dir, temp)
	}
	put(t, filepath.Join(dir, "nginx.conf"), conf.String()+site+"}\n")

	var log bytes.Buffer
	nginx := exec.Command("nginx", "-p", dir, "-c", filepath.Join(dir, "nginx.conf"))
	nginx.Stdout, nginx.Stderr = &log, &log
	if err := nginx.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- nginx.Wait() }()
	defer func() {
		_ = nginx.Process.Signal(os.Interrupt)
		<-stopped
	}()

	// curl, to send the name of a host that does not resolve.
	request := func(host, path string, args ...string) (string, error) {
		_, port, _ := strings.Cut(front, ":")
		args = append(args, "-ksS", "--max-time", "20", "--resolve", host+":"+port+":127.0.0.1", "https://"+host+":"+port+path)
		out, err := exec.Command("curl", args...).CombinedOutput()
		return string(out), err
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, err := request("api.example.com", "/"); err == nil {
			break
		}
		select {
		case err := <-stopped:
			stopped <- err
			t.Fatalf("nginx does not run with the example: %v\n%s", err, log.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("nginx does not answer")
		}
	}

	body := filepath.Join(dir, "body")
	put(t, body, strings.Repeat("x", 2<<20))
	hosts := []string{"api.example.com", "8080-sb_1.run.example.com"}
	for _, host := range hosts {
		if out, err := request(host, "/v1/upload", "--data-binary", "@"+body); err != nil || out != fmt.Sprint(2<<20) {
			t.Errorf("%s: a 2 MiB upload got %q, %v", host, out, err)
		}
	}
	if out, err := request("api.example.com", "/metrics", "-o", os.DevNull, "-w", "%{http_code}"); err != nil || out != "404" {
		t.Errorf("/metrics answers %s, %v", out, err)
	}
	for _, host := range hosts {
		_, port, _ := strings.Cut(front, ":")
		cmd := exec.Command("curl", "-ksSN", "--max-time", "5", "-H", "X-Early: 1",
			"--resolve", host+":"+port+":127.0.0.1", "https://"+host+":"+port+"/v1/stream")
		if out, _ := cmd.Output(); string(out) != "early" {
			t.Errorf("%s: got %q while the response was still open", host, out)
		}
	}
	close(first)
}

// Runs the command from the first lines of the file against a stand-in for the
// cell that knows the keys of the file.
func TestComposeEnrolCommand(t *testing.T) {
	text := read(t, "docker/compose.dev.yaml")
	m := regexp.MustCompile(`(?m)^#   (SUBSTRATE_URL=(?:.*\\\n#)*.*)$`).FindStringSubmatch(text)
	if m == nil {
		t.Fatal("the file does not say how to get a token")
	}
	var compose struct {
		Services map[string]struct {
			Environment map[string]string
			Ports       []string
		}
	}
	if err := yaml.Unmarshal([]byte(text), &compose); err != nil {
		t.Fatal(err)
	}
	cell := compose.Services["cell"]
	if !slices.Contains(cell.Ports, "127.0.0.1:8090:8090") {
		t.Errorf("the cell is published at %v", cell.Ports)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Shared bool }
		err := json.NewDecoder(r.Body).Decode(&body)
		if r.Method+" "+r.URL.Path != "POST /v1/admin/enroll-tokens" || err != nil || !body.Shared ||
			r.Header.Get("Authorization") != "Bearer "+cell.Environment["SUBSTRATE_ADMIN_KEY"] {
			http.Error(w, "{}", http.StatusBadRequest)
			return
		}
		io.WriteString(w, `{"id":"et_1","token":"set_1"}`)
	}))
	defer server.Close()

	bin := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "subctl"), "../cmd/subctl")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	script := replaceAll(t, strings.ReplaceAll(m[1], "\n#", "\n"), [][2]string{{"http://127.0.0.1:8090", server.URL}})
	cmd := exec.Command("sh", "-e", "-c", script)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil || string(out) != "set_1\n" {
		t.Errorf("%s\ngot %q, %v", script, out, err)
	}
}

// A suite that outgrows its time is stopped half way, and one without a limit
// holds a machine for six hours when it hangs.
func TestTimeBudgets(t *testing.T) {
	makefile := read(t, "../Makefile")
	for _, want := range []string{
		"./internal/vmm/gvisor -run Live -timeout 30m\n",
		"./internal/cell/inttest -tags cell -count=1 -timeout 10m\n",
	} {
		if !strings.Contains(makefile, want) {
			t.Errorf("the Makefile lacks %q", want)
		}
	}
	for line := range strings.Lines(makefile) {
		if strings.Contains(line, "live-test.sh ./") && !strings.Contains(line, " -timeout ") {
			t.Errorf("no -timeout: %s", line)
		}
	}

	files, err := filepath.Glob("../.github/workflows/*.yml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflows: %v", err)
	}
	minutes := map[string]int{}
	for _, file := range files {
		var workflow struct {
			Jobs map[string]struct {
				Uses    string
				Minutes int `yaml:"timeout-minutes"`
			}
		}
		if err := yaml.Unmarshal([]byte(read(t, file)), &workflow); err != nil {
			t.Fatal(err)
		}
		for name, job := range workflow.Jobs {
			minutes[name] = job.Minutes
			if job.Uses == "" && job.Minutes == 0 {
				t.Errorf("%s: job %s has no timeout-minutes", file, name)
			}
		}
	}
	if minutes["gvisor-live"] <= 30 {
		t.Errorf("gvisor-live is stopped after %d minutes, before its tests are", minutes["gvisor-live"])
	}
}
