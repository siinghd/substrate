package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Made up for this test; they open nothing else.
const (
	e2eTenantKey = "sk_e2e_only_0123456789abcdef0123456789abcdef"
	e2eAdminKey  = "ak_e2e_only_0123456789abcdef0123456789abcdef"
	e2eJWTSecret = "e2e_only_0123456789abcdef0123456789abcdef"
	e2eDomain    = "preview.test"
)

// e2eNode is the real binary with a production-like setup: no development mode,
// a prebuilt agent and no Go toolchain in reach. Only the tier is weaker, as the
// others need root.
type e2eNode struct {
	t                          *testing.T
	bin, config, dataDir       string
	apiAddr, gwAddr, statsAddr string
	roots                      *x509.CertPool
	proc                       *exec.Cmd
	exited                     chan error
	logPath                    string
	requests                   atomic.Int64
}

func newE2ENode(t *testing.T) *e2eNode {
	t.Helper()
	// Not t.TempDir: with this test's name in it the agent sockets would be
	// over the limit for unix socket paths.
	dir, err := os.MkdirTemp("", "noded")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	build := exec.Command("go", "build", "-o", dir+"/", ".", "../shim")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	n := &e2eNode{t: t, bin: dir + "/noded", config: dir + "/noded.yaml", dataDir: dir + "/data", logPath: dir + "/log",
		apiAddr: freeAddr(t), gwAddr: freeAddr(t), statsAddr: freeAddr(t)}
	n.roots = writeCert(t, dir+"/cert.pem", dir+"/key.pem")
	writeFile(t, n.config, fmt.Sprintf(`
mode: standalone
node: {data_dir: %s, mem_total_mib: 4096}
api: {listen: "%s", metrics_listen: "%s", shutdown_grace_secs: 20}
gateway:
  enabled: true
  listen: "%s"
  base_domain: %s
  allow_process_tier_previews: true
  tls_cert: %s/cert.pem
  tls_key: %s/key.pem
driver: {name: process, allow_process: true, agent_bin: %s/shim}
backup: {enabled: true, dir: %s/backups, interval_mins: 60, keep: 3}
`, n.dataDir, n.apiAddr, n.statsAddr, n.gwAddr, e2eDomain, dir, dir, dir, dir), 0o600)
	t.Cleanup(func() {
		if n.proc != nil {
			n.proc.Process.Kill()
			<-n.exited
		}
		if t.Failed() {
			if out, err := os.ReadFile(n.logPath); err == nil {
				t.Logf("noded's log:\n%s", out)
			}
		}
	})
	return n
}

func (n *e2eNode) env() []string {
	return []string{"PATH=/usr/bin:/bin", "HOME=" + filepath.Dir(n.config), "SUBSTRATE_API_KEY=" + e2eTenantKey,
		"SUBSTRATE_ADMIN_KEY=" + e2eAdminKey, "SUBSTRATE_JWT_SECRET=" + e2eJWTSecret}
}

func (n *e2eNode) start() {
	n.t.Helper()
	log, err := os.OpenFile(n.logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		n.t.Fatal(err)
	}
	defer log.Close()
	cmd := exec.Command(n.bin, "--config", n.config)
	cmd.Env, cmd.Stdout, cmd.Stderr = n.env(), log, log
	if err := cmd.Start(); err != nil {
		n.t.Fatal(err)
	}
	n.proc, n.exited = cmd, make(chan error, 1)
	go func() { n.exited <- cmd.Wait() }()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if resp, err := http.Get("http://" + n.apiAddr + "/readyz"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		select {
		case err := <-n.exited:
			n.proc = nil
			n.t.Fatalf("noded exited at start: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			n.t.Fatal("noded did not become ready")
		}
	}
}

// signal stops noded and returns how it exited.
func (n *e2eNode) signal(sig os.Signal, within time.Duration) error {
	n.t.Helper()
	if err := n.proc.Process.Signal(sig); err != nil {
		n.t.Fatal(err)
	}
	select {
	case err := <-n.exited:
		n.proc = nil
		return err
	case <-time.After(within):
		n.t.Fatalf("still running %s after %s", within, sig)
		return nil
	}
}

func (n *e2eNode) request(key, method, path string, body any) *http.Response {
	n.t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		n.t.Fatal(err)
	}
	req, err := http.NewRequest(method, "http://"+n.apiAddr+path, bytes.NewReader(payload))
	if err != nil {
		n.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Idempotency-Key", fmt.Sprintf("e2e-%d", n.requests.Add(1)))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		n.t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp
}

// call expects success and decodes the answer into out.
func (n *e2eNode) call(key, method, path string, body, out any) {
	n.t.Helper()
	resp := n.request(key, method, path, body)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		n.t.Fatal(err)
	}
	if resp.StatusCode >= 300 {
		n.t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, raw)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			n.t.Fatalf("%s %s: %v in %s", method, path, err, raw)
		}
	}
}

func (n *e2eNode) waitRunning(id string) {
	n.t.Helper()
	var sb struct {
		State string `json:"state"`
	}
	waitFor(n.t, "sandbox to run", func() bool {
		n.call(e2eTenantKey, "GET", "/v1/sandboxes/"+id, nil, &sb)
		return sb.State == "running"
	})
}

func (n *e2eNode) startExec(id string, env map[string]string, argv ...string) string {
	n.t.Helper()
	path, body := "/v1/sandboxes/"+id+"/exec", map[string]any{"argv": argv, "env": env}
	// Just after a crash the record still says "running" while the machine is
	// being started again. The API answers 409 until then and asks for a retry.
	waitFor(n.t, "the sandbox's machine", func() bool {
		resp := n.request(e2eTenantKey, "POST", path, map[string]any{"argv": []string{"true"}})
		resp.Body.Close()
		return resp.StatusCode != http.StatusConflict
	})
	var ex struct {
		ID string `json:"exec_id"`
	}
	n.call(e2eTenantKey, "POST", path, body, &ex)
	return ex.ID
}

// run returns the event stream of a command that ends by itself.
func (n *e2eNode) run(id string, argv ...string) string {
	n.t.Helper()
	resp := n.request(e2eTenantKey, "GET", "/v1/execs/"+n.startExec(id, nil, argv...)+"/stream?offset=0", nil)
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		n.t.Fatal(err)
	}
	return string(out)
}

// preview opens a sandbox's site the way a browser does: over TLS, by name.
func (n *e2eNode) preview(id string, port int) (int, string, error) {
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{RootCAs: n.roots},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, n.gwAddr)
		},
	}}
	resp, err := client.Get(fmt.Sprintf("https://%d-%s.%s/", port, id, e2eDomain))
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), err
}

// leftovers lists running processes that belong to this node's data directory.
func (n *e2eNode) leftovers() (out []string) {
	files, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, f := range files {
		// Processes come and go while this reads.
		if cmd, err := os.ReadFile(f); err == nil && bytes.Contains(cmd, []byte(n.dataDir)) {
			out = append(out, string(bytes.ReplaceAll(cmd, []byte{0}, []byte(" "))))
		}
	}
	return out
}

func freeAddr(t *testing.T) string {
	ln := loopback(t)
	defer ln.Close()
	return ln.Addr().String()
}

func writeCert(t *testing.T, certPath, keyPath string) *x509.CertPool {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: e2eDomain},
		DNSNames: []string{"*." + e2eDomain}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	writeFile(t, certPath, string(cert), 0o600)
	writeFile(t, keyPath, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})), 0o600)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(cert)
	return pool
}

func TestRealBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs noded")
	}
	n := newE2ENode(t)
	n.start()

	// A fresh node has to be usable: image, template, sandbox.
	image := filepath.Join(n.dataDir, "artifacts", "templates", "demo")
	if err := os.Mkdir(image, 0o755); err != nil {
		t.Fatalf("no place to put an image: %v", err)
	}
	writeFile(t, filepath.Join(image, "marker.txt"), "from-the-image", 0o644)
	writeFile(t, filepath.Join(image, "app.conf"), "from-the-image", 0o644)
	writeFile(t, filepath.Join(image, "unwanted.txt"), "from-the-image", 0o644)
	n.call(e2eAdminKey, "POST", "/v1/admin/images", map[string]any{"name": "demo", "rootfs_path": image}, nil)
	outside := n.request(e2eAdminKey, "POST", "/v1/admin/images", map[string]any{"name": "host", "rootfs_path": "/etc"})
	outside.Body.Close()
	if outside.StatusCode != http.StatusBadRequest {
		t.Errorf("an image outside the template roots: %d", outside.StatusCode)
	}
	n.call(e2eTenantKey, "POST", "/v1/templates", map[string]any{"name": "demo", "image": "demo"}, nil)
	var sb struct {
		ID string `json:"id"`
	}
	n.call(e2eTenantKey, "POST", "/v1/sandboxes", map[string]any{"template_name": "demo"}, &sb)
	n.waitRunning(sb.ID)
	if out := n.run(sb.ID, "sh", "-c", "cat marker.txt; echo kept > state.txt; echo edited > app.conf; rm unwanted.txt"); !strings.Contains(out, "from-the-image") {
		t.Fatalf("exec output: %s", out)
	}

	// Preview, through the TLS listener.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	site := freeAddr(t)
	_, portText, _ := net.SplitHostPort(site)
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, err := n.preview(sb.ID, port); err != nil || code == http.StatusOK {
		t.Fatalf("a port nobody exposed: %d, %v", code, err)
	}
	n.startExec(sb.ID, map[string]string{"NODED_TEST_SERVE": site}, self)
	n.call(e2eTenantKey, "POST", "/v1/sandboxes/"+sb.ID+"/ports", map[string]any{"port": port, "public": true}, nil)
	waitFor(t, "the preview", func() bool {
		code, body, err := n.preview(sb.ID, port)
		return err == nil && code == http.StatusOK && body == "hello from the sandbox"
	})

	t.Run("metrics", func(t *testing.T) {
		get := func(addr string) (int, string) {
			resp, err := http.Get("http://" + addr + "/metrics")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			return resp.StatusCode, string(body)
		}
		if code, _ := get(n.apiAddr); code == http.StatusOK {
			t.Error("served on the public API")
		}
		waitFor(t, "a verified backup", func() bool {
			_, body := get(n.statsAddr)
			return strings.Contains(body, "\nsubstrate_backup_ok 1") && strings.Contains(body, "\nsubstrate_backup_enabled 1") &&
				strings.Contains(body, "substrate_build_info")
		})
	})
	t.Run("private files", func(t *testing.T) {
		for path, want := range map[string]os.FileMode{n.dataDir: 0o700, databasePath(n.dataDir): 0o600, databasePath(n.dataDir) + "-wal": 0o600} {
			if m := mode(t, path); m != want {
				t.Errorf("%s has mode %o", path, m)
			}
		}
	})
	t.Run("second noded", func(t *testing.T) {
		cmd := exec.Command(n.bin, "--config", n.config)
		cmd.Env = n.env()
		if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "a noded is running") {
			t.Errorf("err %v: %s", err, out)
		}
	})

	snapshots, err := filepath.Glob(filepath.Join(filepath.Dir(n.config), "backups", "substrate-*.db"))
	if err != nil || len(snapshots) != 1 {
		t.Fatalf("snapshots %v, err %v", snapshots, err)
	}
	t.Run("noded backup beside a running node", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "copy.db")
		cmd := exec.Command(n.bin, "backup", "--config", n.config, dest)
		cmd.Env = n.env()
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), dest) {
			t.Fatalf("%v: %s", err, out)
		}
		if orgIDs(t, dest) == "" {
			t.Error("the copy has no organisations")
		}
		n.call(e2eTenantKey, "POST", "/v1/templates", map[string]any{"name": "after-backup"}, nil) // still writable
	})
	restore := func() (string, error) {
		cmd := exec.Command(n.bin, "restore", "--config", n.config, snapshots[0])
		cmd.Env = n.env()
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := restore(); err == nil {
		t.Fatalf("restored under a running node: %s", out)
	}

	// F11, F128: one open stream used up the whole shutdown budget, and the sandboxes
	// were left running without an owner.
	long := n.startExec(sb.ID, nil, "sh", "-c", "echo started; exec sleep 300")
	stream := n.request(e2eTenantKey, "GET", "/v1/execs/"+long+"/stream?offset=0", nil)
	defer stream.Body.Close()
	first := make([]byte, 1)
	if _, err := io.ReadFull(stream.Body, first); err != nil {
		t.Fatal(err)
	}
	begin := time.Now()
	if err := n.signal(syscall.SIGTERM, 60*time.Second); err != nil {
		t.Fatalf("graceful shutdown: %v", err)
	}
	if took := time.Since(begin); took > 15*time.Second {
		t.Errorf("shutdown took %s; the stream held it up", took)
	}
	if rest, _ := io.ReadAll(stream.Body); strings.Contains(string(rest), "event: exit") {
		t.Errorf("the client was told that the command exited: %s", rest)
	}
	if left := n.leftovers(); len(left) != 0 {
		t.Errorf("still running after the shutdown: %v", left)
	}

	// The sandbox comes back with its files, after a clean stop and after a crash.
	n.start()
	n.waitRunning(sb.ID)
	if out := n.run(sb.ID, "cat", "state.txt"); !strings.Contains(out, "kept") {
		t.Fatalf("after a restart: %s", out)
	}
	if out := n.run(sb.ID, "sh", "-c", "cat app.conf; ls"); !strings.Contains(out, "edited") || strings.Contains(out, "unwanted.txt") {
		t.Fatalf("the image was copied over the tenant's files: %s", out)
	}
	var exit *exec.ExitError
	if err := n.signal(syscall.SIGKILL, 10*time.Second); !errors.As(err, &exit) {
		t.Fatalf("kill: %v", err)
	}
	waitFor(t, "orphans of the crash to end", func() bool { return len(n.leftovers()) == 0 })
	n.start()
	n.waitRunning(sb.ID)
	if out := n.run(sb.ID, "cat", "state.txt"); !strings.Contains(out, "kept") {
		t.Fatalf("after a crash: %s", out)
	}

	var younger struct {
		ID string `json:"id"`
	}
	n.call(e2eTenantKey, "POST", "/v1/sandboxes", map[string]any{"template_name": "demo"}, &younger)
	n.waitRunning(younger.ID)
	filesOf := func(id string) string { return filepath.Join(n.dataDir, "sandboxes", id) }
	if _, err := os.Stat(filesOf(younger.ID)); err != nil {
		t.Fatal(err)
	}

	// Restore, from a crash as well: the write-ahead log is still there.
	n.signal(syscall.SIGKILL, 10*time.Second)
	if out, err := restore(); err != nil || !strings.Contains(out, "pre-restore-") {
		t.Fatalf("restore: %v: %s", err, out)
	}
	n.start()
	n.call(e2eTenantKey, "GET", "/v1/templates", nil, nil) // the key is in the snapshot
	if _, err := os.Stat(filesOf(younger.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("files of a sandbox the restored database does not know: %v", err)
	}
	if err := n.signal(syscall.SIGTERM, 60*time.Second); err != nil {
		t.Fatalf("shutdown after the restore: %v", err)
	}
}
