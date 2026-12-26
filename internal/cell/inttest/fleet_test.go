//go:build cell

package inttest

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
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/cell/pgtest"
	"github.com/substrate-sh/substrate/internal/ids"
)

const (
	// Made up for this test; they open nothing else.
	adminKey  = "ak_inttest_only_0123456789abcdef0123456789abcdef"
	nodeAdmin = "ak_inttest_node_0123456789abcdef0123456789abcdef"
	domain    = "preview.test"
)

// fleet is the real cell and real nodes, each a process of its own, talking TLS.
// Only the isolation tier is weaker than in production, as the others need root.
type fleet struct {
	t                      *testing.T
	dir                    string
	cell                   *process
	cellAddr, previewAddr  string
	metricsAddr            string
	client, previewBrowser *http.Client
}

// process is a binary under test.
type process struct {
	t         *testing.T
	name      string
	args, env []string
	log       string
	cmd       *exec.Cmd
	exited    chan error
}

func (p *process) start() {
	p.t.Helper()
	log, err := os.OpenFile(p.log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		p.t.Fatal(err)
	}
	defer log.Close()
	cmd := exec.Command(p.args[0], p.args[1:]...)
	cmd.Env = append([]string{"PATH=/usr/bin:/bin", "HOME=" + filepath.Dir(p.log)}, p.env...)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		p.t.Fatal(err)
	}
	p.cmd, p.exited = cmd, make(chan error, 1)
	go func() { p.exited <- cmd.Wait() }()
}

// stop is a no-op for a process that does not run.
func (p *process) stop(sig os.Signal) error {
	if p.cmd == nil {
		return nil
	}
	p.cmd.Process.Signal(sig)
	defer func() { p.cmd = nil }()
	select {
	case err := <-p.exited:
		return err
	case <-time.After(60 * time.Second):
		p.cmd.Process.Kill()
		<-p.exited
		return fmt.Errorf("%s was still running a minute after %s", p.name, sig)
	}
}

func (p *process) output() string {
	b, err := os.ReadFile(p.log)
	if err != nil {
		return err.Error()
	}
	return string(b)
}

func newFleet(t *testing.T) *fleet {
	t.Helper()
	dsn := pgtest.DSN(t)
	// Not t.TempDir: the agents' unix sockets need a short path.
	dir, err := os.MkdirTemp("", "cell")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	build := exec.Command("go", "build", "-o", dir+"/", "../../../cmd/cell", "../../../cmd/noded", "../../../cmd/shim")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	if out, err := exec.Command(dir+"/cell", "generate-ca", dir).CombinedOutput(); err != nil {
		t.Fatalf("generate-ca: %v\n%s", err, out)
	}
	roots := writeCert(t, dir+"/tls.crt", dir+"/tls.key")

	f := &fleet{t: t, dir: dir, cellAddr: freeAddr(t), previewAddr: freeAddr(t), metricsAddr: freeAddr(t)}
	f.client = &http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	f.previewBrowser = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, f.previewAddr)
		},
	}}
	writeFile(t, dir+"/cell.yaml", fmt.Sprintf(`
mode: cell
api: {metrics_listen: "%[4]s"}
gateway: {enabled: true, listen: "%[3]s", base_domain: %[5]s, tls_cert: %[1]s/tls.crt, tls_key: %[1]s/tls.key}
cell:
  listen_http: "%[2]s"
  tls_cert: %[1]s/tls.crt
  tls_key: %[1]s/tls.key
  node_ca_cert: %[1]s/node-ca.crt
  node_ca_key: %[1]s/node-ca.key
  default_isolation: process
  backup_enabled: false
`, dir, f.cellAddr, f.previewAddr, f.metricsAddr, domain))
	f.cell = &process{t: t, name: "cell", args: []string{dir + "/cell", "--config", dir + "/cell.yaml"}, log: dir + "/cell.log",
		env: []string{"SUBSTRATE_DB_URL=" + dsn, "SUBSTRATE_ADMIN_KEY=" + adminKey,
			"SUBSTRATE_JWT_SECRET=" + strings.Repeat("j", 32), "SUBSTRATE_NODE_SECRET=" + strings.Repeat("n", 32)}}
	t.Cleanup(func() {
		f.cell.stop(os.Kill)
		if t.Failed() {
			t.Logf("the cell's log:\n%s", f.cell.output())
		}
	})
	f.startCell()
	return f
}

func (f *fleet) startCell() {
	f.t.Helper()
	f.cell.start()
	eventually(f.t, 30*time.Second, "the cell to be ready", func() bool {
		resp, err := f.client.Get("https://" + f.cellAddr + "/readyz")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
}

// node is one noded.
type node struct {
	*process
	addr, dataDir string
}

// addNode starts a machine with an enrolment token. orgID is empty for the
// shared fleet.
func (f *fleet) addNode(name, orgID string) *node {
	f.t.Helper()
	ask := map[string]any{"shared": true}
	if orgID != "" {
		ask = map[string]any{"org_id": orgID}
	}
	var token struct{ Token string }
	f.ok(adminKey, "POST", "/v1/admin/enroll-tokens", ask, &token)
	n := f.newNode(name, token.Token)
	n.start()
	return n
}

func (f *fleet) newNode(name, token string) *node {
	f.t.Helper()
	dir := filepath.Join(f.dir, name)
	if err := os.Mkdir(dir, 0o700); err != nil {
		f.t.Fatal(err)
	}
	n := &node{addr: freeAddr(f.t), dataDir: dir + "/data"}
	writeFile(f.t, dir+"/noded.yaml", fmt.Sprintf(`
mode: node
node: {name: %s, data_dir: %s, mem_total_mib: 2048, advertise_addr: "%s"}
api: {listen: "%s", metrics_listen: ""}
gateway: {enabled: true, listen: "%s", base_domain: %s, allow_process_tier_previews: true, public_url: "https://%s"}
driver: {name: process, allow_process: true, agent_bin: %s/shim}
backup: {enabled: false}
cell: {node_ca_cert: %s/tls.crt}
`, name, n.dataDir, n.addr, n.addr, freeAddr(f.t), domain, domain, f.dir, f.dir))
	n.process = &process{t: f.t, name: name, args: []string{f.dir + "/noded", "--config", dir + "/noded.yaml"}, log: dir + "/log",
		env: []string{"SUBSTRATE_CELL_URL=https://" + f.cellAddr, "SUBSTRATE_ENROLL_TOKEN=" + token,
			"SUBSTRATE_ADMIN_KEY=" + nodeAdmin, "SUBSTRATE_JWT_SECRET=" + strings.Repeat(name[:1], 32)}}
	f.t.Cleanup(func() {
		n.stop(os.Kill)
		// Sandboxes of a killed node end by themselves; the directory they use must
		// not go first.
		eventually(f.t, 30*time.Second, "the processes of "+name+" to end", func() bool { return !inUse(n.dataDir) })
		if f.t.Failed() {
			f.t.Logf("the log of %s:\n%s", name, n.output())
		}
	})
	return n
}

// inUse reports whether a running process belongs to the data directory.
func inUse(dataDir string) bool {
	files, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, f := range files {
		if cmd, err := os.ReadFile(f); err == nil && bytes.Contains(cmd, []byte(dataDir)) {
			return true
		}
	}
	return false
}

type nodeStatus struct {
	ID, Name, Status string
	OrgID            string `json:"org_id"`
	MemTotalMiB      int    `json:"mem_total_mib"`
	LiveSandboxes    int    `json:"live_sandboxes"`
	Down, Draining   bool
}

func (f *fleet) nodes() map[string]nodeStatus {
	f.t.Helper()
	var out struct{ Nodes []nodeStatus }
	f.ok(adminKey, "GET", "/v1/admin/nodes", nil, &out)
	byName := map[string]nodeStatus{}
	for _, n := range out.Nodes {
		byName[n.Name] = n
	}
	return byName
}

func (f *fleet) waitNode(name string) nodeStatus {
	f.t.Helper()
	eventually(f.t, 40*time.Second, name+" to report", func() bool { return f.nodes()[name].MemTotalMiB > 0 && !f.nodes()[name].Down })
	return f.nodes()[name]
}

// ---- requests ----

func (f *fleet) request(key, method, path, idemKey string, body any) (*http.Response, error) {
	payload, isRaw := body.([]byte)
	if !isRaw && body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return nil, err
		}
	}
	req, err := http.NewRequest(method, "https://"+f.cellAddr+path, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Idempotency-Key", idemKey)
	return f.client.Do(req)
}

func (f *fleet) do(key, method, path string, body any) (int, string) {
	f.t.Helper()
	resp, err := f.request(key, method, path, ids.Idempotency(), body)
	if err != nil {
		f.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		f.t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp.StatusCode, string(out)
}

// ok expects success and decodes the answer into out.
func (f *fleet) ok(key, method, path string, body, out any) string {
	f.t.Helper()
	status, text := f.do(key, method, path, body)
	if status >= 300 {
		f.t.Fatalf("%s %s: %d %s", method, path, status, text)
	}
	if out != nil {
		if err := json.Unmarshal([]byte(text), out); err != nil {
			f.t.Fatalf("%s %s: %v in %s", method, path, err, text)
		}
	}
	return text
}

func (f *fleet) refused(key, method, path string, body any, status int, code string) {
	f.t.Helper()
	if got, text := f.do(key, method, path, body); got != status || !strings.Contains(text, code) {
		f.t.Errorf("%s %s: %d %s; want %d %s", method, path, got, text, status, code)
	}
}

// tenant is an organisation with one project, a key and a template.
type tenant struct{ org, project, key, template string }

func (f *fleet) newTenant(name string, maxSandboxes int) tenant {
	f.t.Helper()
	var org, proj, tpl struct{ ID string }
	var key struct{ Key string }
	f.ok(adminKey, "POST", "/v1/admin/orgs", map[string]any{"name": name}, &org)
	f.ok(adminKey, "POST", "/v1/admin/projects", map[string]any{"org_id": org.ID, "name": name, "max_sandboxes": maxSandboxes}, &proj)
	f.ok(adminKey, "POST", "/v1/admin/keys", map[string]any{"org_id": org.ID}, &key)
	if key.Key == "" {
		f.t.Fatal("no key issued")
	}
	f.ok(key.Key, "POST", "/v1/templates", map[string]any{"name": "t", "mem_mib": 64}, &tpl)
	return tenant{org.ID, proj.ID, key.Key, tpl.ID}
}

func (f *fleet) create(who tenant) string {
	f.t.Helper()
	var sb struct{ ID string }
	f.ok(who.key, "POST", "/v1/sandboxes", map[string]any{"template_name": "t"}, &sb)
	f.waitState(who, sb.ID, "running")
	return sb.ID
}

func (f *fleet) sandboxState(who tenant, id string) string {
	f.t.Helper()
	var sb struct{ State string }
	f.ok(who.key, "GET", "/v1/sandboxes/"+id, nil, &sb)
	return sb.State
}

func (f *fleet) waitState(who tenant, id, state string) {
	f.t.Helper()
	eventually(f.t, 40*time.Second, id+" to be "+state, func() bool { return f.sandboxState(who, id) == state })
}

func (f *fleet) exec(key, sandbox string, env map[string]string, argv ...string) string {
	f.t.Helper()
	var ex struct {
		ID string `json:"exec_id"`
	}
	f.ok(key, "POST", "/v1/sandboxes/"+sandbox+"/exec", map[string]any{"argv": argv, "env": env}, &ex)
	return ex.ID
}

// ---- helpers ----

func eventually(t *testing.T, within time.Duration, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(within); !ok(); time.Sleep(200 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("waited %s in vain for %s", within, what)
		}
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// writeCert stands in for the public certificate of the cell and its previews.
func writeCert(t *testing.T, certPath, keyPath string) *x509.CertPool {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: domain},
		DNSNames: []string{"*." + domain}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	writeFile(t, certPath, string(cert))
	writeFile(t, keyPath, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(cert)
	return pool
}
