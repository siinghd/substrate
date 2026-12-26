//go:build cell

// Package inttest runs the real cell, real nodes and a real Postgres together.
// It needs SUBSTRATE_TEST_DB_URL; see pgtest.
package inttest

import (
	"bufio"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/cell/link"
	"github.com/substrate-sh/substrate/internal/ids"
)

// TestMain doubles as the web server that runs inside a sandbox: no other
// program can be assumed to exist there. /echo speaks after an upgrade, as a
// WebSocket does.
func TestMain(m *testing.M) {
	if addr := os.Getenv("INTTEST_SERVE"); addr != "" {
		http.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "hello from the sandbox") })
		http.HandleFunc("/echo", func(w http.ResponseWriter, _ *http.Request) {
			c, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer c.Close()
			io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			io.Copy(c, rw)
		})
		fmt.Fprintln(os.Stderr, http.ListenAndServe(addr, nil))
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func TestFleet(t *testing.T) {
	f := newFleet(t)
	alice, bob := f.newTenant("alice", 50), f.newTenant("bob", 2)
	status, text := f.do(alice.key, "POST", "/v1/sandboxes", map[string]any{"template_name": "t"})
	if status != 503 || !strings.Contains(text, "no_capacity") {
		t.Fatalf("create without nodes: %d %s", status, text)
	}

	one, two := f.addNode("one", ""), f.addNode("two", "")
	n1, n2 := f.waitNode("one"), f.waitNode("two")

	sb := f.create(alice)

	t.Run("a used token admits nobody else", func(t *testing.T) {
		var token struct{ Token string }
		for _, kv := range one.env {
			if v, ok := strings.CutPrefix(kv, "SUBSTRATE_ENROLL_TOKEN="); ok {
				token.Token = v
			}
		}
		thief := f.newNode("thief", token.Token)
		thief.start()
		select {
		case <-thief.exited:
			thief.cmd = nil
		case <-time.After(30 * time.Second):
			t.Fatal("still trying with a token that was used")
		}
		if out := thief.output(); !strings.Contains(out, "enroll_token_invalid") {
			t.Errorf("the reason is not in the log: %s", out)
		}
		if len(f.nodes()) != 2 {
			t.Errorf("nodes: %v", f.nodes())
		}
	})

	t.Run("exec and stream", func(t *testing.T) {
		ex := f.exec(alice.key, sb, nil, "sh", "-c", "echo first; read x; echo got $x")
		resp, err := f.request(alice.key, "GET", "/v1/execs/"+ex+"/stream?offset=0", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		r := bufio.NewReader(resp.Body)
		// The command waits for input, so this only arrives if nothing buffers.
		readUntil(t, r, "first")
		f.ok(alice.key, "POST", "/v1/execs/"+ex+"/stdin?close=1", []byte("input\n"), nil)
		readUntil(t, r, "got input")
		readUntil(t, r, "event: exit")
		if text := f.ok(alice.key, "GET", "/v1/execs/"+ex, nil, nil); !strings.Contains(text, "exited") {
			t.Errorf("exec: %s", text)
		}
	})

	t.Run("files", func(t *testing.T) {
		big := make([]byte, 20<<20)
		for i := range big {
			big[i] = byte(i % 251)
		}
		for _, name := range []string{"big.bin", "odd%3Fname%20%23100%25", "%C3%BC/nested"} {
			body := []byte("content of " + name)
			if name == "big.bin" {
				body = big
			}
			path := "/v1/sandboxes/" + sb + "/fs/" + name
			f.ok(alice.key, "PUT", path, body, nil)
			if text := f.ok(alice.key, "GET", path, nil, nil); text != string(body) {
				t.Errorf("%s came back with %d bytes instead of %d", name, len(text), len(body))
			}
		}
		f.ok(alice.key, "DELETE", "/v1/sandboxes/"+sb+"/fs/big.bin", nil, nil)
		f.refused(alice.key, "GET", "/v1/sandboxes/"+sb+"/fs/big.bin", nil, 404, "")
	})

	t.Run("ports and previews", func(t *testing.T) { testPreviews(t, f, alice, sb) })

	t.Run("tokens", func(t *testing.T) {
		other := f.create(alice)
		mint := func(scopes ...string) string {
			var tok struct{ Token string }
			f.ok(alice.key, "POST", "/v1/sandboxes/"+sb+"/tokens", map[string]any{"scopes": scopes}, &tok)
			return tok.Token
		}
		files := mint("fs")
		f.ok(files, "PUT", "/v1/sandboxes/"+sb+"/fs/by-token", []byte("x"), nil)
		f.refused(files, "POST", "/v1/sandboxes/"+sb+"/exec", map[string]any{"argv": []string{"true"}}, 403, "scope")
		f.refused(files, "GET", "/v1/sandboxes/"+other+"/fs/x", nil, 401, "")
		f.refused(files, "GET", "/v1/sandboxes", nil, 403, "")
		f.refused(files, "POST", "/v1/sandboxes", map[string]any{"template_name": "t"}, 403, "")

		ex := f.exec(alice.key, sb, nil, "sleep", "60")
		resp, err := f.request(mint("exec"), "GET", "/v1/execs/"+ex+"/stream", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		f.ok(alice.key, "DELETE", "/v1/sandboxes/"+sb+"/tokens", nil, nil)
		f.refused(files, "GET", "/v1/sandboxes/"+sb+"/fs/by-token", nil, 401, "revoked")
		ended := make(chan struct{})
		go func() {
			io.Copy(io.Discard, resp.Body)
			close(ended)
		}()
		select {
		case <-ended:
		case <-time.After(30 * time.Second):
			t.Error("the stream outlived the revocation of its token")
		}
		f.ok(alice.key, "DELETE", "/v1/execs/"+ex, nil, nil)
		f.ok(mint("fs"), "GET", "/v1/sandboxes/"+sb+"/fs/by-token", nil, nil)
		f.ok(alice.key, "DELETE", "/v1/sandboxes/"+other, nil, nil)
		f.waitState(alice, other, "destroyed")
	})

	t.Run("other tenants", func(t *testing.T) { testCrossTenant(t, f, alice, bob, sb) })
	t.Run("nodes trust only the cell", func(t *testing.T) { testNodeTrust(t, f, alice, sb, one, n1.ID) })

	t.Run("quota", func(t *testing.T) {
		var wg sync.WaitGroup
		var mu sync.Mutex
		var created []string
		for range 8 {
			wg.Go(func() {
				resp, err := f.request(bob.key, "POST", "/v1/sandboxes", ids.Idempotency(), map[string]any{"template_name": "t"})
				if err != nil {
					t.Error(err)
					return
				}
				defer resp.Body.Close()
				var out struct{ ID, Code string }
				if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
					t.Error(err)
				}
				mu.Lock()
				defer mu.Unlock()
				if resp.StatusCode == 201 {
					created = append(created, out.ID)
				} else if resp.StatusCode != 402 || out.Code != "quota_exceeded" {
					t.Errorf("%d %s", resp.StatusCode, out.Code)
				}
			})
		}
		wg.Wait()
		if len(created) != 2 {
			t.Fatalf("%d sandboxes with a quota of 2", len(created))
		}
		for _, id := range created {
			f.ok(bob.key, "DELETE", "/v1/sandboxes/"+id, nil, nil)
		}
		eventually(t, 40*time.Second, "the quota to be free again", func() bool {
			status, text := f.do(bob.key, "POST", "/v1/sandboxes", map[string]any{"template_name": "t"})
			if status != 201 && status != 402 {
				t.Fatalf("%d %s", status, text)
			}
			return status == 201
		})
	})

	t.Run("suspension reaches the nodes", func(t *testing.T) {
		id := f.create(bob)
		suspend := func(on bool) {
			f.ok(adminKey, "POST", "/v1/admin/orgs/"+bob.org+"/suspend", map[string]any{"suspended": on, "reason": "unpaid"}, nil)
		}
		suspend(true)
		f.refused(bob.key, "POST", "/v1/sandboxes", map[string]any{"template_name": "t"}, 403, "org_suspended")
		f.refused(bob.key, "POST", "/v1/sandboxes/"+id+"/exec", map[string]any{"argv": []string{"true"}}, 403, "org_suspended")
		eventually(t, 60*time.Second, "the sandbox to be stopped", func() bool { return f.sandboxState(bob, id) != "running" })
		suspend(false)
		eventually(t, 60*time.Second, "the sandbox to be usable again", func() bool {
			status, _ := f.do(bob.key, "GET", "/v1/sandboxes/"+id+"/fs/", nil)
			return status == 200
		})
	})

	t.Run("usage and events reach the bill", func(t *testing.T) {
		eventually(t, 60*time.Second, "events of the node", func() bool {
			return strings.Contains(f.ok(alice.key, "GET", "/v1/events?limit=500", nil, nil), `"running"`)
		})
		eventually(t, 90*time.Second, "usage of the node", func() bool {
			var u struct {
				Rows []struct {
					Seconds float64 `json:"running_seconds"`
				}
			}
			f.ok(alice.key, "GET", "/v1/usage", nil, &u)
			return len(u.Rows) > 0 && u.Rows[0].Seconds > 0
		})
	})

	t.Run("a crash of the cell creates nothing twice", func(t *testing.T) { testCellCrash(t, f, alice, one, two) })

	t.Run("drain", func(t *testing.T) {
		f.ok(adminKey, "POST", "/v1/admin/nodes/"+n1.ID+"/drain", nil, nil)
		before := f.nodes()["one"]
		if !before.Draining {
			t.Fatalf("%+v", before)
		}
		list := func() int { return len(sandboxesOn(t, one, alice.org)) }
		had := list()
		for range 4 {
			f.create(alice)
		}
		if got := list(); got != had {
			t.Errorf("a draining node went from %d to %d sandboxes", had, got)
		}
		f.refused(adminKey, "DELETE", "/v1/admin/nodes/"+n2.ID, nil, 409, "node_in_use")
		f.ok(adminKey, "POST", "/v1/admin/nodes/"+n1.ID+"/drain", map[string]any{"draining": false}, nil)
	})

	t.Run("deleting a template", func(t *testing.T) { testDeleteTemplate(t, f, alice, one, two) })

	t.Run("a customer's own machine", func(t *testing.T) {
		own := f.addNode("own", bob.org)
		n := f.waitNode("own")
		if n.OrgID != bob.org {
			t.Fatalf("%+v", n)
		}
		// Only that machine is left for new sandboxes.
		for _, id := range []string{n1.ID, n2.ID} {
			f.ok(adminKey, "POST", "/v1/admin/nodes/"+id+"/drain", nil, nil)
		}
		f.refused(alice.key, "POST", "/v1/sandboxes", map[string]any{"template_name": "t"}, 503, "no_capacity")
		if text := f.ok(alice.key, "GET", "/v1/nodes", nil, nil); strings.Contains(text, "nd_") {
			t.Errorf("alice sees machines that are not hers: %s", text)
		}
		var mine struct{ Sandboxes []struct{ ID, State string } }
		f.ok(bob.key, "GET", "/v1/sandboxes", nil, &mine)
		for _, s := range mine.Sandboxes {
			f.ok(bob.key, "DELETE", "/v1/sandboxes/"+s.ID, nil, nil)
			f.waitState(bob, s.ID, "destroyed")
		}
		id := f.create(bob)
		if on := sandboxesOn(t, own, bob.org); len(on) != 1 || on[0] != id {
			t.Errorf("on the machine: %v", on)
		}
		if text := f.ok(bob.key, "GET", "/v1/nodes", nil, nil); !strings.Contains(text, n.ID) || strings.Contains(text, n1.ID) {
			t.Errorf("bob sees %s", text)
		}
		for _, id := range []string{n1.ID, n2.ID} {
			f.ok(adminKey, "POST", "/v1/admin/nodes/"+id+"/drain", map[string]any{"draining": false}, nil)
		}
	})

	t.Run("a dead node", func(t *testing.T) {
		var where string
		victim, name := one, "one"
		if on := sandboxesOn(t, one, alice.org); len(on) > 0 {
			where = on[0]
		} else {
			victim, name, where = two, "two", sandboxesOn(t, two, alice.org)[0]
		}
		path := "/v1/sandboxes/" + where + "/fs/kept"
		f.ok(alice.key, "PUT", path, []byte("precious"), nil)
		victim.stop(syscall.SIGKILL)
		// At once, and honestly: not 404, and not a hanging request.
		begin := time.Now()
		f.refused(alice.key, "GET", path, nil, 503, "node_unavailable")
		if took := time.Since(begin); took > 10*time.Second {
			t.Errorf("took %s to say so", took)
		}
		for range 3 {
			f.create(alice) // the other one is still there
		}
		eventually(t, 90*time.Second, "the node to be reported down", func() bool { return f.nodes()[name].Down })
		if resp, err := http.Get("http://" + f.metricsAddr + "/metrics"); err != nil {
			t.Error(err)
		} else {
			defer resp.Body.Close()
			if b, _ := io.ReadAll(resp.Body); !strings.Contains(string(b), `substrate_cell_nodes{status="down"}`) {
				t.Error("no metric about nodes that are down")
			}
		}

		// It comes back with its identity and the tenants' data. The enrolment token
		// is used up, which must not matter.
		eventually(t, 30*time.Second, "the remains of the crash to end", func() bool { return !inUse(victim.dataDir) })
		victim.start()
		eventually(t, 60*time.Second, "the file to be there again", func() bool {
			status, text := f.do(alice.key, "GET", path, nil)
			return status == 200 && text == "precious"
		})
		if n := f.nodes()[name]; n.Down || n.Status != "active" {
			t.Errorf("%+v", n)
		}
	})

	t.Run("a removed node is locked out", func(t *testing.T) {
		gone := sandboxesOn(t, two, alice.org)
		f.ok(adminKey, "DELETE", "/v1/admin/nodes/"+n2.ID+"?force=true", nil, nil)
		if len(gone) > 0 {
			f.refused(alice.key, "POST", "/v1/sandboxes/"+gone[0]+"/exec", map[string]any{"argv": []string{"true"}}, 410, "sandbox_lost")
			if s := f.sandboxState(alice, gone[0]); s != "destroyed" {
				t.Errorf("listed as %s", s)
			}
			if text := f.ok(alice.key, "GET", "/v1/events?limit=500", nil, nil); !strings.Contains(text, `"lost"`) {
				t.Error("the tenant was not told")
			}
		}
		eventually(t, 40*time.Second, "the node to be refused", func() bool { return strings.Contains(two.output(), "node_unauthorized") })
	})

	t.Run("shutdown", func(t *testing.T) {
		if err := one.stop(syscall.SIGTERM); err != nil {
			t.Errorf("node: %v", err)
		}
		if err := f.cell.stop(syscall.SIGTERM); err != nil {
			t.Errorf("cell: %v", err)
		}
	})
}

// A new price in the config file must not reach back: the cell has to note at
// each start what it charges from then on.
func TestPriceChangesAreRecordedAtStartup(t *testing.T) {
	f := newFleet(t)
	var dsn string
	for _, kv := range f.cell.env {
		if v, ok := strings.CutPrefix(kv, "SUBSTRATE_DB_URL="); ok {
			dsn = v
		}
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	recorded := func() (n int) {
		t.Helper()
		if err := db.QueryRow(`SELECT COUNT(*) FROM default_plans`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := recorded(); n != 1 {
		t.Fatalf("%d price lists after the first start", n)
	}
	if err := f.cell.stop(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	conf, err := os.ReadFile(f.dir + "/cell.yaml")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, f.dir+"/cell.yaml", string(conf)+"billing: {cpu_second_nano_cents: 5}\n")
	f.startCell()
	if n := recorded(); n != 2 {
		t.Errorf("%d price lists after a price has changed", n)
	}
	if !strings.Contains(f.cell.output(), "earlier usage keeps the old ones") {
		t.Error("the operator was not told")
	}
}

func readUntil(t *testing.T, r *bufio.Reader, want string) {
	t.Helper()
	found := make(chan error, 1)
	go func() {
		for {
			line, err := r.ReadString('\n')
			if strings.Contains(line, want) {
				err = nil
			} else if err == nil {
				continue
			}
			found <- err
			return
		}
	}()
	select {
	case err := <-found:
		if err != nil {
			t.Fatalf("the stream ended before %q: %v", want, err)
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("%q did not arrive", want)
	}
}

func testPreviews(t *testing.T, f *fleet, who tenant, sb string) {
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
	host := fmt.Sprintf("%d-%s.%s", port, sb, domain)
	get := func() (int, string) {
		resp, err := f.previewBrowser.Get("https://" + host + "/")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(b)
	}
	server := f.exec(who.key, sb, map[string]string{"INTTEST_SERVE": site}, self)
	if status, _ := get(); status == 200 {
		t.Error("a port nobody exposed is open")
	}
	var exposed struct{ URL string }
	ports := "/v1/sandboxes/" + sb + "/ports"
	f.ok(who.key, "POST", ports, map[string]any{"port": port, "public": true}, &exposed)
	if exposed.URL != "https://"+host && exposed.URL != "https://"+host+"/" {
		t.Errorf("url = %s, want one of the cell's gateway", exposed.URL)
	}
	eventually(t, 20*time.Second, "the preview", func() bool {
		status, body := get()
		return status == 200 && body == "hello from the sandbox"
	})

	conn, err := tls.Dial("tcp", f.previewAddr, &tls.Config{RootCAs: f.previewBrowser.Transport.(*http.Transport).TLSClientConfig.RootCAs, ServerName: host})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "GET /echo HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", host)
	r := bufio.NewReader(conn)
	resp, err := http.ReadResponse(r, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %v, %v", resp, err)
	}
	for _, msg := range []string{"ping\n", "pong\n"} {
		io.WriteString(conn, msg)
		if got, err := r.ReadString('\n'); err != nil || got != msg {
			t.Fatalf("echo: %q, %v", got, err)
		}
	}

	f.ok(who.key, "DELETE", ports+"/"+portText, nil, nil)
	if status, _ := get(); status == 200 {
		t.Error("the port is still open after it was closed")
	}
	f.ok(who.key, "DELETE", "/v1/execs/"+server, nil, nil)
}

// testCrossTenant tries every tenant route with a valid key of somebody else.
func testCrossTenant(t *testing.T, f *fleet, victim, thief tenant, sb string) {
	ex := f.exec(victim.key, sb, nil, "sleep", "30")
	secret := "/v1/sandboxes/" + sb + "/fs/secret"
	f.ok(victim.key, "PUT", secret, []byte("alice's"), nil)
	argv := map[string]any{"argv": []string{"rm", "-rf", "."}}
	for _, r := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/v1/sandboxes/" + sb, nil},
		{"DELETE", "/v1/sandboxes/" + sb, nil},
		{"POST", "/v1/sandboxes/" + sb + "/exec", argv},
		{"POST", "/v1/sandboxes/" + sb + "/pause", nil},
		{"POST", "/v1/sandboxes/" + sb + "/resume", nil},
		{"POST", "/v1/sandboxes/" + sb + "/snapshots", nil},
		{"GET", secret, nil},
		{"PUT", secret, []byte("x")},
		{"DELETE", secret, nil},
		{"POST", "/v1/sandboxes/" + sb + "/ports", map[string]any{"port": 3000, "public": true}},
		{"DELETE", "/v1/sandboxes/" + sb + "/ports/3000", nil},
		{"POST", "/v1/sandboxes/" + sb + "/tokens", nil},
		{"DELETE", "/v1/sandboxes/" + sb + "/tokens", nil},
		{"GET", "/v1/execs/" + ex, nil},
		{"GET", "/v1/execs/" + ex + "/stream", nil},
		{"POST", "/v1/execs/" + ex + "/stdin", []byte("x")},
		{"DELETE", "/v1/execs/" + ex, nil},
		{"POST", "/v1/sandboxes", map[string]any{"template_id": victim.template}},
		{"POST", "/v1/sandboxes", map[string]any{"template_name": "t", "project_id": victim.project}},
		{"POST", "/v1/templates", map[string]any{"name": "x", "project_id": victim.project}},
		{"DELETE", "/v1/templates/" + victim.template, nil},
	} {
		f.refused(thief.key, r.method, r.path, r.body, 404, "not_found")
	}
	f.refused(thief.key, "POST", "/v1/templates", map[string]any{"name": "x", "id": victim.template}, 409, "template_id_taken")
	f.refused(thief.key, "POST", "/v1/templates", map[string]any{"name": "x", "rootfs_path": "/"}, 403, "host_path_forbidden")
	for _, path := range []string{"/v1/sandboxes", "/v1/templates", "/v1/events", "/v1/usage", "/v1/usage/invoice", "/v1/usage/egress", "/v1/keys", "/v1/plan", "/v1/nodes"} {
		text := f.ok(thief.key, "GET", path, nil, nil)
		for _, id := range []string{sb, victim.org, victim.project, victim.template} {
			if strings.Contains(text, id) {
				t.Errorf("GET %s of one tenant shows %s of another", path, id)
			}
		}
	}
	var keys struct{ Keys []struct{ ID string } }
	f.ok(victim.key, "GET", "/v1/keys", nil, &keys)
	for _, k := range keys.Keys {
		f.do(thief.key, "DELETE", "/v1/keys/"+k.ID, nil)
	}
	for _, r := range []struct{ method, path string }{
		{"GET", "/v1/admin/nodes"}, {"POST", "/v1/admin/enroll-tokens"}, {"GET", "/v1/admin/orgs"}, {"DELETE", "/v1/admin/nodes/nd_0123456789abc"},
	} {
		f.refused(thief.key, r.method, r.path, nil, 404, "")
	}
	// Out of the own sandbox by an encoded path, with the cell's authority behind it.
	own := f.create(thief)
	for _, path := range []string{"/fs/%2e%2e%2f%2e%2e%2f" + sb + "%2ffs%2fsecret", "/%2e%2e%2f" + sb + "%2ffs%2fsecret"} {
		if status, text := f.do(thief.key, "GET", "/v1/sandboxes/"+own+path, nil); status < 400 {
			t.Errorf("%s: %d %s", path, status, text)
		}
	}
	f.ok(thief.key, "DELETE", "/v1/sandboxes/"+own, nil, nil)
	f.waitState(thief, own, "destroyed")

	// Nothing of it had an effect.
	if text := f.ok(victim.key, "GET", secret, nil, nil); text != "alice's" {
		t.Errorf("the file now holds %q", text)
	}
	if text := f.ok(victim.key, "GET", "/v1/execs/"+ex, nil, nil); !strings.Contains(text, `"running"`) {
		t.Errorf("exec: %s", text)
	}
	f.ok(victim.key, "DELETE", "/v1/execs/"+ex, nil, nil)
}

// testNodeTrust talks to a node directly.
func testNodeTrust(t *testing.T, f *fleet, who tenant, sb string, n *node, nodeID string) {
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	send := func(header ...string) int {
		req, err := http.NewRequest("GET", "https://"+n.addr+"/v1/sandboxes/"+sb, nil)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < len(header); i += 2 {
			req.Header.Set(header[i], header[i+1])
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	// Even with the right secret: without the cell's certificate it is not the cell.
	secret := link.AssertionSecret(link.NodeSecret(strings.Repeat("n", 32), nodeID, 0))
	signed, err := auth.MintCellAssertion(secret, nodeID, auth.CellClaims{OrgID: who.org, Scopes: []string{"*"}}, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for name, header := range map[string][]string{
		"signed, without certificate": {auth.CellAssertionHeader, signed},
		"tenant key":                  {"Authorization", "Bearer " + who.key},
		"organisation header":         {"X-Substrate-Org", who.org},
		"preview":                     {link.PreviewHeader, "x"},
		"nothing":                     nil,
	} {
		if status := send(header...); status != 401 {
			t.Errorf("%s: %d, want 401", name, status)
		}
	}
	if resp, err := http.Get("http://" + n.addr + "/v1/sandboxes"); err == nil {
		resp.Body.Close()
		if resp.StatusCode < 400 {
			t.Error("the node speaks plain HTTP")
		}
	}
}

// sandboxesOn asks the node's own database, as the cell might be wrong.
func sandboxesOn(t *testing.T, n *node, orgID string) (live []string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+n.dataDir+"/substrate.db?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT id FROM sandboxes WHERE org_id = ? AND state NOT IN ('destroying', 'destroyed')`, orgID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		live = append(live, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return live
}

// testDeleteTemplate also looks into the nodes: a copy left there would stop
// their operator from deleting the image.
func testDeleteTemplate(t *testing.T, f *fleet, who tenant, nodes ...*node) {
	var tpl, sb struct{ ID string }
	f.ok(who.key, "POST", "/v1/templates", map[string]any{"name": "short-lived", "mem_mib": 64}, &tpl)
	copies := func() (n int) {
		for _, node := range nodes {
			db, err := sql.Open("sqlite", "file:"+node.dataDir+"/substrate.db?mode=ro&_pragma=busy_timeout(5000)")
			if err != nil {
				t.Fatal(err)
			}
			var found int
			err = db.QueryRow(`SELECT COUNT(*) FROM templates WHERE id = ?`, tpl.ID).Scan(&found)
			db.Close()
			if err != nil {
				t.Fatal(err)
			}
			n += found
		}
		return n
	}
	f.ok(who.key, "POST", "/v1/sandboxes", map[string]any{"template_id": tpl.ID}, &sb)
	f.waitState(who, sb.ID, "running")
	if copies() != 1 {
		t.Fatalf("%d nodes have the template", copies())
	}
	f.refused(who.key, "DELETE", "/v1/templates/"+tpl.ID, nil, 409, "template_in_use")
	f.ok(who.key, "DELETE", "/v1/sandboxes/"+sb.ID, nil, nil)
	f.waitState(who, sb.ID, "destroyed")
	eventually(t, 40*time.Second, "the template to be deleted", func() bool {
		status, text := f.do(who.key, "DELETE", "/v1/templates/"+tpl.ID, nil)
		if status != 204 && status != 409 {
			t.Fatalf("%d %s", status, text)
		}
		return status == 204
	})
	if n := copies(); n != 0 {
		t.Errorf("%d nodes kept it", n)
	}
	f.refused(who.key, "DELETE", "/v1/templates/"+tpl.ID, nil, 404, "not_found")
}

// testCellCrash kills the cell while creates are under way, and lets the clients
// do what SDKs do: repeat with the same key.
func testCellCrash(t *testing.T, f *fleet, who tenant, nodes ...*node) {
	running := func() map[string]bool {
		all := map[string]bool{}
		for _, n := range nodes {
			for _, id := range sandboxesOn(t, n, who.org) {
				all[id] = true
			}
		}
		return all
	}
	before := running()
	const creates = 8
	keys := make([]string, creates)
	results := make([]string, creates)
	attempt := func(i int) bool {
		resp, err := f.request(who.key, "POST", "/v1/sandboxes", keys[i], map[string]any{"template_name": "t"})
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		var out struct{ ID, Code string }
		if json.NewDecoder(resp.Body).Decode(&out) != nil || resp.StatusCode != 201 {
			return false
		}
		if results[i] != "" && results[i] != out.ID {
			t.Errorf("one key gave %s and %s", results[i], out.ID)
		}
		results[i] = out.ID
		return true
	}
	var wg sync.WaitGroup
	for i := range creates {
		keys[i] = ids.Idempotency()
		wg.Go(func() {
			time.Sleep(time.Duration(i) * 15 * time.Millisecond)
			attempt(i)
		})
	}
	time.Sleep(90 * time.Millisecond)
	f.cell.stop(syscall.SIGKILL)
	wg.Wait()
	f.startCell()
	for i := range creates {
		eventually(t, 4*time.Minute, "create "+strconv.Itoa(i), func() bool { return attempt(i) })
		attempt(i) // and once more for the replay
	}
	fresh := map[string]bool{}
	for _, id := range results {
		fresh[id] = true
	}
	if len(fresh) != creates {
		t.Errorf("%d sandboxes for %d keys", len(fresh), creates)
	}
	after := running()
	for id := range after {
		if !before[id] && !fresh[id] {
			t.Errorf("%s runs, but no client was told about it", id)
		}
	}
	for id := range fresh {
		if !after[id] {
			t.Errorf("%s does not run", id)
		}
		f.ok(who.key, "DELETE", "/v1/sandboxes/"+id, nil, nil)
	}
}
