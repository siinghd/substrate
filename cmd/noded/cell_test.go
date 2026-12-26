package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/cell/link"
	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/store"
)

// fakeCell enrols whoever asks, with the real certificates.
type fakeCell struct {
	*httptest.Server
	ca *link.CA

	mu       sync.Mutex
	enrolled []link.EnrollRequest
	// respond, if set, answers instead.
	respond func(w http.ResponseWriter, r *http.Request) bool
}

const cellMaster = "mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm"

func newFakeCell(t *testing.T) *fakeCell {
	t.Helper()
	cert, key, err := link.GenerateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c := &fakeCell{}
	if c.ca, err = link.ParseCA(cert, key); err != nil {
		t.Fatal(err)
	}
	c.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.respond != nil && c.respond(w, r) {
			return
		}
		var req link.EnrollRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		c.enrolled = append(c.enrolled, req)
		cert, err := c.ca.IssueNode(req.CSR, req.NodeID, 1, req.APIAddr)
		if err != nil {
			t.Error(err)
		}
		json.NewEncoder(w).Encode(link.EnrollResponse{NodeID: req.NodeID, Epoch: 1, Secret: link.NodeSecret(cellMaster, req.NodeID, 1),
			Certificate: cert, CA: string(c.ca.PEM)})
	}))
	t.Cleanup(c.Close)
	return c
}

func (c *fakeCell) config(t *testing.T) *config.Config {
	t.Helper()
	cfg := config.Defaults()
	cfg.Node.DataDir, cfg.Node.ID, cfg.Node.AdvertiseAddr = t.TempDir(), "", "127.0.0.1:8080"
	cfg.Cell.URL, cfg.Cell.EnrollToken = c.URL, "et_one"
	cfg.Cell.NodeCACert = filepath.Join(cfg.Node.DataDir, "cell.crt")
	writeFile(t, cfg.Cell.NodeCACert, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate().Raw})), 0o600)
	return cfg
}

func refuse(status int, code string) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(status)
		io.WriteString(w, `{"code":"`+code+`","message":"no"}`)
		return true
	}
}

func TestJoinCell(t *testing.T) {
	c := newFakeCell(t)
	cfg := c.config(t)
	l, err := joinCell(t.Context(), cfg, testLog(), "kernel")
	if err != nil {
		t.Fatal(err)
	}
	if !ids.ValidNodeID(cfg.Node.ID) || c.enrolled[0].NodeID != cfg.Node.ID || c.enrolled[0].Tier != "kernel" {
		t.Errorf("joined as %q with %+v", cfg.Node.ID, c.enrolled[0])
	}
	if m := mode(t, l.path); m != 0o600 {
		t.Errorf("credentials have mode %o", m)
	}

	// The token is used up; a restart must not need it, nor the cell.
	c.respond = refuse(401, "enroll_token_invalid")
	id := cfg.Node.ID
	cfg.Node.ID = ""
	again, err := joinCell(t.Context(), cfg, testLog(), "kernel")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Node.ID != id || again.assertionSecret() != l.assertionSecret() {
		t.Errorf("restarted as %s, was %s", cfg.Node.ID, id)
	}
	// Neither does a bad new token or an outage take a working node down.
	cfg.Cell.EnrollToken = "et_two"
	for _, status := range []int{401, 503} {
		c.respond = refuse(status, "x")
		if _, err := joinCell(t.Context(), cfg, testLog(), "kernel"); err != nil {
			t.Errorf("a refused second token (%d) stopped the node: %v", status, err)
		}
	}
	// It has sandboxes that the cell placed on this id.
	cfg.Node.ID = ids.Node()
	if _, err := joinCell(t.Context(), cfg, testLog(), "kernel"); err == nil {
		t.Error("the node took another identity")
	}
	writeFile(t, l.path, `{"node_id":`, 0o600)
	cfg.Node.ID = ""
	if _, err := joinCell(t.Context(), cfg, testLog(), "kernel"); err == nil {
		t.Error("unreadable credentials were replaced by a new identity")
	}
}

func TestJoinCellFailures(t *testing.T) {
	c := newFakeCell(t)
	cfg := c.config(t)
	cfg.Cell.EnrollToken = ""
	if _, err := joinCell(t.Context(), cfg, testLog(), "kernel"); err == nil || !strings.Contains(err.Error(), "SUBSTRATE_ENROLL_TOKEN") {
		t.Errorf("no token: %v", err)
	}

	cfg = c.config(t)
	c.respond = refuse(401, "enroll_token_invalid")
	if _, err := joinCell(t.Context(), cfg, testLog(), "kernel"); err == nil || !strings.Contains(err.Error(), "enroll_token_invalid") {
		t.Errorf("a refused token: %v", err)
	}

	// The answer is lost, and the cell is away for a moment. The request that is
	// repeated must show the same id and key, or the token is spent for nothing.
	var keys []string
	c.respond = func(w http.ResponseWriter, r *http.Request) bool {
		var req link.EnrollRequest
		json.NewDecoder(r.Body).Decode(&req)
		hash, err := link.KeyHash(req.CSR)
		if err != nil {
			t.Error(err)
		}
		keys = append(keys, req.NodeID+hash)
		if len(keys) == 1 {
			panic(http.ErrAbortHandler)
		}
		return refuse(401, "stop")(w, r)
	}
	cfg = c.config(t)
	joinCell(t.Context(), cfg, testLog(), "kernel")
	joinCell(t.Context(), cfg, testLog(), "kernel") // after a restart
	if len(keys) != 3 || keys[0] != keys[1] || keys[1] != keys[2] {
		t.Errorf("identities shown: %q", keys)
	}

	cfg = c.config(t)
	c.respond = func(w http.ResponseWriter, r *http.Request) bool {
		var req link.EnrollRequest
		json.NewDecoder(r.Body).Decode(&req)
		json.NewEncoder(w).Encode(link.EnrollResponse{NodeID: req.NodeID, Secret: "s"})
		return true
	}
	if _, err := joinCell(t.Context(), cfg, testLog(), "kernel"); err == nil || !strings.Contains(err.Error(), "allow_plaintext_dev") {
		t.Errorf("without TLS: %v", err)
	}

	cfg = c.config(t)
	cfg.Cell.NodeCACert = ""
	if err := (&cellLink{url: c.URL, log: testLog()}).use(cellCredentials{}); err != nil {
		t.Fatal(err)
	}
	stranger := &cellLink{url: c.URL, log: testLog()}
	stranger.use(cellCredentials{})
	if err := stranger.post(t.Context(), "/v1/node/enroll", http.Header{}, link.EnrollRequest{Token: "et_one"}, nil); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("sent its token to a cell it cannot verify: %v", err)
	}
}

func TestOnlyTheCellSpeaksInItsName(t *testing.T) {
	c := newFakeCell(t)
	cfg := c.config(t)
	l, err := joinCell(t.Context(), cfg, testLog(), "kernel")
	if err != nil {
		t.Fatal(err)
	}
	var visitor string
	api := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "api") })
	previews := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		visitor = r.RemoteAddr
		if r.Header.Get(link.PreviewHeader) != "" {
			t.Error("the credential reached the sandbox")
		}
		io.WriteString(w, "preview")
	})
	// Not httptest: its own certificate would take precedence.
	srv := &http.Server{Handler: l.guard(api, previews), TLSConfig: l.tlsConfig()}
	ln := loopback(t)
	go srv.ServeTLS(ln, "", "")
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(c.ca.PEM)
	client := func(cert *tls.Certificate) *http.Client {
		conf := &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}
		if cert != nil {
			conf.Certificates = []tls.Certificate{*cert}
		}
		return &http.Client{Transport: &http.Transport{TLSClientConfig: conf}}
	}
	cellCert, err := c.ca.ClientCertificate()
	if err != nil {
		t.Fatal(err)
	}
	_, nodeCert, _ := l.current() // as another node of the fleet has one
	cell, node, anybody := client(cellCert), client(nodeCert), client(nil)

	const sandbox = "sb_0123456789abc"
	creds, _, _ := l.current()
	token, err := link.PreviewToken(creds.Secret, sandbox)
	if err != nil {
		t.Fatal(err)
	}
	host := "3000-" + sandbox + ".run.test"
	for name, tc := range map[string]struct {
		client *http.Client
		host   string
		header []string
		want   string
	}{
		"operator":                 {anybody, "", nil, "api"},
		"cell":                     {cell, "", []string{auth.CellAssertionHeader, "x"}, "api"},
		"assertion, no cert":       {anybody, "", []string{auth.CellAssertionHeader, "x"}, "401"},
		"empty assertion, no cert": {anybody, "", []string{auth.CellAssertionHeader, ""}, "401"},
		"assertion from a node":    {node, "", []string{auth.CellAssertionHeader, "x"}, "401"},
		"preview":                  {cell, host, []string{link.PreviewHeader, token, link.PreviewClientHeader, "9.9.9.9"}, "preview"},
		"preview, no cert":         {anybody, host, []string{link.PreviewHeader, token}, "401"},
		"preview, other sandbox":   {cell, "3000-sb_zzzzzzzzzzzzz.run.test", []string{link.PreviewHeader, token}, "401"},
		"preview, forged":          {cell, host, []string{link.PreviewHeader, "x"}, "401"},
	} {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequest("GET", "https://"+ln.Addr().String(), nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = tc.host
			for i := 0; i < len(tc.header); i += 2 {
				req.Header.Set(tc.header[i], tc.header[i+1])
			}
			resp, err := tc.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			got := string(body)
			if resp.StatusCode != 200 {
				got = strings.Fields(resp.Status)[0]
			}
			if got != tc.want {
				t.Errorf("%s, want %s", got, tc.want)
			}
		})
	}
	if visitor != "9.9.9.9:0" {
		t.Errorf("the gateway took the visitor for %q", visitor)
	}
}

// Another machine of the fleet, reached at the cell's address, must not be told
// this node's secrets. Its certificate comes from the same CA and may name that
// address.
func TestANodeIsNotTakenForTheCell(t *testing.T) {
	c := newFakeCell(t)
	key, err := link.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := link.NewCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err := c.ca.IssueNode(csr, ids.Node(), 1, "127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair([]byte(certPEM), key)
	if err != nil {
		t.Fatal(err)
	}
	impostor := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the impostor received the enrolment token")
	}))
	impostor.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	impostor.StartTLS()
	defer impostor.Close()

	cfg := c.config(t)
	cfg.Cell.URL = impostor.URL
	writeFile(t, cfg.Cell.NodeCACert, string(c.ca.PEM), 0o600)
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond) // it keeps trying
	defer cancel()
	if _, err := joinCell(ctx, cfg, testLog(), "kernel"); err == nil {
		t.Error("joined a node")
	}
	// The reason counts: the test would also pass with a certificate that is
	// refused by everybody.
	l := &cellLink{url: impostor.URL, log: testLog(), extraCA: c.ca.PEM}
	if err := l.use(cellCredentials{}); err != nil {
		t.Fatal(err)
	}
	if err := l.post(t.Context(), "/", http.Header{}, nil, nil); err == nil || !strings.Contains(err.Error(), "not the cell") {
		t.Errorf("refused because of %v", err)
	}
}

func TestCertificateIsRenewedInTime(t *testing.T) {
	c := newFakeCell(t)
	l, err := joinCell(t.Context(), c.config(t), testLog(), "kernel")
	if err != nil {
		t.Fatal(err)
	}
	asked := 0
	c.respond = func(w http.ResponseWriter, r *http.Request) bool {
		asked++
		id := r.Header.Get(link.NodeHeader)
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if err := link.VerifyNodeToken(link.NodeSecret(cellMaster, id, 1), id, token); err != nil {
			t.Error(err)
		}
		var req link.RenewRequest
		json.NewDecoder(r.Body).Decode(&req)
		cert, err := c.ca.IssueNode(req.CSR, id, 1, "127.0.0.1:1")
		if err != nil {
			t.Error(err)
		}
		json.NewEncoder(w).Encode(link.RenewResponse{Certificate: cert})
		return true
	}
	_, old, _ := l.current()
	if err := l.renewIfDue(t.Context(), time.Now()); err != nil || asked != 0 {
		t.Errorf("asked %d times for a fresh one, %v", asked, err)
	}
	if err := l.renewIfDue(t.Context(), link.RenewAfter(old.Leaf).Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	served, err := l.tlsConfig().GetCertificate(nil)
	if err != nil || served.Leaf.SerialNumber.Cmp(old.Leaf.SerialNumber) == 0 {
		t.Errorf("still serving the old certificate, %v", err)
	}
	if saved, err := loadCredentials(l.path); err != nil || saved.Certificate != string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: served.Leaf.Raw})) {
		t.Errorf("the new certificate would be lost in a restart: %v", err)
	}
}

// Billing depends on it: nothing may be marked as sent that the cell has not
// taken, except what it will never take.
func TestShipRecords(t *testing.T) {
	c := newFakeCell(t)
	cfg := c.config(t)
	l, err := joinCell(t.Context(), cfg, testLog(), "kernel")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenSQLite(filepath.Join(cfg.Node.DataDir, "n.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	sample := func(id string, at time.Time) store.UsageSample {
		return store.UsageSample{SandboxID: id, TS: at, CPUUS: 1}
	}
	if err := st.InsertUsageSamples(t.Context(), []store.UsageSample{sample("known", now), sample("new", now), sample("gone", now.Add(-2*giveUpAfter))}); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendEvents(t.Context(), []*store.Event{
		{ID: "ev_1", TS: now, OrgID: "o", SandboxID: "known", Type: "running"},
		{ID: "ev_2", TS: now, OrgID: "o", SandboxID: "new", Type: "running"},
		{ID: "ev_3", TS: now, OrgID: "o", Type: "node.started"},
	}); err != nil {
		t.Fatal(err)
	}
	n := &node{log: testLog(), st: st, cell: l}
	left := func() (out []string) {
		usage, err := st.(store.Outbox).UnshippedUsage(t.Context(), 100)
		if err != nil {
			t.Fatal(err)
		}
		events, err := st.(store.Outbox).UnshippedEvents(t.Context(), 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range usage {
			out = append(out, u.SandboxID)
		}
		for _, e := range events {
			out = append(out, e.ID)
		}
		slices.Sort(out)
		return out
	}

	c.respond = refuse(503, "unavailable")
	if err := n.shipRecords(t.Context()); err == nil {
		t.Error("an outage of the cell went unnoticed")
	}
	if got := left(); len(got) != 6 {
		t.Errorf("after a failed report only %v are left", got)
	}
	c.respond = func(w http.ResponseWriter, r *http.Request) bool {
		var rep link.Report
		if err := json.NewDecoder(r.Body).Decode(&rep); err != nil || len(rep.Events) != 2 {
			t.Errorf("report %+v, %v", rep, err)
		}
		json.NewEncoder(w).Encode(link.ReportReply{Unknown: []string{"new", "gone"}})
		return true
	}
	if err := n.shipRecords(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := left(); !slices.Equal(got, []string{"ev_2", "new"}) {
		t.Errorf("left %v, want what may still be accepted later", got)
	}
}

func TestInventoryIsComplete(t *testing.T) {
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "n.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if got, err := inventory(t.Context(), st); err != nil || got == nil {
		t.Errorf("an empty node must say so, not leave it open: %v, %v", got, err)
	}
	now := time.Now()
	for i := range inventoryPage + 5 {
		state := store.StateRunning
		if i == 0 {
			state = store.StateDestroyed
		}
		// Many share a timestamp, as after a burst.
		if err := st.CreateSandbox(t.Context(), &store.Sandbox{ID: ids.Sandbox(), OrgID: "o", ProjectID: "p", State: state, Desired: "running",
			CreatedAt: now.Add(time.Duration(i/500) * time.Second), UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := inventory(t.Context(), st)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, sb := range got {
		seen[sb.ID] = true
	}
	// The cell takes what is missing for destroyed.
	if len(got) != inventoryPage+4 || len(seen) != len(got) {
		t.Errorf("%d entries, %d different; want %d", len(got), len(seen), inventoryPage+4)
	}
}

func TestCredentialsAreReplacedAsAWhole(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cell.json")
	want := cellCredentials{NodeID: "nd_0123456789abc", Key: "k", Secret: "s", Epoch: 3}
	for range 2 {
		if err := saveCredentials(path, want); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := loadCredentials(path); err != nil || got != want {
		t.Errorf("%+v, %v", got, err)
	}
	if files, _ := os.ReadDir(dir); len(files) != 1 {
		t.Errorf("left behind: %v", files)
	}
}
