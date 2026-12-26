package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"gopkg.in/yaml.v3"

	"github.com/substrate-sh/substrate/internal/api"
	"github.com/substrate-sh/substrate/internal/billing"
	"github.com/substrate-sh/substrate/internal/cell"
	"github.com/substrate-sh/substrate/internal/cell/link"
	"github.com/substrate-sh/substrate/internal/cell/pgtest"
	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/store"
)

const (
	adminKey  = "ak_unit_only_0123456789abcdef0123456789abcdef"
	tenantKey = "sk_unit_only_0123456789abcdef0123456789abcdef"
)

// testRoutes is the cell's API on SQLite. It has no node registry, so a request
// must not get past the credential check to anything that needs one.
func testRoutes(t *testing.T) *http.ServeMux {
	t.Helper()
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "cell.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := logging.New("error")
	if err := bootstrap(t.Context(), st, tenantKey, log); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.API.AdminKey, cfg.API.JWTSecret = adminKey, strings.Repeat("j", 32)
	cfg.Cell.NodeSecret, cfg.Cell.AllowPlaintextDev = strings.Repeat("n", 32), true
	cfg.Limits.MaxRateRPS = 0
	local := api.NewServer(cfg, log, st, nil).Routes()
	srv, err := cell.NewServer(cfg, log, st, nil, nil, local)
	if err != nil {
		t.Fatal(err)
	}
	return routes(srv, local).(*http.ServeMux)
}

type operation struct{ method, path string }

// documented lists the operations of the API reference.
func documented(t *testing.T) []operation {
	t.Helper()
	b, err := os.ReadFile("../../docs/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]yaml.Node
	}
	if err := yaml.Unmarshal(b, &spec); err != nil {
		t.Fatal(err)
	}
	var out []operation
	for path, methods := range spec.Paths {
		for m := range methods {
			if method := strings.ToUpper(m); strings.Contains(" GET PUT POST DELETE ", " "+method+" ") {
				path := strings.NewReplacer("{port}", "3000", "{path}", "x", "{id}", "xx_0123456789abc").Replace(path)
				out = append(out, operation{method, path})
			}
		}
	}
	if len(out) < 40 {
		t.Fatalf("only %d operations found", len(out))
	}
	return out
}

// Clients use one API for a node and a cell. What the cell cannot do must say so.
func TestEveryDocumentedRouteIsAnswered(t *testing.T) {
	mux := testRoutes(t)
	for _, op := range documented(t) {
		if _, pattern := mux.Handler(httptest.NewRequest(op.method, op.path, nil)); pattern == "" {
			t.Errorf("%s %s is not a route of the cell", op.method, op.path)
		}
	}
}

func TestEveryRouteNeedsItsCredential(t *testing.T) {
	mux := testRoutes(t)
	call := func(op operation, key, addr string) int {
		r := httptest.NewRequest(op.method, op.path, strings.NewReader("{}"))
		r.RemoteAddr = addr + ":1" // failures are limited per address
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code
	}
	for i, op := range documented(t) {
		if !strings.HasPrefix(op.path, "/v1/") || strings.HasPrefix(op.path, "/v1/node/") {
			continue
		}
		addr := fmt.Sprintf("10.0.0.%d", i+1)
		if status := call(op, "", addr); status != http.StatusUnauthorized {
			t.Errorf("%s %s without a credential: %d", op.method, op.path, status)
		}
		if status := call(op, "sk_"+strings.Repeat("f", 40), addr); status != http.StatusUnauthorized && status != http.StatusNotFound {
			t.Errorf("%s %s with an unknown key: %d", op.method, op.path, status)
		}
		if strings.HasPrefix(op.path, "/v1/admin/") {
			if status := call(op, tenantKey, addr); status != http.StatusNotFound {
				t.Errorf("%s %s with a tenant key: %d", op.method, op.path, status)
			}
		}
	}
}

func TestImagesSayWhereTheyAre(t *testing.T) {
	r := httptest.NewRequest("GET", "/v1/admin/images", nil)
	r.Header.Set("Authorization", "Bearer "+adminKey)
	w := httptest.NewRecorder()
	testRoutes(t).ServeHTTP(w, r)
	if w.Code != http.StatusNotImplemented || !strings.Contains(w.Body.String(), "not_on_cell") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestGenerateCA(t *testing.T) {
	dir := t.TempDir()
	if code := command(t.Context(), []string{"generate-ca", dir}); code != 0 {
		t.Fatalf("exit code %d", code)
	}
	if _, err := link.LoadCA(dir+"/node-ca.crt", dir+"/node-ca.key"); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(dir + "/node-ca.key"); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("key: %v, %v", fi.Mode(), err)
	}
	before, err := os.ReadFile(dir + "/node-ca.key")
	if err != nil {
		t.Fatal(err)
	}
	if generateCA([]string{dir}) == nil {
		t.Error("replaced a CA that nodes may depend on")
	}
	if after, _ := os.ReadFile(dir + "/node-ca.key"); !bytes.Equal(before, after) {
		t.Error("the key changed")
	}
	for _, args := range [][]string{nil, {"-h"}, {"a", "b"}} {
		if generateCA(args) == nil {
			t.Errorf("accepted %q", args)
		}
	}
}

func TestBadCommandLinesStartNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, args := range [][]string{{"--confg", "x"}, {"cell.yaml"}, {"--config=/nope/x.yaml"}} {
		if code := command(ctx, args); code == 0 {
			t.Errorf("%q was accepted", args)
		}
	}
}

func TestMonthsToFinalize(t *testing.T) {
	first := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	names := func(now time.Time) (out []string) {
		for _, m := range monthsToFinalize(now) {
			out = append(out, m.Format("2006-01"))
		}
		return out
	}
	if got := strings.Join(names(first.Add(billing.FinalizeDelay-time.Second)), " "); got != "2025-12 2026-01" {
		t.Errorf("while late usage may still arrive: %s", got)
	}
	if got := strings.Join(names(first.Add(billing.FinalizeDelay)), " "); got != "2025-12 2026-01 2026-02" {
		t.Errorf("afterwards: %s", got)
	}
}

func TestInvoicesWaitForTheUsageOfTheNodes(t *testing.T) {
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	jan := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	feb := jan.AddDate(0, 1, 0)
	for _, id := range []string{"org_1", "org_2"} {
		if err := st.CreateOrg(t.Context(), &store.Org{ID: id, Name: "x", CreatedAt: jan}); err != nil {
			t.Fatal(err)
		}
	}
	late := map[string][]string{}
	var broken error
	newInvoicer := func(started time.Time) *invoicer {
		return &invoicer{st: st, plan: billing.PlanFromConfig(config.Defaults().Billing), log: logging.New("error"), started: started,
			outstanding: func(context.Context, time.Time, time.Time) (map[string][]string, error) { return late, broken }}
	}
	v := newInvoicer(jan)
	invoices := func(org string) int {
		t.Helper()
		inv, err := st.ListInvoices(t.Context(), org, 0)
		if err != nil {
			t.Fatal(err)
		}
		return len(inv)
	}
	written := func(at time.Time) int {
		t.Helper()
		v.finalize(t.Context(), at)
		return invoices("org_1")
	}
	at := feb.Add(billing.FinalizeDelay)
	late["nd_a"] = []string{"org_1"}
	broken = errors.New("no database")
	v.finalize(t.Context(), at)
	if invoices("org_1")+invoices("org_2") != 0 {
		t.Error("written without knowing whether all usage has arrived")
	}
	broken = nil
	if written(at) != 0 {
		t.Error("written although a node still has usage of the month")
	}
	if invoices("org_2") != 1 {
		t.Error("an organisation without anything on that node has to wait for it")
	}
	if !v.done.Before(jan) {
		t.Errorf("%s counts as done although an invoice is missing", v.done.Format("2006-01"))
	}
	late, broken = map[string][]string{}, errors.New("no database")
	if written(at) != 0 {
		t.Error("written without knowing whether all usage has arrived")
	}
	broken = nil
	v = newInvoicer(at)
	if written(at) != 0 || written(at.Add(invoiceSettle-time.Second)) != 0 {
		t.Error("written right after the cell started")
	}
	if written(at.Add(invoiceSettle)) != 1 {
		t.Error("not written although everything has arrived")
	}
	if !v.done.Equal(jan) {
		t.Errorf("done up to %s", v.done.Format("2006-01"))
	}

	// February: the node never comes back.
	late["nd_a"] = []string{"org_1"}
	mar := feb.AddDate(0, 1, 0)
	if written(mar.Add(invoiceDeadline-time.Second)) != 1 || written(mar.Add(invoiceDeadline)) != 2 {
		t.Error("a dead node must hold up invoices until the deadline and no longer")
	}
}

// captureLog returns a logger, and a function that returns what it has logged.
func captureLog(t *testing.T) (*logging.Logger, func() string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "log")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	stderr := os.Stderr
	os.Stderr = file // which is where a new logger writes for good
	defer func() { os.Stderr = stderr }()
	return logging.New("warn"), func() string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
}

func TestPriceChangesAreAnnounced(t *testing.T) {
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cfg := config.Defaults()
	start := func(at time.Time, want string) {
		t.Helper()
		log, logged := captureLog(t)
		if err := recordPrices(t.Context(), cfg, log, st, at); err != nil {
			t.Fatal(err)
		}
		if text := logged(); (text == "") != (want == "") || !strings.Contains(text, want) {
			t.Errorf("logged %q, want %q", text, want)
		}
	}
	// Finer than what is stored, as the real time is.
	at := time.Date(2026, 1, 10, 0, 0, 0, 123456, time.UTC)
	start(at, "")
	start(at.Add(time.Hour), "")
	cfg.Billing.CPUSecondNanoCents = 5
	start(at.Add(2*time.Hour), "earlier usage keeps the old ones")
	start(at.Add(3*time.Hour), "")
	cfg.Billing.Currency = "eur"
	for i := range 2 { // until then every start says so
		start(at.Add(time.Duration(4+i)*time.Hour), `"from":"2026-02-01T00:00:00Z"`)
	}
	start(time.Date(2026, 2, 2, 0, 0, 0, 0, time.UTC), "")
}

// TestStartupRecordsThePrices goes through run. The operator raises the price
// and restarts the cell before the invoices of last month are written.
func TestStartupRecordsThePrices(t *testing.T) {
	dsn := pgtest.DSN(t)
	// With its port taken the cell gets as far as serving the API, and no further.
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	start := func(change func(*config.BillingConfig)) error {
		t.Helper()
		registerer := prometheus.DefaultRegisterer
		prometheus.DefaultRegisterer = prometheus.NewRegistry() // run registers the build once per process
		defer func() { prometheus.DefaultRegisterer = registerer }()
		cfg := config.Defaults()
		cfg.API.AdminKey, cfg.API.JWTSecret = adminKey, strings.Repeat("j", 32)
		cfg.API.MetricsListen, cfg.Gateway.Enabled = "", false
		cfg.Cell.NodeSecret, cfg.Cell.AllowPlaintextDev = strings.Repeat("n", 32), true
		cfg.Cell.DatabaseURL, cfg.Cell.ListenHTTP = dsn, taken.Addr().String()
		change(&cfg.Billing)
		return run(t.Context(), cfg, logging.New("error"))
	}
	for _, cents := range []int64{1, 100} {
		if err := start(func(b *config.BillingConfig) { b.CPUSecondNanoCents = cents * 1e9 }); err == nil || !strings.Contains(err.Error(), "api listen") {
			t.Fatalf("the cell should have failed on its port: %v", err)
		}
	}
	if err := start(func(b *config.BillingConfig) { b.Currency = "" }); err == nil || !strings.Contains(err.Error(), "configured prices") {
		t.Errorf("started without being able to record its prices: %v", err)
	}

	st, err := store.OpenPostgres(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC()
	this := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	last := this.AddDate(0, -1, 0)
	if err := st.CreateOrg(t.Context(), &store.Org{ID: "org_1", Name: "x", CreatedAt: last}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertUsageSamples(t.Context(), []store.UsageSample{{SandboxID: "sb", TS: last.Add(time.Hour), CPUUS: 7e6, Running: true,
		IntervalS: 15, OrgID: "org_1", ProjectID: "prj_1"}}); err != nil {
		t.Fatal(err)
	}
	dear := config.Defaults().Billing
	dear.CPUSecondNanoCents = 100 * 1e9
	v := invoicer{st: st, plan: billing.PlanFromConfig(dear), log: logging.New("error"),
		outstanding: func(context.Context, time.Time, time.Time) (map[string][]string, error) { return nil, nil }}
	v.finalize(t.Context(), this.Add(billing.FinalizeDelay))
	stored, err := st.GetInvoice(t.Context(), "org_1", last)
	if err != nil {
		t.Fatal(err)
	}
	var inv billing.Invoice
	if err := json.Unmarshal(stored.Body, &inv); err != nil {
		t.Fatal(err)
	}
	if inv.TotalCents != 7 {
		t.Errorf("last month costs %d cents, want 7 at the price of the time", inv.TotalCents)
	}
}

// TestInvoicerAsksTheCell: the invoicer that the cell runs waits for a node which
// has not delivered last month's usage.
func TestInvoicerAsksTheCell(t *testing.T) {
	dsn := pgtest.DSN(t)
	st, err := store.OpenPostgres(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	log, cfg := logging.New("error"), config.Defaults()
	cfg.API.AdminKey, cfg.API.JWTSecret = adminKey, strings.Repeat("j", 32)
	cfg.Cell.NodeSecret, cfg.Cell.AllowPlaintextDev = strings.Repeat("n", 32), true
	srv, err := cell.NewServer(cfg, log, st, cell.NewRegistry(db), nil, api.NewServer(cfg, log, st, nil).Routes())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	this := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	last := this.AddDate(0, -1, 0)
	if err := st.CreateOrg(t.Context(), &store.Org{ID: "org_1", Name: "x", CreatedAt: last}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertUsageSamples(t.Context(), []store.UsageSample{{SandboxID: "sb", TS: last.Add(time.Hour), CPUUS: 7e6, Running: true,
		IntervalS: 15, OrgID: "org_1", ProjectID: "prj_1"}}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO nodes (id, name, enrolled_at, usage_through) VALUES ('nd_a', 'a', $1, $1)`,
		`INSERT INTO placements (sandbox_id, node_id, org_id, placed_at, updated_at) VALUES ('sb', 'nd_a', 'org_1', $1, $1)`,
	} {
		if _, err := db.ExecContext(t.Context(), q, last.UnixMilli()); err != nil {
			t.Fatal(err)
		}
	}
	v := newInvoicer(cfg, log, st, srv, last)
	due := this.Add(billing.FinalizeDelay)
	v.finalize(t.Context(), due)
	if _, err := st.GetInvoice(t.Context(), "org_1", last); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("invoiced before the node delivered its usage: %v", err)
	}
	if _, err := db.ExecContext(t.Context(), `UPDATE nodes SET usage_through = $1`, this.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	v.finalize(t.Context(), due)
	if _, err := st.GetInvoice(t.Context(), "org_1", last); err != nil {
		t.Errorf("no invoice although everything has arrived: %v", err)
	}
}

func TestRetentionPolicy(t *testing.T) {
	now := time.Now()
	p := retentionPolicy(config.LimitsConfig{RetentionDays: 30, UsageRetentionDays: 0}, now)
	if !p.Ops.Equal(now.AddDate(0, 0, -30)) || !p.Usage.IsZero() {
		t.Errorf("%+v", p)
	}
	if now.Sub(p.Idempotency) <= store.IdempotencyReplayWindow {
		t.Error("idempotency records go before their replay window ends")
	}
}

// The backup alerts leave out a cell that says it makes no backups.
func TestBackupSettingIsAMetric(t *testing.T) {
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "cell.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log, cfg := logging.New("error"), config.Defaults()
	cfg.API.AdminKey, cfg.API.JWTSecret = adminKey, strings.Repeat("j", 32)
	cfg.Cell.NodeSecret, cfg.Cell.AllowPlaintextDev = strings.Repeat("n", 32), true
	cfg.Cell.BackupDir = t.TempDir()
	db, err := sql.Open("sqlite", ":memory:") // never reached: the context has ended
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv, err := cell.NewServer(cfg, log, st, cell.NewRegistry(db), nil, api.NewServer(cfg, log, st, nil).Routes())
	if err != nil {
		t.Fatal(err)
	}
	stopped, stop := context.WithCancel(t.Context())
	stop() // only what happens at the start matters here
	for _, on := range []bool{true, false} {
		cfg.Cell.BackupEnabled = on
		startMaintenance(stopped, cfg, log, st, srv)(t.Context())
		body := httptest.NewRecorder()
		promhttp.Handler().ServeHTTP(body, httptest.NewRequest("GET", "/metrics", nil))
		if want := fmt.Sprintf("\nsubstrate_backup_enabled %d\n", map[bool]int{true: 1}[on]); !strings.Contains(body.Body.String(), want) {
			t.Errorf("backup_enabled %v: no %q", on, want)
		}
	}
}

// A cell in a restart loop must not replace every older backup within minutes.
func TestFirstBackupWaitsForTheInterval(t *testing.T) {
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	b := &backupLoop{st: st, dir: t.TempDir(), interval: time.Hour, keep: 2, log: logging.New("error")}
	if d := b.firstDelay(now); d != 0 {
		t.Errorf("without any backup: %s", d)
	}
	path := filepath.Join(b.dir, store.BackupNameFor(st, backupPrefix, now))
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, now, now.Add(-20*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if d := b.firstDelay(now); d < 39*time.Minute || d > 41*time.Minute {
		t.Errorf("after a backup 20 minutes ago: %s", d)
	}
}
