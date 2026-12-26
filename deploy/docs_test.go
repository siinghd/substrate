package deploy

import (
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"gopkg.in/yaml.v3"

	_ "github.com/substrate-sh/substrate/internal/abuse"
	_ "github.com/substrate-sh/substrate/internal/cell"
	"github.com/substrate-sh/substrate/internal/config"
	_ "github.com/substrate-sh/substrate/internal/metrics"
	_ "github.com/substrate-sh/substrate/internal/reconcile"
	"github.com/substrate-sh/substrate/internal/store"
)

// Registered by packages that only these tests cannot import: cmd/noded.
var metricsOfCommands = map[string]bool{"substrate_node_cell_heartbeat_timestamp_seconds": true}

// exported returns the names of the metrics that nodes and cells have of their
// own, without those of the Go runtime.
func exported(t *testing.T) map[string]bool {
	t.Helper()
	registry, ok := prometheus.DefaultRegisterer.(*prometheus.Registry)
	if !ok {
		t.Fatalf("default registerer is a %T", prometheus.DefaultRegisterer)
	}
	known := maps.Clone(metricsOfCommands)
	known["substrate_build_info"] = true // registered by both programs at start
	name := regexp.MustCompile(`fqName: "(substrate_[^"]+)"`)
	descs := make(chan *prometheus.Desc)
	go func() { registry.Describe(descs); close(descs) }()
	for d := range descs {
		if m := name.FindStringSubmatch(d.String()); m != nil {
			known[m[1]] = true
		}
	}
	return known
}

// The document promises every metric, and mentions no other.
func TestMetricsAreDocumented(t *testing.T) {
	doc := read(t, "../docs/OBSERVABILITY.md")
	known := exported(t)
	for m := range known {
		if !strings.Contains(doc, "| `"+m+"` |") {
			t.Errorf("OBSERVABILITY.md has no row for %s", m)
		}
	}
	for _, m := range regexp.MustCompile("`(substrate_[a-z_]+)").FindAllStringSubmatch(doc, -1) {
		if !known[strings.TrimSuffix(m[1], "_bucket")] {
			t.Errorf("OBSERVABILITY.md describes %s, which nothing exports", m[1])
		}
	}
}

// An alert on a metric that does not exist never fires, and nobody notices.
func TestAlertRules(t *testing.T) {
	known := exported(t)
	var rules struct {
		Groups []struct {
			Rules []struct {
				Alert, Expr string
				Annotations map[string]string
			}
		}
	}
	if err := yaml.Unmarshal([]byte(read(t, "prometheus/substrate.rules.yml")), &rules); err != nil {
		t.Fatal(err)
	}
	runbook := read(t, "../docs/OBSERVABILITY.md")
	metric := regexp.MustCompile(`substrate_[a-z_]+`)
	count := 0
	for _, g := range rules.Groups {
		for _, r := range g.Rules {
			count++
			for _, m := range metric.FindAllString(r.Expr, -1) {
				if base := strings.TrimSuffix(m, "_bucket"); !known[base] {
					t.Errorf("%s watches %s, which nothing exports", r.Alert, m)
				}
			}
			if !strings.HasSuffix(r.Annotations["runbook_url"], "/docs/OBSERVABILITY.md#"+strings.ToLower(r.Alert)) ||
				!strings.Contains(runbook, "\n### "+r.Alert+"\n") {
				t.Errorf("%s has no runbook entry", r.Alert)
			}
		}
	}
	if count == 0 {
		t.Fatal("no rules found")
	}
}

// Both stand for something that costs tenants sandboxes or the operator money, and
// that nothing else reports.
func TestSilentFleetAndDroppedRecordsRaiseAlerts(t *testing.T) {
	rules := read(t, "prometheus/substrate.rules.yml")
	for _, want := range []string{
		"expr: substrate_cell_node_losses_withheld > 0",
		"increase(substrate_cell_node_records_dropped_total[1h]) > 0",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("no alert with %q", want)
		}
	}
}

// The example config of the cell names files that exist only inside its unit, so
// CELL.md has a command of its own to check it.
func TestDocumentedCheckOfTheCellConfig(t *testing.T) {
	_, text, ok := strings.Cut(read(t, "../docs/CELL.md"), "\n## Install the cell\n")
	if !ok {
		t.Fatal("CELL.md has no section on installing the cell")
	}
	var check string
	for _, block := range shellBlocks(text) {
		for line := range strings.Lines(block) {
			if strings.Contains(line, "--check-config") && check == "" {
				check = line
			}
		}
	}
	root := t.TempDir()
	stubs := mkdir(t, root, "stubs")
	put(t, filepath.Join(stubs, "sudo"), "#!/bin/sh\nexec \"$@\"\n")
	program := filepath.Join(stubs, "substrate-cell")
	build := exec.Command("go", "build", "-o", program, "../cmd/cell")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if out, err := exec.Command(program, "generate-ca", root).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	put(t, filepath.Join(root, "cell.yaml"), read(t, "systemd/substrate-cell.yaml.example"))
	secret := strings.Repeat("0", 32)
	put(t, filepath.Join(root, "cell.env"), "SUBSTRATE_DB_URL='postgres://cell@db.internal/substrate?sslmode=verify-full&connect_timeout=5'\n"+
		"SUBSTRATE_JWT_SECRET="+secret+"\nSUBSTRATE_NODE_SECRET="+secret+"\nSUBSTRATE_ADMIN_KEY=ak_"+secret+"\n")
	cmd := exec.Command("bash", "-e", "-o", "pipefail", "-c", replaceAll(t, check, [][2]string{{"/etc/substrate", root}}))
	cmd.Env = append(os.Environ(), "PATH="+stubs+":"+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "config ok") {
		t.Errorf("%v: %s", err, out)
	}
}

// Without scheduled backups the metrics stay at zero, which is not a failure.
func TestBackupAlertsNeedBackups(t *testing.T) {
	_, rules, _ := strings.Cut(read(t, "prometheus/substrate.rules.yml"), "- name: substrate-backup")
	if n := strings.Count(rules, "unless on (job, instance) substrate_backup_enabled == 0"); n != 2 {
		t.Errorf("%d of 2 backup alerts leave out instances without backups", n)
	}
}

// anchors returns the ids GitHub gives the headings of a Markdown file.
func anchors(text string) map[string]bool {
	ids := map[string]bool{}
	drop := regexp.MustCompile("[^a-z0-9 _-]")
	for line := range strings.Lines(text) {
		if title := strings.TrimLeft(line, "#"); title != line && strings.HasPrefix(title, " ") {
			id := drop.ReplaceAllString(strings.ToLower(strings.TrimSpace(title)), "")
			ids[strings.ReplaceAll(id, " ", "-")] = true
		}
	}
	return ids
}

func TestDocumentationLinks(t *testing.T) {
	files := []string{"../README.md", "../SECURITY.md", "../CHANGELOG.md"}
	docs, err := filepath.Glob("../docs/*.md")
	if err != nil {
		t.Fatal(err)
	}
	link := regexp.MustCompile(`\]\(([^)\s]+)\)`)
	for _, file := range append(files, docs...) {
		for _, m := range link.FindAllStringSubmatch(read(t, file), -1) {
			if strings.Contains(m[1], "://") || strings.HasPrefix(m[1], "mailto:") {
				continue
			}
			path, anchor, _ := strings.Cut(m[1], "#")
			target := file
			if path != "" {
				target = filepath.Join(filepath.Dir(file), path)
			}
			if _, err := os.Stat(target); err != nil {
				t.Errorf("%s links to %s, which does not exist", file, m[1])
				continue
			}
			if anchor != "" && !anchors(read(t, target))[anchor] {
				t.Errorf("%s links to %s, but there is no such heading", file, m[1])
			}
		}
	}
}

// Runs the restore procedure from OPERATING.md, as written, on a node that
// crashed: its write-ahead log still holds a change made after the snapshot.
func TestDocumentedRestore(t *testing.T) {
	_, text, ok := strings.Cut(read(t, "../docs/OPERATING.md"), "\n### Restoring\n")
	if !ok {
		t.Fatal("OPERATING.md has no section on restoring")
	}
	script := shellBlocks(text)[0]

	root := t.TempDir()
	stubs := mkdir(t, root, "stubs")
	put(t, filepath.Join(stubs, "systemctl"), "#!/bin/sh\n")
	build := exec.Command("go", "build", "-o", filepath.Join(stubs, "noded"), "../cmd/noded")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}

	live, backups := mkdir(t, root, "live"), mkdir(t, root, "backups")
	data := filepath.Join(root, "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	st, err := store.OpenSQLite(filepath.Join(live, "substrate.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	addOrg := func(name string) {
		t.Helper()
		if err := st.CreateOrg(ctx, &store.Org{ID: "org_" + name, Name: name, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	addOrg("before")
	snapshot := filepath.Join(backups, "substrate-20260101T000000Z.db")
	if _, err := st.(store.Backuper).Backup(ctx, snapshot); err != nil {
		t.Fatal(err)
	}
	addOrg("after")
	// Copying while the database is open leaves what a crash would.
	for _, suffix := range []string{"", "-wal", "-shm"} {
		put(t, filepath.Join(data, "substrate.db"+suffix), read(t, live, "substrate.db"+suffix))
	}

	env := "SUBSTRATE_JWT_SECRET=" + strings.Repeat("0", 32) + "\nSUBSTRATE_API_KEY=sk_" + strings.Repeat("0", 32) + "\n"
	put(t, filepath.Join(root, "noded.env"), env)
	put(t, filepath.Join(root, "noded.yaml"), "node: {data_dir: "+data+"}\ndriver: {name: gvisor}\n")
	script = replaceAll(t, script, [][2]string{
		{"/var/backups/substrate/substrate-....db", snapshot}, {"/etc/substrate", root},
	})
	cmd := exec.Command("sh", "-e", "-c", script)
	cmd.Env = append(os.Environ(), "PATH="+stubs+":"+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}

	path := filepath.Join(data, "substrate.db")
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("restored database: %v, %v; want mode 0600", info, err)
	}
	if kept, _ := filepath.Glob(filepath.Join(data, "pre-restore-*", "substrate.db-wal")); len(kept) != 1 {
		t.Errorf("the previous state was not kept: %v", kept)
	}
	restored, err := store.OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if _, err := restored.GetOrg(ctx, "org_before"); err != nil {
		t.Errorf("what the snapshot held is missing: %v", err)
	}
	if _, err := restored.GetOrg(ctx, "org_after"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a change made after the snapshot is still there (%v)", err)
	}
}

// The evaluation stack embeds its configs; a renamed key would break it.
func TestComposeConfigs(t *testing.T) {
	var compose struct {
		Services map[string]struct{ Environment map[string]string }
		Configs  map[string]struct{ Content string }
	}
	if err := yaml.Unmarshal([]byte(read(t, "docker/compose.dev.yaml")), &compose); err != nil {
		t.Fatal(err)
	}
	for name, load := range map[string]func(string) (*config.Config, error){
		"node": config.LoadNode, "cell": config.LoadCell,
	} {
		t.Run(name, func(t *testing.T) {
			content := compose.Configs[name].Content
			if content == "" {
				t.Fatalf("no config %q", name)
			}
			for k, v := range compose.Services[name].Environment {
				t.Setenv(k, v)
			}
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := load(path); err != nil {
				t.Error(err)
			}
		})
	}
}

// Every shell script must at least parse.
func TestScripts(t *testing.T) {
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "node_modules" || d.Name() == "target" || d.Name() == ".git") {
			return filepath.SkipDir
		}
		if d.IsDir() || filepath.Ext(path) != ".sh" {
			return nil
		}
		first, _, _ := strings.Cut(read(t, path), "\n")
		shell := "sh"
		if strings.Contains(first, "bash") {
			shell = "bash"
		}
		if out, err := exec.Command(shell, "-n", path).CombinedOutput(); err != nil {
			t.Errorf("%s: %s", path, out)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A panel on a metric that does not exist stays empty, which looks like good news.
func TestGrafanaDashboard(t *testing.T) {
	type target struct{ Expr string }
	var dash struct {
		Title  string
		Panels []struct {
			ID                       int
			Type, Title, Description string
			GridPos                  struct{ X, Y, W, H int }
			Targets                  []target
		}
		Templating struct{ List []struct{ Name string } }
	}
	raw := read(t, "grafana/substrate.json")
	if err := json.Unmarshal([]byte(raw), &dash); err != nil {
		t.Fatal(err)
	}
	known := exported(t)
	variables := map[string]bool{"__rate_interval": true}
	for _, v := range dash.Templating.List {
		variables[v.Name] = true
	}
	metric := regexp.MustCompile(`substrate_[a-z_]+`)
	variable := regexp.MustCompile(`\$(?:\{([a-z_]+)\}|([a-z_]+))`)
	ids, used := map[int]bool{}, map[string]bool{}
	taken := map[[2]int]string{}
	for _, p := range dash.Panels {
		if ids[p.ID] || p.Title == "" {
			t.Errorf("panel %d (%q) has no id or title of its own", p.ID, p.Title)
		}
		ids[p.ID] = true
		for x := p.GridPos.X; x < p.GridPos.X+p.GridPos.W; x++ {
			for y := p.GridPos.Y; y < p.GridPos.Y+p.GridPos.H; y++ {
				if other := taken[[2]int{x, y}]; other != "" {
					t.Fatalf("%q lies on top of %q", p.Title, other)
				}
				taken[[2]int{x, y}] = p.Title
			}
		}
		if p.Type == "row" {
			continue
		}
		if len(p.Targets) == 0 || p.Description == "" {
			t.Errorf("%q shows nothing or does not say what", p.Title)
		}
		for _, q := range p.Targets {
			for _, m := range metric.FindAllString(q.Expr, -1) {
				base := strings.TrimSuffix(m, "_bucket")
				if used[base] = true; !known[base] {
					t.Errorf("%q shows %s, which nothing exports", p.Title, m)
				}
			}
			for _, v := range variable.FindAllStringSubmatch(q.Expr, -1) {
				if name := v[1] + v[2]; !variables[name] {
					t.Errorf("%q uses the variable %s, which the dashboard does not define", p.Title, name)
				}
			}
		}
	}
	if len(used) < 20 {
		t.Errorf("only %d metrics are shown", len(used))
	}
}
