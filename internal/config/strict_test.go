package config

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// production is an environment in which only the config decides the outcome.
func production(t *testing.T) {
	t.Helper()
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "SUBSTRATE_") {
			t.Setenv(name, "")
		}
	}
	t.Setenv("SUBSTRATE_JWT_SECRET", strings.Repeat("s", 32))
}

func write(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "noded.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const gvisor = "driver: {name: gvisor}\n"

func wantError(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("accepted; want an error naming %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q does not mention %q", err, want)
	}
}

func TestLoadRejectsBadFiles(t *testing.T) {
	for name, tc := range map[string]struct{ yaml, want string }{
		"misspelled section":        {"drivr: {name: gvisor}", "drivr"},
		"misspelled key":            {"driver: {nmae: gvisor, allow_proces: false}", "nmae"},
		"key nothing read":          {gvisor + "snapshots: {cache_size_gb: 5}", "snapshots"},
		"second document":           {gvisor + "---\nmode: standalone\n", "more than one YAML document"},
		"wrong type":                {gvisor + "limits: {max_vcpus: lots}", "lots"},
		"bad mode":                  {gvisor + "mode: cluster", "standalone|node|cell"},
		"bad driver":                {"driver: {name: docker}", "firecracker|gvisor|process"},
		"bad gvisor platform":       {"driver: {name: gvisor, gvisor_platform: xen}", "gvisor_platform"},
		"tiny gvisor disk":          {"driver: {name: gvisor, gvisor_overlay_size_mib: 8}", "gvisor_overlay_size_mib"},
		"no gvisor disk":            {"driver: {name: gvisor, gvisor_overlay_size_mib: 0}", "gvisor_overlay_size_mib"},
		"disk undercommit":          {"driver: {name: gvisor, gvisor_disk_overcommit_ratio: 0.5}", "gvisor_disk_overcommit_ratio"},
		"NaN disk overcommit":       {"driver: {name: gvisor, gvisor_disk_overcommit_ratio: .nan}", "gvisor_disk_overcommit_ratio"},
		"bad log level":             {gvisor + "log: {level: verbose}", "log.level"},
		"text logs":                 {gvisor + "log: {json: false}", "log.json"},
		"process not allowed":       {"driver: {name: process}", "driver.allow_process=true"},
		"firecracker unvalidated":   {"driver: {name: firecracker}", "experimental_firecracker=true"},
		"bad block":                 {gvisor + "network: {node_block_cidr: banana}", "node_block_cidr"},
		"block without room":        {gvisor + "network: {node_block_cidr: 100.64.0.0/31}", "node_block_cidr"},
		"bad policy":                {gvisor + "network: {egress_policy: deny}", "egress_policy"},
		"allow rules but open":      {gvisor + "network: {egress_allow: [{cidr: 1.1.1.1/32}]}", "egress_allow"},
		"bad allow cidr":            {gvisor + "network: {egress_policy: allowlist, egress_allow: [{cidr: example.com}]}", "example.com"},
		"bad allow proto":           {gvisor + "network: {egress_policy: allowlist, egress_allow: [{cidr: 1.1.1.1/32, proto: sctp}]}", "proto"},
		"bad allow port":            {gvisor + "network: {egress_policy: allowlist, egress_allow: [{cidr: 1.1.1.1/32, port: 70000}]}", "70000"},
		"misspelled allow key":      {gvisor + "network: {egress_policy: allowlist, egress_allow: [{cdir: 1.1.1.1/32}]}", "cdir"},
		"bad dns server":            {gvisor + "network: {dns_servers: [dns.example.com]}", "dns_servers"},
		"tiny mtu":                  {gvisor + "network: {mtu: 9}", "network.mtu"},
		"negative memory ceiling":   {gvisor + "limits: {max_mem_mib: -1}", "limits.max_mem_mib"},
		"negative price":            {gvisor + "billing: {cpu_second_nano_cents: -5}", "billing.cpu_second_nano_cents"},
		"zero overcommit":           {gvisor + "limits: {memory_overcommit_ratio: 0}", "memory_overcommit_ratio"},
		"NaN overcommit":            {gvisor + "limits: {memory_overcommit_ratio: .nan}", "memory_overcommit_ratio"},
		"half a TLS pair":           {gvisor + "gateway: {tls_cert: /etc/hostname}", "gateway.tls_key must be set together"},
		"missing TLS files":         {gvisor + "cell: {tls_cert: /nope/a, tls_key: /nope/b}", "/nope/a"},
		"CA key alone":              {gvisor + "cell: {node_ca_key: /etc/hostname}", "cell.node_ca_cert"},
		"listen without port":       {gvisor + "api: {listen: localhost}", "api.listen"},
		"listen with a named port":  {gvisor + "api: {metrics_listen: 'localhost:http'}", "api.metrics_listen"},
		"console without port":      {gvisor + "api: {console_listen: localhost}", "api.console_listen"},
		"console on all addresses":  {gvisor + "api: {console_listen: ':8082'}", "admin key without TLS"},
		"console on any IPv4":       {gvisor + "api: {console_listen: '0.0.0.0:8082'}", "admin key without TLS"},
		"console on any IPv6":       {gvisor + "api: {console_listen: '[::]:8082'}", "admin key without TLS"},
		"console in public":         {gvisor + "api: {console_listen: '203.0.113.5:8082'}", "admin key without TLS"},
		"console on a mapped one":   {gvisor + "api: {console_listen: '[::ffff:203.0.113.5]:8082'}", "admin key without TLS"},
		"console on a name":         {gvisor + "api: {console_listen: 'host.example.com:8082'}", "admin key without TLS"},
		"proxy is not a cidr":       {gvisor + "api: {trusted_proxies: [10.0.0.1]}", "trusted_proxies"},
		"proxy is everyone":         {gvisor + "api: {trusted_proxies: [0.0.0.0/0]}", "trusts everyone"},
		"no base domain":            {gvisor + "gateway: {base_domain: ''}", "gateway.base_domain"},
		"public url without scheme": {gvisor + "gateway: {public_url: run.example.com}", "gateway.public_url"},
		"relative data dir":         {gvisor + "node: {data_dir: ./data}", "node.data_dir"},
		"template root is /":        {"driver: {name: gvisor, template_roots: [/]}", "template_roots"},
		"relative template root":    {"driver: {name: gvisor, template_roots: [images]}", "template_roots"},
		"relative agent":            {"driver: {name: gvisor, agent_bin: substrate-shim}", "driver.agent_bin"},
		"unbounded backups":         {gvisor + "backup: {keep: 0}", "backup.keep"},
		"node tunnel":               {gvisor + "cell: {listen_nodes: ':9000'}", "listen_nodes"},
		"node mode without a cell":  {gvisor + "mode: node\nnode: {advertise_addr: '10.0.0.2:8080'}", "SUBSTRATE_CELL_URL"},
		"node id nobody can use":    {gvisor + "mode: node\nnode: {id: nd_dev, advertise_addr: '10.0.0.2:8080'}", "node.id"},
	} {
		t.Run(name, func(t *testing.T) {
			production(t)
			_, err := Load(write(t, tc.yaml))
			wantError(t, err, tc.want)
		})
	}
}

func TestLoadRejectsBadEnvironment(t *testing.T) {
	for name, tc := range map[string]struct{ env, value, want string }{
		"duration for seconds":  {"SUBSTRATE_IDLE_PAUSE_SECS", "10m", "whole number"},
		"negative":              {"SUBSTRATE_MAX_SB_PER_PROJECT", "-1", "must not be negative"},
		"dev mode spelled true": {"SUBSTRATE_INSECURE_DEV", "true", "must be 0 or 1"},
		"removed variable":      {"SUBSTRATE_CACHE_GB", "5", "no effect"},
		"shared node key":       {"SUBSTRATE_NODE_API_KEY", "sk_shared", "no effect"},
		"short jwt secret":      {"SUBSTRATE_JWT_SECRET", "short", "32 characters"},
		"tenant key, no prefix": {"SUBSTRATE_API_KEY", strings.Repeat("a", 64), "sk_ or pk_"},
		"weak tenant key":       {"SUBSTRATE_API_KEY", "sk_k", "32 characters"},
		"admin key as sk_":      {"SUBSTRATE_ADMIN_KEY", "sk_" + strings.Repeat("a", 64), "ak_"},
	} {
		t.Run(name, func(t *testing.T) {
			production(t)
			t.Setenv(tc.env, tc.value)
			_, err := Load(write(t, gvisor))
			wantError(t, err, tc.want)
			if len(tc.value) > 20 && strings.Contains(err.Error(), tc.value) {
				t.Error("the error prints the secret")
			}
		})
	}
}

// A key without a prefix never authenticates, so dev mode is no excuse for it.
func TestDevModeStillChecksKeyPrefix(t *testing.T) {
	production(t)
	t.Setenv("SUBSTRATE_INSECURE_DEV", "1")
	t.Setenv("SUBSTRATE_API_KEY", "sk_dev")
	if _, err := Load(""); err != nil {
		t.Fatalf("short dev key refused: %v", err)
	}
	t.Setenv("SUBSTRATE_API_KEY", "nodekey")
	_, err := Load("")
	wantError(t, err, "sk_ or pk_")
}

func TestLoadAccepts(t *testing.T) {
	for name, body := range map[string]string{
		"empty file":       "",
		"only a comment":   "# nothing here\n",
		"explicit process": "driver: {name: process, allow_process: true}",
		"allowlist":        gvisor + "network: {egress_policy: allowlist, egress_allow: [{cidr: 1.1.1.0/24, proto: tcp, port: 443}], dns_servers: [1.1.1.1]}",
		"acknowledged hv":  "driver: {name: firecracker, experimental_firecracker: true}",
		"networking off":   gvisor + "network: {enabled: false, node_block_cidr: ''}",
		"gateway off":      gvisor + "gateway: {enabled: false, listen: '', base_domain: ''}",
		"backups off":      gvisor + "backup: {enabled: false, dir: ''}",
		"console":          gvisor + "api: {console_listen: '127.0.0.1:8082'}",
		"console on IPv6":  gvisor + "api: {console_listen: '[::1]:8082'}",
		"console in a LAN": gvisor + "api: {console_listen: '10.0.0.5:8082'}",
		"console in a VPN": gvisor + "api: {console_listen: '100.92.1.1:8082'}",
		"metrics off":      gvisor + "api: {metrics_listen: ''}",
	} {
		t.Run(name, func(t *testing.T) {
			production(t)
			if !strings.Contains(body, "driver:") {
				t.Setenv("SUBSTRATE_DRIVER", "gvisor")
			}
			if _, err := Load(write(t, body)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestEveryProblemIsReportedAtOnce(t *testing.T) {
	production(t)
	_, err := Load(write(t, gvisor+"log: {level: loud}\nlimits: {max_vcpus: -1}"))
	wantError(t, err, "log.level")
	wantError(t, err, "limits.max_vcpus")
}

func TestTemplateRoots(t *testing.T) {
	production(t)
	for body, want := range map[string][]string{
		gvisor:                             {"/var/lib/substrate/artifacts/templates"},
		gvisor + "node: {data_dir: /data}": {"/data/artifacts/templates"},
		"driver: {name: gvisor, template_roots: [/srv/imgs]}": {"/srv/imgs"},
		// An explicit empty list means "no host path at all", not "default".
		"driver: {name: gvisor, template_roots: []}": {},
	} {
		cfg, err := Load(write(t, body))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(cfg.Driver.TemplateRoots, want) {
			t.Errorf("%q: roots = %v, want %v", body, cfg.Driver.TemplateRoots, want)
		}
	}
}

func TestNodeAndCellModes(t *testing.T) {
	production(t)
	_, err := LoadNode(write(t, "mode: cell\ncell: {database_url: postgres://db/x, listen_http: ':8090'}"))
	wantError(t, err, "run the cell binary")

	_, err = LoadCell(write(t, "mode: standalone\n"+gvisor))
	wantError(t, err, "mode must be cell")

	_, err = LoadCell(write(t, ""))
	wantError(t, err, "cell.database_url")

	// The cell runs no sandboxes, so driver rules must not apply to it.
	t.Setenv("SUBSTRATE_DB_URL", "postgres://db/x")
	cfg, err := LoadCell(write(t, "cell: {listen_http: '127.0.0.1:8090', "+caFiles(t)+"}"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != "cell" {
		t.Errorf("mode = %q", cfg.Mode)
	}
}

// caFiles stands in for the files of cell generate-ca. Only their presence is
// checked here; the cell reads them when it starts.
func caFiles(t *testing.T) string {
	t.Helper()
	f := write(t, "")
	return "node_ca_cert: " + f + ", node_ca_key: " + f
}

func TestCellRequiresTLS(t *testing.T) {
	production(t)
	t.Setenv("SUBSTRATE_DB_URL", "postgres://db/x")
	ca := caFiles(t)
	for name, tc := range map[string]struct{ yaml, want string }{
		"no CA":              {"cell: {listen_http: '127.0.0.1:8090'}", "cell generate-ca"},
		"public without TLS": {"cell: {listen_http: ':8090', " + ca + "}", "cell.tls_cert"},
		"public previews without TLS": {"cell: {listen_http: '127.0.0.1:8090', " + ca + "}\ngateway: {enabled: true, listen: ':8443', base_domain: run.example.com}",
			"gateway.tls_cert"},
		"hasty loss of nodes": {"cell: {listen_http: '127.0.0.1:8090', node_lost_after_mins: 1, " + ca + "}", "node_lost_after_mins"},
		"unknown tier":        {"cell: {listen_http: '127.0.0.1:8090', default_isolation: none, " + ca + "}", "default_isolation"},
		"development":         {"cell: {listen_http: ':8090', allow_plaintext_dev: true}", ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadCell(write(t, tc.yaml))
			if tc.want != "" {
				wantError(t, err, tc.want)
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Moved here from cmd/cell with the check itself.
func TestNodeSecretFailsClosed(t *testing.T) {
	long := strings.Repeat("n", 32)
	for name, tc := range map[string]struct {
		node, jwt, insecure string
		want                string // the secret in use; "" means refused
	}{
		"missing both":         {},
		"node secret":          {node: long, jwt: strings.Repeat("j", 32), want: long},
		"falls back to jwt":    {jwt: long, want: long},
		"too short":            {node: "short", jwt: long},
		"short in development": {node: "short", jwt: long, insecure: "1", want: "short"},
	} {
		t.Run(name, func(t *testing.T) {
			production(t)
			t.Setenv("SUBSTRATE_DB_URL", "postgres://db/x")
			t.Setenv("SUBSTRATE_NODE_SECRET", tc.node)
			t.Setenv("SUBSTRATE_JWT_SECRET", tc.jwt)
			t.Setenv("SUBSTRATE_INSECURE_DEV", tc.insecure)
			cfg, err := LoadCell(write(t, "cell: {listen_http: '127.0.0.1:8090', "+caFiles(t)+"}"))
			if tc.want == "" {
				wantError(t, err, "SECRET")
			} else if err != nil {
				t.Fatal(err)
			} else if cfg.Cell.NodeSecret != tc.want {
				t.Errorf("secret = %q, want %q", cfg.Cell.NodeSecret, tc.want)
			}
		})
	}
}

func TestNodeModeRefusesPlaintextCell(t *testing.T) {
	production(t)
	t.Setenv("SUBSTRATE_ENROLL_TOKEN", "token")
	t.Setenv("SUBSTRATE_CELL_URL", "http://10.0.0.1:8090")
	node := gvisor + "mode: node\nnode: {advertise_addr: '10.0.0.2:8080'}\n"
	_, err := LoadNode(write(t, node))
	wantError(t, err, "allow_plaintext_dev")
	if _, err := LoadNode(write(t, node+"cell: {allow_plaintext_dev: true}")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SUBSTRATE_CELL_URL", "https://cell.example.com")
	if _, err := LoadNode(write(t, node)); err != nil {
		t.Fatal(err)
	}
}

func TestConfigFromStdin(t *testing.T) {
	production(t)
	f, err := os.Open(write(t, gvisor+"node: {region: from-stdin}"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	old := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = old }()
	cfg, err := Load("-")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Node.Region != "from-stdin" {
		t.Errorf("region = %q: standard input was ignored", cfg.Node.Region)
	}
}

func TestCommandLine(t *testing.T) {
	production(t)
	good := write(t, gvisor+"node: {region: here}")
	bad := write(t, "drivr: {}")
	for name, tc := range map[string]struct {
		args []string
		code int
		out  string // expected on either stream
		runs bool
	}{
		"separate value":      {args: []string{"--config", good}, runs: true},
		"equals sign":         {args: []string{"--config=" + good}, runs: true},
		"missing file":        {args: []string{"--config=/nope/x.yaml"}, code: 1, out: "/nope/x.yaml"},
		"typo":                {args: []string{"--confg", good}, code: 2, out: "confg"},
		"positional argument": {args: []string{good}, code: 2, out: "unexpected argument"},
		"trailing argument":   {args: []string{"--config", good, "extra"}, code: 2, out: "extra"},
		"empty path":          {args: []string{"--config="}, code: 2, out: "needs a path"},
		"version":             {args: []string{"--version"}, out: "noded dev"},
		"help":                {args: []string{"--help"}, out: "-check-config"},
		"check good":          {args: []string{"--config", good, "--check-config"}, out: "config ok"},
		"check bad":           {args: []string{"--config", bad, "--check-config"}, code: 1, out: "drivr"},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			cfg, code := FromCommandLine("noded", tc.args, LoadNode, &out, &out)
			if code != tc.code || (cfg != nil) != tc.runs {
				t.Fatalf("code = %d, runs = %v; output %q", code, cfg != nil, out.String())
			}
			if !strings.Contains(out.String(), tc.out) {
				t.Errorf("output %q does not mention %q", out.String(), tc.out)
			}
			if tc.runs && cfg.Node.Region != "here" {
				t.Error("the file was not read")
			}
		})
	}
}

func TestExampleFilesLoad(t *testing.T) {
	production(t)
	t.Setenv("SUBSTRATE_DB_URL", "postgres://db/x")
	const dir = "../../deploy/systemd/"
	if _, err := LoadNode(dir + "substrate-noded.yaml.example"); err != nil {
		t.Errorf("node example: %v", err)
	}
	// The files it names exist only where it is installed.
	b, err := os.ReadFile(dir + "substrate-cell.yaml.example")
	if err != nil {
		t.Fatal(err)
	}
	const credentials = "/run/credentials/substrate-cell.service/"
	here := t.TempDir() + "/"
	for _, name := range []string{"node-ca.crt", "node-ca.key"} {
		if err := os.WriteFile(here+name, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := LoadCell(write(t, strings.ReplaceAll(string(b), credentials, here))); err != nil {
		t.Errorf("cell example: %v", err)
	}
}

// Kept honest by a test because it drifted before: keys nothing read were
// documented as working, and defaults were wrong.
func TestReferenceDocumentsEveryKey(t *testing.T) {
	b, err := os.ReadFile("../../docs/CONFIGURATION.md")
	if err != nil {
		t.Fatal(err)
	}
	documented := map[string]string{} // key -> default column
	for line := range strings.Lines(string(b)) {
		cells := strings.Split(line, "|")
		if len(cells) < 4 {
			continue
		}
		key := strings.Trim(strings.TrimSpace(cells[1]), "`")
		documented[key] = strings.Trim(strings.TrimSpace(cells[2]), "`")
	}
	cfg := Defaults()
	cfg.Node.Name = "*hostname*"
	known := map[string]bool{}
	walkKeys("", reflect.ValueOf(cfg).Elem(), func(key string, v reflect.Value) {
		known[key] = true
		got, ok := documented[key]
		if !ok {
			t.Errorf("%s is not documented", key)
			return
		}
		want := fmt.Sprint(v.Interface())
		if want == "" || want == "[]" {
			want = "*empty*"
		}
		if got != want {
			t.Errorf("%s: documented default %q, actual %q", key, got, want)
		}
	})
	for _, e := range envVars(cfg) {
		if _, ok := documented[e.name]; !ok {
			t.Errorf("%s is not documented", e.name)
		}
		if e.key != "" && !known[e.key] {
			t.Errorf("%s claims to override %s, which does not exist", e.name, e.key)
		}
	}
	for key := range documented {
		section, _, dotted := strings.Cut(key, ".")
		if dotted && !known[key] && slices.Contains(sections(), section) {
			t.Errorf("%s is documented but does not exist", key)
		}
	}
}

func sections() []string {
	var out []string
	ty := reflect.TypeFor[Config]()
	for i := range ty.NumField() {
		out = append(out, ty.Field(i).Tag.Get("yaml"))
	}
	return out
}

// TestShortUsageRetentionIsRefused: usage deleted before its month is invoiced
// is never billed, and the error came only after it was gone.
func TestShortUsageRetentionIsRefused(t *testing.T) {
	production(t)
	limits := func(mode string, days int) error {
		cfg := Defaults()
		cfg.Mode, cfg.Driver.Name, cfg.API.JWTSecret = mode, "gvisor", strings.Repeat("s", 32)
		cfg.Limits.UsageRetentionDays = days
		return validate(cfg)
	}
	const key = "limits.usage_retention_days"
	for _, mode := range []string{"standalone", "cell"} {
		for _, days := range []int{1, 30, 61, minUsageRetentionDays - 1} {
			wantError(t, limits(mode, days), key)
		}
	}
	for _, days := range []int{0, minUsageRetentionDays, 400} {
		if err := limits("standalone", days); err != nil {
			t.Errorf("%d days: %v", days, err)
		}
	}
	// A node of a fleet writes no invoices.
	if err := limits("node", 30); err != nil && strings.Contains(err.Error(), key) {
		t.Error(err)
	}
}

// TestShortRawUsageRetentionIsRefusedOnACell: nodes keep what they could not
// deliver for seven days. A cell that takes less drops billable usage, and the
// node believes it delivered.
func TestShortRawUsageRetentionIsRefusedOnACell(t *testing.T) {
	production(t)
	const key = "limits.raw_usage_retention_days"
	limits := func(mode string, days int) error {
		cfg := Defaults()
		cfg.Mode, cfg.Driver.Name, cfg.API.JWTSecret = mode, "gvisor", strings.Repeat("s", 32)
		cfg.Limits.RawUsageRetentionDays = days
		return validate(cfg)
	}
	for days := 1; days <= 6; days++ {
		wantError(t, limits("cell", days), key+" must be 0 (keep forever) or at least 7 on a cell, got "+strconv.Itoa(days))
	}
	for _, days := range []int{0, 7, 30} {
		if err := limits("cell", days); err != nil && strings.Contains(err.Error(), key) {
			t.Errorf("%d days: %v", days, err)
		}
	}
	// Only a cell takes usage from others.
	for _, mode := range []string{"standalone", "node"} {
		if err := limits(mode, 1); err != nil && strings.Contains(err.Error(), key) {
			t.Error(err)
		}
	}
}

// The documents once showed a comment behind the token, which a shell ignores and
// systemd does not.
func TestEnrollTokenWithACommentIsRefused(t *testing.T) {
	for token, bad := range map[string]bool{"et_abc": false, "et_abc   # used once": true} {
		cfg := Defaults()
		cfg.Mode, cfg.Cell.EnrollToken = "node", token
		err := validate(cfg)
		if got := err != nil && strings.Contains(err.Error(), "SUBSTRATE_ENROLL_TOKEN"); got != bad {
			t.Errorf("%q refused: %v, want %v (%v)", token, got, bad, err)
		}
	}
}

func TestKeepOldRunscCanBeTurnedOff(t *testing.T) {
	production(t)
	for yaml, want := range map[string]bool{gvisor: true, "driver: {name: gvisor, gvisor_keep_old_runsc: false}": false} {
		cfg, err := Load(write(t, yaml))
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.Driver.GvisorKeepOldRunsc; got != want {
			t.Errorf("%s: gvisor_keep_old_runsc = %v, want %v", yaml, got, want)
		}
	}
}
