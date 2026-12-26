// Package config loads noded / control-plane configuration from YAML plus
// environment overrides. Secrets never live in the file; they arrive via env.
//
// Loading is strict. A misspelled key or an unreadable value is an error,
// because the alternative is booting with a default the operator believes they
// replaced, and some defaults decide whether tenants are isolated at all.
package config

import (
	"bytes"
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Mode string `yaml:"mode"` // standalone | node | cell

	Node    NodeConfig    `yaml:"node"`
	API     APIConfig     `yaml:"api"`
	Gateway GatewayConfig `yaml:"gateway"`
	Driver  DriverConfig  `yaml:"driver"`
	Network NetworkConfig `yaml:"network"`
	Cell    CellConfig    `yaml:"cell"`
	Limits  LimitsConfig  `yaml:"limits"`
	Log     LogConfig     `yaml:"log"`
	Backup  BackupConfig  `yaml:"backup"`
	Billing BillingConfig `yaml:"billing"`
}

type NodeConfig struct {
	ID            string `yaml:"id"`
	Name          string `yaml:"name"`
	Region        string `yaml:"region"`
	DataDir       string `yaml:"data_dir"`
	JailDir       string `yaml:"jail_dir"`
	AdvertiseAddr string `yaml:"advertise_addr"`
	// MemTotalMiB is what sandboxes may use together. 0 = the memory of the
	// host minus a reserve.
	MemTotalMiB int `yaml:"mem_total_mib"`
}

type APIConfig struct {
	Listen string `yaml:"listen"`
	// TrustedProxies are the CIDRs whose X-Forwarded-For header is believed.
	// Anyone else could write that header, so it is empty by default.
	TrustedProxies []string `yaml:"trusted_proxies"`
	// MetricsListen serves /metrics away from the public listener. Empty turns
	// it off.
	MetricsListen string `yaml:"metrics_listen"`
	// ConsoleListen serves the operator console. Empty turns it off. It is a
	// listener of its own so that the page, and the admin key typed into it,
	// stay away from the address that tenants use.
	ConsoleListen string `yaml:"console_listen"`
	// ShutdownGraceSecs is how long in-flight requests may take to finish
	// after SIGTERM. noded uses at most a minute, to leave time for stopping
	// the sandboxes.
	ShutdownGraceSecs int    `yaml:"shutdown_grace_secs"`
	JWTSecret         string `yaml:"-"` // SUBSTRATE_JWT_SECRET
	// AdminKey gates tenant provisioning (/v1/admin/*). Environment only,
	// never YAML and never the database: a database compromise must not yield
	// the ability to mint tenants. Empty disables the admin API entirely.
	AdminKey string `yaml:"-"` // SUBSTRATE_ADMIN_KEY
	// BootstrapKey becomes the first tenant key when the store is empty.
	BootstrapKey string `yaml:"-"` // SUBSTRATE_API_KEY
}

type GatewayConfig struct {
	Enabled    bool   `yaml:"enabled"`
	Listen     string `yaml:"listen"`
	BaseDomain string `yaml:"base_domain"` // previews are {port}-{sandbox}.{base_domain}
	// PublicURL is the scheme and optional port tenants reach the gateway on,
	// when that differs from what the gateway itself listens on.
	PublicURL string `yaml:"public_url"`
	// AllowProcessTierPreviews opts into preview URLs for the process tier.
	// OFF by default: a process-tier sandbox is a host process, so its ports
	// live on the node's own loopback with no per-sandbox address. Proxying
	// there means two sandboxes on the same port share one target, and a
	// tenant-chosen port can reach node-local services. Only enable on a
	// single-tenant dev box.
	AllowProcessTierPreviews bool   `yaml:"allow_process_tier_previews"`
	TLSCert                  string `yaml:"tls_cert"`
	TLSKey                   string `yaml:"tls_key"`
}

type DriverConfig struct {
	Name           string `yaml:"name"` // firecracker | gvisor | process
	FirecrackerBin string `yaml:"firecracker_bin"`
	JailerBin      string `yaml:"jailer_bin"`
	KernelImage    string `yaml:"kernel_image"`
	// AllowProcess permits the `process` tier, which isolates nothing.
	AllowProcess bool `yaml:"allow_process"`
	// ExperimentalFirecracker acknowledges that the hv tier is unvalidated
	// until the KVM live test (make kvm-test) has passed on this host.
	ExperimentalFirecracker bool `yaml:"experimental_firecracker"`
	// TemplateRoots are the only directories template images may come from.
	// Unset means {node.data_dir}/artifacts/templates; an explicit empty list
	// refuses every image.
	TemplateRoots []string `yaml:"template_roots"`
	// AgentBin is the prebuilt static substrate-shim for the gvisor and
	// process tiers.
	AgentBin string `yaml:"agent_bin"`
	// RunscBin is the gVisor runtime for the tier-`kernel` driver. gVisor's
	// systrap platform needs no /dev/kvm, which is the whole point of the
	// tier: it is the only real isolation boundary available on the large
	// class of servers that cannot run Firecracker.
	RunscBin string `yaml:"runsc_bin"`
	// GvisorPlatform selects gVisor's platform. Leave empty for systrap
	// (no KVM required); "kvm" is faster where /dev/kvm exists.
	GvisorPlatform string `yaml:"gvisor_platform"`
	// GvisorSockDir holds per-sandbox agent sockets. Kept short and separate
	// from the data dir because a unix socket path is capped near 108 bytes.
	GvisorSockDir string `yaml:"gvisor_sock_dir"`
	// GvisorOverlaySizeMiB is the size of a new sandbox's disk, which caps how
	// much it may write; without a cap one guest filled the node's data volume
	// for every other tenant on it.
	GvisorOverlaySizeMiB int `yaml:"gvisor_overlay_size_mib"`
	// GvisorDiskOvercommitRatio is how many times over the data volume may be
	// promised to sandbox disks, which take up only what is written to them.
	GvisorDiskOvercommitRatio float64 `yaml:"gvisor_disk_overcommit_ratio"`
	// GvisorKeepOldRunsc lets sandboxes stay on the runsc they were started with
	// after an upgrade of it. Only that version can load their memory.
	GvisorKeepOldRunsc bool `yaml:"gvisor_keep_old_runsc"`
}

type NetworkConfig struct {
	NodeBlockCIDR string `yaml:"node_block_cidr"` // RFC6598 block for this node
	MTU           int    `yaml:"mtu"`             // 0 = the built-in default
	EgressPolicy  string `yaml:"egress_policy"`   // open (default) | allowlist
	// EgressAllow lists what egress_policy: allowlist opens.
	EgressAllow []EgressRule `yaml:"egress_allow"`
	// DNSServers are the external resolvers sandboxes use.
	DNSServers []string `yaml:"dns_servers"`
	// AbusePPS is the packets-per-second rate of one sandbox that raises an
	// alarm when it lasts for 5 minutes. Nothing is blocked. 0 = off.
	AbusePPS int `yaml:"abuse_pps"`
	// UplinkInterface is the host NIC sandbox egress is masqueraded out of.
	// Empty means "the interface the default route uses".
	UplinkInterface string `yaml:"uplink_interface"`
	// Enabled turns per-sandbox networking on. Off means sandboxes get no
	// network at all.
	Enabled bool `yaml:"enabled"`
	// BandwidthMbit limits each sandbox in each direction. 0 = unlimited.
	BandwidthMbit int `yaml:"bandwidth_mbit"`
}

// EgressRule opens one destination.
type EgressRule struct {
	CIDR  string `yaml:"cidr"`
	Proto string `yaml:"proto"` // tcp | udp | icmp; empty = any
	Port  int    `yaml:"port"`  // 0 = any
}

type CellConfig struct {
	DatabaseURL string `yaml:"database_url"` // postgres://...
	ListenHTTP  string `yaml:"listen_http"`
	// ListenNodes was meant for a node tunnel that does not exist. Setting it
	// is refused.
	ListenNodes string `yaml:"listen_nodes"`
	TLSCert     string `yaml:"tls_cert"`
	TLSKey      string `yaml:"tls_key"`
	// NodeCACert and NodeCAKey are the private CA between the cell and its
	// nodes. Only the cell holds the key.
	NodeCACert string `yaml:"node_ca_cert"`
	NodeCAKey  string `yaml:"node_ca_key"`
	// AllowPlaintextDev permits cell-to-node traffic without TLS. It carries
	// credentials, so this is for one-machine development only.
	AllowPlaintextDev bool `yaml:"allow_plaintext_dev"`

	// The cell's own copies of the backup settings; see BackupConfig.
	BackupEnabled      bool   `yaml:"backup_enabled"`
	BackupDir          string `yaml:"backup_dir"`
	BackupIntervalMins int    `yaml:"backup_interval_mins"`
	BackupKeep         int    `yaml:"backup_keep"`

	// DefaultIsolation is the tier of a create request that names none.
	DefaultIsolation string `yaml:"default_isolation"`
	// NodeLostAfterMins is how long a node may be silent before its sandboxes
	// are declared lost. If the node returns later, it destroys them.
	NodeLostAfterMins int `yaml:"node_lost_after_mins"`
	// DBMaxConns bounds the Postgres connections of one cell process.
	DBMaxConns int `yaml:"db_max_conns"`

	URL         string `yaml:"-"` // SUBSTRATE_CELL_URL, the cell a node joins
	EnrollToken string `yaml:"-"` // SUBSTRATE_ENROLL_TOKEN, used once
	// NodeSecret is what the cell derives every node's credentials from.
	NodeSecret string `yaml:"-"` // SUBSTRATE_NODE_SECRET
}

type LimitsConfig struct {
	MaxSandboxesPerProject int `yaml:"max_sandboxes_per_project"`
	MaxSandboxesPerUser    int `yaml:"max_sandboxes_per_user"`
	// MaxMemMiB / MaxVCPUs cap what a caller may request. Both reach a real
	// resource limit -- a cgroup memory ceiling and a CPU share -- with no
	// ceiling of their own, so one request could ask for a terabyte of memory
	// or thousands of vCPUs and the node would try to honour it.
	MaxMemMiB int `yaml:"max_mem_mib"`
	MaxVCPUs  int `yaml:"max_vcpus"`
	// MaxTTLAbsoluteSecs bounds how long a sandbox may pin resources.
	MaxTTLAbsoluteSecs int `yaml:"max_ttl_absolute_secs"`

	DefaultIdlePauseSecs int `yaml:"default_idle_pause_secs"`
	// Retention periods in days; 0 keeps the rows forever. Hourly usage is
	// what invoices are computed from, so it outlives the raw samples.
	RetentionDays         int `yaml:"retention_days"` // lifecycle events
	UsageRetentionDays    int `yaml:"usage_retention_days"`
	RawUsageRetentionDays int `yaml:"raw_usage_retention_days"`
	SuspendGraceHours     int `yaml:"suspend_grace_hours"` // how long a suspended org keeps its disks
	// MemoryOvercommitRatio multiplies node memory for placement. 1 means no
	// overcommit.
	MemoryOvercommitRatio float64 `yaml:"memory_overcommit_ratio"`
	// MaxExecLogMiB caps the recorded output of one exec.
	MaxExecLogMiB int `yaml:"max_exec_log_mib"`
	// MaxRateRPS is the sustained API request rate allowed per key.
	MaxRateRPS int `yaml:"max_rate_rps"`
}

// BackupConfig controls scheduled store snapshots.
type BackupConfig struct {
	// Enabled defaults ON. A node holding every org, key and unbilled usage
	// sample with nothing copying it anywhere is one bad disk from losing all
	// of it.
	Enabled bool `yaml:"enabled"`
	// Dir holds snapshots. Put it on a DIFFERENT volume from node.data_dir:
	// a backup on the disk that failed is not a backup.
	Dir string `yaml:"dir"`
	// IntervalMins between snapshots.
	IntervalMins int `yaml:"interval_mins"`
	// Keep bounds how many snapshots are retained. Unbounded backups fill the
	// disk the node also runs sandboxes on.
	Keep int `yaml:"keep"`
}

// BillingConfig holds the price list of every organisation that was not given a
// plan of its own through the admin API. Prices are in NANO-CENTS per unit (1e-9 of a cent) so a per-second price does not round to
// zero -- see internal/billing.
type BillingConfig struct {
	PlanID   string `yaml:"plan_id"`
	Currency string `yaml:"currency"`
	// All zero by default: a deployment that has not chosen prices produces
	// zero invoices rather than guessing a number and charging it.
	SandboxSecondNanoCents int64 `yaml:"sandbox_second_nano_cents"`
	CPUSecondNanoCents     int64 `yaml:"cpu_second_nano_cents"`
	GiBHourNanoCents       int64 `yaml:"gib_hour_nano_cents"`
	EgressGBNanoCents      int64 `yaml:"egress_gb_nano_cents"`
	IncludedCents          int64 `yaml:"included_cents"`
	MinimumCents           int64 `yaml:"minimum_cents"`
}

type LogConfig struct {
	Level string `yaml:"level"`
	// JSON is accepted only as true: logs are always JSON lines.
	JSON bool `yaml:"json"`
}

func Defaults() *Config {
	return &Config{
		Mode: "standalone",
		Node: NodeConfig{
			ID:      "",
			Name:    hostname(),
			Region:  "local",
			DataDir: "/var/lib/substrate",
			JailDir: "/srv/jail",
		},
		API: APIConfig{
			Listen:            ":8080",
			MetricsListen:     "127.0.0.1:9090",
			ShutdownGraceSecs: 25,
		},
		Gateway: GatewayConfig{
			Enabled:    true,
			Listen:     ":8081",
			BaseDomain: "run.localhost",
			// Off by default: see AllowProcessTierPreviews.
			AllowProcessTierPreviews: false,
		},
		Driver: DriverConfig{
			Name:                      "process",
			FirecrackerBin:            "/usr/local/bin/firecracker",
			JailerBin:                 "/usr/local/bin/jailer",
			KernelImage:               "/var/lib/substrate/artifacts/vmlinux",
			AgentBin:                  "/usr/local/lib/substrate/substrate-shim",
			RunscBin:                  "runsc",
			GvisorSockDir:             "/run/substrate-gvisor/sock",
			GvisorOverlaySizeMiB:      2048,
			GvisorDiskOvercommitRatio: 1,
			GvisorKeepOldRunsc:        true,
		},
		Network: NetworkConfig{
			Enabled: true,
			// A /30 per sandbox, so a block addresses a QUARTER of its
			// addresses. /19 = 2,046 sandboxes, which matches the plan's
			// 2,000-resident target; the old /22 default would have run out
			// at 255.
			NodeBlockCIDR: "100.64.0.0/19",
			MTU:           1500,
			EgressPolicy:  "open",
			BandwidthMbit: 100,
		},
		Cell: CellConfig{
			BackupEnabled:      true,
			BackupDir:          "/var/backups/substrate",
			BackupIntervalMins: 60,
			BackupKeep:         48,
			DefaultIsolation:   "hv",
			NodeLostAfterMins:  60,
			DBMaxConns:         32,
		},
		Limits: LimitsConfig{
			MaxSandboxesPerProject: 1000,
			MaxSandboxesPerUser:    20,
			DefaultIdlePauseSecs:   86400,
			MaxMemMiB:              16384,
			MaxVCPUs:               16,
			MaxTTLAbsoluteSecs:     30 * 24 * 3600,
			RetentionDays:          30,
			UsageRetentionDays:     400, // a year of invoices plus time to dispute one
			RawUsageRetentionDays:  7,
			SuspendGraceHours:      72,
			MemoryOvercommitRatio:  1,
			MaxExecLogMiB:          64,
			MaxRateRPS:             50,
		},
		Log:     LogConfig{Level: "info", JSON: true},
		Billing: BillingConfig{PlanID: "default", Currency: "usd"},
		Backup: BackupConfig{
			Enabled:      true,
			Dir:          "/var/backups/substrate",
			IntervalMins: 60,
			Keep:         48, // two days of hourly snapshots
		},
	}
}

// Load reads the file at path, applies the environment and validates the
// result. An empty path means defaults; "-" reads standard input.
//
// Binaries should use LoadNode or LoadCell, which also check the mode.
func Load(path string) (*Config, error) { return load(path, "standalone") }

// LoadNode is Load for noded. It refuses mode cell, which is a different
// program.
func LoadNode(path string) (*Config, error) {
	return load(path, "standalone")
}

// LoadCell is Load for the control plane. The mode defaults to cell.
func LoadCell(path string) (*Config, error) {
	return load(path, "cell")
}

func load(path, defaultMode string) (*Config, error) {
	cfg := Defaults()
	cfg.Mode = defaultMode
	// Outside development the tier without isolation has to be asked for.
	cfg.Driver.AllowProcess = insecureDev()
	// A cell serves previews only if asked to; nodes have gateways of their own.
	cfg.Gateway.Enabled = defaultMode != "cell"

	b, err := readSource(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if err := decodeStrict(b, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w (docs/CONFIGURATION.md lists every key)", err)
	}
	if err := applyEnv(cfg); err != nil {
		return nil, err
	}
	// Before the other checks, which would only list what the wrong program misses.
	switch {
	case defaultMode != "cell" && cfg.Mode == "cell":
		return nil, errors.New("mode cell is not a node: run the cell binary for the control plane")
	case defaultMode == "cell" && cfg.Mode != "cell":
		return nil, fmt.Errorf("mode must be cell for the control plane, got %q", cfg.Mode)
	}
	// In a fleet the id is part of the node's identity, so noded generates one
	// and keeps it: hostnames repeat.
	if cfg.Node.ID == "" && cfg.Mode != "node" {
		cfg.Node.ID = "nd_" + hostname()
	}
	if cfg.Driver.TemplateRoots == nil {
		cfg.Driver.TemplateRoots = []string{filepath.Join(cfg.Node.DataDir, "artifacts", "templates")}
	}
	// Dev convenience without the old footgun: INSECURE_DEV used to leave the
	// JWT secret EMPTY (anyone could forge sandbox tokens). Generate an
	// ephemeral per-boot secret instead — dev flows keep working, tokens are
	// unforgable, and production still refuses to boot without a real secret.
	if cfg.API.JWTSecret == "" && insecureDev() {
		b := make([]byte, 32)
		if _, err := cryptorand.Read(b); err != nil {
			return nil, fmt.Errorf("generate dev jwt secret: %w", err)
		}
		cfg.API.JWTSecret = "dev_" + hex.EncodeToString(b)
	}
	if cfg.Cell.NodeSecret == "" {
		cfg.Cell.NodeSecret = cfg.API.JWTSecret
	}
	if err := validate(cfg); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	return cfg, nil
}

func readSource(path string) ([]byte, error) {
	switch path {
	case "":
		return nil, nil
	case "-":
		return io.ReadAll(os.Stdin)
	default:
		return os.ReadFile(path)
	}
}

func decodeStrict(b []byte, cfg *Config) error {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil // empty, or only comments
		}
		return err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("more than one YAML document; only one is read")
	}
	return nil
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "localhost"
	}
	return h
}
