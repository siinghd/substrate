package config

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/substrate-sh/substrate/internal/ids"
)

// minSecretLen keeps HMAC secrets and API keys out of offline guessing range.
const minSecretLen = 32

// problems collects every fault, so one run shows an operator the whole list.
type problems []error

func (p *problems) addf(format string, args ...any) { *p = append(*p, fmt.Errorf(format, args...)) }

func (p *problems) add(err error) {
	if err != nil {
		*p = append(*p, err)
	}
}

func (p *problems) oneOf(key, v string, allowed ...string) {
	if !slices.Contains(allowed, v) {
		p.addf("%s must be one of %s, got %q", key, strings.Join(allowed, "|"), v)
	}
}

func (p *problems) absPath(key, v string) {
	if !filepath.IsAbs(v) {
		p.addf("%s must be an absolute path, got %q", key, v)
	}
}

func (p *problems) listenAddr(key, v string) {
	_, port, err := net.SplitHostPort(v)
	if err == nil {
		_, err = strconv.ParseUint(port, 10, 16)
	}
	if err != nil {
		p.addf("%s must be host:port, got %q", key, v)
	}
}

func (p *problems) webURL(key, v string, schemes ...string) {
	u, err := url.Parse(v)
	if err != nil || u.Host == "" || !slices.Contains(schemes, u.Scheme) {
		p.addf("%s must be a URL starting with %s://, got %q", key, strings.Join(schemes, ":// or "), v)
	}
}

// filePair checks a certificate and its key. Half a pair would otherwise fall
// back to plaintext.
func (p *problems) filePair(certKey, cert, keyKey, key string) {
	if (cert == "") != (key == "") {
		p.addf("%s and %s must be set together", certKey, keyKey)
	}
	p.fileExists(certKey, cert)
	p.fileExists(keyKey, key)
}

func (p *problems) fileExists(key, path string) {
	if path == "" {
		return
	}
	if _, err := os.Stat(path); err != nil {
		p.addf("%s: %w", key, err)
	}
}

func (p *problems) backup(prefix string, enabled bool, dir string, intervalMins, keep int) {
	if !enabled {
		return
	}
	p.absPath(prefix+"dir", dir)
	if intervalMins == 0 || keep == 0 {
		p.addf("%sinterval_mins and %skeep must be above 0; set %senabled: false to turn backups off", prefix, prefix, prefix)
	}
}

func validate(cfg *Config) error {
	var p problems
	p.oneOf("mode", cfg.Mode, "standalone", "node", "cell")
	p.oneOf("log.level", cfg.Log.Level, "debug", "info", "warn", "error")
	if !cfg.Log.JSON {
		p.addf("log.json: false is not supported; logs are always JSON lines")
	}
	// Limits are enforced only when positive, so a negative one would remove
	// the ceiling it was meant to lower.
	walkKeys("", reflect.ValueOf(cfg).Elem(), func(key string, v reflect.Value) {
		if v.CanInt() && v.Int() < 0 {
			p.addf("%s must not be negative, got %d", key, v.Int())
		}
	})
	if r := cfg.Limits.MemoryOvercommitRatio; !(r > 0) || math.IsInf(r, 0) {
		p.addf("limits.memory_overcommit_ratio must be above 0, got %v", r)
	}

	// A node of a fleet writes no invoices; its cell does.
	if d := cfg.Limits.UsageRetentionDays; cfg.Mode != "node" && d > 0 && d < minUsageRetentionDays {
		p.addf("limits.usage_retention_days must be 0 (keep forever) or at least %d, got %d: "+
			"invoices are computed from this usage after the month has ended", minUsageRetentionDays, d)
	}

	if cfg.Mode == "cell" {
		validateCell(cfg, &p)
	} else {
		validateNode(cfg, &p)
	}
	validateNetworkFacing(cfg, &p)
	validateSecrets(cfg, &p)
	return errors.Join(p...)
}

// minUsageRetentionDays covers three months of 31 days: the one to invoice, the
// next one, whose invoice charges for usage that arrived late, and one more to
// write them in after an outage. Usage deleted earlier is never billed.
const minUsageRetentionDays = 93

// minCellRawUsageDays is how long nodes keep usage that they could not deliver,
// and how long the invoices of a month wait for it.
const minCellRawUsageDays = 7

// minGvisorDiskMiB leaves a sandbox some room next to the filesystem's own data.
const minGvisorDiskMiB = 64

func validateNode(cfg *Config, p *problems) {
	p.absPath("node.data_dir", cfg.Node.DataDir)
	p.listenAddr("api.listen", cfg.API.Listen)

	d := cfg.Driver
	p.oneOf("driver.name", d.Name, "firecracker", "gvisor", "process")
	p.oneOf("driver.gvisor_platform", d.GvisorPlatform, "", "systrap", "kvm", "ptrace")
	if mib := d.GvisorOverlaySizeMiB; d.Name == "gvisor" && mib < minGvisorDiskMiB {
		p.addf("driver.gvisor_overlay_size_mib must be at least %d, got %d", minGvisorDiskMiB, mib)
	}
	if r := d.GvisorDiskOvercommitRatio; d.Name == "gvisor" && (!(r >= 1) || math.IsInf(r, 0)) {
		p.addf("driver.gvisor_disk_overcommit_ratio must be at least 1, got %v", r)
	}
	if d.Name == "process" && !d.AllowProcess {
		p.addf("driver.name: process runs tenant code with no isolation and requires driver.allow_process=true")
	}
	if d.Name == "firecracker" && !d.ExperimentalFirecracker {
		p.addf("driver.name: firecracker is not validated on real hardware yet: " +
			"run `make kvm-test` on this host, then set driver.experimental_firecracker=true to accept the risk")
	}
	if d.Name != "firecracker" {
		p.absPath("driver.agent_bin", d.AgentBin)
	}
	for _, root := range d.TemplateRoots {
		p.absPath("driver.template_roots", root)
		// Everything on the host lies under /, so it would confine nothing.
		if filepath.Clean(root) == "/" {
			p.addf("driver.template_roots must not contain /")
		}
	}

	validateEgress(cfg.Network, p)
	p.backup("backup.", cfg.Backup.Enabled, cfg.Backup.Dir, cfg.Backup.IntervalMins, cfg.Backup.Keep)

	if cfg.Gateway.Enabled {
		p.listenAddr("gateway.listen", cfg.Gateway.Listen)
		if b := cfg.Gateway.BaseDomain; b == "" || strings.ContainsAny(b, "/ {}") {
			p.addf("gateway.base_domain must be a domain name, got %q", b)
		}
	}
	if cfg.Mode == "node" {
		// systemd takes a comment behind a value for a part of it.
		if strings.ContainsAny(cfg.Cell.EnrollToken, " \t#") {
			p.addf("SUBSTRATE_ENROLL_TOKEN must hold the token and nothing else: put comments on a line of their own")
		}
		p.listenAddr("node.advertise_addr (or SUBSTRATE_ADVERTISE_ADDR)", cfg.Node.AdvertiseAddr)
		if id := cfg.Node.ID; id != "" && !ids.ValidNodeID(id) {
			p.addf("node.id must be nd_ and 13 characters of 0-9a-z in mode node, got %q; leave it empty to have one generated", id)
		}
		if cfg.Cell.AllowPlaintextDev {
			p.webURL("SUBSTRATE_CELL_URL", cfg.Cell.URL, "https", "http")
		} else {
			p.webURL("SUBSTRATE_CELL_URL (http needs cell.allow_plaintext_dev=true)", cfg.Cell.URL, "https")
		}
	}
}

func validateCell(cfg *Config, p *problems) {
	c := cfg.Cell
	if c.DatabaseURL == "" {
		p.addf("cell.database_url (SUBSTRATE_DB_URL) is required")
	}
	p.listenAddr("cell.listen_http (SUBSTRATE_CELL_HTTP)", c.ListenHTTP)
	p.oneOf("cell.default_isolation", c.DefaultIsolation, "hv", "kernel", "process")
	if c.NodeLostAfterMins < 5 {
		p.addf("cell.node_lost_after_mins must be at least 5: a short network failure must not cost tenants their sandboxes")
	}
	if c.DBMaxConns < 4 {
		p.addf("cell.db_max_conns must be at least 4, got %d", c.DBMaxConns)
	}
	if !c.AllowPlaintextDev {
		if c.TLSCert == "" && !isLoopback(c.ListenHTTP) {
			p.addf("cell.listen_http is reachable from other machines and carries credentials: " +
				"set cell.tls_cert and cell.tls_key, or listen on 127.0.0.1 behind a TLS proxy")
		}
		if c.NodeCACert == "" || c.NodeCAKey == "" {
			p.addf("cell.node_ca_cert and cell.node_ca_key are required; create them with: cell generate-ca <directory>")
		}
	}
	if cfg.Gateway.Enabled {
		p.listenAddr("gateway.listen", cfg.Gateway.Listen)
		if cfg.Gateway.TLSCert == "" && !c.AllowPlaintextDev && !isLoopback(cfg.Gateway.Listen) {
			p.addf("gateway.listen is reachable from other machines: set gateway.tls_cert and gateway.tls_key, " +
				"or listen on 127.0.0.1 behind a TLS proxy")
		}
	}
	if d := cfg.Limits.RawUsageRetentionDays; d > 0 && d < minCellRawUsageDays {
		p.addf("limits.raw_usage_retention_days must be 0 (keep forever) or at least %d on a cell, got %d: "+
			"nodes that were cut off deliver up to %[1]d days of usage late, and the cell does not take, or bill, what is older than this",
			minCellRawUsageDays, d)
	}
	p.backup("cell.backup_", c.BackupEnabled, c.BackupDir, c.BackupIntervalMins, c.BackupKeep)
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

// sharedRange is where VPNs such as Tailscale take their addresses from.
var sharedRange = netip.MustParsePrefix("100.64.0.0/10")

// isPrivate reports whether addr listens only where the internet cannot reach
// it, unless something forwards a public address there, as clouds do. No address and
// 0.0.0.0 mean every interface, so they are not private.
func isPrivate(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return true // reported as malformed already
	}
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap().WithZone("")
	return ip.IsLoopback() || ip.IsPrivate() || sharedRange.Contains(ip)
}

// validateNetworkFacing covers settings both programs read.
func validateNetworkFacing(cfg *Config, p *problems) {
	if cfg.API.MetricsListen != "" {
		p.listenAddr("api.metrics_listen", cfg.API.MetricsListen)
	}
	if addr := cfg.API.ConsoleListen; addr != "" {
		p.listenAddr("api.console_listen", addr)
		if !isPrivate(addr) && !insecureDev() {
			p.addf("api.console_listen: %q can be reached from outside, and the console receives the admin key without TLS: "+
				"use 127.0.0.1 with an SSH tunnel, or the address of a private network", addr)
		}
	}
	for _, c := range cfg.API.TrustedProxies {
		prefix, err := netip.ParsePrefix(c)
		if err != nil {
			p.addf("api.trusted_proxies: %q is not a CIDR such as 10.0.0.5/32", c)
		} else if prefix.Bits() == 0 {
			p.addf("api.trusted_proxies: %q trusts everyone, so any client could forge its address", c)
		}
	}
	if u := cfg.Gateway.PublicURL; u != "" {
		p.webURL("gateway.public_url", u, "https", "http")
	}
	p.filePair("gateway.tls_cert", cfg.Gateway.TLSCert, "gateway.tls_key", cfg.Gateway.TLSKey)
	p.filePair("cell.tls_cert", cfg.Cell.TLSCert, "cell.tls_key", cfg.Cell.TLSKey)
	// A node holds the CA certificate alone, so only the reverse is a mistake.
	if cfg.Cell.NodeCAKey != "" && cfg.Cell.NodeCACert == "" {
		p.addf("cell.node_ca_key needs cell.node_ca_cert")
	}
	p.fileExists("cell.node_ca_cert", cfg.Cell.NodeCACert)
	p.fileExists("cell.node_ca_key", cfg.Cell.NodeCAKey)
	if cfg.Cell.ListenNodes != "" {
		p.addf("cell.listen_nodes: there is no node tunnel listener; nodes use cell.listen_http")
	}
}

func validateEgress(n NetworkConfig, p *problems) {
	p.oneOf("network.egress_policy", n.EgressPolicy, "open", "allowlist")
	if n.EgressPolicy == "open" && len(n.EgressAllow) > 0 {
		p.addf("network.egress_allow has no effect under egress_policy: open; set egress_policy: allowlist")
	}
	if n.MTU != 0 && (n.MTU < 576 || n.MTU > 9216) {
		p.addf("network.mtu must be 0 or between 576 and 9216, got %d", n.MTU)
	}
	if n.Enabled {
		block, err := netip.ParsePrefix(n.NodeBlockCIDR)
		// A sandbox takes a /30.
		if err != nil || !block.Addr().Is4() || block.Bits() > 30 {
			p.addf("network.node_block_cidr must be an IPv4 CIDR of /30 or larger, got %q", n.NodeBlockCIDR)
		}
	}
	for _, s := range n.DNSServers {
		if a, err := netip.ParseAddr(s); err != nil || !a.Is4() {
			p.addf("network.dns_servers: %q is not an IPv4 address", s)
		}
	}
	for _, r := range n.EgressAllow {
		c, err := netip.ParsePrefix(r.CIDR)
		if err != nil || !c.Addr().Is4() {
			p.addf("network.egress_allow: %q is not an IPv4 CIDR", r.CIDR)
		}
		p.oneOf("network.egress_allow proto", r.Proto, "", "tcp", "udp", "icmp")
		if r.Port > 65535 || r.Port < 0 || (r.Proto == "icmp" && r.Port != 0) {
			p.addf("network.egress_allow: port %d is not valid for %q", r.Port, r.CIDR)
		}
	}
}

func validateSecrets(cfg *Config, p *problems) {
	switch n := len(cfg.API.JWTSecret); {
	case insecureDev():
	case n == 0:
		p.addf("SUBSTRATE_JWT_SECRET must be set (or SUBSTRATE_INSECURE_DEV=1 for dev)")
	case n < minSecretLen:
		// Short HMAC secrets make sandbox JWTs offline-forgeable.
		p.addf("SUBSTRATE_JWT_SECRET must be at least %d characters (got %d)", minSecretLen, n)
	}
	if n := len(cfg.Cell.NodeSecret); cfg.Mode == "cell" && n > 0 && n < minSecretLen && !insecureDev() {
		p.addf("SUBSTRATE_NODE_SECRET must be at least %d characters (got %d)", minSecretLen, n)
	}
	if cfg.API.BootstrapKey != "" {
		p.add(ValidateKey("SUBSTRATE_API_KEY", cfg.API.BootstrapKey, "sk_", "pk_"))
	}
	if cfg.API.AdminKey != "" {
		p.add(ValidateKey("SUBSTRATE_ADMIN_KEY", cfg.API.AdminKey, "ak_"))
	}
}

// ValidateKey checks an API key given in the environment variable name. The API
// picks the credential type from the prefix, so a key without one is stored
// and then never accepted. Errors never contain the key.
func ValidateKey(name, key string, prefixes ...string) error {
	hint := fmt.Sprintf(`generate one with: printf '%s%%s\n' "$(openssl rand -hex 24)"`, prefixes[0])
	if !slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(key, p) }) {
		return fmt.Errorf("%s must start with %s; %s", name, strings.Join(prefixes, " or "), hint)
	}
	if len(key) < minSecretLen && !insecureDev() {
		return fmt.Errorf("%s must be at least %d characters (got %d); %s", name, minSecretLen, len(key), hint)
	}
	return nil
}

// ValidateForTest exposes validation to test packages.
func ValidateForTest(cfg *Config) error { return validate(cfg) }

// walkKeys calls fn for every YAML key of v, with its dotted name.
func walkKeys(prefix string, v reflect.Value, fn func(key string, v reflect.Value)) {
	for i := range v.NumField() {
		tag := v.Type().Field(i).Tag.Get("yaml")
		if tag == "-" {
			continue
		}
		if f := v.Field(i); f.Kind() == reflect.Struct {
			walkKeys(prefix+tag+".", f, fn)
		} else {
			fn(prefix+tag, f)
		}
	}
}
