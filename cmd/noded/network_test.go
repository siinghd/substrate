package main

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/netns"
)

// A second noded would sweep the first one's live networks, so it must not get
// past the lock.
func TestNetnsLockIsExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "netns.lock")
	first, err := acquireNetnsLock(path)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := acquireNetnsLock(path); err == nil {
		second.Close()
		t.Fatal("two holders of the network lock")
	}
	first.Close()
	again, err := acquireNetnsLock(path)
	if err != nil {
		t.Fatalf("lock not released with its holder: %v", err)
	}
	again.Close()
}

// The bandwidth limit and egress policy were read from the config and ignored.
func TestNetnsOptionsFollowConfig(t *testing.T) {
	cfg := &config.Config{}
	cfg.Driver.Name = "gvisor"
	cfg.Network.EgressPolicy = "allowlist"
	cfg.Network.BandwidthMbit = 42
	cfg.Network.UplinkInterface = "eth9"
	cfg.Network.EgressAllow = []config.EgressRule{{CIDR: "192.0.2.0/24", Proto: "tcp", Port: 443}}
	cfg.Network.DNSServers = []string{"9.9.9.9"}
	o := netnsOptions(cfg)
	if want := []netns.AllowRule{{CIDR: "192.0.2.0/24", Proto: "tcp", Port: 443}}; !slices.Equal(o.Allow, want) || !slices.Equal(o.DNS, cfg.Network.DNSServers) {
		t.Fatalf("allowed destinations or resolvers are lost: %+v", o)
	}
	if o.Policy != netns.PolicyAllowlist || o.BandwidthMbit != 42 || o.Uplink != "eth9" || o.WithTap {
		t.Fatalf("options do not match the config: %+v", o)
	}
	cfg.Driver.Name = "firecracker"
	if !netnsOptions(cfg).WithTap {
		t.Fatal("the hv tier needs a tap")
	}
	cfg.Network.EgressPolicy = "alow-list"
	if _, err := netns.NewManagerWithOptions("100.64.0.0/22", netnsOptions(cfg)); err == nil {
		t.Fatal("a misspelled policy must fail, not fall back to open")
	}
}
