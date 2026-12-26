package main

import (
	"testing"

	"github.com/substrate-sh/substrate/internal/abuse"
	"github.com/substrate-sh/substrate/internal/config"
)

func TestEgressIsNotPricedWhereItIsNotMeasured(t *testing.T) {
	cfg := config.Defaults()
	cfg.Driver.Name, cfg.Billing.EgressGBNanoCents = "process", 1
	n := &node{cfg: cfg, log: testLog()}
	if n.checkEgressPrice() == nil {
		t.Error("the process tier accepted an egress price")
	}
	cfg.Driver.Name = "gvisor"
	if err := n.checkEgressPrice(); err != nil {
		t.Error(err)
	}
}

// F68: network.abuse_pps was read and never used.
func TestPacketLimitReachesTheAbuseController(t *testing.T) {
	cfg := config.Defaults()
	cfg.Network.AbusePPS = 1234
	n := &node{cfg: cfg, log: testLog(), net: &netnsProvider{}}
	if r := n.abuseConfig().Packets; r.Mode != abuse.Alert || r.Threshold != 1234 {
		t.Fatalf("rule = %+v", r)
	}
	if d := n.abuseDeps(); d.PacketsSent == nil || d.SetBlocked == nil || d.SuspendOrg == nil {
		t.Fatal("the controller cannot act")
	}
	cfg.Network.AbusePPS = 0
	if r := n.abuseConfig().Packets; r.Threshold > 0 && r.Mode != abuse.Off {
		t.Fatalf("0 must turn the check off: %+v", r)
	}
}
