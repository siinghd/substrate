package main

import (
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/substrate-sh/substrate/internal/proto"
)

const metricsInterval = 15 * time.Second

// reportMetrics sends the guest's own view of its load. It is advisory: usage is
// billed from host-side accounting, never from this.
//
// A report is also how the agent notices that a pause has cut its connection: in
// gVisor only writing to it shows that. The host sends SIGWINCH when that may have
// happened, so that nobody has to wait for the next report.
func (c *agentConn) reportMetrics(done <-chan struct{}) {
	t := time.NewTicker(metricsInterval)
	defer t.Stop()
	check := make(chan os.Signal, 1)
	signal.Notify(check, syscall.SIGWINCH)
	defer signal.Stop(check)
	for {
		select {
		case <-done:
			return
		case <-t.C:
		case <-check:
		}
		if c.announce(proto.OpMetrics, collectMetrics()) != nil {
			return
		}
	}
}

func collectMetrics() proto.GuestMetrics {
	mem := readFile("/proc/meminfo")
	return proto.GuestMetrics{
		MemTotalKB: meminfoKB(mem, "MemTotal:"),
		MemAvailKB: meminfoKB(mem, "MemAvailable:"),
		Load1:      uint32(wholePart(readFile("/proc/loadavg"))),
		PIDs:       countPIDs(),
		UptimeS:    wholePart(readFile("/proc/uptime")),
	}
}

func meminfoKB(meminfo, key string) uint64 {
	_, rest, ok := strings.Cut(meminfo, key)
	if !ok {
		return 0
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return 0
	}
	n, _ := strconv.ParseUint(fields[0], 10, 64)
	return n
}

// wholePart parses the integer part of a "12.34 ..." /proc value.
func wholePart(s string) uint64 {
	whole, _, _ := strings.Cut(s, ".")
	n, _ := strconv.ParseUint(whole, 10, 64)
	return n
}

func countPIDs() uint32 {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	var n uint32
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err == nil {
			n++
		}
	}
	return n
}
