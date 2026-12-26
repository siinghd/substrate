package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/substrate-sh/substrate/internal/proto"
)

// watchPorts announces the listening sockets at once, then again whenever the
// set changes.
//
// Ports used to be read ONCE, from a static .ports.json in the rootfs, at
// connection time. So the platform only ever knew about ports a template
// declared in advance -- anything the tenant actually started was invisible,
// and a preview URL for it could not be routed. Which is to say: you could run
// a web server in a sandbox and the platform would never know.
//
// Complexity: O(sockets) per poll, entirely INSIDE the sandbox. It costs the
// guest's own CPU budget, not the node's, which is why a poll is acceptable
// here and was not for host-side liveness.
func (s *server) watchPorts(mux *proto.Mux, done <-chan struct{}) {
	var last proto.PortsAnnounce
	first := true
	t := time.NewTicker(portPollInterval)
	defer t.Stop()
	for {
		cur := s.currentPorts()
		if first || !slices.Equal(cur.Ports, last.Ports) {
			st, err := mux.Open(proto.OpPorts, proto.Encode(cur))
			if err != nil {
				return // connection gone; the next one re-announces from scratch
			}
			st.Close()
			first, last = false, cur
		}
		select {
		case <-done:
			return
		case <-t.C:
		}
	}
}

const portPollInterval = 2 * time.Second

// currentPorts reports what is actually listening, merged with any ports a
// template declared.
func (s *server) currentPorts() proto.PortsAnnounce {
	out := proto.PortsAnnounce{}
	seen := map[uint16]bool{}
	// Declared ports still count: a template may name a port whose server is
	// slow to bind, and dropping it would make the preview flap on restart.
	if b, err := os.ReadFile(filepath.Join(s.root, ".ports.json")); err == nil {
		var declared proto.PortsAnnounce
		if json.Unmarshal(b, &declared) == nil {
			for _, p := range declared.Ports {
				if !seen[p.Port] {
					seen[p.Port] = true
					out.Ports = append(out.Ports, p)
				}
			}
		}
	}
	for _, p := range listeningTCPPorts() {
		if !seen[p] {
			seen[p] = true
			out.Ports = append(out.Ports, proto.PortAnnounce{Port: p, Proto: "tcp"})
		}
	}
	sort.Slice(out.Ports, func(i, j int) bool { return out.Ports[i].Port < out.Ports[j].Port })
	return out
}

// listeningTCPPorts reads the guest's own listening sockets.
//
// LOOPBACK-ONLY LISTENERS ARE EXCLUDED. A server bound to 127.0.0.1 is
// deliberately not reachable from outside the sandbox, and announcing it would
// publish a preview URL that can never work -- worse, it would advertise a
// service the tenant chose to keep private.
func listeningTCPPorts() []uint16 {
	var out []uint16
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		if b, err := os.ReadFile(f); err == nil {
			out = append(out, parseListening(string(b))...)
		}
	}
	return out
}

// tcpStateListen is TCP_LISTEN as /proc renders it.
const tcpStateListen = "0A"

// parseListening extracts the announceable ports from one /proc/net/tcp table.
// guestd's parse_listening must agree with it; both are tested against
// internal/proto/testdata/listeners.json.
func parseListening(table string) []uint16 {
	var out []uint16
	for _, line := range strings.Split(table, "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[3] != tcpStateListen {
			continue
		}
		addr, portHex, ok := strings.Cut(fields[1], ":")
		if !ok || isLoopbackHex(addr) {
			continue
		}
		n, err := strconv.ParseUint(portHex, 16, 16)
		if err != nil || n == 0 {
			continue
		}
		out = append(out, uint16(n))
	}
	return out
}

// isLoopbackHex reports whether a /proc hex address is loopback: 127.0.0.0/8,
// ::1, or 127.0.0.0/8 mapped into IPv6. /proc prints each 32-bit word of the
// address in host order, so on our little-endian targets 127.0.0.1 is
// "0100007F" and the first octet comes last.
func isLoopbackHex(addr string) bool {
	addr = strings.ToUpper(addr)
	const v4Mapped = "0000000000000000FFFF0000"
	switch len(addr) {
	case 8:
		return strings.HasSuffix(addr, "7F")
	case 32:
		return addr == "00000000000000000000000001000000" ||
			strings.HasPrefix(addr, v4Mapped) && strings.HasSuffix(addr, "7F")
	}
	return false
}
