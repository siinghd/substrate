package gvisor

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/substrate-sh/substrate/internal/vmm"
)

// maxProcs caps processes per sandbox. Generous for real workloads (a build,
// a language server, a test run), small enough that a fork bomb cannot consume
// the node's memory through sentry task overhead.
const maxProcs = 512

const guestHostname = "sandbox"

// writeBundle emits the runtime spec and the generated network files.
//
// Written by hand rather than shelled out to `runsc spec` so the security
// posture is explicit and reviewable in one place: no writable host mounts
// beyond the single socket directory, no ambient capabilities, no privileged
// devices.
func (d *Driver) writeBundle(bundle, sockDir, rootfsPath, agentBin string, spec vmm.Spec, lim limits, swap bool) error {
	netMounts, err := writeNetFiles(bundle, d.cfg.DNS, spec.Net)
	if err != nil {
		return err
	}
	memory := map[string]any{"limit": lim.memoryBytes}
	if swap {
		// OCI's "swap" is memory plus swap, so equal values mean no swap.
		memory["swap"] = lim.memoryBytes
	}
	// netnsPath, when set, makes the sandbox JOIN an existing namespace that
	// already has an addressed veth in it, instead of getting a fresh empty
	// one. That is how this tier gets a network at all: runsc attaches its
	// netstack to whatever interface it finds in the namespace.
	netnsPath := ""
	if spec.Net != nil {
		netnsPath = spec.Net.NSPath
	}
	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/root",
	}

	cfg := map[string]any{
		"ociVersion": "1.0.2",
		"process": map[string]any{
			"terminal": false,
			"user":     map[string]any{"uid": 0, "gid": 0},
			// The agent is the sandbox's init: it holds the SGP/1 connection and
			// spawns every exec, so the container lives exactly as long as it.
			// It CONNECTS OUT to a socket the host already created -- see the
			// comment in Create for why the reverse cannot work under gVisor.
			// --token-file names a secret the agent reads and UNLINKS before
			// it serves anything. It is not passed in argv or env: both are
			// readable by tenant code through /proc/1, which would make the
			// token worthless the moment guest code ran.
			"args": []string{"/" + shimInGuest,
				"--connect", sockDirGuest + "/" + agentSock,
				"--token-file", sockDirGuest + "/" + agentToken,
				"--root", "/"},
			"env": env,
			"cwd": "/",
			"capabilities": map[string]any{
				// Empty across the board. Guest code is untrusted by
				// definition, and gVisor's own kernel provides everything the
				// workload legitimately needs.
				"bounding":    []string{},
				"effective":   []string{},
				"inheritable": []string{},
				"permitted":   []string{},
				"ambient":     []string{},
			},
			"rlimits": []any{
				map[string]any{"type": "RLIMIT_NOFILE", "hard": 8192, "soft": 8192},
				// Without a process ceiling `ulimit -u` inside the sandbox
				// reports "unlimited" and a fork bomb is unbounded. Each task
				// is a sentry task backed by HOST memory, which the guest's
				// own memory limit does not cover -- so the blast radius is
				// the node, not the sandbox.
				map[string]any{"type": "RLIMIT_NPROC", "hard": maxProcs, "soft": maxProcs},
			},
			"noNewPrivileges": true,
		},
		// The sandbox's own mount: the shared template with the sandbox's
		// size-capped disk on top. See diskStore.
		"root":     map[string]any{"path": rootfsPath, "readonly": false},
		"hostname": guestHostname,
		"mounts": append([]any{
			map[string]any{"destination": "/proc", "type": "proc", "source": "proc"},
			map[string]any{
				"destination": "/dev", "type": "tmpfs", "source": "tmpfs",
				"options": []string{"nosuid", "strictatime", "mode=755", "size=65536k"},
			},
			map[string]any{
				"destination": "/dev/pts", "type": "devpts", "source": "devpts",
				"options": []string{"nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"},
			},
			map[string]any{
				"destination": "/dev/shm", "type": "tmpfs", "source": "shm",
				"options": []string{"nosuid", "noexec", "nodev", "mode=1777", "size=65536k"},
			},
			map[string]any{
				"destination": "/sys", "type": "sysfs", "source": "sysfs",
				"options": []string{"nosuid", "noexec", "nodev", "ro"},
			},
			// The ONLY host path the sandbox can WRITE to: the directory
			// holding its own agent socket, a tiny tmpfs. See sockdir.go.
			map[string]any{
				"destination": sockDirGuest, "type": "bind",
				"source":  sockDir,
				"options": []string{"rbind", "rw"},
			},
			// The agent, bind-mounted READ-ONLY straight from the host.
			//
			// It used to be COPIED into a per-sandbox rootfs the guest could
			// write, which is what made the shim-staging symlink attack
			// possible in the first place. Mounted ro it cannot be replaced,
			// relinked, or truncated from inside the sandbox at all -- the
			// attack has no surface left rather than a guarded one -- and
			// nothing is copied per sandbox.
			map[string]any{
				"destination": "/" + shimInGuest, "type": "bind",
				"source":  agentBin,
				"options": []string{"bind", "ro"},
			},
		}, netMounts...),
		"linux": map[string]any{
			// Without a path runsc puts the sandbox at the cgroup root, beside
			// system.slice and outside the aggregate cap.
			"cgroupsPath": d.cg.specPath(spec.ID),
			"resources": map[string]any{
				"memory": memory,
				// shares is only a weight: on an idle node a 1-vCPU sandbox
				// could use every core. The quota is what vcpus means.
				"cpu": map[string]any{
					"shares": lim.cpuShares, "quota": lim.cpuQuotaUS, "period": cpuPeriodUS,
				},
				// Belt and braces with RLIMIT_NPROC above: the rlimit is
				// enforced by the sentry per-user, the pids cgroup by the host.
				"pids": map[string]any{"limit": lim.pids},
			},
			"namespaces": []any{
				map[string]any{"type": "pid"},
				map[string]any{"type": "ipc"},
				map[string]any{"type": "uts"},
				map[string]any{"type": "mount"},
				func() map[string]any {
					ns := map[string]any{"type": "network"}
					if netnsPath != "" {
						ns["path"] = netnsPath
					}
					return ns
				}(),
			},
		},
	}

	blob, err := json.MarshalIndent(cfg, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(bundle, "config.json"), blob, 0o644)
}

// writeNetFiles generates /etc/hosts and, when resolvers are configured,
// /etc/resolv.conf, and returns their read-only mounts. A template cannot know
// either: resolvers belong to the node and the address to the sandbox.
func writeNetFiles(bundle string, dns []string, net *vmm.NetInfo) ([]any, error) {
	files := map[string]string{"hosts": hostsFile(net)}
	if len(dns) > 0 {
		content, err := resolvConf(dns)
		if err != nil {
			return nil, err
		}
		files["resolv.conf"] = content
	}
	var mounts []any
	for _, name := range slices.Sorted(maps.Keys(files)) {
		path := filepath.Join(bundle, name)
		if err := os.WriteFile(path, []byte(files[name]), 0o644); err != nil {
			return nil, err
		}
		mounts = append(mounts, map[string]any{
			"destination": "/etc/" + name, "type": "bind", "source": path,
			"options": []string{"bind", "ro", "nosuid", "nodev", "noexec"},
		})
	}
	return mounts, nil
}

func resolvConf(dns []string) (string, error) {
	var b strings.Builder
	for _, s := range dns {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return "", fmt.Errorf("invalid DNS server: %w", err)
		}
		fmt.Fprintf(&b, "nameserver %s\n", addr)
	}
	return b.String(), nil
}

func hostsFile(net *vmm.NetInfo) string {
	self := "127.0.1.1" // the usual stand-in for a host with no address
	if net != nil {
		if addr, err := netip.ParseAddr(net.GuestIP); err == nil {
			self = addr.String()
		}
	}
	return "127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n" + self + " " + guestHostname + "\n"
}
