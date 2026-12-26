// Command substrate-shim is the Go guest agent: the same SGP/1 surface as guestd
// (guestd/src), used on the tiers without a guest kernel of their own. The two
// must behave the same; internal/vmm/conformance runs one suite against both.
//
//	main.go    startup, transports, request dispatch
//	exec.go    processes: stdio, signals, exit
//	stdin.go   bounded stdin queue
//	pty.go     terminals
//	fsops.go   file operations
//	ports.go   listening-port announcements
//	reseed.go  identity and clock
//	owner.go   process tier: die with the node agent
//	reap.go    orphan reaping
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/substrate-sh/substrate/internal/proto"
)

type server struct {
	root  string
	token string

	reseedMu sync.Mutex
}

// guestUmask is what the sandbox's own processes and files get. It must be the
// conventional 022: a stricter one made files the tenant asked to be 0644
// unreadable for the non-root users their services run as.
const guestUmask = 0o022

func main() {
	unixPath := flag.String("unix", "", "listen on this unix socket")
	connectPath := flag.String("connect", "", "dial this unix socket instead of listening")
	root := flag.String("root", ".", "filesystem root for fs ops and default cwd")
	tokenFile := flag.String("token-file", "", "read the agent token from this file, then unlink it")
	withOwner := flag.Bool("exit-with-owner", false, "exit, killing everything started here, when stdin reaches EOF")
	flag.Parse()
	if *unixPath == "" && *connectPath == "" {
		fmt.Fprintln(os.Stderr, "shim: --unix or --connect required")
		os.Exit(2)
	}
	s := &server{root: abs(*root)}
	go reapOrphans()
	if *withOwner {
		if err := bindToOwner(); err != nil {
			fatal(err)
		}
	}

	// Dial-out mode exists for the gVisor tier. A unix socket BOUND inside a
	// gVisor sandbox lives in the sentry's own VFS and is invisible on the
	// host — the gofer does not propagate it — so the listen-inside model
	// cannot work there. The host listens instead and the agent connects out;
	// SGP/1 is symmetric, so nothing else changes.
	if *connectPath != "" {
		syscall.Umask(guestUmask)
		// READ THE TOKEN AND UNLINK IT BEFORE SERVING ANYTHING.
		//
		// This runs as the sandbox's PID 1, and the OCI spec starts nothing
		// else: guest code exists only once this process spawns it, which
		// happens only in response to an exec request we have not begun
		// accepting yet. So this is the one window in the sandbox's life where
		// a secret can be handed in through the filesystem, and after the
		// unlink it lives only in this process's memory.
		//
		// Fail CLOSED: if the unlink does not happen the token is readable by
		// tenant code, and an agent whose identity the tenant can forge is
		// worse than no sandbox.
		if *tokenFile != "" {
			b, err := os.ReadFile(*tokenFile)
			if err != nil {
				fatal(fmt.Errorf("read agent token: %w", err))
			}
			if err := os.Remove(*tokenFile); err != nil {
				fatal(fmt.Errorf("could not unlink the agent token, refusing to run: %w", err))
			}
			s.token = strings.TrimSpace(string(b))
		}
		serveConnected(s, *connectPath)
		return
	}

	ln, err := listenPrivate(*unixPath)
	if err != nil {
		fatal(err)
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			fatal(err)
		}
		go s.handle(conn)
	}
}

// listenPrivate binds the agent socket so that only our own user can connect:
// whoever can dial it can run commands inside the sandbox. The strict umask
// covers just the moment the inode is created, because every process the agent
// starts inherits whatever umask is in force.
func listenPrivate(path string) (net.Listener, error) {
	os.Remove(path)
	syscall.Umask(0o077)
	defer syscall.Umask(guestUmask)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// serveConnected runs the dial-out agent for the life of the SANDBOX, not the
// life of one connection.
//
// It used to be a single dial followed by `s.handle(conn); return` -- and this
// process is the sandbox's PID 1, so returning killed the sandbox. Any
// transport hiccup at all (a mux desync, a slow reader, an unclean noded exit)
// therefore destroyed the sandbox AND everything the tenant had written into
// it, unrecoverably, with no way for the host to reattach. Measured before the
// fix: closing the host side of a healthy sandbox's connection left
// `runsc state` reporting "file does not exist".
//
// The host keeps its listener open and re-accepts, so the correct behaviour
// here is to reconnect and carry on. In-flight execs still die with their
// connection -- that is the documented v1 contract -- but the sandbox and its
// filesystem survive.
func serveConnected(s *server, path string) {
	for {
		conn, err := dialWithRetry(path, reconnectWindow)
		if err != nil {
			// The host is gone for good. Exiting here is correct: it stops the
			// sandbox rather than leaving it running with nothing supervising it.
			fatal(err)
		}
		s.handle(conn)
		// handle returned: the host went away and took its execs with it. Wait
		// for it to come back.
	}
}

// reconnectWindow bounds how long the agent waits for the host to come back
// before giving up and letting the sandbox stop. A node agent that crashed takes
// the sandbox over again if it is back by then, and everything in memory is lost if
// it is not. So this allows for a slow restart, or for an operator who has to help.
const reconnectWindow = 10 * time.Minute

// maxRedialWait keeps the sandboxes of a node whose agent is down from using up its
// CPU with dialling.
const maxRedialWait = 250 * time.Millisecond

// dialWithRetry waits for the host's listener to be reachable. The sandbox can
// start before the host has accepted, and a one-shot dial would lose the race.
func dialWithRetry(path string, timeout time.Duration) (net.Conn, error) {
	deadline := time.Now().Add(timeout)
	var last error
	for wait := 20 * time.Millisecond; time.Now().Before(deadline); wait = min(wait*5/4, maxRedialWait) {
		conn, err := net.Dial("unix", path)
		if err == nil {
			return conn, nil
		}
		last = err
		time.Sleep(wait)
	}
	return nil, fmt.Errorf("could not reach host agent socket %s: %v", path, last)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "shim:", err)
	os.Exit(1)
}

// abs also resolves symlinks, because every guest path is compared with the root
// after its own symlinks were resolved.
func abs(p string) string {
	a, _ := filepath.Abs(p)
	if real, err := filepath.EvalSymlinks(a); err == nil {
		return real
	}
	return a
}

// agentConn is one host connection. Execs belong to it: they die when it does,
// and exec ids are only unique within it.
type agentConn struct {
	*server
	mux *proto.Mux

	mu    sync.Mutex
	execs map[string]*proc
}

func (s *server) handle(conn net.Conn) {
	defer conn.Close()
	c := &agentConn{server: s, mux: proto.NewMux(conn, false), execs: map[string]*proc{}}

	hello := proto.Hello{Proto: proto.Version, Agent: "substrate-shim", Version: "1.1.0", Token: s.token,
		BootID: readFile("/proc/sys/kernel/random/boot_id"),
		// No timesync or reseed_entropy: on these tiers the clock and the RNG
		// are the host's, and are never restored from a snapshot.
		Features: []string{"exec", "fs", "pty", "reseed",
			proto.FeatureStdinClose, proto.FeatureStdinFlow}}
	c.announce(proto.OpHello, hello)
	done := make(chan struct{})
	defer close(done)
	go s.watchPorts(c.mux, done)
	go c.reportMetrics(done)

	for {
		stream, err := c.mux.Accept()
		if err != nil {
			return
		}
		first, err := stream.Recv()
		if err != nil {
			stream.Close()
			continue
		}
		// Everything that can take time runs on its own goroutine: this loop is
		// what answers PING.
		switch first.Op {
		case proto.OpExecReq:
			go c.exec(stream, first)
		case proto.OpFsReq:
			go s.fs(stream, first)
		case proto.OpReseed:
			go s.handleReseed(stream, first)
		case proto.OpPing:
			stream.SendFin(proto.OpPong, nil)
			stream.Close()
		case proto.OpExecSignal:
			// The host's fallback for an exec whose own stream it has lost.
			if sig, err := proto.Decode[proto.ExecSignal](first.Payload); err == nil {
				if p := c.lookup(sig.ExecID); p != nil {
					p.signal(signalNum(sig.Signal))
				}
			}
			stream.Close()
		default:
			stream.Close()
		}
	}
}

// announce sends a one-frame message on a stream of its own.
func (c *agentConn) announce(op uint8, v any) error {
	st, err := c.mux.Open(op, proto.Encode(v))
	if err != nil {
		return err
	}
	return st.Close()
}

func (c *agentConn) lookup(execID string) *proc {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.execs[execID]
}

func readFile(p string) string {
	b, _ := os.ReadFile(p)
	return strings.TrimSpace(string(b))
}

var shimDebug = os.Getenv("SUBSTRATE_DEBUG_SSE") == "1"

func shimTrace(format string, args ...any) {
	if shimDebug {
		fmt.Fprintf(os.Stderr, "SHIM-TRACE "+format+"\n", args...)
	}
}
