package vmm

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/proto"
)

// fakeAgent answers the handshake with hello and passes every stream the host
// opens to handle.
func fakeAgent(t *testing.T, hello proto.Hello, handle func(*proto.Stream, proto.Frame)) *GuestSession {
	t.Helper()
	hostConn, guestConn := net.Pipe()
	g := NewGuestSession(hostConn)
	mux := proto.NewMux(guestConn, false)
	t.Cleanup(func() { g.Close(); mux.Close() })
	st, err := mux.Open(proto.OpHello, proto.Encode(hello))
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	go func() {
		for {
			st, err := mux.Accept()
			if err != nil {
				return
			}
			go func() {
				defer st.Close()
				if f, err := st.Recv(); err == nil && handle != nil {
					handle(st, f)
				}
			}()
		}
	}()
	return g
}

func hello(features ...string) proto.Hello {
	return proto.Hello{Proto: proto.Version, Agent: "fake", Features: features}
}

func wantClosed(t *testing.T, g *GuestSession) {
	t.Helper()
	select {
	case <-g.Done():
	case <-time.After(time.Second):
		t.Error("the session is still open")
	}
}

func TestHelloRefusesOtherProtocolVersions(t *testing.T) {
	for _, v := range []int{0, 2, 99} {
		h := hello()
		h.Proto = v
		g := fakeAgent(t, h, nil)
		if _, err := g.Hello(5 * time.Second); !errors.Is(err, ErrUnsupportedProto) {
			t.Errorf("proto %d: %v, want ErrUnsupportedProto", v, err)
		}
		wantClosed(t, g)
	}
}

// TestFailedHandshakeClosesTheSession: a guest that answers PING but never says
// HELLO kept the goroutines and the socket for as long as it liked.
func TestFailedHandshakeClosesTheSession(t *testing.T) {
	g, cleanup := mutePeer(t)
	defer cleanup()
	if _, err := g.Hello(50 * time.Millisecond); err == nil {
		t.Fatal("handshake with a mute peer succeeded")
	}
	wantClosed(t, g)
}

func TestDeadTransportFailsWaitersAtOnce(t *testing.T) {
	g, cleanup := mutePeer(t)
	time.AfterFunc(50*time.Millisecond, cleanup)
	start := time.Now()
	if _, err := g.Hello(30 * time.Second); !errors.Is(err, ErrSessionClosed) {
		t.Errorf("Hello: %v", err)
	}
	if _, err := g.WaitPorts(30 * time.Second); !errors.Is(err, ErrSessionClosed) {
		t.Errorf("WaitPorts: %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("waited %s for a dead connection", d)
	}
}

const goodID = "0123456789abcdef0123456789abcdef"

func TestReseedSendsWhatTheAgentUnderstands(t *testing.T) {
	for _, tc := range []struct {
		name          string
		features      []string
		clock, random bool
	}{
		{"old agent", nil, false, false},
		{"timesync only", []string{proto.FeatureTimeSync}, true, false},
		{"both", []string{proto.FeatureTimeSync, proto.FeatureReseedEntropy}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := make(chan proto.Reseed, 1)
			g := fakeAgent(t, hello(tc.features...), func(st *proto.Stream, f proto.Frame) {
				if f.Op == proto.OpReseed {
					req, _ := proto.Decode[proto.Reseed](f.Payload)
					got <- req
					st.SendFin(proto.OpReseedAck, proto.Encode(proto.ReseedAck{MachineID: goodID}))
				}
			})
			if _, err := g.Reseed("gen", 5*time.Second); err != nil {
				t.Fatal(err)
			}
			req := <-got
			if req.VMGenID != "gen" {
				t.Errorf("vmgenid %q", req.VMGenID)
			}
			if drift := time.Since(time.Unix(0, req.HostUnixNanos)); tc.clock != (drift < time.Minute) {
				t.Errorf("host_unix_nanos = %d", req.HostUnixNanos)
			}
			if e, err := hex.DecodeString(req.Entropy); err != nil || (len(e) == 64) != tc.random {
				t.Errorf("entropy %q", req.Entropy)
			}
		})
	}
}

func TestReseedFailureIsAnError(t *testing.T) {
	for name, ack := range map[string]proto.ReseedAck{
		"reported":              {MachineID: goodID, Error: "machine-id: read-only file system"},
		"reported by old agent": {MachineID: "error:read-only file system"},
		"empty":                 {},
		"too short":             {MachineID: "abcd"},
	} {
		t.Run(name, func(t *testing.T) {
			g := fakeAgent(t, hello(), func(st *proto.Stream, f proto.Frame) {
				st.SendFin(proto.OpReseedAck, proto.Encode(ack))
			})
			if got, err := g.Reseed("gen", 5*time.Second); err == nil {
				t.Fatalf("accepted %+v", got)
			} else if ack.Error != "" && !strings.Contains(err.Error(), ack.Error) {
				t.Errorf("the reason is missing: %v", err)
			}
		})
	}
}

func TestClockIsSyncedOnConnect(t *testing.T) {
	got := make(chan proto.TimeSync, 1)
	fakeAgent(t, hello(proto.FeatureTimeSync), func(st *proto.Stream, f proto.Frame) {
		if f.Op == proto.OpTimeSync {
			ts, _ := proto.Decode[proto.TimeSync](f.Payload)
			got <- ts
		}
	})
	select {
	case ts := <-got:
		if d := time.Since(time.Unix(0, ts.HostUnixNanos)); d < 0 || d > time.Minute {
			t.Errorf("sent a time %s off", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no TIME_SYNC after the handshake")
	}
}

// TestStdinCloseNeedsTheFeature: an old guestd frozen in a snapshot kills the
// exec on that FIN.
func TestStdinCloseNeedsTheFeature(t *testing.T) {
	g := fakeAgent(t, hello("exec"), func(st *proto.Stream, _ proto.Frame) {
		for {
			f, err := st.Recv()
			if err != nil || f.Flags&proto.FlagFin != 0 {
				return
			}
		}
	})
	if _, err := g.Hello(5 * time.Second); err != nil {
		t.Fatal(err)
	}
	h, err := g.Exec(context.Background(), ExecSpec{Argv: []string{"cat"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.WriteStdin(nil); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("close: %v, want ErrUnsupported", err)
	}
	if err := h.WriteStdin([]byte("still open")); err != nil {
		t.Fatalf("write after a refused close: %v", err)
	}
}

// TestMaxSizeStdinWriteKeepsTheSession: 1 MiB plus the tag byte is one byte more
// than a frame holds, and that used to kill the whole connection. The report is
// hostile: it claims more than was ever sent.
func TestMaxSizeStdinWriteKeepsTheSession(t *testing.T) {
	received := make(chan int, 1)
	g := fakeAgent(t, hello(proto.FeatureStdinFlow, proto.FeatureStdinClose), func(st *proto.Stream, f proto.Frame) {
		if f.Op != proto.OpExecReq {
			return
		}
		n := 0
		for n < proto.StdinWindow {
			f, err := st.Recv()
			if err != nil {
				break
			}
			n += len(f.Payload) - 1
		}
		received <- n
		st.Send(proto.OpExecData, proto.Encode(proto.ExecDataMeta{FD: "in", Bytes: 1 << 40}))
		st.RecvControl()
	})
	if _, err := g.Hello(5 * time.Second); err != nil {
		t.Fatal(err)
	}
	h, err := g.Exec(context.Background(), ExecSpec{Argv: []string{"cat"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.WriteStdin(make([]byte, proto.StdinWindow)); err != nil {
		t.Fatal(err)
	}
	if n := <-received; n != proto.StdinWindow {
		t.Fatalf("agent received %d bytes", n)
	}
	full := make([]byte, proto.StdinWindow)
	if !WaitFor(5*time.Second, 10*time.Millisecond, func() bool { return h.WriteStdin(full) == nil }) {
		t.Fatal("the window never reopened")
	}
	if err := h.WriteStdin([]byte("x")); !errors.Is(err, ErrStdinFull) {
		t.Fatalf("a forged report widened the window: %v", err)
	}
}

// TestAbandonedOutputDoesNotEndTheExec: once the consumer closed Stdout the host
// stopped reading the stream and invented an exit while the process ran on.
func TestAbandonedOutputDoesNotEndTheExec(t *testing.T) {
	release := make(chan struct{})
	g := fakeAgent(t, hello(), func(st *proto.Stream, f proto.Frame) {
		for range 200 { // more than a stream buffers
			st.SendBinary(proto.OpExecData, append([]byte{1}, "output"...))
		}
		<-release
		st.SendFin(proto.OpExecExit, proto.Encode(proto.ExecExit{Code: 4}))
	})
	h, err := g.Exec(context.Background(), ExecSpec{Argv: []string{"x"}})
	if err != nil {
		t.Fatal(err)
	}
	h.Stdout.(io.Closer).Close()
	select {
	case ei := <-h.ExitCh:
		t.Fatalf("exit %+v while the process was still running", ei)
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	if ei := <-h.ExitCh; ei.Code != 4 || ei.Killed {
		t.Fatalf("exit %+v", ei)
	}
}
