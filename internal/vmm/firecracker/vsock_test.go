package firecracker

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// answer plays Firecracker's side of one vsock handshake.
func answer(t *testing.T, reply string) (host net.Conn, request <-chan string) {
	t.Helper()
	host, vmmSide := net.Pipe()
	t.Cleanup(func() { host.Close(); vmmSide.Close() })
	got := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(vmmSide).ReadString('\n')
		got <- line
		_, _ = io.WriteString(vmmSide, reply)
		vmmSide.Close()
	}()
	return host, got
}

// TestVsockConnectHandshake also checks that the first guest bytes, which can
// arrive together with the reply, are left for the session.
func TestVsockConnectHandshake(t *testing.T) {
	conn, req := answer(t, "OK 1073741824\nGUEST")
	if err := vsockConnect(conn, guestdVsockPort, time.Now().Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := <-req; got != "CONNECT 5000\n" {
		t.Errorf("request = %q", got)
	}
	rest, _ := io.ReadAll(conn)
	if string(rest) != "GUEST" {
		t.Errorf("guest payload = %q, want it untouched", rest)
	}
}

// TestVsockConnectRefusedIsAnError: a refused CONNECT must surface, not be
// treated as a live session that then hangs.
func TestVsockConnectRefusedIsAnError(t *testing.T) {
	for _, reply := range []string{"", "NOPE\n", strings.Repeat("x", 100)} {
		conn, _ := answer(t, reply)
		if err := vsockConnect(conn, guestdVsockPort, time.Now().Add(5*time.Second)); err == nil {
			t.Errorf("reply %q was accepted", reply)
		}
	}
}

func TestConnectGuestGivesUp(t *testing.T) {
	dial := func(context.Context) (net.Conn, error) { return nil, fmt.Errorf("nobody home") }
	start := time.Now()
	_, err := connectGuest(context.Background(), dial, 100*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "nobody home") {
		t.Errorf("err = %v, want the last dial error", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Error("ignored its timeout")
	}
}
