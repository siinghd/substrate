package connlimit

import (
	"net"
	"net/netip"
	"testing"
)

type fakeConn struct {
	net.Conn
	remote string
	closed bool
}

func (c *fakeConn) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(c.remote))
}
func (c *fakeConn) Close() error { c.closed = true; return nil }

type fakeListener struct {
	net.Listener
	queue []*fakeConn
}

func (l *fakeListener) Accept() (net.Conn, error) {
	if len(l.queue) == 0 {
		return nil, net.ErrClosed
	}
	c := l.queue[0]
	l.queue = l.queue[1:]
	return c, nil
}

// admit offers one connection and returns it if it was let in.
func admit(l net.Listener, src *fakeListener, remote string) net.Conn {
	src.queue = append(src.queue, &fakeConn{remote: remote})
	c, err := l.Accept()
	if err != nil {
		return nil
	}
	return c
}

func TestOneAddressCannotTakeEveryConnection(t *testing.T) {
	src := &fakeListener{}
	refusals := 0
	l := Listen(src, Limits{Total: 5, PerAddr: 2, Exempt: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		Refused: func(net.Addr, string) { refusals++ }})

	first := admit(l, src, "192.0.2.1:1")
	if first == nil || admit(l, src, "192.0.2.1:2") == nil {
		t.Fatal("refused below the limit")
	}
	for range 3 {
		if admit(l, src, "192.0.2.1:3") != nil {
			t.Fatal("one address went over its limit")
		}
	}
	if refusals != 1 {
		t.Errorf("%d warnings within a minute", refusals)
	}
	if admit(l, src, "[::ffff:192.0.2.1]:4") != nil {
		t.Error("the mapped form counts as another address")
	}
	// Closing twice, as net/http may, must free one place and not two.
	first.Close()
	first.Close()
	if admit(l, src, "192.0.2.1:5") == nil || admit(l, src, "192.0.2.1:6") != nil {
		t.Fatal("a closed connection freed the wrong number of places")
	}

	// 2 are open. A proxy may go over the limit per address, not over the total.
	for i := range 3 {
		if admit(l, src, "10.1.1.1:1") == nil {
			t.Fatalf("proxy connection %d refused", i)
		}
	}
	if admit(l, src, "10.1.1.1:1") != nil || admit(l, src, "198.51.100.1:1") != nil {
		t.Fatal("the total is not enforced")
	}
}

func TestIPv6IsLimitedPerSubnet(t *testing.T) {
	src := &fakeListener{}
	l := Listen(src, Limits{Total: 10, PerAddr: 1})
	if admit(l, src, "[2001:db8::1]:1") == nil || admit(l, src, "[2001:db8::2]:1") != nil {
		t.Error("a /64 gets one share")
	}
	if admit(l, src, "[2001:db8:0:1::1]:1") == nil {
		t.Error("another /64 was refused")
	}
}

func TestCounterForgetsWhatIsClosed(t *testing.T) {
	var c Counter
	if !c.Acquire("a", 1) || c.Acquire("a", 1) || !c.Acquire("b", 1) {
		t.Fatal("limit not applied per key")
	}
	c.Release("a")
	c.Release("b")
	if len(c.open) != 0 {
		t.Fatalf("entries left: %v", c.open)
	}
}
