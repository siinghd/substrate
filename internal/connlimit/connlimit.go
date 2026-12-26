// Package connlimit keeps one caller from holding all of a server's
// connections. Rate limits count requests; a connection that sends none, or a
// WebSocket that stays open, never reaches them.
package connlimit

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

// Counter counts what is open per key.
type Counter struct {
	mu   sync.Mutex
	open map[string]int
}

// Acquire counts one more for key unless that would exceed limit. Every
// success needs one Release.
func (c *Counter) Acquire(key string, limit int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.open[key] >= limit {
		return false
	}
	if c.open == nil {
		c.open = map[string]int{}
	}
	c.open[key]++
	return true
}

func (c *Counter) Release(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.open[key]--; c.open[key] <= 0 {
		delete(c.open, key) // or the map would grow by one entry per visitor
	}
}

// Limits bound the open connections of one listener.
type Limits struct {
	Total int
	// PerAddr bounds one remote address, or one /64 on IPv6, which is what a
	// single subscriber usually holds. 0 means no limit.
	PerAddr int
	// Exempt are proxies that carry many clients over their own address. They
	// still count towards Total.
	Exempt []netip.Prefix
	// Refused is told about refusals, at most once a minute. It may be nil.
	Refused func(remote net.Addr, reason string)
}

// warnEvery keeps a flood from filling the log as well.
const warnEvery = time.Minute

// Listen applies limits to ln. Connections above them are closed rather than
// left in the kernel's queue, so that a load balancer moves on at once.
func Listen(ln net.Listener, limits Limits) net.Listener {
	return &listener{Listener: ln, limits: limits}
}

type listener struct {
	net.Listener
	limits Limits
	total  Counter
	addrs  Counter
	// warned is used only by Accept, which one goroutine calls.
	warned time.Time
}

const everyone = "" // the only key of listener.total

func (l *listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if !l.total.Acquire(everyone, l.limits.Total) {
			l.refuse(c, "too many connections")
			continue
		}
		key, limited := l.addrKey(c.RemoteAddr())
		if limited && !l.addrs.Acquire(key, l.limits.PerAddr) {
			l.total.Release(everyone)
			l.refuse(c, "too many connections from one address")
			continue
		}
		return &conn{Conn: c, release: sync.OnceFunc(func() {
			l.total.Release(everyone)
			if limited {
				l.addrs.Release(key)
			}
		})}, nil
	}
}

func (l *listener) refuse(c net.Conn, reason string) {
	c.Close()
	if now := time.Now(); l.limits.Refused != nil && now.Sub(l.warned) >= warnEvery {
		l.warned = now
		l.limits.Refused(c.RemoteAddr(), reason)
	}
}

func (l *listener) addrKey(remote net.Addr) (key string, limited bool) {
	if l.limits.PerAddr <= 0 {
		return "", false
	}
	ap, err := netip.ParseAddrPort(remote.String())
	if err != nil {
		return remote.String(), true
	}
	addr := ap.Addr().Unmap().WithZone("")
	for _, p := range l.limits.Exempt {
		if p.Contains(addr) {
			return "", false
		}
	}
	if addr.Is6() {
		if p, err := addr.Prefix(64); err == nil {
			return p.String(), true
		}
	}
	return addr.String(), true
}

type conn struct {
	net.Conn
	release func()
}

func (c *conn) Close() error {
	c.release()
	return c.Conn.Close()
}
