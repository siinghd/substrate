package gateway

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

func (g *Server) proxy(w http.ResponseWriter, r *http.Request, route *Route) {
	upstream, err := poolAddr(route)
	if err != nil {
		reply(w, http.StatusBadGateway, "sandbox port unreachable")
		return
	}
	p := &httputil.ReverseProxy{
		Transport: g.transport,
		// Stream responses through instead of buffering: a guest serving SSE or
		// a long download must not be held in gateway memory.
		FlushInterval: 200 * time.Millisecond,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host = "http", upstream
			// Apps build redirects, CORS checks and OAuth callbacks from Host.
			pr.Out.Host = pr.In.Host
			pr.Out.URL.RawQuery = stripToken(pr.In.URL.RawQuery)
			stripCredentials(pr.Out.Header)
			// ReverseProxy has already dropped the client's own forwarding
			// headers, so the guest sees only what the gateway vouches for.
			pr.Out.Header.Set("X-Forwarded-For", g.ClientIP(pr.In))
			pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
			pr.Out.Header.Set("X-Forwarded-Proto", g.scheme(pr.In))
		},
		ModifyResponse: func(resp *http.Response) error {
			isolateResponse(resp.Header)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			// Detail stays server-side: dial errors name internal addresses and
			// must not reach internet-facing clients.
			reply(w, http.StatusBadGateway, "sandbox port unreachable")
		},
	}
	p.ServeHTTP(w, r)
}

// credentialHeaders are consumed by the gateway and stripped before the
// request reaches the guest. An org API key is exactly what a developer tries
// first, because every other endpoint wants one.
var credentialHeaders = []string{
	"Authorization",
	"X-Sandbox-Token",
	"Proxy-Authorization",
}

const tokenParam = "sandbox_token"

// stripCredentials removes every form a preview credential can arrive in, valid
// or not. The gateway does not accept the token in a URL, but people still put
// it there, and a query parameter lands in the guest's own access log.
func stripCredentials(h http.Header) {
	for _, name := range credentialHeaders {
		h.Del(name)
	}
	if lines := h.Values("Cookie"); len(lines) > 0 {
		var kept []string
		for _, pair := range strings.Split(strings.Join(lines, ";"), ";") {
			pair = strings.TrimSpace(pair)
			if name, _, _ := strings.Cut(pair, "="); pair != "" && strings.TrimSpace(name) != cookieName {
				kept = append(kept, pair)
			}
		}
		h.Del("Cookie")
		if len(kept) > 0 {
			h.Set("Cookie", strings.Join(kept, "; "))
		}
	}
	if ref := h.Get("Referer"); ref != "" {
		base, query, _ := strings.Cut(ref, "?")
		if clean := stripToken(query); clean != query {
			h.Set("Referer", strings.TrimSuffix(base+"?"+clean, "?"))
		}
	}
}

// stripToken drops the token parameter and leaves every other byte alone:
// re-encoding the query would break apps that sign it or care about its order.
func stripToken(query string) string {
	var kept []string
	for _, pair := range strings.Split(query, "&") {
		name, _, _ := strings.Cut(pair, "=")
		if decoded, err := url.QueryUnescape(name); err == nil && decoded == tokenParam {
			continue
		}
		kept = append(kept, pair)
	}
	return strings.Join(kept, "&")
}

// isolateResponse stops a guest from reaching past its own preview host.
func isolateResponse(h http.Header) {
	// A cookie for the parent domain would be sent to every other tenant's
	// preview, so make each one host-only. (Script on the page can still set
	// such a cookie; only listing the domain as a public suffix prevents that.)
	cookies := h.Values("Set-Cookie")
	h.Del("Set-Cookie")
	for _, line := range cookies {
		parts := strings.Split(line, ";")
		if name, _, _ := strings.Cut(parts[0], "="); strings.TrimSpace(name) == cookieName {
			continue // the session cookie is the gateway's
		}
		kept := parts[:1]
		for _, attr := range parts[1:] {
			if name, _, _ := strings.Cut(attr, "="); !strings.EqualFold(strings.TrimSpace(name), "domain") {
				kept = append(kept, attr)
			}
		}
		h.Add("Set-Cookie", strings.Join(kept, ";"))
	}
	// Its "cookies" directive clears the whole registrable domain, which would
	// sign visitors out of other tenants' previews.
	h.Del("Clear-Site-Data")
}

// scheme is the one the visitor used.
func (g *Server) scheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	if peer, ok := peerAddr(r); ok && g.isTrusted(peer) {
		if p := r.Header.Get("X-Forwarded-Proto"); p == "http" || p == "https" {
			return p
		}
	}
	if g.publicURL != nil {
		return g.publicURL.Scheme
	}
	return "http"
}

// origin is the preview's own, as the visitor writes it.
func (g *Server) origin(r *http.Request, key routeKey) string {
	if g.publicURL == nil {
		return g.scheme(r) + "://" + r.Host
	}
	host := strconv.Itoa(key.port) + "-" + key.sandboxID + "." + g.baseDomain
	if p := g.publicURL.Port(); p != "" {
		host += ":" + p
	}
	return g.publicURL.Scheme + "://" + host
}

func peerAddr(r *http.Request) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	return ap.Addr().Unmap(), err == nil
}

func (g *Server) isTrusted(a netip.Addr) bool {
	for _, p := range g.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ClientIP is the visitor's address: the peer, or, when that is a trusted
// proxy, the nearest address in X-Forwarded-For that is not. Entries further
// left were supplied by the client and may be forged.
func (g *Server) ClientIP(r *http.Request) string {
	addr, ok := peerAddr(r)
	if !ok {
		return r.RemoteAddr
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && g.isTrusted(addr); i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		addr = hop.Unmap()
	}
	return addr.String()
}

// poolAddr names an upstream for the transport as "<ip>.<sandbox id>:<port>".
// The transport pools connections by this name. By address alone, a request for
// one sandbox could reuse a connection opened to an earlier owner of its
// address.
func poolAddr(route *Route) (string, error) {
	host, port, err := net.SplitHostPort(route.Target)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(host+"."+route.SandboxID, port), nil
}

var errReassigned = errors.New("address no longer belongs to the sandbox")

func (g *Server) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	name, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	dot := strings.LastIndexByte(name, '.')
	if dot < 0 {
		return nil, errReassigned
	}
	target, sandboxID := net.JoinHostPort(name[:dot], port), name[dot+1:]
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, target)
	if err != nil {
		return nil, err
	}
	// Checked after connecting: the sandbox may have been destroyed, and its
	// address handed on, since the route was resolved.
	if !g.resolver.StillAssigned(sandboxID, target) {
		conn.Close()
		return nil, errReassigned
	}
	return &activeConn{Conn: conn, touch: func() { g.activity(sandboxID) }}, nil
}

// newTransport talks to untrusted guests, so every phase is bounded. The
// default transport has no response-header timeout at all: a guest that
// accepts the connection and never answers pinned a gateway goroutine, an fd
// and an upstream connection forever — and the gateway is SHARED, so one
// tenant's guest could exhaust ingress for every tenant.
func (g *Server) newTransport() *http.Transport {
	return &http.Transport{
		DialContext:           g.dial,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		IdleConnTimeout:       60 * time.Second,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   4,
		// The guest's own Content-Encoding must pass through untouched.
		DisableCompression: true,
		// Guests are plain HTTP on a point-to-point link; no proxy, no TLS.
		Proxy: nil,
	}
}

// activeConn reports traffic as sandbox activity. Doing it here rather than
// once per request covers WebSockets and long downloads, while a connection
// that is merely open does not keep a sandbox awake.
type activeConn struct {
	net.Conn
	touch func()
	last  atomic.Int64 // unix nanoseconds
}

func (c *activeConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.moved(n)
	return n, err
}

func (c *activeConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.moved(n)
	return n, err
}

func (c *activeConn) moved(n int) {
	if n <= 0 {
		return
	}
	now, last := time.Now().UnixNano(), c.last.Load()
	if now-last >= int64(time.Second) && c.last.CompareAndSwap(last, now) {
		c.touch()
	}
}
