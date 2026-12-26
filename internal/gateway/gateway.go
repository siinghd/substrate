// Package gateway serves preview URLs (plan §4.4):
//
//	https://{port}-{sandbox_id}.run.{region}.example.com
//
// Default-private with real bearer auth (the Codespaces model, not
// capability URLs); a port becomes public only when explicitly exposed.
//
// Everything behind a preview URL is arbitrary end-user code, and every
// tenant's previews share one parent domain. So the gateway keeps the caller's
// credentials away from the guest, and keeps preview hosts apart.
package gateway

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/substrate-sh/substrate/internal/connlimit"
	"github.com/substrate-sh/substrate/internal/metrics"
)

type Route struct {
	SandboxID string
	Port      int
	Target    string // host:port to proxy to; empty unless the sandbox is running
	Public    bool
	Token     string
	Tier      string
	State     string // sandbox state; only "running" is proxied
}

const (
	stateRunning = "running"
	statePaused  = "paused"
)

// ErrNoRoute is a resolver's authoritative "this must not be served": the port
// is closed, or the sandbox is gone or suspended. Any other error means that
// the resolver could not find out.
var ErrNoRoute = errors.New("no such preview")

type Resolver interface {
	// Resolve returns ErrNoRoute when there is nothing to serve.
	Resolve(ctx context.Context, sandboxID string, port int) (*Route, error)
	// StillAssigned reports whether target is the sandbox's address right now.
	// It must work while the store is down, because it guards the cached routes
	// that are used then.
	StillAssigned(sandboxID, target string) bool
}

type Server struct {
	resolver   Resolver
	baseDomain string
	tlsCert    string
	tlsKey     string
	transport  *http.Transport

	resume    func(ctx context.Context, sandboxID string) error
	activity  func(sandboxID string)
	warn      func(msg string, kv ...any)
	publicURL *url.URL
	trusted   []netip.Prefix
	now       func() time.Time

	mu      sync.Mutex
	cache   map[routeKey]cacheEntry
	flights map[routeKey]map[*flight]struct{}

	sessionKey []byte
	tickets    ticketStore
	wakes      wakeGroup

	// open counts requests being served, by visitor and by sandbox.
	open connlimit.Counter
}

// A WebSocket or a download may stay open for hours, so what one visitor or one
// tenant's site can hold at a time is bounded, well below what noded accepts in
// all. The listener cannot do it: it sees neither the visitor behind a proxy nor
// the requests that share one HTTP/2 connection.
const (
	maxOpenPerVisitor = 256
	maxOpenPerSandbox = 1024
)

type routeKey struct {
	sandboxID string
	port      int
}

type cacheEntry struct {
	route   *Route
	expires time.Time
}

// Option adjusts an optional part of a Server.
type Option func(*Server)

// WithResume lets a visitor wake a paused sandbox. Without it such a preview
// answers 503. fn must be safe to call for a sandbox that is already running.
func WithResume(fn func(ctx context.Context, sandboxID string) error) Option {
	return func(g *Server) { g.resume = fn }
}

// WithActivity reports traffic to and from a sandbox, at most about once a
// second per connection, so that a site with visitors is not paused as idle.
func WithActivity(fn func(sandboxID string)) Option {
	return func(g *Server) { g.activity = fn }
}

// WithPublicURL sets the scheme and port visitors use when something in front
// of the gateway terminates TLS. An empty or invalid URL is ignored.
func WithPublicURL(raw string) Option {
	return func(g *Server) {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			g.publicURL = u
		}
	}
}

// WithTrustedProxies names the peers whose X-Forwarded-* headers are believed.
func WithTrustedProxies(prefixes []netip.Prefix) Option {
	return func(g *Server) { g.trusted = prefixes }
}

// WithWarn receives operational problems. It is never given credentials.
func WithWarn(fn func(msg string, kv ...any)) Option {
	return func(g *Server) { g.warn = fn }
}

func New(resolver Resolver, baseDomain, tlsCert, tlsKey string, opts ...Option) *Server {
	g := &Server{
		resolver:   resolver,
		baseDomain: baseDomain,
		tlsCert:    tlsCert,
		tlsKey:     tlsKey,
		activity:   func(string) {},
		warn:       func(string, ...any) {},
		now:        time.Now,
		cache:      map[routeKey]cacheEntry{},
		flights:    map[routeKey]map[*flight]struct{}{},
		// Only this process checks sessions, and they are short, so the key
		// never needs to be stored: a restart just asks browsers to sign in.
		sessionKey: make([]byte, 32),
		tickets:    ticketStore{byRoute: map[routeKey][]ticket{}},
		wakes:      wakeGroup{calls: map[string]*wakeCall{}, slots: make(chan struct{}, maxConcurrentWakes)},
	}
	rand.Read(g.sessionKey) // never fails: crypto/rand aborts the process instead
	for _, o := range opts {
		o(g)
	}
	g.transport = g.newTransport()
	return g
}

// parseHost extracts (port, sandboxID) from "{port}-{sb_xxx}.domain".
// Strict grammar: 1-5 digit port, sb_ + platform alphabet — hostile Host
// headers must never reach the resolver.
func parseHost(host, baseDomain string) (int, string, bool) {
	host = strings.ToLower(strings.Split(host, ":")[0])
	suffix := "." + strings.ToLower(baseDomain)
	if !strings.HasSuffix(host, suffix) {
		return 0, "", false
	}
	label := strings.TrimSuffix(host, suffix)
	dash := strings.Index(label, "-")
	// A leading zero would give one preview several hosts, hence several origins.
	if dash <= 0 || dash > 5 || label[0] == '0' {
		return 0, "", false
	}
	port := 0
	for i := 0; i < dash; i++ {
		c := label[i]
		if c < '0' || c > '9' {
			return 0, "", false
		}
		port = port*10 + int(c-'0')
	}
	sbID := label[dash+1:]
	if port < 1 || port > 65535 || len(sbID) != 16 || !strings.HasPrefix(sbID, "sb_") {
		return 0, "", false
	}
	for i := 3; i < len(sbID); i++ {
		c := sbID[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'z') {
			return 0, "", false
		}
	}
	return port, sbID, true
}

// ParseHostForTest exposes the strict grammar to tests.
func ParseHostForTest(host, domain string) (int, string, bool) { return parseHost(host, domain) }

// flight is one request being served. Invalidation cancels it, so a download or
// WebSocket opened while a port was public does not outlive the change.
type flight struct {
	key    routeKey
	ctx    context.Context
	cancel context.CancelFunc
}

// begin must be called before the route is resolved. An invalidation then
// either happens first, and the resolver sees the new state, or it finds the
// flight and cancels it. There is no gap for a stale answer to slip through.
func (g *Server) begin(ctx context.Context, key routeKey) *flight {
	f := &flight{key: key}
	f.ctx, f.cancel = context.WithCancel(ctx)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.flights[key] == nil {
		g.flights[key] = map[*flight]struct{}{}
	}
	g.flights[key][f] = struct{}{}
	return f
}

func (g *Server) end(f *flight) {
	f.cancel()
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.flights[f.key], f)
	if len(g.flights[f.key]) == 0 {
		delete(g.flights, f.key)
	}
}

// Invalidate forgets one route and cuts its open connections. Call it after
// committing a port close, a visibility change or a new token.
func (g *Server) Invalidate(sandboxID string, port int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.invalidateLocked(routeKey{sandboxID, port})
}

// InvalidateSandbox does the same for every port of a sandbox. Call it when the
// sandbox is destroyed or paused, or its organisation is suspended.
func (g *Server) InvalidateSandbox(sandboxID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k := range g.cache {
		if k.sandboxID == sandboxID {
			delete(g.cache, k)
		}
	}
	for k := range g.flights {
		if k.sandboxID == sandboxID {
			g.invalidateLocked(k)
		}
	}
}

func (g *Server) invalidateLocked(key routeKey) {
	delete(g.cache, key)
	for f := range g.flights[key] {
		f.cancel()
	}
}

const (
	cacheTTL        = 30 * time.Second
	cacheMaxEntries = 65536
)

// lookup finds the route for a flight. On failure it returns the status to
// answer with.
//
// The cache keeps public previews up while the control plane is not (§5.6). It
// never stands in for an answer: a resolver that says "no" is believed at once,
// and only a resolver that cannot answer falls back to the cache. Private
// routes are not cached, because a token that may have been revoked is not an
// acceptable substitute for a live one.
func (g *Server) lookup(f *flight) (*Route, int) {
	route, err := g.resolver.Resolve(f.ctx, f.key.sandboxID, f.key.port)
	if err == nil && route == nil {
		err = ErrNoRoute
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case err == nil:
		if route.Public && route.State == stateRunning && f.ctx.Err() == nil {
			g.storeLocked(f.key, route)
		} else {
			delete(g.cache, f.key)
		}
		return route, http.StatusOK
	case errors.Is(err, ErrNoRoute):
		delete(g.cache, f.key)
		return nil, http.StatusNotFound
	}
	e, ok := g.cache[f.key]
	// The address may belong to another sandbox by now.
	if ok && g.now().Before(e.expires) && g.resolver.StillAssigned(f.key.sandboxID, e.route.Target) {
		return e.route, http.StatusOK
	}
	return nil, http.StatusServiceUnavailable
}

func (g *Server) storeLocked(key routeKey, r *Route) {
	if len(g.cache) >= cacheMaxEntries {
		now := g.now()
		for k, e := range g.cache {
			if now.After(e.expires) {
				delete(g.cache, k)
			}
		}
		if len(g.cache) >= cacheMaxEntries {
			clear(g.cache) // pathological churn: reset
		}
	}
	g.cache[key] = cacheEntry{route: r, expires: g.now().Add(cacheTTL)}
}

func (g *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	port, sbID, ok := parseHost(r.Host, g.baseDomain)
	if !ok {
		reply(w, http.StatusNotFound, "no such preview host")
		return
	}
	visitor := metrics.ClientKey(r, g.trusted)
	if !g.open.Acquire(visitor, maxOpenPerVisitor) {
		w.Header().Set("Retry-After", "5")
		reply(w, http.StatusTooManyRequests, "too many open requests from your address")
		return
	}
	defer g.open.Release(visitor)
	if !g.open.Acquire(sbID, maxOpenPerSandbox) {
		w.Header().Set("Retry-After", "5")
		reply(w, http.StatusServiceUnavailable, "this preview has too many open requests")
		return
	}
	defer g.open.Release(sbID)
	key := routeKey{sbID, port}
	if r.URL.Path == SessionPath {
		g.serveSession(w, r, key)
		return
	}
	if g.serve(w, r, key, g.resume != nil) {
		return
	}
	if err := g.wake(r.Context(), sbID); err != nil {
		w.Header().Set("Retry-After", "5")
		reply(w, http.StatusServiceUnavailable, "sandbox is paused and could not be resumed yet; try again shortly")
		return
	}
	// Resolve and authorize again: both may have changed during the wait.
	g.serve(w, r, key, false)
}

// serve answers the request. It returns false, having written nothing, when
// mayWake is set and an authorized caller asks for a paused sandbox.
func (g *Server) serve(w http.ResponseWriter, r *http.Request, key routeKey, mayWake bool) bool {
	f := g.begin(r.Context(), key)
	defer g.end(f)

	route, status := g.lookup(f)
	if route == nil {
		replyNoRoute(w, status)
		return true
	}
	// Before anything that depends on the sandbox's state, so that strangers
	// can neither learn it nor wake the sandbox.
	if !route.Public && !g.authorized(r, key, route) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="substrate-preview"`)
		reply(w, http.StatusUnauthorized, privateHelp)
		return true
	}
	if route.State == statePaused && mayWake {
		return false
	}
	if route.State != stateRunning || route.Target == "" {
		w.Header().Set("Retry-After", "5")
		msg := "sandbox is not running"
		if route.State == statePaused {
			msg = "sandbox is paused; any API call resumes it"
		}
		reply(w, http.StatusServiceUnavailable, msg)
		return true
	}
	g.proxy(w, r.WithContext(f.ctx), route)
	return true
}

func replyNoRoute(w http.ResponseWriter, status int) {
	if status == http.StatusNotFound {
		reply(w, status, "port not exposed")
		return
	}
	w.Header().Set("Retry-After", "5")
	reply(w, status, "preview temporarily unavailable")
}

const privateHelp = "this preview is private.\n" +
	"API clients: send the port token as 'Authorization: Bearer <token>' or 'X-Sandbox-Token: <token>'.\n" +
	"Browsers: send 'POST " + SessionPath + "' to this host with the same header, and open the one-time URL it returns.\n" +
	"The token is not accepted in a URL."

// reply sends one of the gateway's own answers. They are never cached: they
// share an origin with the guest's pages and describe a passing state.
func reply(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Error(w, msg, status)
}

// authorized accepts the port token in a header, or a browser session.
func (g *Server) authorized(r *http.Request, key routeKey, route *Route) bool {
	return headerTokenValid(r, route) || g.sessionValid(r, key, route)
}

func headerTokenValid(r *http.Request, route *Route) bool {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if token == "" {
		token = r.Header.Get("X-Sandbox-Token")
	}
	// An empty presented token matches an empty stored token under
	// ConstantTimeCompare; a private route must always require real
	// credentials on BOTH sides.
	return token != "" && route.Token != "" && constantTimeEqual(token, route.Token)
}

// constantTimeEqual avoids leaking the preview token via response timing.
func constantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
