package gateway

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Browsers cannot attach a header to a page load, its images or a WebSocket.
// They get a session in two steps:
//
//  1. A program that holds the port token POSTs it to SessionPath, in a header,
//     and gets back a URL with a ticket.
//  2. The browser opens that URL. The gateway swaps the ticket for a cookie and
//     redirects to the preview.
//
// Only the ticket is ever in a URL. It works once, for a minute, for one
// preview host, so finding it later in a log or a browser history is useless.
// Neither request reaches the guest.

// SessionPath is answered by the gateway itself on every preview host.
const SessionPath = "/.substrate/session"

const (
	// The __Host- prefix makes browsers refuse a cookie that is not Secure or
	// that names a Domain, so another preview host can neither read nor plant it.
	cookieName = "__Host-substrate_preview"
	sessionTTL = time.Hour
	ticketTTL  = time.Minute
	// maxTicketsPerRoute bounds the memory one token holder can use.
	maxTicketsPerRoute = 16
)

func (g *Server) serveSession(w http.ResponseWriter, r *http.Request, key routeKey) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		reply(w, http.StatusMethodNotAllowed, "use POST to get a one-time URL and GET to open it")
		return
	}
	f := g.begin(r.Context(), key)
	defer g.end(f)
	route, status := g.lookup(f)
	if route == nil {
		replyNoRoute(w, status)
		return
	}
	if r.Method == http.MethodPost {
		g.issueTicket(w, r, key, route)
		return
	}
	g.redeemTicket(w, r, key, route)
}

func (g *Server) issueTicket(w http.ResponseWriter, r *http.Request, key routeKey, route *Route) {
	// The token itself is required: a page running in the browser must not be
	// able to extend its own session or mint links for others.
	if !headerTokenValid(r, route) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="substrate-preview"`)
		reply(w, http.StatusUnauthorized, privateHelp)
		return
	}
	id := g.tickets.add(key, g.tokenMAC(route), g.now())
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(map[string]any{
		"url":             g.origin(r, key) + SessionPath + "?ticket=" + id,
		"expires_in_secs": int(ticketTTL / time.Second),
	})
}

func (g *Server) redeemTicket(w http.ResponseWriter, r *http.Request, key routeKey, route *Route) {
	if !route.Public {
		if !g.tickets.take(key, r.URL.Query().Get("ticket"), g.tokenMAC(route), g.now()) {
			reply(w, http.StatusUnauthorized, "this link has expired or was already used; request a new one")
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name: cookieName, Value: g.sessionValue(key, route, g.now().Add(sessionTTL)),
			Path: "/", MaxAge: int(sessionTTL / time.Second),
			Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		})
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Location", "/")
	w.WriteHeader(http.StatusSeeOther)
}

// sessionValue is "<expiry>.<mac>". The MAC covers the port token, so rotating
// it or closing the port ends every session at once with nothing to look up.
func (g *Server) sessionValue(key routeKey, route *Route, expires time.Time) string {
	exp := strconv.FormatInt(expires.Unix(), 10)
	return exp + "." + base64.RawURLEncoding.EncodeToString(g.mac("session", key.sandboxID, strconv.Itoa(key.port), exp, route.Token))
}

func (g *Server) tokenMAC(route *Route) []byte { return g.mac("ticket", route.Token) }

func (g *Server) mac(fields ...string) []byte {
	h := hmac.New(sha256.New, g.sessionKey)
	for _, f := range fields {
		fmt.Fprintf(h, "%d:%s", len(f), f) // lengths keep the fields apart
	}
	return h.Sum(nil)
}

func (g *Server) sessionValid(r *http.Request, key routeKey, route *Route) bool {
	if route.Token == "" || !fromOwnPages(r) {
		return false
	}
	for _, c := range r.CookiesNamed(cookieName) {
		exp, _, ok := strings.Cut(c.Value, ".")
		unix, err := strconv.ParseInt(exp, 10, 64)
		if !ok || err != nil {
			continue
		}
		expires := time.Unix(unix, 0)
		if g.now().Before(expires) && constantTimeEqual(c.Value, g.sessionValue(key, route, expires)) {
			return true
		}
	}
	return false
}

// fromOwnPages reports whether a request carrying a session cookie was made by
// the preview itself or by the user, not by some other site's page.
//
// SameSite does not cover this. Every preview host is the same "site", so a
// hostile preview could otherwise have a visitor's browser send authenticated
// requests to another tenant's.
func fromOwnPages(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	// Browsers do not apply the same-origin policy to WebSockets, and always
	// send Origin with them.
	if r.Header.Get("Upgrade") != "" {
		return sameHost(origin, r.Host)
	}
	safe := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return true
	case "": // old browser, or a page not served over HTTPS
		return (origin == "" && safe) || sameHost(origin, r.Host)
	default:
		// Following a link from elsewhere is fine. Frames, forms and fetches
		// are not.
		return safe && r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document"
	}
}

// sameHost compares host names only. A proxy in front may drop the port or
// scheme from what it passes on, and cookies are not scoped by port anyway.
func sameHost(origin, host string) bool {
	u, err := url.Parse(origin)
	return err == nil && u.Hostname() != "" && strings.EqualFold(u.Hostname(), (&url.URL{Host: host}).Hostname())
}

type ticket struct {
	id      string
	token   []byte // MAC of the port token it was issued for
	expires time.Time
}

type ticketStore struct {
	mu      sync.Mutex
	byRoute map[routeKey][]ticket
	swept   time.Time
}

func (s *ticketStore) add(key routeKey, token []byte, now time.Time) string {
	b := make([]byte, 32)
	rand.Read(b) // never fails, see New
	t := ticket{id: base64.RawURLEncoding.EncodeToString(b), token: token, expires: now.Add(ticketTTL)}

	s.mu.Lock()
	defer s.mu.Unlock()
	if now.Sub(s.swept) > ticketTTL {
		s.swept = now
		for k, ts := range s.byRoute {
			// The newest is last, so the rest have expired too.
			if now.After(ts[len(ts)-1].expires) {
				delete(s.byRoute, k)
			}
		}
	}
	ts := append(s.byRoute[key], t)
	if len(ts) > maxTicketsPerRoute {
		ts = ts[len(ts)-maxTicketsPerRoute:]
	}
	s.byRoute[key] = ts
	return t.id
}

// take consumes a ticket. It must have been issued for this very route and for
// the token that is still in force.
func (s *ticketStore) take(key routeKey, id string, token []byte, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ts := s.byRoute[key]
	for i, t := range ts {
		if !constantTimeEqual(t.id, id) {
			continue
		}
		rest := append(append([]ticket(nil), ts[:i]...), ts[i+1:]...)
		if len(rest) == 0 {
			delete(s.byRoute, key)
		} else {
			s.byRoute[key] = rest
		}
		return now.Before(t.expires) && hmac.Equal(t.token, token)
	}
	return false
}
