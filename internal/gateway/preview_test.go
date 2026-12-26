package gateway

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testSandbox = "sb_0123456789abc"
	testHost    = "8080-" + testSandbox + ".run.localhost"
	testToken   = "pxt_the_port_token"
)

func hostOf(s *httptest.Server) string { return strings.TrimPrefix(s.URL, "http://") }

func privateRoute(target string) *Route {
	return &Route{SandboxID: testSandbox, Port: 8080, Target: target, Token: testToken, State: "running"}
}

func publicRoute(target string) *Route {
	r := privateRoute(target)
	r.Public = true
	return r
}

// do sends one request through the gateway; headers are "Name: value".
func do(g *Server, method, target string, headers ...string) *httptest.ResponseRecorder {
	if strings.HasPrefix(target, "/") {
		target = "https://" + testHost + target
	}
	req := httptest.NewRequest(method, target, nil)
	for _, h := range headers {
		name, value, _ := strings.Cut(h, ": ")
		req.Header.Add(name, value)
	}
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
}

// recordingGuest keeps the last request it was sent.
func recordingGuest(t *testing.T, respond func(http.ResponseWriter)) (*httptest.Server, func() *http.Request) {
	t.Helper()
	var last atomic.Pointer[http.Request]
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		last.Store(r.Clone(context.Background()))
		if respond != nil {
			respond(w)
		}
	}))
	t.Cleanup(s.Close)
	return s, last.Load
}

// signIn does the whole exchange and returns the Cookie header to send.
func signIn(t *testing.T, g *Server) string {
	t.Helper()
	rec := do(g, "GET", mintURL(t, g))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("redeem: %d %s", rec.Code, rec.Body)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("redeem set %d cookies", len(cookies))
	}
	return "Cookie: " + cookies[0].Name + "=" + cookies[0].Value
}

func mintURL(t *testing.T, g *Server) string {
	t.Helper()
	rec := do(g, "POST", SessionPath, "Authorization: Bearer "+testToken)
	var body struct{ URL string }
	if err := json.Unmarshal(rec.Body.Bytes(), &body); rec.Code != 200 || err != nil {
		t.Fatalf("mint: %d %s (%v)", rec.Code, rec.Body, err)
	}
	return body.URL
}

func TestSessionExchange(t *testing.T) {
	guest, last := recordingGuest(t, nil)
	g := New(&mutableResolver{r: privateRoute(hostOf(guest))}, "run.localhost", "", "")

	link := mintURL(t, g)
	if !strings.HasPrefix(link, "https://"+testHost+SessionPath+"?ticket=") || strings.Contains(link, testToken) {
		t.Fatalf("one-time URL = %q", link)
	}

	rec := do(g, "GET", link)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("redeem: %d, Location %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec.Header().Get("Referrer-Policy") != "no-referrer" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("redeem headers let the ticket travel: %v", rec.Header())
	}
	c := rec.Result().Cookies()[0]
	if !strings.HasPrefix(c.Name, "__Host-") || !c.Secure || !c.HttpOnly || c.Domain != "" || c.Path != "/" || c.SameSite != http.SameSiteLaxMode {
		t.Errorf("cookie attributes: %+v", c)
	}
	if strings.Contains(rec.Header().Get("Set-Cookie"), testToken) {
		t.Error("the cookie contains the port token")
	}
	if last() != nil {
		t.Fatal("the exchange reached the guest")
	}

	if rec := do(g, "GET", link); rec.Code != http.StatusUnauthorized || rec.Header().Get("Set-Cookie") != "" {
		t.Fatalf("a ticket worked twice: %d", rec.Code)
	}

	rec = do(g, "GET", "/app.js?v=1", "Cookie: "+c.Name+"="+c.Value+"; theme=dark")
	if rec.Code != 200 {
		t.Fatalf("cookie-only request: %d %s", rec.Code, rec.Body)
	}
	if got := last().Header.Get("Cookie"); got != "theme=dark" {
		t.Fatalf("guest received Cookie %q, want only its own", got)
	}
}

func TestSessionPathNeverReachesGuest(t *testing.T) {
	guest, last := recordingGuest(t, nil)
	for _, route := range []*Route{privateRoute(hostOf(guest)), publicRoute(hostOf(guest))} {
		g := New(&mutableResolver{r: route}, "run.localhost", "", "")
		for _, m := range []string{"GET", "HEAD", "POST", "PUT", "OPTIONS"} {
			do(g, m, SessionPath+"?ticket=x", "Authorization: Bearer "+testToken)
		}
		do(g, "GET", "/.substrate%2Fsession?ticket=x")
	}
	if last() != nil {
		t.Fatal("a session request was proxied to the guest")
	}
}

func TestSessionIsRequiredToBeCurrent(t *testing.T) {
	guest, _ := recordingGuest(t, nil)
	target := hostOf(guest)
	otherPort := "https://3000-" + testSandbox + ".run.localhost/"
	otherSandbox := "https://8080-sb_zzzzzzzzzzzzz.run.localhost/"

	for _, tc := range []struct {
		name   string
		change func(g *Server, res *mutableResolver)
		url    string
	}{
		{"another port", nil, otherPort},
		{"another sandbox", nil, otherSandbox},
		{"token rotated", func(_ *Server, res *mutableResolver) {
			r := privateRoute(target)
			r.Token = "pxt_rotated"
			res.set(r)
		}, "/"},
		{"expired", func(g *Server, _ *mutableResolver) {
			g.now = func() time.Time { return time.Now().Add(sessionTTL + time.Second) }
		}, "/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := &mutableResolver{r: privateRoute(target)}
			g := New(res, "run.localhost", "", "")
			cookie := signIn(t, g)
			if rec := do(g, "GET", "/", cookie); rec.Code != 200 {
				t.Fatalf("before: %d", rec.Code)
			}
			if tc.change != nil {
				tc.change(g, res)
			}
			if rec := do(g, "GET", tc.url, cookie); rec.Code != http.StatusUnauthorized {
				t.Fatalf("after: %d, want 401", rec.Code)
			}
		})
	}

	// An attacker extending the expiry must invalidate the MAC.
	g := New(&mutableResolver{r: privateRoute(target)}, "run.localhost", "", "")
	name, value, _ := strings.Cut(signIn(t, g), "=")
	_, mac, _ := strings.Cut(value, ".")
	forged := fmt.Sprintf("%s=%d.%s", name, time.Now().Add(1000*time.Hour).Unix(), mac)
	if rec := do(g, "GET", "/", forged); rec.Code != http.StatusUnauthorized {
		t.Fatalf("forged expiry: %d", rec.Code)
	}
}

func TestTicketScope(t *testing.T) {
	guest, _ := recordingGuest(t, nil)
	res := &mutableResolver{r: privateRoute(hostOf(guest))}
	g := New(res, "run.localhost", "", "")

	link := mintURL(t, g)
	other := strings.Replace(link, "8080-", "3000-", 1)
	if rec := do(g, "GET", other); rec.Code != http.StatusUnauthorized {
		t.Errorf("ticket accepted on another preview host: %d", rec.Code)
	}

	link = mintURL(t, g)
	g.now = func() time.Time { return time.Now().Add(ticketTTL + time.Second) }
	if rec := do(g, "GET", link); rec.Code != http.StatusUnauthorized {
		t.Errorf("expired ticket accepted: %d", rec.Code)
	}
	g.now = time.Now

	link = mintURL(t, g)
	rotated := privateRoute(hostOf(guest))
	rotated.Token = "pxt_rotated"
	res.set(rotated)
	if rec := do(g, "GET", link); rec.Code != http.StatusUnauthorized {
		t.Errorf("ticket outlived its token: %d", rec.Code)
	}
}

func TestTicketNeedsTheTokenItself(t *testing.T) {
	guest, _ := recordingGuest(t, nil)
	g := New(&mutableResolver{r: privateRoute(hostOf(guest))}, "run.localhost", "", "")
	cookie := signIn(t, g)
	for _, h := range []string{"X-None: 1", "Authorization: Bearer wrong", cookie} {
		if rec := do(g, "POST", SessionPath, h); rec.Code != http.StatusUnauthorized {
			t.Errorf("minted with %.30q: %d", h, rec.Code)
		}
	}
}

func TestTicketStoreIsBounded(t *testing.T) {
	s := ticketStore{byRoute: map[routeKey][]ticket{}}
	now := time.Now()
	for i := range 100 {
		s.add(routeKey{testSandbox, 1}, nil, now)
		s.add(routeKey{testSandbox, i + 2}, nil, now)
	}
	if n := len(s.byRoute[routeKey{testSandbox, 1}]); n != maxTicketsPerRoute {
		t.Errorf("%d tickets kept for one route", n)
	}
	s.add(routeKey{testSandbox, 1}, nil, now.Add(2*ticketTTL+time.Second))
	if len(s.byRoute) != 1 {
		t.Errorf("%d routes kept after their tickets expired", len(s.byRoute))
	}
}

// TestTokenInURLIsRefused: a URL ends up in histories, logs and Referer
// headers, so the long-lived token is not accepted there, even when correct.
func TestTokenInURLIsRefused(t *testing.T) {
	guest, last := recordingGuest(t, nil)
	g := New(&mutableResolver{r: privateRoute(hostOf(guest))}, "run.localhost", "", "")
	rec := do(g, "GET", "/?sandbox_token="+testToken)
	if rec.Code != http.StatusUnauthorized || last() != nil {
		t.Fatalf("token in URL: %d, guest reached: %v", rec.Code, last() != nil)
	}
	if strings.Contains(rec.Body.String(), testToken) {
		t.Fatal("the refusal echoes the token")
	}
}

// TestSessionIgnoresOtherSitesRequests: all previews are one "site" to
// SameSite, so another tenant's page can make a visitor's browser attach the
// session cookie. The gateway has to tell such requests apart itself.
func TestSessionIgnoresOtherSitesRequests(t *testing.T) {
	guest, _ := recordingGuest(t, nil)
	g := New(&mutableResolver{r: privateRoute(hostOf(guest))}, "run.localhost", "", "")
	cookie := signIn(t, g)
	const evil = "Origin: https://8080-sb_evil000000000.run.localhost"
	own := "Origin: https://" + testHost

	for _, tc := range []struct {
		name    string
		method  string
		headers []string
		want    int
	}{
		{"own page fetch", "POST", []string{"Sec-Fetch-Site: same-origin", own}, 200},
		{"own form with no-referrer", "POST", []string{"Sec-Fetch-Site: same-origin", "Origin: null"}, 200},
		{"typed address", "GET", []string{"Sec-Fetch-Site: none"}, 200},
		{"link from elsewhere", "GET", []string{"Sec-Fetch-Site: cross-site", "Sec-Fetch-Mode: navigate", "Sec-Fetch-Dest: document"}, 200},
		{"old browser, own page", "POST", []string{own}, 200},
		{"old browser, page load", "GET", nil, 200},

		{"sibling fetch", "GET", []string{"Sec-Fetch-Site: same-site", "Sec-Fetch-Mode: cors", evil}, 401},
		{"sibling image", "GET", []string{"Sec-Fetch-Site: same-site", "Sec-Fetch-Mode: no-cors", "Sec-Fetch-Dest: image"}, 401},
		{"sibling frame", "GET", []string{"Sec-Fetch-Site: same-site", "Sec-Fetch-Mode: navigate", "Sec-Fetch-Dest: iframe"}, 401},
		{"sibling form", "POST", []string{"Sec-Fetch-Site: same-site", "Sec-Fetch-Mode: navigate", "Sec-Fetch-Dest: document", evil}, 401},
		{"old browser, sibling form", "POST", []string{evil}, 401},
		{"old browser, unknown origin", "POST", nil, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if rec := do(g, tc.method, "/", append(tc.headers, cookie)...); rec.Code != tc.want {
				t.Fatalf("got %d, want %d", rec.Code, tc.want)
			}
		})
	}
}

func TestGuestCannotReachSiblingHosts(t *testing.T) {
	guest, _ := recordingGuest(t, func(w http.ResponseWriter) {
		w.Header().Add("Set-Cookie", "a=1; Domain=run.localhost; Path=/; HttpOnly")
		w.Header().Add("Set-Cookie", "b=2; path=/x;domain = .run.localhost")
		w.Header().Add("Set-Cookie", "domain=ok; Secure")
		w.Header().Add("Set-Cookie", cookieName+"=forged; Path=/; Secure")
		w.Header().Set("Clear-Site-Data", `"cookies"`)
	})
	g := New(&mutableResolver{r: publicRoute(hostOf(guest))}, "run.localhost", "", "")
	h := do(g, "GET", "/").Header()
	want := []string{"a=1; Path=/; HttpOnly", "b=2; path=/x", "domain=ok; Secure"}
	if got := h.Values("Set-Cookie"); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("Set-Cookie = %q, want %q", got, want)
	}
	if h.Get("Clear-Site-Data") != "" {
		t.Error("Clear-Site-Data passed through")
	}
}

func TestStripTokenLeavesOtherBytesAlone(t *testing.T) {
	for in, want := range map[string]string{
		"":                                  "",
		"b=2&a=1&c=%2f&d":                   "b=2&a=1&c=%2f&d",
		"sandbox_token=x":                   "",
		"b=2&sandbox_token=x&a=%20+;y":      "b=2&a=%20+;y",
		"%73andbox_token=x&sandbox_token&z": "z",
	} {
		if got := stripToken(in); got != want {
			t.Errorf("stripToken(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestGuestSeesTheRealHost(t *testing.T) {
	guest, last := recordingGuest(t, nil)
	res := &mutableResolver{r: publicRoute(hostOf(guest))}
	trusted := WithTrustedProxies([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}) // httptest's peer
	spoof := []string{"X-Forwarded-For: 6.6.6.6, 203.0.113.9", "X-Forwarded-Proto: https", "X-Forwarded-Host: evil.example", "Forwarded: host=evil.example"}

	for _, tc := range []struct {
		name           string
		g              *Server
		url            string
		proto, address string
	}{
		{"direct http, spoofed headers", New(res, "run.localhost", "", ""), "http://" + testHost + "/", "http", "192.0.2.1"},
		{"direct https", New(res, "run.localhost", "", ""), "https://" + testHost + "/", "https", "192.0.2.1"},
		{"trusted proxy", New(res, "run.localhost", "", "", trusted), "http://" + testHost + "/", "https", "203.0.113.9"},
		{"public url", New(res, "run.localhost", "", "", WithPublicURL("https://run.localhost")), "http://" + testHost + "/", "https", "192.0.2.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if rec := do(tc.g, "GET", tc.url, spoof...); rec.Code != 200 {
				t.Fatalf("%d", rec.Code)
			}
			r := last()
			if r.Host != testHost || r.Header.Get("X-Forwarded-Host") != testHost {
				t.Errorf("Host %q, X-Forwarded-Host %q", r.Host, r.Header.Get("X-Forwarded-Host"))
			}
			if got := r.Header.Get("X-Forwarded-Proto"); got != tc.proto {
				t.Errorf("proto %q, want %q", got, tc.proto)
			}
			if got := r.Header.Values("X-Forwarded-For"); len(got) != 1 || got[0] != tc.address {
				t.Errorf("X-Forwarded-For %q, want %q", got, tc.address)
			}
			if r.Header.Get("Forwarded") != "" {
				t.Error("client's Forwarded header reached the guest")
			}
		})
	}
}

func TestOneTimeURLUsesThePublicAddress(t *testing.T) {
	g := New(&mutableResolver{r: privateRoute("127.0.0.1:1")}, "run.localhost", "", "", WithPublicURL("https://run.localhost:8443"))
	if link := mintURL(t, g); !strings.HasPrefix(link, "https://"+testHost+":8443"+SessionPath) {
		t.Fatalf("url = %q", link)
	}
}

// TestCacheOnlyCoversOutages is F16: "closed" must not look like "down", and a
// cached address must not be used once it belongs to somebody else.
func TestCacheOnlyCoversOutages(t *testing.T) {
	guest, _ := recordingGuest(t, nil)
	down := errors.New("store is down")
	warm := func() (*Server, *mutableResolver) {
		res := &mutableResolver{r: publicRoute(hostOf(guest))}
		g := New(res, "run.localhost", "", "")
		if rec := do(g, "GET", "/"); rec.Code != 200 {
			t.Fatalf("warm-up: %d", rec.Code)
		}
		return g, res
	}
	expect := func(g *Server, want int, when string) {
		t.Helper()
		if rec := do(g, "GET", "/"); rec.Code != want {
			t.Errorf("%s: %d, want %d", when, rec.Code, want)
		}
	}

	g, res := warm()
	res.fail(down)
	expect(g, 200, "outage")
	g.now = func() time.Time { return time.Now().Add(cacheTTL + time.Second) }
	expect(g, 503, "outage longer than the cache")

	g, res = warm()
	res.set(nil)
	expect(g, 404, "closed")
	res.fail(down)
	expect(g, 503, "outage after a close")

	g, res = warm()
	res.set(privateRoute(hostOf(guest)))
	expect(g, 401, "made private")
	res.fail(down)
	expect(g, 503, "outage after it was made private")

	g, res = warm()
	res.fail(down)
	res.mu.Lock()
	res.moved = true
	res.mu.Unlock()
	expect(g, 503, "outage after the address was reassigned")

	g, res = warm()
	g.Invalidate(testSandbox, 8080)
	res.fail(down)
	expect(g, 503, "outage after Invalidate")

	g, res = warm()
	g.InvalidateSandbox(testSandbox)
	res.fail(down)
	expect(g, 503, "outage after InvalidateSandbox")
}

// TestNoConnectionToReassignedAddress: the sandbox can be destroyed between
// resolving its route and connecting to it.
func TestNoConnectionToReassignedAddress(t *testing.T) {
	guest, last := recordingGuest(t, nil)
	res := &mutableResolver{r: publicRoute(hostOf(guest)), moved: true}
	g := New(res, "run.localhost", "", "")
	if rec := do(g, "GET", "/"); rec.Code != http.StatusBadGateway || last() != nil {
		t.Fatalf("%d, other sandbox reached: %v", rec.Code, last() != nil)
	}
}

// TestConnectionsAreNotSharedBetweenSandboxes: two sandboxes that held the same
// address in turn must not share a pooled connection.
func TestConnectionsAreNotSharedBetweenSandboxes(t *testing.T) {
	var conns atomic.Int32
	guest := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	guest.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	guest.Start()
	defer guest.Close()

	first, second := publicRoute(hostOf(guest)), publicRoute(hostOf(guest))
	second.SandboxID = "sb_zzzzzzzzzzzzz"
	res := &mutableResolver{r: first}
	g := New(res, "run.localhost", "", "")
	do(g, "GET", "/")
	do(g, "GET", "/")
	if n := conns.Load(); n != 1 {
		t.Fatalf("same sandbox used %d connections, want 1", n)
	}
	res.set(second)
	do(g, "GET", "https://8080-sb_zzzzzzzzzzzzz.run.localhost/")
	if n := conns.Load(); n != 2 {
		t.Fatalf("second sandbox reused the first one's connection (%d connections)", n)
	}
}

func TestPrivateStateIsNotDisclosed(t *testing.T) {
	r := privateRoute("")
	r.State = "paused"
	woken := false
	g := New(&mutableResolver{r: r}, "run.localhost", "", "",
		WithResume(func(context.Context, string) error { woken = true; return nil }))
	if rec := do(g, "GET", "/"); rec.Code != http.StatusUnauthorized || woken {
		t.Fatalf("stranger got %d, woke it: %v", rec.Code, woken)
	}
}

func TestVisitorWakesPausedSandbox(t *testing.T) {
	guest, _ := recordingGuest(t, nil)
	paused := privateRoute("")
	paused.State = "paused"
	res := &mutableResolver{r: paused}

	if rec := do(New(res, "run.localhost", "", ""), "GET", "/", "X-Sandbox-Token: "+testToken); rec.Code != 503 {
		t.Fatalf("without a resume hook: %d", rec.Code)
	}

	var wakes atomic.Int32
	g := New(res, "run.localhost", "", "", WithResume(func(_ context.Context, id string) error {
		if id != testSandbox {
			t.Errorf("resumed %q", id)
		}
		wakes.Add(1)
		time.Sleep(100 * time.Millisecond) // long enough for the others to pile up
		res.set(privateRoute(hostOf(guest)))
		return nil
	}))
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if rec := do(g, "GET", "/", "X-Sandbox-Token: "+testToken); rec.Code != 200 {
				t.Errorf("visitor got %d %s", rec.Code, rec.Body)
			}
		})
	}
	wg.Wait()
	if n := wakes.Load(); n != 1 {
		t.Fatalf("%d resumes for one sandbox", n)
	}
}

func TestFailedWakeIsNotRepeatedByEveryVisitor(t *testing.T) {
	paused := publicRoute("")
	paused.State = "paused"
	var wakes atomic.Int32
	var warned atomic.Bool
	g := New(&mutableResolver{r: paused}, "run.localhost", "", "",
		WithWarn(func(string, ...any) { warned.Store(true) }),
		WithResume(func(context.Context, string) error {
			wakes.Add(1)
			return errors.New("no capacity on 10.1.2.3")
		}))
	for range 5 {
		rec := do(g, "GET", "/")
		if rec.Code != 503 || rec.Header().Get("Retry-After") == "" || strings.Contains(rec.Body.String(), "10.1.2.3") {
			t.Fatalf("%d %v %s", rec.Code, rec.Header(), rec.Body)
		}
	}
	if wakes.Load() != 1 || !warned.Load() {
		t.Fatalf("%d attempts, warned %v", wakes.Load(), warned.Load())
	}
}

func TestWakesAreBounded(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, maxConcurrentWakes)
	g := New(&mutableResolver{}, "run.localhost", "", "", WithResume(func(context.Context, string) error {
		started <- struct{}{}
		<-release
		return nil
	}))
	var wg sync.WaitGroup
	for i := range maxConcurrentWakes {
		wg.Go(func() { g.wake(context.Background(), fmt.Sprintf("sb_%013d", i)) })
	}
	for range maxConcurrentWakes {
		<-started
	}
	if err := g.wake(context.Background(), testSandbox); err != errWakeBusy {
		t.Errorf("err = %v, want errWakeBusy", err)
	}
	close(release)
	wg.Wait()
}

// wsGuest accepts any upgrade and echoes lines.
func wsGuest(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || r.Header.Get("Cookie") != "" || r.Host != testHost {
			http.Error(w, "bad handshake", 400)
			return
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		fmt.Fprint(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		rw.Flush()
		for {
			line, err := rw.ReadString('\n')
			if err != nil {
				return
			}
			fmt.Fprint(rw, "echo "+line)
			rw.Flush()
		}
	}))
	t.Cleanup(s.Close)
	return s
}

// dialWS performs an upgrade against a real gateway listener.
func dialWS(t *testing.T, gw *httptest.Server, headers ...string) (int, net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.Dial("tcp", hostOf(gw))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "GET /socket HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n%s\r\n\r\n",
		testHost, strings.Join(headers, "\r\n"))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, conn, br
}

func TestWebSocket(t *testing.T) {
	guest := wsGuest(t)
	var touched atomic.Int32
	g := New(&mutableResolver{r: privateRoute(hostOf(guest))}, "run.localhost", "", "",
		WithActivity(func(id string) {
			if id == testSandbox {
				touched.Add(1)
			}
		}))
	gw := httptest.NewServer(g)
	defer gw.Close()
	cookie := signIn(t, g)

	for name, headers := range map[string][]string{
		"no credential":            {"Origin: https://" + testHost},
		"cookie, sibling origin":   {cookie, "Origin: https://8080-sb_evil000000000.run.localhost"},
		"cookie, sibling metadata": {cookie, "Origin: https://8080-sb_evil000000000.run.localhost", "Sec-Fetch-Site: same-origin"},
		"cookie, no origin":        {cookie},
	} {
		if code, _, _ := dialWS(t, gw, headers...); code != http.StatusUnauthorized {
			t.Errorf("%s: %d, want 401", name, code)
		}
	}

	if code, _, _ := dialWS(t, gw, "Authorization: Bearer "+testToken); code != http.StatusSwitchingProtocols {
		t.Errorf("token header: %d", code)
	}

	code, conn, br := dialWS(t, gw, cookie, "Origin: https://"+testHost)
	if code != http.StatusSwitchingProtocols {
		t.Fatalf("own page: %d", code)
	}
	echo := func(msg string) {
		t.Helper()
		fmt.Fprintln(conn, msg)
		if line, err := br.ReadString('\n'); err != nil || line != "echo "+msg+"\n" {
			t.Fatalf("echo = %q, %v", line, err)
		}
	}
	echo("one")
	before := touched.Load()
	time.Sleep(1100 * time.Millisecond) // activity is reported once a second
	echo("two")
	if touched.Load() <= before {
		t.Error("WebSocket traffic did not count as activity")
	}

	// Closing the port must cut the socket, not just refuse new ones.
	g.Invalidate(testSandbox, 8080)
	if _, err := br.ReadString('\n'); err == nil {
		t.Error("socket survived Invalidate")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Error("socket stayed open after Invalidate")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if n := len(g.flights); n > 1 { // the token-header socket may still be closing
		t.Errorf("%d routes still tracked", n)
	}
}

func TestInvalidateSandboxCutsStreams(t *testing.T) {
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "first\n")
		http.NewResponseController(w).Flush()
		<-r.Context().Done()
	}))
	defer guest.Close()
	g := New(&mutableResolver{r: publicRoute(hostOf(guest))}, "run.localhost", "", "")
	gw := httptest.NewServer(g)
	defer gw.Close()

	req, _ := http.NewRequest("GET", gw.URL, nil)
	req.Host = testHost
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	if line, err := br.ReadString('\n'); err != nil || line != "first\n" {
		t.Fatalf("%q %v", line, err)
	}
	g.InvalidateSandbox("sb_zzzzzzzzzzzzz") // someone else's: no effect
	start := time.Now()
	g.InvalidateSandbox(testSandbox)
	if _, err := io.ReadAll(br); err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("stream was not cut: err %v after %v", err, time.Since(start))
	}
}

func writeCert(t *testing.T, certFile, keyFile, name string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{"*.run.localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for file, block := range map[string]*pem.Block{
		certFile: {Type: "CERTIFICATE", Bytes: der}, keyFile: {Type: "PRIVATE KEY", Bytes: keyDER},
	} {
		if err := os.WriteFile(file, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestServeUsesTLS is F67: a configured certificate must actually be used.
func TestServeUsesTLS(t *testing.T) {
	guest, last := recordingGuest(t, nil)
	certFile, keyFile := t.TempDir()+"/c.pem", t.TempDir()+"/k.pem"
	writeCert(t, certFile, keyFile, "one")
	pemBytes, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pemBytes)

	g := New(&mutableResolver{r: publicRoute(hostOf(guest))}, "run.localhost", certFile, keyFile)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: g}
	done := make(chan error, 1)
	go func() { done <- g.Serve(srv, ln) }()

	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: roots},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
		},
	}}
	resp, err := client.Get("https://" + testHost + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.ProtoMajor != 2 || last().Header.Get("X-Forwarded-Proto") != "https" {
		t.Errorf("status %d, %s, proto %q", resp.StatusCode, resp.Proto, last().Header.Get("X-Forwarded-Proto"))
	}
	if plain, err := http.Get("http://" + ln.Addr().String()); err == nil {
		plain.Body.Close()
		if plain.StatusCode != http.StatusBadRequest {
			t.Errorf("plaintext request answered with %d", plain.StatusCode)
		}
	}
	client.CloseIdleConnections()
	srv.Close()
	if err := <-done; err != http.ErrServerClosed {
		t.Errorf("Serve returned %v", err)
	}
}

func TestServeRefusesHalfConfiguredTLS(t *testing.T) {
	certFile, keyFile := t.TempDir()+"/c.pem", t.TempDir()+"/k.pem"
	writeCert(t, certFile, keyFile, "one")
	for _, pair := range [][2]string{{certFile, ""}, {"", keyFile}, {certFile, "/nonexistent"}} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		g := New(&mutableResolver{}, "run.localhost", pair[0], pair[1])
		srv := &http.Server{Handler: g}
		// Without the check this would serve plaintext and never return.
		stop := time.AfterFunc(5*time.Second, func() { srv.Close() })
		if err := g.Serve(srv, ln); err == nil || err == http.ErrServerClosed {
			t.Errorf("cert %q key %q: Serve returned %v", pair[0], pair[1], err)
		}
		stop.Stop()
		ln.Close()
	}
}

func TestCertificateReload(t *testing.T) {
	certFile, keyFile := t.TempDir()+"/c.pem", t.TempDir()+"/k.pem"
	writeCert(t, certFile, keyFile, "one")
	now := time.Now()
	failures := 0
	c := &certReloader{certFile: certFile, keyFile: keyFile, now: func() time.Time { return now }, onError: func(error) { failures++ }}
	if err := c.load(); err != nil {
		t.Fatal(err)
	}
	serving := func() string {
		t.Helper()
		cert, err := c.get(nil)
		if err != nil {
			t.Fatal(err)
		}
		return cert.Leaf.Subject.CommonName
	}

	writeCert(t, certFile, keyFile, "two")
	if got := serving(); got != "one" {
		t.Errorf("before the recheck: %q", got)
	}
	now = now.Add(certRecheck)
	if got := serving(); got != "two" {
		t.Errorf("renewed certificate not picked up: %q", got)
	}

	// Caught half-way through a renewal: keep serving, and recover.
	if err := os.WriteFile(keyFile, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	now = now.Add(certRecheck)
	if got := serving(); got != "two" || failures != 1 {
		t.Errorf("broken files: serving %q, %d failures reported", got, failures)
	}
	writeCert(t, certFile, keyFile, "three")
	now = now.Add(certRecheck)
	if got := serving(); got != "three" {
		t.Errorf("did not recover: %q", got)
	}
}
