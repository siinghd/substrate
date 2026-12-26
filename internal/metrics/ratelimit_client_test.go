package metrics

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestClientKeyBelievesOnlyTrustedProxies(t *testing.T) {
	trusted, err := ParsePrefixes([]string{"127.0.0.1/32", "10.1.0.0/16", "fd00::/8"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, peer string
		xff        []string
		want       string
	}{
		{"direct client", "203.0.113.9:4000", nil, "ip_203.0.113.9"},
		{"direct client forging the header", "203.0.113.9:4000", []string{"198.51.100.1"}, "ip_203.0.113.9"},
		{"one proxy", "127.0.0.1:4000", []string{"198.51.100.1"}, "ip_198.51.100.1"},
		{"forged entry before the proxy's own", "127.0.0.1:4000", []string{"1.1.1.1, 198.51.100.1"}, "ip_198.51.100.1"},
		{"forged entry in its own header line", "127.0.0.1:4000", []string{"1.1.1.1", "198.51.100.1"}, "ip_198.51.100.1"},
		{"two proxies", "127.0.0.1:4000", []string{"198.51.100.1, 10.1.2.3"}, "ip_198.51.100.1"},
		{"proxy without the header", "127.0.0.1:4000", nil, "ip_127.0.0.1"},
		{"garbage from the client", "127.0.0.1:4000", []string{"x, 198.51.100.1"}, "ip_198.51.100.1"},
		{"garbage from the proxy", "127.0.0.1:4000", []string{"198.51.100.1, x"}, "ip_127.0.0.1"},
		{"entry with a port", "127.0.0.1:4000", []string{"198.51.100.1:555"}, "ip_198.51.100.1"},
		{"mapped peer", "[::ffff:127.0.0.1]:4000", []string{"198.51.100.1"}, "ip_198.51.100.1"},
		{"IPv6 clients share a /64", "[fd00::1]:4000", []string{"2001:db8:1:2:aaaa::1"}, "ip_2001:db8:1:2::/64"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tc.peer
		for _, v := range tc.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		if got := ClientKey(r, trusted); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
	if _, err := ParsePrefixes([]string{"10.0.0.1"}); err == nil {
		t.Error("an address without a prefix length was accepted")
	}
}

func TestRefundReturnsOneTokenAndNoMore(t *testing.T) {
	rl := NewRateLimiter(1, 2)
	now := time.Now()
	rl.now = func() time.Time { return now }
	for range 10 {
		if !rl.Allow("a") {
			t.Fatal("a refunded request counted against the limit")
		}
		rl.Refund("a")
	}
	rl.Refund("a") // must not exceed the burst
	for i, want := range []bool{true, true, false} {
		if rl.Allow("a") != want {
			t.Fatalf("refund changed the burst size: request %d", i+1)
		}
	}
}

func TestRateLimitedAnswerIsJSON(t *testing.T) {
	h := RateLimitMiddleware(NewRateLimiter(0.001, 1), func(*http.Request) string { return "p" })(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/v1/x", nil))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/x", nil))
	var body struct{ Code string }
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Code != "rate_limited" ||
		rec.Code != 429 || rec.Header().Get("Content-Type") != "application/json" || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("%d %v %s", rec.Code, rec.Header(), rec.Body)
	}
}
