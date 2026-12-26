package cell

import (
	"errors"
	"io"
	stdlog "log"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/textproto"
	"strconv"
	"strings"

	"github.com/substrate-sh/substrate/internal/cell/link"
	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/store"
)

// A WebSocket or a download may stay open for hours, so what one visitor and one
// tenant's site can hold at a time is bounded, as on the nodes. It has to be done
// here too: every preview of the fleet passes through this one process.
const (
	maxOpenPerVisitor = 256
	maxOpenPerSandbox = 1024
)

// Preview passes requests for {port}-{sandbox}.{base_domain} to the gateway of
// the sandbox's node, WebSockets included. Who may see a preview is decided
// there: the node knows which ports are open and to whom.
func (s *Server) Preview() http.Handler {
	limiter := metrics.NewRateLimiter(200, 400)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		visitor := metrics.ClientKey(r, s.trusted)
		if !limiter.Allow(visitor) {
			metrics.WriteRateLimited(w)
			return
		}
		id, ok := previewSandbox(r.Host, s.cfg.Gateway.BaseDomain)
		if !ok {
			http.Error(w, "no such preview", http.StatusNotFound)
			return
		}
		if !s.openPreviews.Acquire(visitor, maxOpenPerVisitor) {
			w.Header().Set("Retry-After", "5")
			http.Error(w, "too many open requests from your address", http.StatusTooManyRequests)
			return
		}
		defer s.openPreviews.Release(visitor)
		if !s.openPreviews.Acquire(id, maxOpenPerSandbox) {
			w.Header().Set("Retry-After", "5")
			http.Error(w, "this preview has too many open requests", http.StatusServiceUnavailable)
			return
		}
		defer s.openPreviews.Release(id)
		placed, err := s.dir.Placement(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) || err == nil && (placed.State == StateDestroyed || placed.State == StateLost) {
			http.Error(w, "no such preview", http.StatusNotFound)
			return
		}
		if err != nil {
			s.log.Error("preview lookup failed", "err", err.Error())
			http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		node, e := s.reachableNode(r.Context(), placed.NodeID)
		if e != nil {
			http.Error(w, e.Message, e.Status)
			return
		}
		token, err := link.PreviewToken(s.nodeSecret(node), id)
		if err != nil {
			s.log.Error("preview token not signed", "err", err.Error())
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		client := metrics.ClientAddr(r, s.trusted).String()
		proxy := httputil.ReverseProxy{
			Transport:     previewTransport{s.transport(node)},
			FlushInterval: -1,
			ErrorLog:      stdlog.New(io.Discard, "", 0),
			Rewrite: func(pr *httputil.ProxyRequest) {
				// The URL is passed on as it came, since it belongs to the tenant's site.
				pr.Out.URL.Scheme, pr.Out.URL.Host = s.nodeURL(node, "").Scheme, node.APIAddr
				pr.Out.Host = r.Host
				// Nobody outside may speak in the cell's name.
				for name := range pr.Out.Header {
					if strings.HasPrefix(name, "X-Substrate-") {
						pr.Out.Header.Del(name)
					}
				}
				pr.Out.Header.Set(link.PreviewHeader, token)
				pr.Out.Header.Set(link.PreviewClientHeader, client)
			},
			ModifyResponse: func(resp *http.Response) error {
				isolatePreview(resp.Header)
				return nil
			},
			ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
				s.log.Warn("preview failed", "node", node.ID, "sandbox", id, "err", err.Error())
				http.Error(w, "the sandbox's machine did not answer", http.StatusBadGateway)
			},
		}
		proxy.ServeHTTP(w, r)
	})
}

// isolatePreview keeps a preview from reaching past its own host name: the
// previews of all tenants share one parent domain. The gateway on the node does
// the same, but a customer's machine is under the customer's control. Unlike
// there, the gateway's session cookie is let through, as this is its way out.
func isolatePreview(h http.Header) {
	cookies := h.Values("Set-Cookie")
	h.Del("Set-Cookie")
	for _, line := range cookies {
		parts := strings.Split(line, ";")
		kept := parts[:1]
		for _, attr := range parts[1:] {
			if name, _, _ := strings.Cut(attr, "="); !strings.EqualFold(strings.TrimSpace(name), "domain") {
				kept = append(kept, attr)
			}
		}
		h.Add("Set-Cookie", strings.Join(kept, ";"))
	}
	// It would sign visitors out of the whole parent domain.
	h.Del("Clear-Site-Data")
}

// previewTransport applies isolatePreview to interim responses (1xx), which
// ReverseProxy passes on without asking ModifyResponse.
type previewTransport struct{ next http.RoundTripper }

func (t previewTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	// Of several traces the newest is called first, so before ReverseProxy's.
	ctx := httptrace.WithClientTrace(r.Context(), &httptrace.ClientTrace{
		Got1xxResponse: func(_ int, h textproto.MIMEHeader) error {
			isolatePreview(http.Header(h))
			return nil
		},
	})
	return t.next.RoundTrip(r.WithContext(ctx))
}

// previewSandbox reads the sandbox out of a host name. The node checks the name
// again, by the gateway's own, stricter rules.
func previewSandbox(host, baseDomain string) (string, bool) {
	name, _, _ := strings.Cut(strings.ToLower(host), ":")
	label, ok := strings.CutSuffix(name, "."+strings.ToLower(baseDomain))
	if !ok {
		return "", false
	}
	port, id, ok := strings.Cut(label, "-")
	if _, err := strconv.ParseUint(port, 10, 16); err != nil || !ok || !ids.ValidSandboxID(id) {
		return "", false
	}
	return id, true
}
