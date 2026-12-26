package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/substrate-sh/substrate/internal/connlimit"
	"github.com/substrate-sh/substrate/internal/console"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/metrics"
)

const (
	readHeaderTimeout = 10 * time.Second
	idleTimeout       = 2 * time.Minute
	maxHeaderBytes    = 64 << 10
	// maxConns bounds the open connections of one public listener. The API and
	// the gateway have one each, so a flood of previews leaves the API reachable.
	maxConns = 8192
	// maxGatewayConnsPerAddr is one visitor address's share. A browser opens about
	// six, and an office behind one address still has room.
	maxGatewayConnsPerAddr = 256
	// maxAPIConnsPerAddr is higher, because the API's clients are servers: a
	// backend needs a connection for each of the output streams its key may have
	// open, and a cell brings every tenant from one address.
	maxAPIConnsPerAddr = maxConns / 2
)

// server is one listener and what answers on it.
type server struct {
	name string
	ln   net.Listener
	http *http.Server
	// serve is http.Server.Serve unless the server brings its own TLS.
	serve func(*http.Server, net.Listener) error
}

const (
	apiServer     = "api"
	gatewayServer = "gateway"
	metricsServer = "metrics"
	consoleServer = "console"
)

// listen takes every port. The handlers follow once the node is up.
func (n *node) listen() error {
	proxies, err := metrics.ParsePrefixes(n.cfg.API.TrustedProxies)
	if err != nil {
		return fmt.Errorf("api.trusted_proxies: %w", err)
	}
	add := func(name, addr string, perAddr int) error {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("%s listen: %w", name, err)
		}
		if perAddr > 0 {
			ln = connlimit.Listen(ln, connlimit.Limits{Total: maxConns, PerAddr: perAddr, Exempt: proxies,
				Refused: func(remote net.Addr, reason string) {
					n.log.Warn("refusing connections", "server", name, "reason", reason, "remote", remote.String(),
						"fix", "if this is your proxy, add it to api.trusted_proxies")
				}})
		}
		n.servers = append(n.servers, &server{name: name, ln: ln, http: newHTTPServer(name, n.log), serve: (*http.Server).Serve})
		return nil
	}
	if err := add(apiServer, n.cfg.API.Listen, maxAPIConnsPerAddr); err != nil {
		return err
	}
	if n.cfg.Gateway.Enabled {
		if err := add(gatewayServer, n.cfg.Gateway.Listen, maxGatewayConnsPerAddr); err != nil {
			return err
		}
	}
	if n.cfg.API.MetricsListen != "" {
		if err := add(metricsServer, n.cfg.API.MetricsListen, 0); err != nil {
			return err
		}
	}
	if n.cfg.API.ConsoleListen != "" {
		return add(consoleServer, n.cfg.API.ConsoleListen, 0)
	}
	return nil
}

// newHTTPServer has no ReadTimeout or WriteTimeout on purpose: they count from
// the start of the request and so cut uploads and streams that are working.
// Slow request bodies are bounded per read instead, by the API and by paceBody.
func newHTTPServer(name string, log *logging.Logger) *http.Server {
	return &http.Server{
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          stdlog.New(debugWriter{log, name}, "", 0),
	}
}

// debugWriter keeps net/http's messages in the JSON log. Most are failed TLS
// handshakes of scanners.
type debugWriter struct {
	log  *logging.Logger
	name string
}

func (w debugWriter) Write(p []byte) (int, error) {
	w.log.Debug("http server", "server", w.name, "msg", strings.TrimSpace(string(p)))
	return len(p), nil
}

func (n *node) server(name string) *server {
	for _, s := range n.servers {
		if s.name == name {
			return s
		}
	}
	return nil
}

func (n *node) serve() {
	api := n.server(apiServer)
	api.http.Handler = n.apiHandler()
	if n.cell != nil {
		api.http.Handler = n.cellHandler(api.http.Handler)
		if tlsConfig := n.cell.tlsConfig(); tlsConfig != nil {
			api.http.TLSConfig = tlsConfig
			api.serve = func(s *http.Server, ln net.Listener) error { return s.ServeTLS(ln, "", "") }
		}
	}
	if s := n.server(metricsServer); s != nil {
		mux := http.NewServeMux()
		mux.Handle("GET /metrics", n.api.MetricsHandler())
		s.http.Handler = mux
	}
	if s := n.server(consoleServer); s != nil {
		s.http.Handler = console.Handler(n.apiHandler())
	}
	if s := n.server(gatewayServer); s != nil {
		s.http.Handler, s.serve = n.gatewayHandler(), n.gw.Serve
	}
	for _, s := range n.servers {
		n.log.Info("listening", "server", s.name, "addr", s.ln.Addr().String())
		go func() {
			err := s.serve(s.http, s.ln)
			if errors.Is(err, http.ErrServerClosed) {
				return
			}
			// A node with a dead listener looks healthy and serves nobody.
			select {
			case n.failed <- fmt.Errorf("%s server: %w", s.name, err):
			default:
			}
		}()
	}
}

func (n *node) apiHandler() http.Handler {
	h := endStreamsOnDrain(n.api.Routes(), n.drainStreams)
	return metrics.RequestIDMiddleware(metrics.HTTPMiddleware(h))
}

// endStreamsOnDrain ends exec streams when drain does. A stream lasts as long
// as its command, so it would hold up the shutdown for all of its budget. The
// client sees no exit event and resumes from its offset.
func endStreamsOnDrain(next http.Handler, drain context.Context) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/execs/") && strings.HasSuffix(r.URL.Path, "/stream") {
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			defer context.AfterFunc(drain, cancel)()
			r = r.WithContext(ctx)
		}
		next.ServeHTTP(w, r)
	})
}

// bodyStall is how long a visitor may go without sending any of a body.
const bodyStall = 30 * time.Second

// paceBody bounds how long a preview request may stall while sending its body.
func paceBody(next http.Handler, stall time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = &pacedBody{ReadCloser: r.Body, rc: http.NewResponseController(w), stall: stall}
		}
		next.ServeHTTP(w, r)
	})
}

type pacedBody struct {
	io.ReadCloser
	rc    *http.ResponseController
	stall time.Duration
}

func (b *pacedBody) Read(p []byte) (int, error) {
	if err := b.rc.SetReadDeadline(time.Now().Add(b.stall)); err != nil {
		return 0, err
	}
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		// The response may take much longer than the body did.
		if derr := b.rc.SetReadDeadline(time.Time{}); derr != nil {
			return n, derr
		}
	}
	return n, err
}
