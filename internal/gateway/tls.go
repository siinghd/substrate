package gateway

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"
)

// Serve runs srv on ln, with TLS when a certificate is configured.
func (g *Server) Serve(srv *http.Server, ln net.Listener) error {
	if g.tlsCert == "" && g.tlsKey == "" {
		return srv.Serve(ln)
	}
	cfg, err := TLSConfig(g.tlsCert, g.tlsKey, func(err error) {
		g.warn("tls certificate not reloaded; still serving the previous one", "err", err.Error())
	})
	if err != nil {
		return err
	}
	srv.TLSConfig = cfg
	return srv.ServeTLS(ln, "", "")
}

// certRecheck is how long a renewed certificate may take to be picked up.
const certRecheck = time.Minute

// TLSConfig serves the certificate in the given files and picks up a renewed
// one without a restart. It fails if the files are not usable now. If they stop
// being usable later it keeps the last good certificate and calls onError.
func TLSConfig(certFile, keyFile string, onError func(error)) (*tls.Config, error) {
	if certFile == "" || keyFile == "" {
		return nil, errors.New("tls needs both a certificate and a key")
	}
	c := &certReloader{certFile: certFile, keyFile: keyFile, onError: onError, now: time.Now}
	if err := c.load(); err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: c.get}, nil
}

type certReloader struct {
	certFile, keyFile string
	onError           func(error)
	now               func() time.Time

	mu      sync.Mutex
	cert    *tls.Certificate
	checked time.Time
}

func (c *certReloader) load() error {
	c.checked = c.now()
	cert, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
	if err != nil {
		return fmt.Errorf("load tls certificate: %w", err)
	}
	c.cert = &cert
	return nil
}

func (c *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.now().Sub(c.checked) >= certRecheck {
		// Reading the files beats watching them: it survives symlink swaps, and
		// a renewal caught half-way simply succeeds the next time.
		if err := c.load(); err != nil && c.onError != nil {
			c.onError(err)
		}
	}
	return c.cert, nil
}
