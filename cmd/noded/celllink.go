package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/cell/link"
	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/version"
)

// cellCredentials is this node's identity in a fleet. It is kept in the data
// directory: whoever has the file can act as this node.
type cellCredentials struct {
	NodeID string `json:"node_id"`
	Key    string `json:"key"`
	// The rest comes from the cell. An empty Secret means that the node has not
	// joined yet.
	Secret      string `json:"secret,omitempty"`
	Epoch       int64  `json:"epoch,omitempty"`
	Certificate string `json:"certificate,omitempty"`
	CA          string `json:"ca,omitempty"`
	// TokenHash tells whether the configured enrolment token is a new one.
	TokenHash string `json:"token_hash,omitempty"`
}

// cellLink is the connection of this node to its cell.
type cellLink struct {
	url  string
	path string
	log  *logging.Logger
	http *http.Client
	// extraCA verifies the cell before the node has joined; may be nil.
	extraCA []byte

	mu    sync.Mutex
	creds cellCredentials
	cert  *tls.Certificate // nil without TLS (development)
	ca    *x509.CertPool
}

// joinCell gives the node its identity, enrolling it if it has none. The API
// port must already be open, because the cell checks that it can reach it. It
// returns only once the node has joined, as it can do nothing before.
func joinCell(ctx context.Context, cfg *config.Config, log *logging.Logger, tier string) (*cellLink, error) {
	c := &cellLink{url: strings.TrimRight(cfg.Cell.URL, "/"), path: filepath.Join(cfg.Node.DataDir, "cell.json"),
		log: log.With("component", "cell")}
	if f := cfg.Cell.NodeCACert; f != "" {
		var err error
		if c.extraCA, err = os.ReadFile(f); err != nil {
			return nil, fmt.Errorf("cell.node_ca_cert: %w", err)
		}
	}
	creds, err := loadCredentials(c.path)
	if err != nil {
		return nil, err
	}
	if creds.Secret != "" && cfg.Node.ID != "" && cfg.Node.ID != creds.NodeID {
		// The sandboxes on this machine are placed on the node it already is.
		return nil, fmt.Errorf("node.id is %s, but this machine has joined the cell as %s: leave node.id empty, or start with an empty node.data_dir",
			cfg.Node.ID, creds.NodeID)
	}
	if creds.NodeID == "" || cfg.Node.ID != "" && cfg.Node.ID != creds.NodeID {
		id := cfg.Node.ID
		if id == "" {
			id = ids.Node()
		}
		key, err := link.NewKey()
		if err != nil {
			return nil, err
		}
		creds = cellCredentials{NodeID: id, Key: string(key)}
		// Before the cell is asked: a repeated request is recognised by its key.
		if err := saveCredentials(c.path, creds); err != nil {
			return nil, err
		}
	}
	if err := c.use(creds); err != nil {
		return nil, fmt.Errorf("%s: %w", c.path, err)
	}

	token := cfg.Cell.EnrollToken
	joined := creds.Secret != ""
	switch {
	case token == "" && !joined:
		return nil, fmt.Errorf("this node has not joined a cell yet: set SUBSTRATE_ENROLL_TOKEN to a token from POST /v1/admin/enroll-tokens (node id %s)", creds.NodeID)
	case token != "" && auth.HashKey(token) != creds.TokenHash:
		err := c.enroll(ctx, cfg, tier, token)
		if err != nil && !joined {
			return nil, fmt.Errorf("join the cell as %s: %w", creds.NodeID, err)
		}
		if err != nil {
			c.log.Warn("could not join again with the new enrolment token; keeping the present credentials", "err", err.Error())
		}
	}
	cfg.Node.ID = creds.NodeID
	return c, nil
}

// enroll stops when the cell says no. A node that has not joined keeps trying
// while the cell cannot be reached; one that has can work with what it has got.
func (c *cellLink) enroll(ctx context.Context, cfg *config.Config, tier, token string) error {
	creds, _, _ := c.current()
	csr, err := link.NewCSR([]byte(creds.Key))
	if err != nil {
		return err
	}
	req := link.EnrollRequest{Token: token, NodeID: creds.NodeID, CSR: csr, Name: cfg.Node.Name, Region: cfg.Node.Region,
		Tier: tier, APIAddr: cfg.Node.AdvertiseAddr, Version: version.Version}
	var resp link.EnrollResponse
	for wait := time.Second; ; wait = min(2*wait, 30*time.Second) {
		err := c.post(ctx, "/v1/node/enroll", http.Header{}, req, &resp)
		if err == nil {
			break
		}
		var refused *cellError
		if ctx.Err() != nil || creds.Secret != "" || errors.As(err, &refused) && refused.final() {
			return err
		}
		c.log.Warn("cannot join the cell yet; retrying", "err", err.Error(), "in", wait.String())
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
	if resp.NodeID != creds.NodeID || resp.Secret == "" {
		return errors.New("the cell's answer is not for this node")
	}
	if resp.Certificate == "" && !cfg.Cell.AllowPlaintextDev {
		return errors.New("the cell issued no certificate: it runs without TLS, which needs cell.allow_plaintext_dev here too")
	}
	creds.Secret, creds.Epoch, creds.Certificate, creds.CA = resp.Secret, resp.Epoch, resp.Certificate, resp.CA
	creds.TokenHash = auth.HashKey(token)
	if err := saveCredentials(c.path, creds); err != nil {
		return err
	}
	c.log.Info("joined the cell", "cell", c.url, "node", creds.NodeID)
	return c.use(creds)
}

// use makes creds the ones that connections are made and accepted with.
func (c *cellLink) use(creds cellCredentials) error {
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	roots.AppendCertsFromPEM(c.extraCA)
	roots.AppendCertsFromPEM([]byte(creds.CA))
	var cert *tls.Certificate
	var ca *x509.CertPool
	if creds.Certificate != "" {
		pair, err := tls.X509KeyPair([]byte(creds.Certificate), []byte(creds.Key))
		if err != nil {
			return err
		}
		ca = x509.NewCertPool()
		if !ca.AppendCertsFromPEM([]byte(creds.CA)) {
			return errors.New("no CA certificate")
		}
		cert = &pair
	}
	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
		IdleConnTimeout:     90 * time.Second,
		ForceAttemptHTTP2:   true,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots,
			// Nodes have certificates of the same CA, some for an address.
			VerifyConnection: link.RefuseNode,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				if _, cert, _ := c.current(); cert != nil {
					return cert, nil
				}
				return &tls.Certificate{}, nil // none yet
			}},
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.http != nil {
		c.http.CloseIdleConnections()
	}
	c.creds, c.cert, c.ca = creds, cert, ca
	c.http = &http.Client{Timeout: 30 * time.Second, Transport: transport,
		// A redirect would carry this node's credentials elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return nil
}

func (c *cellLink) current() (cellCredentials, *tls.Certificate, *x509.CertPool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.creds, c.cert, c.ca
}

// assertionSecret verifies what the cell says about tenants.
func (c *cellLink) assertionSecret() string {
	creds, _, _ := c.current()
	return link.AssertionSecret(creds.Secret)
}

func (c *cellLink) renewIfDue(ctx context.Context, now time.Time) error {
	creds, cert, _ := c.current()
	if cert == nil || now.Before(link.RenewAfter(cert.Leaf)) {
		return nil
	}
	csr, err := link.NewCSR([]byte(creds.Key))
	if err != nil {
		return err
	}
	var resp link.RenewResponse
	if err := c.call(ctx, "/v1/node/renew", link.RenewRequest{CSR: csr}, &resp); err != nil {
		return err
	}
	block, _ := pem.Decode([]byte(resp.Certificate))
	if block == nil {
		return errors.New("the cell returned no certificate")
	}
	creds.Certificate = resp.Certificate
	if err := c.use(creds); err != nil {
		return err
	}
	c.log.Info("certificate renewed")
	return saveCredentials(c.path, creds)
}

// ---- talking to the cell ----

type cellError struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
	Fix     string `json:"fix"`
}

func (e *cellError) Error() string {
	s := fmt.Sprintf("the cell answered %d %s: %s", e.Status, e.Code, e.Message)
	if e.Fix != "" {
		s += " (" + e.Fix + ")"
	}
	return s
}

// final reports whether asking again would get the same answer.
func (e *cellError) final() bool {
	return e.Status < 500 && e.Status != http.StatusTooManyRequests && e.Status != http.StatusRequestTimeout
}

// call makes a request as this node.
func (c *cellLink) call(ctx context.Context, path string, in, out any) error {
	creds, _, _ := c.current()
	token, err := link.NodeToken(creds.Secret, creds.NodeID)
	if err != nil {
		return err
	}
	h := http.Header{}
	h.Set(link.NodeHeader, creds.NodeID)
	h.Set("Authorization", "Bearer "+token)
	return c.post(ctx, path, h, in, out)
}

func (c *cellLink) post(ctx context.Context, path string, h http.Header, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header = h
	req.Header.Set("Content-Type", "application/json")
	c.mu.Lock()
	client := c.http
	c.mu.Unlock()
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	c.checkClock(resp.Header.Get("Date"))
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := &cellError{Status: resp.StatusCode}
		if json.Unmarshal(raw, e) != nil || e.Message == "" {
			e.Message = string(raw[:min(len(raw), 300)])
		}
		return e
	}
	return json.Unmarshal(raw, out)
}

// checkClock warns before the difference makes this node refuse the cell's
// requests, which it does from 10 seconds on.
func (c *cellLink) checkClock(date string) {
	cell, err := http.ParseTime(date)
	if err != nil {
		return
	}
	if d := time.Since(cell); d > 8*time.Second || d < -8*time.Second {
		c.log.Error("the clocks of this node and the cell differ too much; requests will be refused", "difference", d.Round(time.Second).String())
	}
}

// ---- answering the cell ----

// tlsConfig serves the node's certificate. Anybody may connect without one of
// their own, such as the operator; guard asks for the cell's where it matters.
func (c *cellLink) tlsConfig() *tls.Config {
	_, cert, ca := c.current()
	if cert == nil {
		return nil
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: ca,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			_, cert, _ := c.current() // it is renewed while the node runs
			return cert, nil
		},
	}
}

func (c *cellLink) guard(api, previews http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, preview := r.Header[link.PreviewHeader]
		_, asserted := r.Header[http.CanonicalHeaderKey(auth.CellAssertionHeader)]
		if preview || asserted {
			if err := c.fromCell(r); err != nil {
				c.log.Warn("refused a request in the cell's name", "from", r.RemoteAddr, "err", err.Error())
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				io.WriteString(w, `{"code":"cell_certificate_required","message":"only the cell may send this request"}`)
				return
			}
		}
		if !preview {
			api.ServeHTTP(w, r)
			return
		}
		creds, _, _ := c.current()
		sandboxID, err := link.VerifyPreviewToken(creds.Secret, r.Header.Get(link.PreviewHeader))
		if err != nil || !strings.Contains(strings.ToLower(r.Host), "-"+sandboxID+".") {
			http.Error(w, "preview not authorised by the cell", http.StatusUnauthorized)
			return
		}
		if previews == nil {
			http.Error(w, "previews are turned off on this node (gateway.enabled)", http.StatusNotFound)
			return
		}
		// The visitor's address, for the rate limit and the guest's headers.
		r.RemoteAddr = net.JoinHostPort(r.Header.Get(link.PreviewClientHeader), "0")
		r.Header.Del(link.PreviewHeader)
		r.Header.Del(link.PreviewClientHeader)
		previews.ServeHTTP(w, r)
	})
}

func (c *cellLink) fromCell(r *http.Request) error {
	_, cert, ca := c.current()
	if cert == nil {
		return nil // development without TLS: the signature has to do
	}
	if r.TLS == nil {
		return errors.New("not a TLS connection")
	}
	return link.VerifyPeer(*r.TLS, ca, x509.ExtKeyUsageClientAuth, link.CellURI)
}

// ---- the file ----

func loadCredentials(path string) (cellCredentials, error) {
	var creds cellCredentials
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return creds, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &creds)
	}
	if err != nil {
		// Starting afresh would silently give the machine another identity.
		return creds, fmt.Errorf("node credentials: %w", err)
	}
	return creds, nil
}

// saveCredentials replaces the file as a whole: half a file would cost the node
// its identity.
func saveCredentials(path string, creds cellCredentials) error {
	b, err := json.Marshal(creds)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".cell-*") // created with mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // fails once it has been renamed, which is fine
	_, err = f.Write(b)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
