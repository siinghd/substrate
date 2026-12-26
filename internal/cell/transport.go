package cell

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/cell/link"
)

// assertionTTL only has to cover the way to the node; the node checks it when
// the request arrives.
const assertionTTL = 30 * time.Second

// transports keeps the connections to each node. They are not shared between
// nodes, because each one is checked against the certificate of its own node.
type transports struct {
	mu     sync.Mutex
	byNode map[string]nodeTransport
}

type nodeTransport struct {
	epoch int64
	rt    *http.Transport
}

func (s *Server) transport(n *Node) *http.Transport {
	t := &s.transports
	t.mu.Lock()
	defer t.mu.Unlock()
	if have, ok := t.byNode[n.ID]; ok {
		if have.epoch == n.Epoch {
			return have.rt
		}
		have.rt.CloseIdleConnections() // they lead to the machine that was replaced
	}
	rt := &http.Transport{
		Proxy:               nil, // nodes are never behind the proxy in our environment
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 15 * time.Second}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     90 * time.Second,
	}
	if s.ca != nil {
		rt.TLSClientConfig = s.ca.ClientTLS(n.ID, n.Epoch)
	}
	if t.byNode == nil {
		t.byNode = map[string]nodeTransport{}
	}
	t.byNode[n.ID] = nodeTransport{n.Epoch, rt}
	return rt
}

func (t *transports) closeAll() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, nt := range t.byNode {
		nt.rt.CloseIdleConnections()
	}
}

func (s *Server) nodeURL(n *Node, path string) *url.URL {
	scheme := "https"
	if s.ca == nil {
		scheme = "http"
	}
	// A structured URL, so that net/http escapes whatever a file name contains.
	return &url.URL{Scheme: scheme, Host: n.APIAddr, Path: path}
}

func (s *Server) nodeSecret(n *Node) string {
	return link.NodeSecret(s.cfg.Cell.NodeSecret, n.ID, n.Epoch)
}

// assert signs who a request is for. The node accepts each one once.
func (s *Server) assert(n *Node, c auth.CellClaims) (string, error) {
	return auth.MintCellAssertion(link.AssertionSecret(s.nodeSecret(n)), n.ID, c, assertionTTL)
}

// nodeAnswer is the outcome of a call to a node.
type nodeAnswer struct {
	status int
	body   []byte
	// sent is false only if the node cannot have received the request.
	sent bool
	err  error
}

func (a nodeAnswer) ok() bool { return a.err == nil && a.status >= 200 && a.status < 300 }

func (a nodeAnswer) apiError() *Error {
	e := &Error{Status: a.status}
	if json.Unmarshal(a.body, e) != nil || e.Code == "" {
		e.Code, e.Message = "node_error", fmt.Sprintf("the node answered with status %d", a.status)
	}
	return e
}

const maxNodeAnswer = 16 << 20

// callNode makes a small JSON request on behalf of a tenant.
func (s *Server) callNode(ctx context.Context, n *Node, claims auth.CellClaims, method, path, idemKey string, body []byte) nodeAnswer {
	assertion, err := s.assert(n, claims)
	if err != nil {
		return nodeAnswer{err: err}
	}
	var sent atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		// The first byte may be out from here on.
		GotConn: func(httptrace.GotConnInfo) { sent.Store(true) },
	})
	req, err := http.NewRequestWithContext(ctx, method, s.nodeURL(n, path).String(), bytes.NewReader(body))
	if err != nil {
		return nodeAnswer{err: err}
	}
	// net/http must not send it again by itself: the node takes an assertion only
	// once, and its refusal would look as if the first request had had no effect.
	req.GetBody = nil
	req.Header.Set(auth.CellAssertionHeader, assertion)
	if idemKey != "" {
		req.Header.Set("Idempotency-Key", idemKey)
		req.Header.Set("Content-Type", "application/json")
	}
	// RoundTrip rather than a client: redirects are never followed, as they would
	// take the assertion somewhere the cell did not decide on.
	resp, err := s.transport(n).RoundTrip(req)
	if err != nil {
		return nodeAnswer{sent: sent.Load(), err: err}
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, maxNodeAnswer+1))
	if err == nil && len(out) > maxNodeAnswer {
		err = fmt.Errorf("answer is longer than %d bytes", maxNodeAnswer)
	}
	// A cut-off answer must never pass for a complete one.
	return nodeAnswer{status: resp.StatusCode, body: out, sent: true, err: err}
}
