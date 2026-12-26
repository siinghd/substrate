package substrate

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Version is sent to the server as part of the User-Agent.
const Version = "1.0.0"

const (
	defaultTimeout = 60 * time.Second
	// Whole files take longer than a JSON call.
	transferTimeout  = 10 * time.Minute
	maxResponseBytes = 64 << 20
	maxRetryAfter    = time.Minute
	maxBackoff       = 8 * time.Second
	retryBaseDelay   = 250 * time.Millisecond
)

// Match these with errors.Is. An *APIError matches the one for its status.
var (
	ErrAuthentication   = errors.New("substrate: authentication failed")
	ErrPermissionDenied = errors.New("substrate: permission denied")
	ErrNotFound         = errors.New("substrate: not found")
	ErrConflict         = errors.New("substrate: conflict")
	ErrQuotaExceeded    = errors.New("substrate: quota exceeded")
	ErrRateLimited      = errors.New("substrate: rate limited")
	// ErrConnection means there was no usable answer from the server.
	ErrConnection = errors.New("no usable answer from the server")
	// ErrTimeout means there was no answer in time.
	ErrTimeout = errors.New("timed out")
)

// APIError is an error answer from the server.
type APIError struct {
	Status     int    `json:"-"`
	Code       string `json:"code"`
	Message    string `json:"message"`
	Fix        string `json:"fix,omitempty"`
	RequestID  string `json:"request_id,omitempty"`
	RetryAfter string `json:"-"` // the raw header
}

func (e *APIError) Error() string {
	s := fmt.Sprintf("[%d] %s: %s", e.Status, e.Code, e.Message)
	if e.Fix != "" {
		s += " (fix: " + e.Fix + ")"
	}
	return s
}

func (e *APIError) Is(target error) bool {
	switch {
	case e.Status == http.StatusPaymentRequired || e.Code == "quota_exceeded":
		return target == ErrQuotaExceeded
	case e.Status == http.StatusUnauthorized:
		return target == ErrAuthentication
	case e.Status == http.StatusForbidden:
		return target == ErrPermissionDenied
	case e.Status == http.StatusNotFound:
		return target == ErrNotFound
	case e.Status == http.StatusConflict:
		return target == ErrConflict
	case e.Status == http.StatusTooManyRequests:
		return target == ErrRateLimited
	}
	return false
}

// retryAfter parses the Retry-After header, in seconds or as a date.
func (e *APIError) retryAfter() (time.Duration, bool) {
	if secs, err := strconv.Atoi(e.RetryAfter); err == nil && secs >= 0 {
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(e.RetryAfter); err == nil {
		return max(0, time.Until(t)), true
	}
	return 0, false
}

func hasCode(err error, codes ...string) bool {
	var ae *APIError
	if !errors.As(err, &ae) {
		return false
	}
	for _, code := range codes {
		if ae.Code == code {
			return true
		}
	}
	return false
}

// Client talks to one Substrate endpoint. It is safe for concurrent use as
// long as its fields are not changed.
type Client struct {
	BaseURL string
	APIKey  string
	HTTP    *http.Client
	// Timeout bounds each attempt of a call, body included, and each silence
	// on an exec stream. Zero means 60 seconds. File transfers get longer.
	Timeout time.Duration
	// MaxRetries is how often to retry after connection errors, timeouts,
	// 429 and 502-504. New sets it to 2.
	MaxRetries int
	UserAgent  string

	retryBase time.Duration // shortened by tests
}

// New returns a client for baseURL that authenticates with an API key or a
// sandbox token.
func New(baseURL, apiKey string) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("base URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("base URL %q must look like https://host", baseURL)
	}
	return &Client{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		APIKey:     apiKey,
		HTTP:       &http.Client{},
		MaxRetries: 2,
		UserAgent:  "substrate-go/" + Version,
	}, nil
}

func (c *Client) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return defaultTimeout
}

// backoff is exponential with full jitter.
func (c *Client) backoff(attempt int) time.Duration {
	base := c.retryBase
	if base <= 0 {
		base = retryBaseDelay
	}
	ceiling := min(maxBackoff, base<<min(attempt, 10))
	return time.Duration(mathrand.Int64N(int64(ceiling) + 1))
}

// retryDelay says how long to wait before retrying after err, or false when
// err is final. replaySafe is false for a call the server might not
// deduplicate: it is only repeated if the server refused before doing any work.
func (c *Client) retryDelay(err error, attempt int, replaySafe bool) (time.Duration, bool) {
	var ae *APIError
	if errors.As(err, &ae) {
		switch ae.Status {
		case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		case http.StatusBadGateway, http.StatusGatewayTimeout:
			if !replaySafe {
				return 0, false
			}
		default:
			return 0, false
		}
		if d, ok := ae.retryAfter(); ok {
			return d, d <= maxRetryAfter
		}
		return c.backoff(attempt), true
	}
	if replaySafe && (errors.Is(err, ErrConnection) || errors.Is(err, ErrTimeout)) {
		return c.backoff(attempt), true
	}
	return 0, false
}

func newIdempotencyKey() string {
	b := make([]byte, 16)
	rand.Read(b)
	return "go-" + hex.EncodeToString(b)
}

type call struct {
	method string
	path   string
	body   any    // sent as JSON
	raw    []byte // sent as is
	// idempotencyKey defaults to a random one. Every attempt of a call sends
	// the same key, so the server can recognise a retry.
	idempotencyKey string
	onceOnly       bool // the server might not deduplicate this call
	timeout        time.Duration
}

// do sends a call and reads the whole answer, retrying transient failures.
func (c *Client) do(ctx context.Context, in call) ([]byte, error) {
	header := http.Header{}
	payload := in.raw
	if in.body != nil {
		b, err := json.Marshal(in.body)
		if err != nil {
			return nil, err
		}
		payload = b
		header.Set("Content-Type", "application/json")
	} else if in.raw != nil {
		header.Set("Content-Type", "application/octet-stream")
	}
	if in.method != http.MethodGet {
		key := in.idempotencyKey
		if key == "" {
			key = newIdempotencyKey()
		}
		header.Set("Idempotency-Key", key)
	}
	perAttempt := in.timeout
	if perAttempt == 0 {
		perAttempt = c.timeout()
	}

	started := time.Now()
	for attempt := 0; ; {
		out, err := c.attempt(ctx, in.method, in.path, payload, header, perAttempt)
		if err == nil {
			return out, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		var delay time.Duration
		if hasCode(err, "idempotency_in_progress") {
			// Our own earlier attempt is still running. Waiting for it is
			// progress, not failure, so it costs no retry.
			if time.Since(started) > perAttempt {
				return nil, err
			}
			var ae *APIError
			errors.As(err, &ae)
			var ok bool
			if delay, ok = ae.retryAfter(); !ok {
				delay = 500 * time.Millisecond
			}
			delay = min(delay, maxRetryAfter)
		} else {
			var ok bool
			if delay, ok = c.retryDelay(err, attempt, !in.onceOnly); !ok || attempt >= c.MaxRetries {
				return nil, err
			}
			attempt++
		}
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= delay {
			return nil, err
		}
		if sleepErr := sleep(ctx, delay); sleepErr != nil {
			return nil, fmt.Errorf("%w (while retrying after: %w)", sleepErr, err)
		}
	}
}

func (c *Client) attempt(ctx context.Context, method, path string, payload []byte, header http.Header, timeout time.Duration) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, err := c.open(reqCtx, method, path, payload, header)
	if err != nil {
		return nil, transportError(ctx, reqCtx, method+" "+path, err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		// A failed mid-body read must surface, not masquerade as complete
		// JSON or a complete file.
		return nil, transportError(ctx, reqCtx, method+" "+path, err)
	}
	if len(out) > maxResponseBytes {
		return nil, fmt.Errorf("%s %s: response exceeds the 64 MiB limit; read it in ranges", method, path)
	}
	return out, nil
}

// open sends one request, once. The caller closes the body.
func (c *Client) open(ctx context.Context, method, path string, payload []byte, header http.Header) (*http.Response, error) {
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	hc := http.Client{}
	if c.HTTP != nil {
		hc = *c.HTTP
	}
	// Each caller bounds the request through ctx; a total timeout here would
	// cut long exec streams.
	hc.Timeout = 0
	// The API never redirects. Following one could turn a POST into a GET.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		defer resp.Body.Close()
		return nil, errorFromResponse(resp)
	}
	return resp, nil
}

// errorFromResponse builds an APIError whatever shape the body has.
func errorFromResponse(resp *http.Response) *APIError {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // the status alone is still worth reporting
	var e APIError
	if json.Unmarshal(raw, &e) != nil {
		e = APIError{}
	}
	if e.Code == "" {
		e.Code = "http_error"
	}
	if e.Message == "" {
		e.Message = strings.TrimSpace(string(raw[:min(len(raw), 500)]))
	}
	if e.Message == "" {
		e.Message = "the server sent no error message"
	}
	if e.RequestID == "" {
		e.RequestID = resp.Header.Get("X-Request-Id")
	}
	e.Status = resp.StatusCode
	e.RetryAfter = resp.Header.Get("Retry-After")
	return &e
}

// transportError classifies a failure to talk to the server. callerCtx is the
// caller's own context, reqCtx the one that also carries our timeout.
func transportError(callerCtx, reqCtx context.Context, what string, err error) error {
	var ae *APIError
	switch {
	case errors.As(err, &ae):
		return err
	case callerCtx.Err() != nil:
		return fmt.Errorf("%s: %w", what, callerCtx.Err())
	case reqCtx.Err() != nil:
		return fmt.Errorf("%s: %w", what, ErrTimeout)
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err // the rest repeats the method and URL
	}
	return fmt.Errorf("%s: %w: %w", what, ErrConnection, err)
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Request is one call of an API route.
type Request struct {
	Method string
	Path   string // from the root, with ids escaped by EscapeID
	Body   any    // sent as JSON; may be nil
	// IdempotencyKey defaults to a random one.
	IdempotencyKey string
	// Replayable says that the server deduplicates this route by its
	// Idempotency-Key, so the call may be repeated even when it is unclear
	// whether an earlier attempt took effect. GET always is.
	Replayable bool
}

// Do calls any API route and returns the raw JSON answer. Use it for routes
// this package has no method for.
func (c *Client) Do(ctx context.Context, r Request) (json.RawMessage, error) {
	return c.do(ctx, call{method: r.Method, path: r.Path, body: r.Body, idempotencyKey: r.IdempotencyKey,
		onceOnly: !r.Replayable && r.Method != http.MethodGet})
}

func (c *Client) doJSON(ctx context.Context, in call, out any) error {
	raw, err := c.do(ctx, in)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%s %s: %w: not the expected JSON; check the base URL: %w", in.method, in.path, ErrConnection, err)
	}
	return nil
}

// EscapeID escapes an id for use as one URL path segment. It refuses values that
// would select another route.
func EscapeID(id string) (string, error) {
	if id == "" || id == "." || id == ".." {
		return "", fmt.Errorf("invalid id %q", id)
	}
	return url.PathEscape(id), nil
}

// fsPath escapes a sandbox path for the /fs/ routes while preserving "/" as
// the separator: a "?" or "#" in a file name must never become a query string
// or fragment on the wire.
func fsPath(p string, directory bool) (string, error) {
	if !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("sandbox paths must be absolute, got %q", p)
	}
	if !directory && strings.HasSuffix(p, "/") {
		return "", fmt.Errorf("%q names a directory, not a file", p)
	}
	var out strings.Builder
	for _, part := range strings.Split(p, "/") {
		switch part {
		case "":
			continue
		case ".", "..":
			// HTTP stacks resolve dot segments, which would address another route.
			return "", fmt.Errorf("sandbox paths must not contain . or .. segments, got %q", p)
		}
		out.WriteString("/" + url.PathEscape(part))
	}
	if out.Len() == 0 {
		return "/", nil
	}
	return out.String(), nil
}
