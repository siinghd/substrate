// Package substrate is the Go SDK for the Substrate sandbox platform.
//
//	c, err := substrate.New("http://localhost:8080", "sk_...")
//	sb, err := c.Sandboxes().Create(ctx, substrate.CreateOptions{TemplateName: "demo"})
//	res, err := c.Run(ctx, sb.ID, []string{"bash", "-lc", "make test"}, substrate.ExecOptions{})
//	fmt.Println(res.ExitCode, res.Output)
package substrate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The server's own ceiling on page size.
const pageSize = 500

// Sandbox is the server's view of a sandbox at the time of the call.
type Sandbox struct {
	ID             string `json:"id"`
	State          string `json:"state"`
	TemplateID     string `json:"template_id"`
	ExternalUserID string `json:"external_user_id"`
	Isolation      string `json:"isolation"`
	MemMiB         int    `json:"mem_mib"`
	VCPUs          int    `json:"vcpus"`
	TTLIdleSecs    int    `json:"ttl_idle_secs"`
	// TTLAbsoluteSecs after creation the sandbox is destroyed; 0 means never.
	TTLAbsoluteSecs int               `json:"ttl_absolute_secs"`
	Env             map[string]string `json:"env,omitempty"`
	Error           string            `json:"error,omitempty"`
	CreatedAt       time.Time         `json:"created_at"`
	StartedAt       *time.Time        `json:"started_at,omitempty"`

	// Raw is the complete JSON object the server sent.
	Raw json.RawMessage `json:"-"`
}

func decodeSandbox(raw json.RawMessage) (*Sandbox, error) {
	var sb Sandbox
	if err := json.Unmarshal(raw, &sb); err != nil {
		return nil, fmt.Errorf("unexpected sandbox JSON: %w", err)
	}
	if sb.ID == "" {
		return nil, fmt.Errorf("the server sent a sandbox without an id: %.200s", raw)
	}
	sb.Raw = raw
	return &sb, nil
}

// StartError means a sandbox can no longer reach the state waited for.
type StartError struct {
	SandboxID string
	State     string
	Reason    string // the server's own explanation
}

func (e *StartError) Error() string {
	reason := e.Reason
	if reason == "" {
		reason = "no reason given by the server"
	}
	return fmt.Sprintf("sandbox %s is %s: %s", e.SandboxID, e.State, reason)
}

// CreateOptions describes a sandbox. Zero values are left to the server.
type CreateOptions struct {
	TemplateName    string
	TemplateID      string
	ExternalUserID  string
	Env             map[string]string
	MemMiB          int
	VCPUs           int
	TTLIdleSecs     int
	TTLAbsoluteSecs int
	// Isolation ("hv", "kernel" or "process") is a requirement: a sandbox that
	// comes back with another tier is destroyed and an error returned.
	Isolation string
	// ProjectID is needed with an org key that has more than one project.
	ProjectID string
	Region    string
	// IdempotencyKey makes the call repeatable across processes.
	IdempotencyKey string
	NoWait         bool
	WaitTimeout    time.Duration // default 30s
}

func (o CreateOptions) body() map[string]any {
	body := map[string]any{}
	for name, v := range map[string]string{
		"template_name": o.TemplateName, "template_id": o.TemplateID, "external_user_id": o.ExternalUserID,
		"isolation": o.Isolation, "project_id": o.ProjectID, "region": o.Region,
	} {
		if v != "" {
			body[name] = v
		}
	}
	for name, v := range map[string]int{
		"mem_mib": o.MemMiB, "vcpus": o.VCPUs, "ttl_idle_secs": o.TTLIdleSecs, "ttl_absolute_secs": o.TTLAbsoluteSecs,
	} {
		if v != 0 {
			body[name] = v
		}
	}
	if len(o.Env) > 0 {
		body["env"] = o.Env
	}
	return body
}

// SandboxService groups the sandbox lifecycle calls.
type SandboxService struct{ c *Client }

// Sandboxes returns the sandbox service.
func (c *Client) Sandboxes() *SandboxService { return &SandboxService{c} }

// Create creates a sandbox and, unless NoWait is set, waits until it runs. If
// it fails to start, the sandbox is returned along with a *StartError.
func (s *SandboxService) Create(ctx context.Context, o CreateOptions) (*Sandbox, error) {
	raw, err := s.c.do(ctx, call{method: "POST", path: "/v1/sandboxes", body: o.body(), idempotencyKey: o.IdempotencyKey})
	if err != nil {
		return nil, err
	}
	sb, err := decodeSandbox(raw)
	if err != nil {
		return nil, err
	}
	if o.Isolation != "" && sb.Isolation != o.Isolation {
		cleanup := "it was destroyed"
		if err := s.Delete(ctx, sb.ID); err != nil {
			cleanup = fmt.Sprintf("destroying it failed (%v), so remove it yourself", err)
		}
		return nil, fmt.Errorf("asked for isolation %q but sandbox %s has %q; %s", o.Isolation, sb.ID, sb.Isolation, cleanup)
	}
	if o.NoWait {
		return sb, nil
	}
	if done, err := reached(sb, []string{"running"}); done || err != nil {
		return sb, err
	}
	timeout := o.WaitTimeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	latest, err := s.waitFor(ctx, sb.ID, []string{"running"}, timeout)
	if latest == nil {
		latest = sb
	}
	return latest, err
}

// Get fetches one sandbox.
func (s *SandboxService) Get(ctx context.Context, id string) (*Sandbox, error) {
	path, err := sandboxPath(id, "")
	if err != nil {
		return nil, err
	}
	raw, err := s.c.do(ctx, call{method: "GET", path: path})
	if err != nil {
		return nil, err
	}
	return decodeSandbox(raw)
}

// ListOptions filters a sandbox listing. Zero values match everything.
type ListOptions struct {
	ExternalUserID string
	State          string
	ProjectID      string
	PageSize       int // rows per request; the result is complete either way
}

// List returns all matching sandboxes, however many pages that takes.
func (s *SandboxService) List(ctx context.Context, externalUserID, state string) ([]*Sandbox, error) {
	return s.ListWith(ctx, ListOptions{ExternalUserID: externalUserID, State: state})
}

// ListWith is List with more options.
func (s *SandboxService) ListWith(ctx context.Context, o ListOptions) ([]*Sandbox, error) {
	q := url.Values{}
	setIf(q, "external_user_id", o.ExternalUserID)
	setIf(q, "state", o.State)
	setIf(q, "project_id", o.ProjectID)
	if o.PageSize > 0 {
		q.Set("limit", strconv.Itoa(o.PageSize))
	}
	rows, err := s.c.ListAll(ctx, "/v1/sandboxes", "sandboxes", q, 0)
	if err != nil {
		return nil, err
	}
	out := make([]*Sandbox, 0, len(rows))
	for _, raw := range rows {
		sb, err := decodeSandbox(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, sb)
	}
	return out, nil
}

// Delete destroys a sandbox and its state.
func (s *SandboxService) Delete(ctx context.Context, id string) error {
	path, err := sandboxPath(id, "")
	if err != nil {
		return err
	}
	_, err = s.c.do(ctx, call{method: "DELETE", path: path})
	return err
}

// Wait polls until the sandbox reaches one of states (default: running). It
// returns a *StartError as soon as that has become impossible.
func (s *SandboxService) Wait(ctx context.Context, id string, states []string, timeout time.Duration) error {
	if len(states) == 0 {
		states = []string{"running"}
	}
	_, err := s.waitFor(ctx, id, states, timeout)
	return err
}

func (s *SandboxService) waitFor(ctx context.Context, id string, states []string, timeout time.Duration) (*Sandbox, error) {
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var last *Sandbox
	for {
		sb, err := s.Get(waitCtx, id)
		if err == nil {
			last = sb
			var done bool
			if done, err = reached(sb, states); done || err != nil {
				return sb, err
			}
			err = sleep(waitCtx, 100*time.Millisecond)
		}
		if ctx.Err() != nil {
			return last, ctx.Err()
		}
		if waitCtx.Err() != nil {
			state := "unknown"
			if last != nil {
				state = last.State
			}
			return last, fmt.Errorf("sandbox %s did not reach %s within %s (state: %s): %w",
				id, strings.Join(states, "/"), timeout, state, ErrTimeout)
		}
		if err != nil {
			return last, err
		}
	}
}

func reached(sb *Sandbox, states []string) (bool, error) {
	if slices.Contains(states, sb.State) {
		return true, nil
	}
	switch sb.State {
	case "destroying":
		if slices.Contains(states, "destroyed") {
			return false, nil
		}
		fallthrough
	case "error", "destroyed":
		return false, &StartError{SandboxID: sb.ID, State: sb.State, Reason: sb.Error}
	}
	return false, nil
}

// Pause suspends the sandbox to storage; not every isolation tier can.
func (s *SandboxService) Pause(ctx context.Context, id string) error {
	return s.c.postTo(ctx, id, "/pause", map[string]any{}, nil)
}

// Resume wakes a paused sandbox. Most other calls do so implicitly.
func (s *SandboxService) Resume(ctx context.Context, id string) error {
	return s.c.postTo(ctx, id, "/resume", map[string]any{}, nil)
}

// Snapshot is a point-in-time copy of a sandbox.
type Snapshot struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Lineage string `json:"lineage"`
}

// Snapshot records the sandbox's current state.
func (s *SandboxService) Snapshot(ctx context.Context, id string) (*Snapshot, error) {
	var out Snapshot
	if err := s.c.postTo(ctx, id, "/snapshots", map[string]any{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ---- files ----

// FsRead downloads a file of up to 64 MiB.
func (c *Client) FsRead(ctx context.Context, sandboxID, path string) ([]byte, error) {
	return c.FsReadRange(ctx, sandboxID, path, 0, 0)
}

// FsReadRange reads length bytes from offset. A length of 0 means to the end.
func (c *Client) FsReadRange(ctx context.Context, sandboxID, path string, offset, length int64) ([]byte, error) {
	q := url.Values{}
	if offset > 0 {
		q.Set("offset", strconv.FormatInt(offset, 10))
	}
	if length > 0 {
		q.Set("length", strconv.FormatInt(length, 10))
	}
	return c.fs(ctx, call{method: "GET"}, sandboxID, path, q)
}

// FsWrite writes a file, creating parent directories.
func (c *Client) FsWrite(ctx context.Context, sandboxID, path string, data []byte) error {
	_, err := c.fs(ctx, call{method: "PUT", raw: notNil(data)}, sandboxID, path, nil)
	return err
}

// FsAppend adds to the end of a file. Unlike FsWrite it is not retried after an
// ambiguous failure, because repeating it could write the data twice.
func (c *Client) FsAppend(ctx context.Context, sandboxID, path string, data []byte) error {
	_, err := c.fs(ctx, call{method: "PUT", raw: notNil(data), onceOnly: true}, sandboxID, path, url.Values{"append": {"true"}})
	return err
}

// FsRemove deletes a file or a directory tree.
func (c *Client) FsRemove(ctx context.Context, sandboxID, path string) error {
	_, err := c.fs(ctx, call{method: "DELETE"}, sandboxID, path, nil)
	return err
}

func notNil(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

func (c *Client) fs(ctx context.Context, in call, sandboxID, path string, q url.Values) ([]byte, error) {
	p, err := fsPath(path, q.Get("list") != "")
	if err != nil {
		return nil, err
	}
	if in.path, err = sandboxPath(sandboxID, "/fs"+p); err != nil {
		return nil, err
	}
	if len(q) > 0 {
		in.path += "?" + q.Encode()
	}
	in.timeout = transferTimeout
	return c.do(ctx, in)
}

// DirEntry is one name in a directory.
type DirEntry struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	Dir  bool   `json:"dir"`
}

// Listing is a directory's content. Truncated means that the server would not
// hand out all Total entries.
type Listing struct {
	Entries   []DirEntry `json:"entries"`
	Truncated bool       `json:"truncated"`
	Total     int        `json:"total"`
}

// FsList lists a directory completely, fetching as many pages as it takes.
func (c *Client) FsList(ctx context.Context, sandboxID, path string) (*Listing, error) {
	out := &Listing{Entries: []DirEntry{}}
	seen := map[string]bool{}
	q := url.Values{"list": {"true"}, "limit": {strconv.Itoa(pageSize)}}
	for {
		raw, err := c.fs(ctx, call{method: "GET"}, sandboxID, path, q)
		if err != nil {
			return nil, err
		}
		var page struct {
			Entries    []DirEntry `json:"entries"`
			Truncated  bool       `json:"truncated"`
			Count      int        `json:"count"`
			NextCursor string     `json:"next_cursor"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return nil, fmt.Errorf("list %s: %w", path, err)
		}
		// A server without paging sends the first page again.
		repeated := len(page.Entries) > 0 && seen[page.Entries[0].Name]
		if !repeated {
			out.Entries = append(out.Entries, page.Entries...)
			for _, e := range page.Entries {
				seen[e.Name] = true
			}
		}
		more := page.Truncated || page.NextCursor != ""
		if !more || repeated || len(page.Entries) == 0 {
			out.Truncated = more || repeated
			out.Total = max(len(out.Entries), page.Count)
			return out, nil
		}
		q.Set("after", page.Entries[len(page.Entries)-1].Name)
		setIf(q, "cursor", page.NextCursor)
	}
}

// ---- ports and tokens ----

// ExposePort returns the preview URL, and a token unless public.
func (c *Client) ExposePort(ctx context.Context, sandboxID string, port int, public bool) (map[string]any, error) {
	var out map[string]any
	err := c.postTo(ctx, sandboxID, "/ports", map[string]any{"port": port, "public": public}, &out)
	return out, err
}

// ClosePort withdraws a preview URL.
func (c *Client) ClosePort(ctx context.Context, sandboxID string, port int) error {
	path, err := sandboxPath(sandboxID, "/ports/"+strconv.Itoa(port))
	if err != nil {
		return err
	}
	_, err = c.do(ctx, call{method: "DELETE", path: path})
	return err
}

// MintToken issues a token that is valid for this sandbox only.
func (c *Client) MintToken(ctx context.Context, sandboxID string, scopes []string, ttlSecs int) (string, error) {
	var out struct {
		Token string `json:"token"`
	}
	err := c.postTo(ctx, sandboxID, "/tokens", map[string]any{"scopes": scopes, "ttl_secs": ttlSecs}, &out)
	return out.Token, err
}

// RevokeTokens revokes every token of this sandbox at once. It needs an API key.
// Tokens minted afterwards work; those of exposed ports are not affected.
func (c *Client) RevokeTokens(ctx context.Context, sandboxID string) error {
	path, err := sandboxPath(sandboxID, "/tokens")
	if err != nil {
		return err
	}
	_, err = c.do(ctx, call{method: "DELETE", path: path})
	return err
}

// ---- templates ----

// Template is what sandboxes are created from.
type Template struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Image     string    `json:"image,omitempty"`
	MemMiB    int       `json:"mem_mib"`
	VCPUs     int       `json:"vcpus"`
	WarmCmd   string    `json:"warm_cmd,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// TemplateOptions describes a template to register.
type TemplateOptions struct {
	Name string `json:"name"`
	// Image is the name of an image your operator published.
	Image string `json:"image,omitempty"`
	// RootfsPath and KernelPath name files on the host. Servers that manage
	// images refuse them with 403 host_path_forbidden.
	RootfsPath string `json:"rootfs_path,omitempty"`
	KernelPath string `json:"kernel_path,omitempty"`
	MemMiB     int    `json:"mem_mib,omitempty"`
	VCPUs      int    `json:"vcpus,omitempty"`
	WarmCmd    string `json:"warm_cmd,omitempty"`
	ProjectID  string `json:"project_id,omitempty"`
	// IdempotencyKey makes the call repeatable across processes.
	IdempotencyKey string `json:"-"`
}

// Templates lists the templates of a project ("" for the key's own).
func (c *Client) Templates(ctx context.Context, projectID string) ([]Template, error) {
	q := url.Values{}
	setIf(q, "project_id", projectID)
	return listTyped[Template](ctx, c, "/v1/templates", "templates", q, 0)
}

// CreateTemplate registers a template.
func (c *Client) CreateTemplate(ctx context.Context, o TemplateOptions) (*Template, error) {
	var out Template
	err := c.doJSON(ctx, call{method: "POST", path: "/v1/templates", body: o, idempotencyKey: o.IdempotencyKey}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteTemplate deletes a template. The server refuses with 409 template_in_use
// while a sandbox made from it is not destroyed.
func (c *Client) DeleteTemplate(ctx context.Context, id string) error {
	escaped, err := EscapeID(id)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, call{method: "DELETE", path: "/v1/templates/" + escaped})
	return err
}

// ---- reporting ----

// Event is an entry of the lifecycle ledger.
type Event struct {
	ID        string          `json:"id"`
	Time      time.Time       `json:"ts"`
	Type      string          `json:"type"`
	SandboxID string          `json:"sandbox_id"`
	Data      json.RawMessage `json:"data,omitempty"`
}

// EventOptions filters events. Zero values match everything.
type EventOptions struct {
	SandboxID string
	Type      string
	After     time.Time
	Limit     int // at most this many; 0 for all
}

// Events returns lifecycle events.
func (c *Client) Events(ctx context.Context, o EventOptions) ([]Event, error) {
	q := url.Values{}
	setIf(q, "sandbox_id", o.SandboxID)
	setIf(q, "type", o.Type)
	setMillis(q, "after", o.After)
	return listTyped[Event](ctx, c, "/v1/events", "events", q, o.Limit)
}

// UsageRow is what one group consumed in a period.
type UsageRow struct {
	Group          string  `json:"group"`
	RunningSeconds float64 `json:"running_seconds"`
	CPUSeconds     float64 `json:"cpu_seconds"`
	MemPeakKB      int64   `json:"mem_peak_kb"`
	RxBytes        int64   `json:"rx_bytes"`
	TxBytes        int64   `json:"tx_bytes"`
}

// UsageOptions selects usage. The server defaults to the last 30 days.
type UsageOptions struct {
	GroupBy   string // external_user_id, project_id or sandbox_id
	ProjectID string
	From, To  time.Time
}

// Usage returns consumption per group.
func (c *Client) Usage(ctx context.Context, o UsageOptions) ([]UsageRow, error) {
	q := url.Values{}
	setIf(q, "group_by", o.GroupBy)
	setIf(q, "project_id", o.ProjectID)
	setMillis(q, "from", o.From)
	setMillis(q, "to", o.To)
	return listTyped[UsageRow](ctx, c, "/v1/usage", "rows", q, 0)
}

// Invoice prices usage for one period.
type Invoice struct {
	OrgID         string        `json:"org_id"`
	PlanID        string        `json:"plan_id"`
	Currency      string        `json:"currency"`
	PeriodStart   time.Time     `json:"period_start"`
	PeriodEnd     time.Time     `json:"period_end"`
	Lines         []InvoiceLine `json:"lines"`
	SubtotalCents int64         `json:"subtotal_cents"`
	CreditCents   int64         `json:"credit_cents"`
	TotalCents    int64         `json:"total_cents"`
}

// InvoiceLine is the charge for one metered unit.
type InvoiceLine struct {
	Unit            string  `json:"unit"`
	Quantity        float64 `json:"quantity"`
	UnitNanoCents   int64   `json:"unit_nano_cents"`
	AmountNanoCents int64   `json:"amount_nano_cents"`
	AmountCents     int64   `json:"amount_cents"`
}

// Invoice prices your own usage. Zero times mean the last month.
func (c *Client) Invoice(ctx context.Context, from, to time.Time) (*Invoice, error) {
	q := url.Values{}
	for name, t := range map[string]time.Time{"from": from, "to": to} {
		if !t.IsZero() {
			q.Set(name, t.UTC().Format(time.RFC3339))
		}
	}
	path := "/v1/usage/invoice"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var out Invoice
	if err := c.doJSON(ctx, call{method: "GET", path: path}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ---- account ----

// Price is what one unit costs, in billionths of a cent.
type Price struct {
	Unit      string `json:"unit"`
	NanoCents int64  `json:"nano_cents"`
}

// Plan is the price list your organisation is on.
type Plan struct {
	ID       string  `json:"id"`
	Version  int     `json:"version"`
	Name     string  `json:"name"`
	Currency string  `json:"currency"`
	Prices   []Price `json:"prices"`
	// Zero with a project key, which is not shown them.
	IncludedCents int64 `json:"included_cents"`
	MinimumCents  int64 `json:"minimum_cents"`
}

// Plan returns the plan in force now.
func (c *Client) Plan(ctx context.Context) (*Plan, error) {
	var out Plan
	if err := c.doJSON(ctx, call{method: "GET", path: "/v1/plan"}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Egress is outbound traffic in one calendar month (UTC).
type Egress struct {
	Period string `json:"period"`
	Status string `json:"status"` // ok, warning or exceeded
	// Nil with a project key. A quota of -1 means unlimited.
	TxBytes    *int64 `json:"tx_bytes"`
	QuotaBytes *int64 `json:"quota_bytes"`
}

// Egress returns this month's traffic and quota.
func (c *Client) Egress(ctx context.Context) (*Egress, error) {
	var out Egress
	if err := c.doJSON(ctx, call{method: "GET", path: "/v1/usage/egress"}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// APIKey is a credential of your organisation. Secret is set only by CreateKey.
type APIKey struct {
	ID         string     `json:"id"`
	ProjectID  string     `json:"project_id"`
	Kind       string     `json:"kind"` // org or project
	Label      string     `json:"label"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
	Secret     string     `json:"key"`
}

// KeyOptions describes a project key to create.
type KeyOptions struct {
	ProjectID      string     `json:"project_id"`
	Label          string     `json:"label,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	IdempotencyKey string     `json:"-"`
}

// Keys lists the keys of your organisation. It needs an organisation key.
func (c *Client) Keys(ctx context.Context) ([]APIKey, error) {
	return listTyped[APIKey](ctx, c, "/v1/keys", "keys", url.Values{}, 0)
}

// CreateKey creates a project key. The secret cannot be read again.
func (c *Client) CreateKey(ctx context.Context, o KeyOptions) (*APIKey, error) {
	var out APIKey
	if err := c.doJSON(ctx, call{method: "POST", path: "/v1/keys", body: o, idempotencyKey: o.IdempotencyKey}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RevokeKey revokes a project key at once.
func (c *Client) RevokeKey(ctx context.Context, id string) error {
	escaped, err := EscapeID(id)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, call{method: "DELETE", path: "/v1/keys/" + escaped})
	return err
}

// ---- helpers ----

func sandboxPath(id, suffix string) (string, error) {
	s, err := EscapeID(id)
	return "/v1/sandboxes/" + s + suffix, err
}

func (c *Client) postTo(ctx context.Context, sandboxID, suffix string, body, out any) error {
	path, err := sandboxPath(sandboxID, suffix)
	if err != nil {
		return err
	}
	in := call{method: "POST", path: path, body: body}
	if out == nil {
		_, err = c.do(ctx, in)
		return err
	}
	return c.doJSON(ctx, in, out)
}

func setIf(q url.Values, name, value string) {
	if value != "" {
		q.Set(name, value)
	}
}

func setMillis(q url.Values, name string, t time.Time) {
	if !t.IsZero() {
		q.Set(name, strconv.FormatInt(t.UnixMilli(), 10))
	}
}

// ListAll fetches every page of a list route and returns the rows found under
// field, at most limit of them (0 for all). A "limit" in params sets the page
// size instead.
func (c *Client) ListAll(ctx context.Context, path, field string, params url.Values, limit int) ([]json.RawMessage, error) {
	q := url.Values{}
	for k, v := range params {
		q[k] = v
	}
	size := pageSize
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return nil, fmt.Errorf("invalid page size %q", v)
		}
		size = n
	}
	rows := []json.RawMessage{}
	for cursor := ""; ; {
		if limit > 0 {
			size = min(size, limit-len(rows))
		}
		q.Set("limit", strconv.Itoa(size))
		var page map[string]json.RawMessage
		if err := c.doJSON(ctx, call{method: "GET", path: path + "?" + q.Encode()}, &page); err != nil {
			return nil, err
		}
		var found []json.RawMessage
		if raw, ok := page[field]; ok {
			if err := json.Unmarshal(raw, &found); err != nil {
				return nil, fmt.Errorf("GET %s: %s: %w", path, field, err)
			}
		}
		rows = append(rows, found...)
		if limit > 0 && len(rows) >= limit {
			return rows[:limit], nil
		}
		var next string
		if raw, ok := page["next_cursor"]; ok {
			if err := json.Unmarshal(raw, &next); err != nil {
				return nil, fmt.Errorf("GET %s: next_cursor: %w", path, err)
			}
		}
		if next == "" {
			return rows, nil
		}
		if next == cursor {
			return nil, errors.New("GET " + path + ": the server returned the same page twice")
		}
		cursor = next
		q.Set("cursor", cursor)
		if path == "/v1/usage" {
			// It took its cursor as "after" before cursors were unified.
			q.Set("after", cursor)
		}
	}
}

func listTyped[T any](ctx context.Context, c *Client, path, field string, q url.Values, limit int) ([]T, error) {
	rows, err := c.ListAll(ctx, path, field, q, limit)
	if err != nil {
		return nil, err
	}
	out := make([]T, len(rows))
	for i, raw := range rows {
		if err := json.Unmarshal(raw, &out[i]); err != nil {
			return nil, fmt.Errorf("GET %s: %w", path, err)
		}
	}
	return out, nil
}
