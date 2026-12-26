// Package store is the canonical persistence layer for sandboxes, templates,
// credentials, events and metering. One SQL dialect source (?-placeholders)
// runs on SQLite (standalone) and Postgres (cell) — both support ON CONFLICT
// upserts; timestamps are unix-millis INTEGERs for portability.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict")
	// ErrDestroyed refuses a write that would bring a sandbox back to life.
	ErrDestroyed = errors.New("sandbox is destroyed")
	// ErrQuota is what every *QuotaError matches with errors.Is.
	ErrQuota        = errors.New("quota exceeded")
	ErrOrgSuspended = errors.New("organisation is suspended")
)

type SandboxState string

const (
	StateCreating   SandboxState = "creating"
	StateRunning    SandboxState = "running"
	StatePaused     SandboxState = "paused"
	StateArchived   SandboxState = "archived"
	StateDestroying SandboxState = "destroying"
	StateDestroyed  SandboxState = "destroyed"
	StateError      SandboxState = "error"
)

// DesiredDestroyed is the one desired state the store itself understands: it is
// permanent.
const DesiredDestroyed = "destroyed"

// QuotaError says which limit refused a sandbox.
type QuotaError struct {
	Scope string // project | user | node
	Limit int
}

func (e *QuotaError) Error() string {
	return fmt.Sprintf("%s limit reached (%d)", e.Scope, e.Limit)
}

func (e *QuotaError) Is(target error) bool { return target == ErrQuota }

type PortMapping struct {
	Port   int    `json:"port"`
	Proto  string `json:"proto"`
	Public bool   `json:"public"`
	Token  string `json:"-"`
}

type Sandbox struct {
	ID              string            `json:"id"`
	OrgID           string            `json:"org_id"`
	ProjectID       string            `json:"project_id"`
	TemplateID      string            `json:"template_id,omitempty"`
	ExternalUserID  string            `json:"external_user_id,omitempty"`
	Desired         string            `json:"-"`
	State           SandboxState      `json:"state"`
	Tier            string            `json:"isolation"` // hv | kernel | process
	NodeID          string            `json:"-"`
	MemMiB          int               `json:"mem_mib"`
	VCPUs           int               `json:"vcpus"`
	Env             map[string]string `json:"env,omitempty"`
	LineageID       string            `json:"-"`
	PauseRef        string            `json:"-"`
	Error           string            `json:"error,omitempty"`
	TTLIdleSecs     int               `json:"ttl_idle_secs"`
	TTLAbsoluteSecs int               `json:"ttl_absolute_secs,omitempty"`
	LastActivityMS  int64             `json:"-"`
	CreatedAt       time.Time         `json:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at"`
	StartedAt       *time.Time        `json:"started_at,omitempty"`
	PausedAt        *time.Time        `json:"paused_at,omitempty"`
	// DiskInitialised is set once a machine has started from this sandbox's own
	// disk. From then on a start must reuse that disk: staging the template
	// again would erase the tenant's data.
	DiskInitialised bool `json:"-"`
	// TokenEpoch is raised to revoke every sandbox token minted so far. Only
	// RevokeSandboxTokens changes it: UpdateSandbox does not write it, or a caller
	// with an old copy of the row could bring revoked tokens back.
	TokenEpoch int64 `json:"-"`
}

type Template struct {
	ID        string `json:"id"`
	ProjectID string `json:"project_id"`
	Name      string `json:"name"`
	// Image is the name of an operator-registered image, or "" for the default.
	Image      string    `json:"image,omitempty"`
	RootfsPath string    `json:"-"`
	RootfsSize int64     `json:"rootfs_size_bytes"`
	KernelPath string    `json:"-"`
	MemMiB     int       `json:"mem_mib"`
	VCPUs      int       `json:"vcpus"`
	NetPolicy  string    `json:"network_policy,omitempty"`
	WarmCmd    string    `json:"warm_cmd,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

type APIKey struct {
	ID        string     `json:"id"`
	OrgID     string     `json:"org_id"`
	ProjectID string     `json:"project_id,omitempty"`
	Kind      string     `json:"kind"` // org | project
	KeyHash   string     `json:"-"`
	CreatedAt time.Time  `json:"created_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	RevokedBy string     `json:"revoked_by,omitempty"`
	Label     string     `json:"label,omitempty"`
	// ExpiresAt nil means the key does not expire. The store returns expired
	// keys; rejecting them is the authenticator's job (see Active).
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// Active reports whether the key may be used at t.
func (k *APIKey) Active(t time.Time) bool {
	return k.RevokedAt == nil && (k.ExpiresAt == nil || t.Before(*k.ExpiresAt))
}

type Exec struct {
	ID             string     `json:"id"`
	SandboxID      string     `json:"sandbox_id"`
	Argv           []string   `json:"argv"`
	State          string     `json:"state"` // running | exited | killed | error
	ExitCode       int        `json:"exit_code"`
	TTY            bool       `json:"tty"`
	LogPath        string     `json:"-"`
	IdempotencyKey string     `json:"-"`
	CreatedAt      time.Time  `json:"created_at"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
}

type Snapshot struct {
	ID        string    `json:"id"`
	SandboxID string    `json:"sandbox_id"`
	Kind      string    `json:"kind"` // template | pause | user
	Ref       string    `json:"-"`
	SizeBytes int64     `json:"size_bytes"`
	Shared    bool      `json:"shared"`
	LineageID string    `json:"-"`
	CreatedAt time.Time `json:"created_at"`
}

type Event struct {
	ID        string          `json:"id"`
	TS        time.Time       `json:"ts"`
	OrgID     string          `json:"org_id,omitempty"`
	ProjectID string          `json:"project_id,omitempty"`
	SandboxID string          `json:"sandbox_id,omitempty"`
	Type      string          `json:"type"`
	Data      json.RawMessage `json:"data,omitempty"`
}

type UsageSample struct {
	SandboxID      string
	TS             time.Time
	CPUUS          int64
	MemPeakKB      int64
	RxBytes        int64
	TxBytes        int64
	Running        bool
	ExternalUserID string
	ProjectID      string
	// OrgID may be left empty: InsertUsageSamples resolves missing attribution.
	OrgID string
	// IntervalS is the wall-clock span this sample accounts for. Zero means
	// "use the schema default"; the sampler always sets it explicitly.
	IntervalS int64
}

// DefaultSampleIntervalS backfills usage rows written without an explicit
// interval (rows from before the column existed default to it in SQL too).
const DefaultSampleIntervalS = 15

func ms(t time.Time) int64 { return t.UnixMilli() }
func fromMS(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.UnixMilli(n).UTC()
}
