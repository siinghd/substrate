package store

import (
	"context"
	"encoding/json"
	"time"
)

// Store is the full persistence surface. Implementations: SQLite (standalone,
// dev) and Postgres (cell). All methods are safe for concurrent use.
//
// Add a method here only with a production caller for it: every one has to be
// kept correct on two databases.
type Store interface {
	// Tx runs fn in one transaction; fn must use only the Store it is given.
	Tx(ctx context.Context, fn func(Store) error) error
	// Bootstrap creates the first org, project and key, or none of them.
	Bootstrap(ctx context.Context, o *Org, p *Project, k *APIKey) (created bool, err error)

	CreateOrg(ctx context.Context, o *Org) error
	GetOrg(ctx context.Context, id string) (*Org, error)
	ListOrgs(ctx context.Context) ([]*Org, error)
	// SetOrgSuspended suspends an org or lifts its suspension. Suspending a
	// suspended org changes only the reason, not since when it is suspended.
	// Lifting it extends absolute TTLs by the time the sandboxes were stopped.
	SetOrgSuspended(ctx context.Context, id string, suspended bool, reason string) error

	ListOrgsPage(ctx context.Context, pg Page) ([]*Org, error)

	CreateProject(ctx context.Context, p *Project) error
	GetProject(ctx context.Context, id string) (*Project, error)
	ListProjects(ctx context.Context, orgID string) ([]*Project, error)
	ListProjectsPage(ctx context.Context, orgID string, pg Page) ([]*Project, error)
	DeleteProject(ctx context.Context, id string) error

	CreateAPIKey(ctx context.Context, k *APIKey) error
	GetAPIKeyByHash(ctx context.Context, hash string) (*APIKey, error)
	GetAPIKey(ctx context.Context, id string) (*APIKey, error)
	// RevokeAPIKey returns ErrNotFound for an unknown id: an operator who
	// mistypes one must not believe the leaked key is dead.
	RevokeAPIKey(ctx context.Context, id string) error
	// RevokeOrgAPIKey also requires the key to belong to orgID ("" = any org)
	// and records who revoked it.
	RevokeOrgAPIKey(ctx context.Context, orgID, id, revokedBy string) error
	ListAPIKeys(ctx context.Context, orgID string) ([]*APIKey, error)
	ListAPIKeysPage(ctx context.Context, orgID string, pg Page) ([]*APIKey, error)
	// TouchAPIKeys records last use for a batch of key ids.
	TouchAPIKeys(ctx context.Context, used map[string]time.Time) error

	AppendAudit(ctx context.Context, e *AuditEntry) error
	ListAudit(ctx context.Context, f AuditFilter) ([]*AuditEntry, error)

	PutImage(ctx context.Context, img *Image) error
	GetImage(ctx context.Context, id string) (*Image, error)
	GetImageByName(ctx context.Context, name string) (*Image, error)
	ListImages(ctx context.Context) ([]*Image, error)
	// DeleteImage returns ErrConflict while a template still names the image.
	DeleteImage(ctx context.Context, id string) error

	PutTemplate(ctx context.Context, t *Template) error
	GetTemplate(ctx context.Context, id string) (*Template, error)
	GetTemplateByName(ctx context.Context, projectID, name string) (*Template, error)
	ListTemplates(ctx context.Context, projectID string) ([]*Template, error)
	ListTemplatesPage(ctx context.Context, projectID string, pg Page) ([]*Template, error)
	// DeleteTemplate returns ErrConflict while a sandbox still needs the template.
	DeleteTemplate(ctx context.Context, id string) error

	CreateSandbox(ctx context.Context, s *Sandbox) error
	GetSandbox(ctx context.Context, id string) (*Sandbox, error)
	// CreateSandboxWithinLimits checks suspension and every quota and inserts
	// the row atomically. Errors: ErrNotFound (no such project or org),
	// ErrOrgSuspended, *QuotaError.
	CreateSandboxWithinLimits(ctx context.Context, s *Sandbox, lim CreateLimits) error
	UpdateSandbox(ctx context.Context, s *Sandbox) error
	// TransitionSandbox changes only the fields set in p, and only while the
	// row is in one of the from states. See its implementation for errors.
	TransitionSandbox(ctx context.Context, id string, from []SandboxState, p SandboxPatch) error
	// RevokeSandboxTokens invalidates every token minted for the sandbox so far.
	RevokeSandboxTokens(ctx context.Context, id string) error
	// SandboxIDsForOrgs lists the non-destroyed sandboxes of the given orgs.
	SandboxIDsForOrgs(ctx context.Context, orgIDs []string) ([]string, error)
	DeleteSandbox(ctx context.Context, id string) error
	ListSandboxes(ctx context.Context, f SandboxFilter) ([]*Sandbox, error)
	CountSandboxesByUser(ctx context.Context, projectID, externalUserID string) (int, error)
	CountSandboxesByProject(ctx context.Context, projectID string) (int, error)
	// CountSandboxesByState counts all sandboxes. States without any are absent.
	CountSandboxesByState(ctx context.Context) (map[SandboxState]int, error)
	// LargestOrgs returns the orgs whose running sandboxes have the most memory.
	LargestOrgs(ctx context.Context, limit int) ([]OrgMemory, error)
	// SandboxesForReconcile returns the narrow projection the dispatch loop
	// needs. See ReconcileRow.
	SandboxesForReconcile(ctx context.Context) ([]ReconcileRow, error)
	// SumMemMiB totals configured memory for the given sandboxes. Callers hold
	// the live set in memory, so this is O(live), not O(defined) — the node
	// heartbeat used to full-scan the table every 15s to compute one integer.
	SumMemMiB(ctx context.Context, ids []string) (int, error)
	// DistinctTemplateIDs returns the templates referenced by non-destroyed
	// sandboxes, for snapshot-cache affinity hints.
	DistinctTemplateIDs(ctx context.Context) ([]string, error)

	UpsertPort(ctx context.Context, sandboxID string, p PortMapping) error
	DeletePort(ctx context.Context, sandboxID string, port int, proto string) error
	ListPorts(ctx context.Context, sandboxID string) ([]PortMapping, error)

	CreateExec(ctx context.Context, e *Exec) error
	GetExec(ctx context.Context, id string) (*Exec, error)
	UpdateExec(ctx context.Context, e *Exec) error
	GetExecByIdempotencyKey(ctx context.Context, key string) (*Exec, error)
	ListExecs(ctx context.Context, sandboxID string) ([]*Exec, error)
	ListExecsPage(ctx context.Context, sandboxID string, pg Page) ([]*Exec, error)

	CreateSnapshot(ctx context.Context, s *Snapshot) error
	GetSnapshot(ctx context.Context, id string) (*Snapshot, error)
	ListSnapshots(ctx context.Context, sandboxID string) ([]*Snapshot, error)
	AcquireLineageLock(ctx context.Context, lineageID, holder string) (bool, error)
	ReleaseLineageLock(ctx context.Context, lineageID, holder string) error

	AppendEvent(ctx context.Context, e *Event) error
	// AppendEvents writes a batch in one statement per chunk. The supervisor
	// emits a burst of lifecycle events per sandbox transition; one INSERT per
	// event made the drain slower than the producer, which is what let the
	// in-process ring overflow and silently discard audit records.
	AppendEvents(ctx context.Context, evs []*Event) error
	ListEvents(ctx context.Context, f EventFilter) ([]*Event, error)

	// BeginIdempotency, HeartbeatIdempotency, FinishIdempotency and
	// ReleaseIdempotency are the claim protocol; see idempotency.go.
	BeginIdempotency(ctx context.Context, key, path, reqHash string) (*IdempotencyClaim, error)
	HeartbeatIdempotency(ctx context.Context, key, path, token string) error
	FinishIdempotency(ctx context.Context, key, path, token string, status int, body string) error
	ReleaseIdempotency(ctx context.Context, key, path, token string) error

	// The methods below predate the claim protocol. They cannot tell a live
	// claim from one that was taken over; new code should not use them.
	GetIdempotency(ctx context.Context, key, path string) (*IdempotencyRecord, error)
	PutIdempotency(ctx context.Context, rec *IdempotencyRecord) error
	ClaimIdempotency(ctx context.Context, key, path, reqHash string) (bool, error)
	CompleteIdempotency(ctx context.Context, key, path string, status int, body, reqHash string) error
	DeleteIdempotency(ctx context.Context, key, path string) error

	// Prune deletes expired rows in batches of batch (0 = default), so it never
	// holds the write lock for long.
	Prune(ctx context.Context, p PrunePolicy, batch int) (int64, error)
	// PruneBefore applies one cutoff to everything except the billing ledger.
	PruneBefore(ctx context.Context, cutoff time.Time) (int64, error)

	InsertMetricSnapshots(ctx context.Context, snaps []MetricSnapshot) error
	ListMetricSnapshots(ctx context.Context, name string, limit int) ([]MetricSnapshot, error)
	InsertUsageSample(ctx context.Context, u UsageSample) error
	InsertUsageSamples(ctx context.Context, us []UsageSample) error
	TouchSandbox(ctx context.Context, id string, atMS int64) error
	// UsageRollup sums usage over the half-open window [From, To).
	UsageRollup(ctx context.Context, f UsageFilter) ([]UsageRow, error)
	// UsageRetainedSince is the earliest instant whose usage is still complete.
	// Zero means nothing has been pruned. A bill for a period that starts
	// before it would be silently too low and must be refused.
	UsageRetainedSince(ctx context.Context) (time.Time, error)

	SetOrgEgressQuota(ctx context.Context, orgID string, bytes int64) error
	// EgressStates returns every org with egress in the month containing at.
	EgressStates(ctx context.Context, at time.Time) ([]EgressState, error)
	OrgEgressState(ctx context.Context, orgID string, at time.Time) (*EgressState, error)
	// MarkEgressNotified returns true to exactly one caller per org, month and
	// level, which is the one that should emit the event.
	MarkEgressNotified(ctx context.Context, orgID string, at time.Time, level EgressLevel) (bool, error)

	PutPlanVersion(ctx context.Context, p *Plan) error
	GetPlan(ctx context.Context, id string, version int) (*Plan, error)
	ListPlans(ctx context.Context) ([]*Plan, error)
	AssignPlan(ctx context.Context, a PlanAssignment) error
	PlansForPeriod(ctx context.Context, orgID string, from, to time.Time) ([]PlanAssignment, error)
	// RecordDefaultPlan notes the price list of orgs without a plan of their own,
	// and returns the entry it is recorded as. The first one applies to all
	// earlier time, a different one from now on. A change of currency waits for
	// the next month (UTC), so EffectiveFrom can lie in the future.
	RecordDefaultPlan(ctx context.Context, p *Plan, now time.Time) (*PlanAssignment, error)
	// DefaultPlans returns every recorded default plan, oldest first.
	DefaultPlans(ctx context.Context) ([]PlanAssignment, error)
	// PutInvoice stores a finalised invoice, or returns the one already stored
	// for that org and period unchanged.
	PutInvoice(ctx context.Context, inv *Invoice) (*Invoice, error)
	GetInvoice(ctx context.Context, orgID string, periodStart time.Time) (*Invoice, error)
	ListInvoices(ctx context.Context, orgID string, limit int) ([]*Invoice, error)
	SetInvoiceStatus(ctx context.Context, id, from, to, providerRef string) error

	Close() error
}

type Org struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	// SuspendedAt disables an org: no new sandboxes, and the reconciler stops
	// its running ones, destroying them only after a grace period where the
	// isolation tier can keep a disk. This is the lever for abuse response --
	// mining, outbound scanning, spam -- and for non-payment. Nil means active.
	SuspendedAt *time.Time `json:"suspended_at,omitempty"`
	// SuspendReason is shown to the tenant, so "why am I blocked" does not
	// require a support ticket.
	SuspendReason string `json:"suspend_reason,omitempty"`
	// EgressQuotaBytes overrides the plan's monthly quota: 0 uses the plan's,
	// UnlimitedEgress removes it.
	EgressQuotaBytes int64 `json:"egress_quota_bytes"`
}

type Project struct {
	ID           string    `json:"id"`
	OrgID        string    `json:"org_id"`
	Name         string    `json:"name"`
	MaxSandboxes int       `json:"max_sandboxes"`
	CreatedAt    time.Time `json:"created_at"`
}

type SandboxFilter struct {
	ProjectID      string
	OrgID          string
	ExternalUserID string
	State          string
	// ExcludeDestroyed hides rows kept only for their history.
	ExcludeDestroyed bool
	Limit            int
	Cursor           *Cursor
}

// OrgMemory is what the running sandboxes of one org have been given.
type OrgMemory struct {
	OrgID     string `json:"org_id"`
	Name      string `json:"name"`
	Sandboxes int    `json:"sandboxes"`
	MemMiB    int64  `json:"mem_mib"`
}

type EventFilter struct {
	OrgID     string
	ProjectID string
	SandboxID string
	Type      string
	After     time.Time
	Limit     int
	Cursor    *Cursor
}

type IdempotencyRecord struct {
	Key       string
	Path      string
	ReqHash   string
	Status    int
	Body      string
	CreatedAt time.Time
}

// MetricSnapshot is one timestamped percentile reading of a histogram,
// persisted so latency trends survive restarts and can be graphed from SQL.
type MetricSnapshot struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels"`
	Count  uint64            `json:"count"`
	Sum    float64           `json:"sum"`
	P50    float64           `json:"p50"`
	P95    float64           `json:"p95"`
	P99    float64           `json:"p99"`
	TS     time.Time         `json:"ts"`
}

// ReconcileRow is the NARROW projection the reconciler's dispatch loop needs.
// Loading full Sandbox rows every 2 seconds cost 130MB and 4.5M allocations per
// pass at 100k defined sandboxes — 65MB/s of garbage, forever, on every node.
// The worker re-reads the full row for the one sandbox it acts on, so nothing
// downstream needs the other 16 columns.
type ReconcileRow struct {
	ID              string
	Desired         string
	State           SandboxState
	TTLIdleSecs     int
	TTLAbsoluteSecs int
	CreatedAt       time.Time
	// LastActivityMS lets the idle check run on this row. Without it the
	// dispatcher had to queue every live sandbox and re-read its full row each
	// tick just to find that it was not idle. 0 means "use CreatedAt".
	LastActivityMS int64
	// OrgSuspended comes from a JOIN, not a per-sandbox lookup.
	//
	// needsConverge is a pure, I/O-free predicate so the dispatch loop stays
	// cheap at 100k defined sandboxes. Suspension therefore has to arrive with
	// the row: without it, a HEALTHY running sandbox is never enqueued at all
	// (the predicate returns false unless it has an idle TTL), so a suspended
	// org's workload would keep running forever.
	OrgSuspended bool
	// OrgSuspendedAt starts the grace period; zero if not suspended.
	OrgSuspendedAt time.Time
}

type UsageFilter struct {
	OrgID     string
	ProjectID string
	GroupBy   string // external_user_id | sandbox_id | project_id
	// The window is half-open, [From, To), so adjacent periods never bill the
	// same sample twice. A zero bound is unbounded.
	From, To time.Time
	// Limit caps the number of groups returned; After is a keyset cursor on
	// the group column. Without them a rollup grouped by external_user_id
	// returned one row per end user — 100k rows in a single JSON response.
	Limit int
	After string
}

type UsageRow struct {
	Group          string  `json:"group"`
	RunningSeconds float64 `json:"running_seconds"`
	CPUSeconds     float64 `json:"cpu_seconds"`
	// MemPeakKB is the largest single sample, for display. Never multiply it by
	// RunningSeconds: that bills every sandbox at the size of the largest.
	MemPeakKB int64 `json:"mem_peak_kb"`
	// MemKBSeconds is sampled resident memory integrated over running time.
	MemKBSeconds int64 `json:"mem_kb_seconds"`
	RxBytes      int64 `json:"rx_bytes"`
	TxBytes      int64 `json:"tx_bytes"`
}

// CreateLimits are the caps the caller enforces on top of the project's own
// max_sandboxes. Zero disables a cap.
type CreateLimits struct {
	PerUser int
	// PerProject also holds for projects that were created with a higher maximum.
	PerProject int
	// NodeMemMiB caps the summed mem_mib of sandboxes that hold RAM. Set it only
	// where the store describes a single node.
	NodeMemMiB int
}

// ProjectLimit combines a project's own maximum with the operator's ceiling. Zero
// means no limit, in both and in the result.
func ProjectLimit(own, ceiling int) int {
	if own <= 0 || ceiling > 0 && ceiling < own {
		return max(ceiling, 0)
	}
	return own
}

// SandboxPatch names the fields a transition changes. Nil leaves one alone.
type SandboxPatch struct {
	Desired  *string
	State    *SandboxState
	PauseRef *string
	Error    *string
	// A pointer to the zero time clears the column.
	StartedAt, PausedAt *time.Time
	DiskInitialised     *bool
}

// PrunePolicy gives one cutoff per class of data. A zero time keeps that class.
type PrunePolicy struct {
	// Ops covers events, metric snapshots, execs and destroyed sandboxes.
	Ops time.Time
	// RawUsage covers raw samples. Invoices do not need them once their hour is
	// over; see UsageRollup.
	RawUsage time.Time
	// Usage covers the hourly billing ledger and monthly egress totals.
	Usage time.Time
	// Idempotency must stay at least IdempotencyReplayWindow in the past.
	Idempotency time.Time
}

// AuditEntry records one administrative action. Actor is a name or a key
// fingerprint; key material must never be stored in any field.
type AuditEntry struct {
	ID         string          `json:"id"`
	TS         time.Time       `json:"ts"`
	Actor      string          `json:"actor"`
	Action     string          `json:"action"`
	TargetType string          `json:"target_type"`
	TargetID   string          `json:"target_id"`
	OrgID      string          `json:"org_id,omitempty"`
	RequestID  string          `json:"request_id,omitempty"`
	RemoteIP   string          `json:"remote_ip,omitempty"`
	Detail     json.RawMessage `json:"detail,omitempty"`
}

type AuditFilter struct {
	OrgID string
	Page
}

// Image is an operator-registered root filesystem and kernel.
type Image struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	RootfsPath string    `json:"rootfs_path"`
	KernelPath string    `json:"kernel_path,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}
