package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"
)

// ---- orgs / projects / keys ----

func (s *sqlStore) CreateOrg(ctx context.Context, o *Org) error {
	_, err := s.exec(ctx, `INSERT INTO orgs (id, name, created_at) VALUES (?, ?, ?)`, o.ID, o.Name, ms(o.CreatedAt))
	return mapErr(err)
}

func (s *sqlStore) GetOrg(ctx context.Context, id string) (*Org, error) {
	return scanOrg(s.queryRow(ctx, `SELECT `+orgCols+` FROM orgs WHERE id = ?`, id))
}

const orgCols = `id, name, created_at, suspended_at, suspend_reason, egress_quota_bytes`

func scanOrg(row rowScanner) (*Org, error) {
	var o Org
	var created, susp int64
	if err := row.Scan(&o.ID, &o.Name, &created, &susp, &o.SuspendReason, &o.EgressQuotaBytes); err != nil {
		return nil, mapErr(err)
	}
	o.CreatedAt = fromMS(created)
	if susp > 0 {
		t := fromMS(susp)
		o.SuspendedAt = &t
	}
	return &o, nil
}

// SetOrgSuspended is the abuse and non-payment lever. Suspension is a state on
// the org, not a deletion: it is reversible, it keeps the audit trail, and it
// leaves usage records intact so a disputed bill can still be reconstructed.
func (s *sqlStore) SetOrgSuspended(ctx context.Context, id string, suspended bool, reason string) error {
	now := max(ms(time.Now()), 1) // never let a real suspension read as "active"
	if suspended {
		// Suspending again must not restart the grace period.
		n, err := s.execAffected(ctx, `UPDATE orgs SET suspended_at = CASE WHEN suspended_at > 0 THEN suspended_at ELSE ? END,
  suspend_reason = ? WHERE id = ?`, now, reason, id)
		if err == nil && n == 0 {
			return ErrNotFound
		}
		return err
	}
	return s.inTx(ctx, func(t *sqlStore) error {
		forUpdate := ""
		if t.dialect == "postgres" {
			forUpdate = ` FOR UPDATE`
		}
		var since int64
		if err := t.queryRow(ctx, `SELECT suspended_at FROM orgs WHERE id = ?`+forUpdate, id).Scan(&since); err != nil {
			return mapErr(err)
		}
		if since == 0 {
			return nil
		}
		if _, err := t.exec(ctx, `UPDATE orgs SET suspended_at = 0, suspend_reason = '' WHERE id = ?`, id); err != nil {
			return err
		}
		// Nobody could use the sandboxes in the meantime. Without this, those
		// whose TTL ran out would be destroyed the moment the suspension ends.
		secs := (max(now-since, 0) + 999) / 1000
		_, err := t.exec(ctx, `UPDATE sandboxes SET ttl_absolute_secs = ttl_absolute_secs + ?, ttl_deadline_ms = ttl_deadline_ms + ?
  WHERE org_id = ? AND ttl_absolute_secs > 0 AND `+notDestroyed, secs, secs*1000, id)
		return err
	})
}

func (s *sqlStore) ListOrgs(ctx context.Context) ([]*Org, error) {
	rows, err := s.query(ctx, `SELECT `+orgCols+` FROM orgs ORDER BY created_at`)
	return collect(rows, err, scanOrg)
}

func (s *sqlStore) CreateProject(ctx context.Context, p *Project) error {
	_, err := s.exec(ctx, `INSERT INTO projects (id, org_id, name, max_sandboxes, created_at) VALUES (?, ?, ?, ?, ?)`,
		p.ID, p.OrgID, p.Name, p.MaxSandboxes, ms(p.CreatedAt))
	return mapErr(err)
}

func (s *sqlStore) GetProject(ctx context.Context, id string) (*Project, error) {
	return scanProject(s.queryRow(ctx, `SELECT `+projectCols+` FROM projects WHERE id = ?`, id))
}

const projectCols = `id, org_id, name, max_sandboxes, created_at`

func scanProject(row rowScanner) (*Project, error) {
	var p Project
	var created int64
	if err := row.Scan(&p.ID, &p.OrgID, &p.Name, &p.MaxSandboxes, &created); err != nil {
		return nil, mapErr(err)
	}
	p.CreatedAt = fromMS(created)
	return &p, nil
}

func (s *sqlStore) ListProjects(ctx context.Context, orgID string) ([]*Project, error) {
	q := `SELECT ` + projectCols + ` FROM projects`
	var args []any
	if orgID != "" {
		q += ` WHERE org_id = ?`
		args = append(args, orgID)
	}
	rows, err := s.query(ctx, q+` ORDER BY created_at`, args...)
	return collect(rows, err, scanProject)
}

func (s *sqlStore) DeleteProject(ctx context.Context, id string) error {
	_, err := s.exec(ctx, `DELETE FROM projects WHERE id = ?`, id)
	return err
}

type rowScanner interface{ Scan(dest ...any) error }

// collect drains rows through scan. It takes the query's error so callers can
// pass both results straight through.
func collect[T any](rows *sql.Rows, err error, scan func(rowScanner) (T, error)) ([]T, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ---- templates ----

// PutTemplate inserts or updates a template. The upsert is SCOPED TO THE
// OWNING PROJECT: without the WHERE clause, ON CONFLICT(id) DO UPDATE let any
// caller who supplied an existing template id overwrite another tenant's row —
// including its rootfs_path, which every sandbox built from that template
// boots. That is arbitrary control of another tenant's VM image, so a
// cross-project write must fail loudly rather than silently succeed.
func (s *sqlStore) PutTemplate(ctx context.Context, t *Template) error {
	res, err := s.exec(ctx, `INSERT INTO templates (id, project_id, name, rootfs_path, rootfs_size, kernel_path, mem_mib, vcpus, net_policy, warm_cmd, created_at, image)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET name=excluded.name, rootfs_path=excluded.rootfs_path, rootfs_size=excluded.rootfs_size,
  kernel_path=excluded.kernel_path, mem_mib=excluded.mem_mib, vcpus=excluded.vcpus, net_policy=excluded.net_policy, warm_cmd=excluded.warm_cmd,
  image=excluded.image
WHERE templates.project_id = excluded.project_id`,
		t.ID, t.ProjectID, t.Name, t.RootfsPath, t.RootfsSize, t.KernelPath, t.MemMiB, t.VCPUs, t.NetPolicy, t.WarmCmd, ms(t.CreatedAt), t.Image)
	if err != nil {
		return mapErr(err)
	}
	// The guarded DO UPDATE touches no row when the id belongs to another
	// project. Reporting success there would be the same silent cross-tenant
	// write, just without the corruption.
	if n, aerr := res.RowsAffected(); aerr == nil && n == 0 {
		return ErrConflict
	}
	return nil
}

const templateCols = `id, project_id, name, rootfs_path, rootfs_size, kernel_path, mem_mib, vcpus, net_policy, warm_cmd, created_at, image`

func scanTemplate(row rowScanner) (*Template, error) {
	var t Template
	var created int64
	if err := row.Scan(&t.ID, &t.ProjectID, &t.Name, &t.RootfsPath, &t.RootfsSize, &t.KernelPath, &t.MemMiB, &t.VCPUs, &t.NetPolicy, &t.WarmCmd, &created, &t.Image); err != nil {
		return nil, mapErr(err)
	}
	t.CreatedAt = fromMS(created)
	return &t, nil
}

func (s *sqlStore) GetTemplate(ctx context.Context, id string) (*Template, error) {
	return scanTemplate(s.queryRow(ctx, `SELECT `+templateCols+` FROM templates WHERE id = ?`, id))
}

func (s *sqlStore) GetTemplateByName(ctx context.Context, projectID, name string) (*Template, error) {
	// Deterministic pick: there is no UNIQUE(project_id, name), so re-registering
	// a name leaves several rows and an unordered query returned an arbitrary
	// one. Newest wins, which is what "register this template again" means.
	return scanTemplate(s.queryRow(ctx, `SELECT `+templateCols+` FROM templates WHERE project_id = ? AND name = ? ORDER BY created_at DESC LIMIT 1`, projectID, name))
}

func (s *sqlStore) ListTemplates(ctx context.Context, projectID string) ([]*Template, error) {
	rows, err := s.query(ctx, `SELECT `+templateCols+` FROM templates WHERE project_id = ? ORDER BY created_at`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Template
	for rows.Next() {
		t, err := scanTemplate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteTemplate counts every sandbox that is not destroyed as a user: a paused
// or failed one is started again from its template.
func (s *sqlStore) DeleteTemplate(ctx context.Context, id string) error {
	n, err := s.execAffected(ctx, `DELETE FROM templates WHERE id = ?
	  AND NOT EXISTS (SELECT 1 FROM sandboxes sb WHERE sb.template_id = templates.id AND sb.state <> 'destroyed')`, id)
	if err != nil || n > 0 {
		return err
	}
	if _, err := s.GetTemplate(ctx, id); err != nil {
		return err
	}
	return ErrConflict
}

// ---- sandboxes ----

func envJSON(env map[string]string) string {
	b, _ := json.Marshal(env)
	return string(b)
}

func parseEnv(s string) map[string]string {
	m := map[string]string{}
	_ = json.Unmarshal([]byte(s), &m)
	return m
}

const sandboxCols = `id, org_id, project_id, template_id, external_user_id, desired, state, tier, node_id,
mem_mib, vcpus, env, lineage_id, pause_ref, error, ttl_idle_secs, ttl_absolute_secs, last_activity_ms,
created_at, updated_at, started_at, paused_at, disk_initialised, token_epoch`

func scanSandbox(row rowScanner) (*Sandbox, error) {
	var sb Sandbox
	var createdAt, updatedAt int64
	var startedAt, pausedAt any
	var envStr string
	if err := row.Scan(&sb.ID, &sb.OrgID, &sb.ProjectID, &sb.TemplateID, &sb.ExternalUserID, &sb.Desired, &sb.State, &sb.Tier, &sb.NodeID,
		&sb.MemMiB, &sb.VCPUs, &envStr, &sb.LineageID, &sb.PauseRef, &sb.Error, &sb.TTLIdleSecs, &sb.TTLAbsoluteSecs, &sb.LastActivityMS,
		&createdAt, &updatedAt, &startedAt, &pausedAt, &sb.DiskInitialised, &sb.TokenEpoch); err != nil {
		return nil, mapErr(err)
	}
	sb.Env = parseEnv(envStr)
	sb.CreatedAt = fromMS(createdAt)
	sb.UpdatedAt = fromMS(updatedAt)
	sb.StartedAt = scanNullTime(startedAt)
	sb.PausedAt = scanNullTime(pausedAt)
	return &sb, nil
}

// ttlDeadlineMS materialises the absolute-TTL deadline so expiry is an indexed
// range scan rather than an unindexable arithmetic predicate. 0 means none.
func ttlDeadlineMS(sb *Sandbox) int64 {
	if sb.TTLAbsoluteSecs <= 0 {
		return 0
	}
	return ms(sb.CreatedAt) + int64(sb.TTLAbsoluteSecs)*1000
}

func (s *sqlStore) CreateSandbox(ctx context.Context, sb *Sandbox) error {
	_, err := s.exec(ctx, `INSERT INTO sandboxes (`+sandboxCols+`, ttl_deadline_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sb.ID, sb.OrgID, sb.ProjectID, sb.TemplateID, sb.ExternalUserID, sb.Desired, string(sb.State), sb.Tier, sb.NodeID,
		sb.MemMiB, sb.VCPUs, envJSON(sb.Env), sb.LineageID, sb.PauseRef, sb.Error, sb.TTLIdleSecs, sb.TTLAbsoluteSecs, sb.LastActivityMS,
		ms(sb.CreatedAt), ms(sb.UpdatedAt), nullTime(sb.StartedAt), nullTime(sb.PausedAt), boolInt(sb.DiskInitialised), sb.TokenEpoch, ttlDeadlineMS(sb))
	return mapErr(err)
}

func (s *sqlStore) GetSandbox(ctx context.Context, id string) (*Sandbox, error) {
	return scanSandbox(s.queryRow(ctx, `SELECT `+sandboxCols+` FROM sandboxes WHERE id = ?`, id))
}

// UpdateSandbox writes the whole row back.
//
// A caller that read the row before someone destroyed the sandbox would
// otherwise bring it back to life, so destruction is one-way here as well: a
// destroyed row stays destroyed, and one marked for destruction can only move
// towards it. A refused write returns ErrDestroyed. Prefer TransitionSandbox,
// which also cannot overwrite unrelated columns with stale values.
func (s *sqlStore) UpdateSandbox(ctx context.Context, sb *Sandbox) error {
	wantDestroyed := sb.Desired == DesiredDestroyed
	if wantDestroyed && sb.State != StateDestroying && sb.State != StateDestroyed {
		// Destroy intent recorded while the machine still runs: legal, and it
		// must not be able to undo a teardown that has already progressed.
		return s.updateSandboxWhere(ctx, sb, `state NOT IN ('destroying','destroyed')`)
	}
	if wantDestroyed && sb.State == StateDestroying {
		return s.updateSandboxWhere(ctx, sb, `state <> 'destroyed'`)
	}
	if wantDestroyed {
		return s.updateSandboxWhere(ctx, sb, `1 = 1`)
	}
	return s.updateSandboxWhere(ctx, sb, notDestroyed)
}

func (s *sqlStore) updateSandboxWhere(ctx context.Context, sb *Sandbox, guard string) error {
	n, err := s.execAffected(ctx, `UPDATE sandboxes SET desired=?, state=?, tier=?, node_id=?, mem_mib=?, vcpus=?, env=?,
lineage_id=?, pause_ref=?, error=?, ttl_idle_secs=?, ttl_absolute_secs=?, last_activity_ms=?, updated_at=?, started_at=?, paused_at=?,
disk_initialised=?, ttl_deadline_ms=? WHERE id=? AND `+guard,
		sb.Desired, string(sb.State), sb.Tier, sb.NodeID, sb.MemMiB, sb.VCPUs, envJSON(sb.Env),
		sb.LineageID, sb.PauseRef, sb.Error, sb.TTLIdleSecs, sb.TTLAbsoluteSecs, sb.LastActivityMS, ms(time.Now()),
		nullTime(sb.StartedAt), nullTime(sb.PausedAt), boolInt(sb.DiskInitialised), ttlDeadlineMS(sb), sb.ID)
	if err != nil || n > 0 {
		return err
	}
	if _, err := s.GetSandbox(ctx, sb.ID); err != nil {
		return err
	}
	if sb.Desired == DesiredDestroyed {
		return nil // already at least this far destroyed: asking again is a no-op
	}
	return ErrDestroyed
}

func (s *sqlStore) RevokeSandboxTokens(ctx context.Context, id string) error {
	n, err := s.execAffected(ctx, `UPDATE sandboxes SET token_epoch = token_epoch + 1, updated_at = ? WHERE id = ?`, ms(time.Now()), id)
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

func (s *sqlStore) DeleteSandbox(ctx context.Context, id string) error {
	return s.inTx(ctx, func(t *sqlStore) error { return t.deleteSandboxRows(ctx, []string{id}) })
}

// deleteSandboxRows removes sandboxes and everything keyed on them. Usage rows
// stay: they are the bill.
func (s *sqlStore) deleteSandboxRows(ctx context.Context, ids []string) error {
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	in := ` IN (` + placeholders(len(ids)) + `)`
	for _, q := range []string{
		`DELETE FROM ports WHERE sandbox_id`,
		`DELETE FROM execs WHERE sandbox_id`,
		`DELETE FROM snapshots WHERE sandbox_id`,
		`DELETE FROM sandboxes WHERE id`,
	} {
		if _, err := s.exec(ctx, q+in, args...); err != nil {
			return err
		}
	}
	return nil
}

func (s *sqlStore) ListSandboxes(ctx context.Context, f SandboxFilter) ([]*Sandbox, error) {
	q := `SELECT ` + sandboxCols + ` FROM sandboxes`
	var where []string
	var args []any
	if f.ProjectID != "" {
		where = append(where, `project_id = ?`)
		args = append(args, f.ProjectID)
	}
	if f.OrgID != "" {
		where = append(where, `org_id = ?`)
		args = append(args, f.OrgID)
	}
	if f.ExternalUserID != "" {
		where = append(where, `external_user_id = ?`)
		args = append(args, f.ExternalUserID)
	}
	if f.State != "" {
		where = append(where, `state = ?`)
		args = append(args, f.State)
	}
	if f.ExcludeDestroyed {
		where = append(where, `state <> 'destroyed'`)
	}
	if f.Cursor != nil {
		where = append(where, `(created_at, id) < (?, ?)`)
		args = append(args, f.Cursor.TSMillis, f.Cursor.ID)
	}
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, ` AND `)
	}
	q += ` ORDER BY created_at DESC, id DESC`
	if f.Limit > 0 {
		q += ` LIMIT ?`
		args = append(args, f.Limit)
	}
	rows, err := s.query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Sandbox
	for rows.Next() {
		sb, err := scanSandbox(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sb)
	}
	return out, rows.Err()
}

// liveStateList enumerates the states a quota counts, as a positive IN list.
// `state NOT IN ('destroyed','destroying')` forced the planner to walk every
// index entry for the project; an IN list over the enumerated states lets it
// seek each state range. Measured at 100k rows in one project: 30.6ms -> 13.3ms.
// It is exhaustive by construction — see the SandboxState constants.
const liveStateList = `('creating','running','paused','archived','error')`

func (s *sqlStore) CountSandboxesByUser(ctx context.Context, projectID, externalUserID string) (int, error) {
	var n int
	err := s.queryRow(ctx, `SELECT COUNT(*) FROM sandboxes WHERE project_id = ? AND external_user_id = ? AND state IN `+liveStateList,
		projectID, externalUserID).Scan(&n)
	return n, err
}

func (s *sqlStore) CountSandboxesByState(ctx context.Context) (map[SandboxState]int, error) {
	rows, err := s.query(ctx, `SELECT state, COUNT(*) FROM sandboxes GROUP BY state`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[SandboxState]int{}
	for rows.Next() {
		var state SandboxState
		var n int
		if err := rows.Scan(&state, &n); err != nil {
			return nil, err
		}
		out[state] = n
	}
	return out, rows.Err()
}

func (s *sqlStore) LargestOrgs(ctx context.Context, limit int) ([]OrgMemory, error) {
	rows, err := s.query(ctx, `SELECT s.org_id, COALESCE(MAX(o.name), ''), COUNT(*), CAST(SUM(s.mem_mib) AS BIGINT) AS mem
	  FROM sandboxes s LEFT JOIN orgs o ON o.id = s.org_id
	  WHERE s.state IN ('creating', 'running') GROUP BY s.org_id ORDER BY mem DESC, s.org_id LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OrgMemory
	for rows.Next() {
		var o OrgMemory
		if err := rows.Scan(&o.OrgID, &o.Name, &o.Sandboxes, &o.MemMiB); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *sqlStore) CountSandboxesByProject(ctx context.Context, projectID string) (int, error) {
	var n int
	err := s.queryRow(ctx, `SELECT COUNT(*) FROM sandboxes WHERE project_id = ? AND state IN `+liveStateList, projectID).Scan(&n)
	return n, err
}

// SandboxesForReconcile returns only rows that could possibly need work.
//
// It used to return EVERY non-destroyed sandbox — at 100k defined that was
// 1.75s and 130MB of allocation every 2 seconds, per node, forever. Most of
// those rows were paused, and a paused sandbox needs nothing from the
// reconciler: it starts on an API touch, or from the list of what the last stop
// of the node paused (see reconcile/wakerecord.go). The other exceptions are
// handled by their own indexed queries.
//
// Cost is now O(non-paused rows + rows desired-destroyed + rows past their
// absolute TTL + paused rows of suspended orgs) instead of O(defined sandboxes);
// every predicate is indexed.
//
// One statement, so all the sets come from one snapshot. UNION also removes a
// row that matches more than one of them.
func (s *sqlStore) SandboxesForReconcile(ctx context.Context) ([]ReconcileRow, error) {
	// The org join costs one predicate on an indexed primary key and saves a
	// per-sandbox query in the reconciler's hot loop.
	const cols = `SELECT s.id, s.desired, s.state, s.ttl_idle_secs, s.ttl_absolute_secs, s.created_at, s.last_activity_ms,
	  COALESCE(o.suspended_at, 0) `
	const sel = cols + `FROM sandboxes s LEFT JOIN orgs o ON o.id = s.org_id `
	rows, err := s.query(ctx,
		// Everything not paused and not destroyed: the resident and transitional
		// set, which is what convergence actually acts on.
		sel+`WHERE s.state IN ('creating','running','archived','destroying','error')
	UNION `+
			// A paused sandbox still has to be torn down when desired says so.
			sel+`WHERE s.desired = 'destroyed' AND s.state = 'paused'
	UNION `+
			// ...and when its absolute TTL expires, or pausing would evade every TTL.
			sel+`WHERE s.state = 'paused' AND s.ttl_deadline_ms > 0 AND s.ttl_deadline_ms <= ?
	UNION `+
			// ...and when its org has been suspended for too long. CROSS JOIN makes
			// SQLite start from the few suspended orgs.
			cols+`FROM orgs o CROSS JOIN sandboxes s
			  WHERE o.suspended_at > 0 AND s.org_id = o.id AND s.state = 'paused'`,
		ms(time.Now()))
	return collect(rows, err, func(row rowScanner) (ReconcileRow, error) {
		var r ReconcileRow
		var created, susp int64
		err := row.Scan(&r.ID, &r.Desired, &r.State, &r.TTLIdleSecs, &r.TTLAbsoluteSecs, &created, &r.LastActivityMS, &susp)
		r.CreatedAt = fromMS(created)
		r.OrgSuspended, r.OrgSuspendedAt = susp > 0, fromMS(susp)
		return r, err
	})
}

// sqlChunk bounds placeholders per statement; SQLite's default parameter limit
// is conservative and Postgres has its own ceiling.
const sqlChunk = 100

func (s *sqlStore) SumMemMiB(ctx context.Context, ids []string) (int, error) {
	total := 0
	for start := 0; start < len(ids); start += sqlChunk {
		end := start + sqlChunk
		if end > len(ids) {
			end = len(ids)
		}
		batch := ids[start:end]
		ph := strings.TrimSuffix(strings.Repeat("?,", len(batch)), ",")
		args := make([]any, 0, len(batch))
		for _, id := range batch {
			args = append(args, id)
		}
		var sum sql.NullInt64
		if err := s.queryRow(ctx, `SELECT COALESCE(SUM(mem_mib), 0) FROM sandboxes WHERE id IN (`+ph+`)`, args...).Scan(&sum); err != nil {
			return 0, err
		}
		total += int(sum.Int64)
	}
	return total, nil
}

func (s *sqlStore) DistinctTemplateIDs(ctx context.Context) ([]string, error) {
	states := []SandboxState{StateCreating, StateRunning, StatePaused, StateArchived, StateDestroying, StateError}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(states)), ",")
	args := make([]any, 0, len(states))
	for _, st := range states {
		args = append(args, string(st))
	}
	rows, err := s.query(ctx, `SELECT DISTINCT template_id FROM sandboxes WHERE state IN (`+ph+`) AND template_id <> ''`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ---- ports ----

func (s *sqlStore) UpsertPort(ctx context.Context, sandboxID string, p PortMapping) error {
	_, err := s.exec(ctx, `INSERT INTO ports (sandbox_id, port, proto, public, token) VALUES (?, ?, ?, ?, ?)
ON CONFLICT(sandbox_id, port, proto) DO UPDATE SET public=excluded.public, token=excluded.token`,
		sandboxID, p.Port, p.Proto, boolInt(p.Public), p.Token)
	return err
}

func (s *sqlStore) DeletePort(ctx context.Context, sandboxID string, port int, proto string) error {
	_, err := s.exec(ctx, `DELETE FROM ports WHERE sandbox_id = ? AND port = ? AND proto = ?`, sandboxID, port, proto)
	return err
}

func (s *sqlStore) ListPorts(ctx context.Context, sandboxID string) ([]PortMapping, error) {
	rows, err := s.query(ctx, `SELECT sandbox_id, port, proto, public, token FROM ports WHERE sandbox_id = ? ORDER BY port`, sandboxID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PortMapping
	for rows.Next() {
		var p PortMapping
		var sid string
		var pub int
		if err := rows.Scan(&sid, &p.Port, &p.Proto, &pub, &p.Token); err != nil {
			return nil, err
		}
		p.Public = pub == 1
		out = append(out, p)
	}
	return out, rows.Err()
}

// ---- execs ----

func (s *sqlStore) CreateExec(ctx context.Context, e *Exec) error {
	argv, _ := json.Marshal(e.Argv)
	_, err := s.exec(ctx, `INSERT INTO execs (id, sandbox_id, argv, state, exit_code, tty, log_path, idempotency_key, created_at, finished_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, e.SandboxID, string(argv), e.State, e.ExitCode, boolInt(e.TTY), e.LogPath, e.IdempotencyKey, ms(e.CreatedAt), nullTime(e.FinishedAt))
	return err
}

const execCols = `id, sandbox_id, argv, state, exit_code, tty, log_path, idempotency_key, created_at, finished_at`

func scanExec(row rowScanner) (*Exec, error) {
	var e Exec
	var argv string
	var created int64
	var finished any
	if err := row.Scan(&e.ID, &e.SandboxID, &argv, &e.State, &e.ExitCode, &e.TTY, &e.LogPath, &e.IdempotencyKey, &created, &finished); err != nil {
		return nil, mapErr(err)
	}
	_ = json.Unmarshal([]byte(argv), &e.Argv)
	e.CreatedAt = fromMS(created)
	e.FinishedAt = scanNullTime(finished)
	return &e, nil
}

func (s *sqlStore) GetExec(ctx context.Context, id string) (*Exec, error) {
	return scanExec(s.queryRow(ctx, `SELECT `+execCols+` FROM execs WHERE id = ?`, id))
}

func (s *sqlStore) UpdateExec(ctx context.Context, e *Exec) error {
	argv, _ := json.Marshal(e.Argv)
	_, err := s.exec(ctx, `UPDATE execs SET argv=?, state=?, exit_code=?, tty=?, log_path=?, finished_at=? WHERE id=?`,
		string(argv), e.State, e.ExitCode, boolInt(e.TTY), e.LogPath, nullTime(e.FinishedAt), e.ID)
	return err
}

func (s *sqlStore) GetExecByIdempotencyKey(ctx context.Context, key string) (*Exec, error) {
	return scanExec(s.queryRow(ctx, `SELECT `+execCols+` FROM execs WHERE idempotency_key = ?`, key))
}

func (s *sqlStore) ListExecs(ctx context.Context, sandboxID string) ([]*Exec, error) {
	rows, err := s.query(ctx, `SELECT `+execCols+` FROM execs WHERE sandbox_id = ? ORDER BY created_at DESC LIMIT 200`, sandboxID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Exec
	for rows.Next() {
		e, err := scanExec(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ---- snapshots / lineage ----

func (s *sqlStore) CreateSnapshot(ctx context.Context, sn *Snapshot) error {
	_, err := s.exec(ctx, `INSERT INTO snapshots (id, sandbox_id, kind, ref, size_bytes, shared, lineage_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		sn.ID, sn.SandboxID, sn.Kind, sn.Ref, sn.SizeBytes, boolInt(sn.Shared), sn.LineageID, ms(sn.CreatedAt))
	return err
}

const snapshotCols = `id, sandbox_id, kind, ref, size_bytes, shared, lineage_id, created_at`

func scanSnapshot(row rowScanner) (*Snapshot, error) {
	var sn Snapshot
	var created int64
	var shared int
	if err := row.Scan(&sn.ID, &sn.SandboxID, &sn.Kind, &sn.Ref, &sn.SizeBytes, &shared, &sn.LineageID, &created); err != nil {
		return nil, mapErr(err)
	}
	sn.Shared = shared == 1
	sn.CreatedAt = fromMS(created)
	return &sn, nil
}

func (s *sqlStore) GetSnapshot(ctx context.Context, id string) (*Snapshot, error) {
	return scanSnapshot(s.queryRow(ctx, `SELECT `+snapshotCols+` FROM snapshots WHERE id = ?`, id))
}

func (s *sqlStore) ListSnapshots(ctx context.Context, sandboxID string) ([]*Snapshot, error) {
	rows, err := s.query(ctx, `SELECT `+snapshotCols+` FROM snapshots WHERE sandbox_id = ? ORDER BY created_at DESC`, sandboxID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Snapshot
	for rows.Next() {
		sn, err := scanSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sn)
	}
	return out, rows.Err()
}

func (s *sqlStore) AcquireLineageLock(ctx context.Context, lineageID, holder string) (bool, error) {
	res, err := s.exec(ctx, `INSERT INTO lineage_locks (lineage_id, holder, acquired_ms) VALUES (?, ?, ?)
ON CONFLICT(lineage_id) DO NOTHING`, lineageID, holder, ms(time.Now()))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *sqlStore) ReleaseLineageLock(ctx context.Context, lineageID, holder string) error {
	_, err := s.exec(ctx, `DELETE FROM lineage_locks WHERE lineage_id = ? AND holder = ?`, lineageID, holder)
	return err
}

// ---- events ----

func (s *sqlStore) AppendEvent(ctx context.Context, e *Event) error {
	return s.AppendEvents(ctx, []*Event{e})
}

// AppendEvents writes events in chunks of sqlChunk rows per statement:
// O(ceil(n/chunk)) round trips instead of n.
//
// All chunks share one transaction and an event id is stored once, so a caller
// whose write failed part-way can retry the whole batch.
func (s *sqlStore) AppendEvents(ctx context.Context, evs []*Event) error {
	if len(evs) == 0 {
		return nil
	}
	return s.inTx(ctx, func(t *sqlStore) error { return t.appendEvents(ctx, evs) })
}

func (s *sqlStore) appendEvents(ctx context.Context, evs []*Event) error {
	for start := 0; start < len(evs); start += sqlChunk {
		end := start + sqlChunk
		if end > len(evs) {
			end = len(evs)
		}
		batch := evs[start:end]
		var b strings.Builder
		b.WriteString(`INSERT INTO events (id, ts, org_id, project_id, sandbox_id, type, data) VALUES `)
		args := make([]any, 0, len(batch)*7)
		for i, e := range batch {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`(?, ?, ?, ?, ?, ?, ?)`)
			data := "{}"
			if len(e.Data) > 0 {
				data = string(e.Data)
			}
			args = append(args, e.ID, ms(e.TS), e.OrgID, e.ProjectID, e.SandboxID, e.Type, data)
		}
		b.WriteString(` ON CONFLICT (id) DO NOTHING`)
		if _, err := s.exec(ctx, b.String(), args...); err != nil {
			return err
		}
	}
	return nil
}

func (s *sqlStore) ListEvents(ctx context.Context, f EventFilter) ([]*Event, error) {
	q := `SELECT id, ts, org_id, project_id, sandbox_id, type, data FROM events`
	var where []string
	var args []any
	add := func(col string, v any) {
		where = append(where, col+` = ?`)
		args = append(args, v)
	}
	if f.OrgID != "" {
		add(`org_id`, f.OrgID)
	}
	if f.ProjectID != "" {
		add(`project_id`, f.ProjectID)
	}
	if f.SandboxID != "" {
		add(`sandbox_id`, f.SandboxID)
	}
	if f.Type != "" {
		add(`type`, f.Type)
	}
	if !f.After.IsZero() {
		where = append(where, `ts > ?`)
		args = append(args, ms(f.After))
	}
	if f.Cursor != nil {
		where = append(where, `(ts, id) < (?, ?)`)
		args = append(args, f.Cursor.TSMillis, f.Cursor.ID)
	}
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, ` AND `)
	}
	q += ` ORDER BY ts DESC, id DESC`
	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q += ` LIMIT ?`
	args = append(args, limit)

	rows, err := s.query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Event
	for rows.Next() {
		var e Event
		var ts int64
		var data string
		if err := rows.Scan(&e.ID, &ts, &e.OrgID, &e.ProjectID, &e.SandboxID, &e.Type, &data); err != nil {
			return nil, err
		}
		e.TS = fromMS(ts)
		e.Data = json.RawMessage(data)
		out = append(out, &e)
	}
	return out, rows.Err()
}

// ---- metric snapshots ----

// InsertMetricSnapshots writes percentile snapshots in chunks of 50 rows per
// statement (400 placeholders, under conservative SQLite limits) instead of
// one INSERT per row: O(ceil(n/50)) round trips per flush.
func (s *sqlStore) InsertMetricSnapshots(ctx context.Context, snaps []MetricSnapshot) error {
	if len(snaps) == 0 {
		return nil
	}
	return s.inTx(ctx, func(t *sqlStore) error { return t.insertMetricSnapshots(ctx, snaps) })
}

func (s *sqlStore) insertMetricSnapshots(ctx context.Context, snaps []MetricSnapshot) error {
	const chunk = 50
	for start := 0; start < len(snaps); start += chunk {
		end := start + chunk
		if end > len(snaps) {
			end = len(snaps)
		}
		batch := snaps[start:end]
		var b strings.Builder
		b.WriteString(`INSERT INTO metric_snapshots (ts, name, labels, count, sum, p50, p95, p99) VALUES `)
		args := make([]any, 0, len(batch)*8)
		for i, m := range batch {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`(?, ?, ?, ?, ?, ?, ?, ?)`)
			labels, err := json.Marshal(m.Labels)
			if err != nil {
				return err
			}
			args = append(args, ms(m.TS), m.Name, string(labels), int64(m.Count), m.Sum, m.P50, m.P95, m.P99)
		}
		if _, err := s.exec(ctx, b.String(), args...); err != nil {
			return err
		}
	}
	return nil
}

func (s *sqlStore) ListMetricSnapshots(ctx context.Context, name string, limit int) ([]MetricSnapshot, error) {
	q := `SELECT ts, name, labels, count, sum, p50, p95, p99 FROM metric_snapshots`
	var args []any
	if name != "" {
		q += ` WHERE name = ?`
		args = append(args, name)
	}
	q += ` ORDER BY ts DESC`
	l := limit
	if l <= 0 || l > 10000 {
		l = 1000
	}
	q += ` LIMIT ?`
	args = append(args, l)

	rows, err := s.query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MetricSnapshot
	for rows.Next() {
		var m MetricSnapshot
		var labels string
		var ts int64
		if err := rows.Scan(&ts, &m.Name, &labels, &m.Count, &m.Sum, &m.P50, &m.P95, &m.P99); err != nil {
			return nil, err
		}
		m.TS = fromMS(ts)
		_ = json.Unmarshal([]byte(labels), &m.Labels)
		out = append(out, m)
	}
	return out, rows.Err()
}

// TouchSandbox updates ONLY the activity clock. The previous read-modify-write
// of the whole row could resurrect stale state over a concurrent reconciler
// transition (lost update); a single-column UPDATE cannot. Destroyed rows are
// left alone, or polling a dead sandbox would postpone its pruning forever.
func (s *sqlStore) TouchSandbox(ctx context.Context, id string, atMS int64) error {
	_, err := s.exec(ctx, `UPDATE sandboxes SET last_activity_ms = ?, updated_at = ? WHERE id = ? AND state <> 'destroyed'`,
		atMS, ms(time.Now()), id)
	return err
}
