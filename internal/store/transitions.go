package store

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

// notDestroyed is the guard that makes destruction permanent. It is part of the
// UPDATE itself, so there is no window between checking and writing.
const notDestroyed = `desired <> 'destroyed' AND state NOT IN ('destroying','destroyed')`

// TransitionSandbox atomically applies p to a sandbox that is in one of the
// from states (nil = any). Only the fields set in p are written, so a caller
// holding an old copy of the row cannot overwrite anything else.
//
// A sandbox that is destroyed or marked for destruction accepts only
// transitions that continue the destruction. Errors:
//
//	ErrNotFound   no such sandbox
//	ErrDestroyed  refused because the sandbox is being or has been destroyed
//	ErrConflict   the sandbox is not in one of the from states
func (s *sqlStore) TransitionSandbox(ctx context.Context, id string, from []SandboxState, p SandboxPatch) error {
	set := []string{`updated_at = ?`}
	args := []any{ms(time.Now())}
	add := func(col string, v any) {
		set = append(set, col+` = ?`)
		args = append(args, v)
	}
	if p.Desired == nil && p.State != nil && (*p.State == StateDestroying || *p.State == StateDestroyed) {
		destroyed := DesiredDestroyed
		p.Desired = &destroyed
	}
	if p.Desired != nil {
		add(`desired`, *p.Desired)
	}
	if p.State != nil {
		add(`state`, string(*p.State))
	}
	if p.PauseRef != nil {
		add(`pause_ref`, *p.PauseRef)
	}
	if p.Error != nil {
		add(`error`, *p.Error)
	}
	if p.StartedAt != nil {
		add(`started_at`, timeOrNull(*p.StartedAt))
	}
	if p.PausedAt != nil {
		add(`paused_at`, timeOrNull(*p.PausedAt))
	}
	if p.DiskInitialised != nil {
		add(`disk_initialised`, boolInt(*p.DiskInitialised))
	}

	where := []string{`id = ?`, destructionGuard(p)}
	args = append(args, id)
	if len(from) > 0 {
		where = append(where, `state IN (`+placeholders(len(from))+`)`)
		for _, st := range from {
			args = append(args, string(st))
		}
	}

	n, err := s.execAffected(ctx, `UPDATE sandboxes SET `+strings.Join(set, `, `)+` WHERE `+strings.Join(where, ` AND `), args...)
	if err != nil || n > 0 {
		return err
	}
	// Refused. Say why.
	sb, err := s.GetSandbox(ctx, id)
	if err != nil {
		return err
	}
	if sb.Desired == DesiredDestroyed || sb.State == StateDestroying || sb.State == StateDestroyed {
		return ErrDestroyed
	}
	return fmt.Errorf("%w: sandbox is %s", ErrConflict, sb.State)
}

// destructionGuard returns the condition under which p is allowed to run.
func destructionGuard(p SandboxPatch) string {
	keepsIntent := p.Desired == nil || *p.Desired == DesiredDestroyed
	switch {
	case keepsIntent && p.State != nil && *p.State == StateDestroyed:
		return `1 = 1`
	case keepsIntent && p.State != nil && *p.State == StateDestroying:
		return `state <> 'destroyed'`
	case p.Desired != nil && *p.Desired == DesiredDestroyed && p.State == nil:
		return `1 = 1` // recording the intent again is harmless
	default:
		return notDestroyed
	}
}

func timeOrNull(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return ms(t)
}

// nodeAdmissionLockKey serialises the node-wide memory check on Postgres.
const nodeAdmissionLockKey int64 = 0x5355425354524155

// CreateSandboxWithinLimits inserts a sandbox only if its org is active and no
// quota is exceeded. Counting and inserting as separate statements let parallel
// creates all see the same count and all pass.
func (s *sqlStore) CreateSandboxWithinLimits(ctx context.Context, sb *Sandbox, lim CreateLimits) error {
	return s.inTx(ctx, func(t *sqlStore) error {
		// SQLite already holds the only write lock here (_txlock=immediate).
		// Postgres locks the project row, which serialises creates per project.
		// The org row is share-locked so that a suspension cannot commit between
		// this check and the insert.
		forShare, forUpdate := "", ""
		if t.dialect == "postgres" {
			forShare, forUpdate = ` FOR SHARE`, ` FOR UPDATE`
		}
		var suspendedAt int64
		if err := t.queryRow(ctx, `SELECT suspended_at FROM orgs WHERE id = ?`+forShare, sb.OrgID).Scan(&suspendedAt); err != nil {
			return fmt.Errorf("org %s: %w", sb.OrgID, mapErr(err))
		}
		if suspendedAt > 0 {
			return ErrOrgSuspended
		}
		var projectMax int
		if err := t.queryRow(ctx, `SELECT max_sandboxes FROM projects WHERE id = ? AND org_id = ?`+forUpdate,
			sb.ProjectID, sb.OrgID).Scan(&projectMax); err != nil {
			return fmt.Errorf("project %s: %w", sb.ProjectID, mapErr(err))
		}
		n, err := t.CountSandboxesByProject(ctx, sb.ProjectID)
		if err != nil {
			return err
		}
		if limit := ProjectLimit(projectMax, lim.PerProject); limit > 0 && n >= limit {
			return &QuotaError{Scope: "project", Limit: limit}
		}
		if lim.PerUser > 0 && sb.ExternalUserID != "" {
			n, err := t.CountSandboxesByUser(ctx, sb.ProjectID, sb.ExternalUserID)
			if err != nil {
				return err
			}
			if n >= lim.PerUser {
				return &QuotaError{Scope: "user", Limit: lim.PerUser}
			}
		}
		if lim.NodeMemMiB > 0 {
			if t.dialect == "postgres" {
				if _, err := t.exec(ctx, `SELECT pg_advisory_xact_lock(?)`, nodeAdmissionLockKey); err != nil {
					return err
				}
			}
			// Paused and archived sandboxes hold no RAM.
			var used int64
			if err := t.queryRow(ctx, `SELECT CAST(COALESCE(SUM(mem_mib), 0) AS BIGINT) FROM sandboxes
			   WHERE state IN ('creating','running','destroying')`).Scan(&used); err != nil {
				return err
			}
			if used+int64(sb.MemMiB) > int64(lim.NodeMemMiB) {
				return &QuotaError{Scope: "node", Limit: lim.NodeMemMiB}
			}
		}
		return t.CreateSandbox(ctx, sb)
	})
}

func (s *sqlStore) SandboxIDsForOrgs(ctx context.Context, orgIDs []string) ([]string, error) {
	var out []string
	for start := 0; start < len(orgIDs); start += sqlChunk {
		batch := orgIDs[start:min(start+sqlChunk, len(orgIDs))]
		args := make([]any, len(batch))
		for i, id := range batch {
			args[i] = id
		}
		rows, err := s.query(ctx, `SELECT id FROM sandboxes WHERE state <> 'destroyed' AND org_id IN (`+placeholders(len(batch))+`)`, args...)
		ids, err := collect(rows, err, scanString)
		if err != nil {
			return nil, err
		}
		out = append(out, ids...)
	}
	sort.Strings(out)
	return out, nil
}

func scanString(row rowScanner) (string, error) {
	var v string
	err := row.Scan(&v)
	return v, err
}

// Bootstrap creates the first org, project and API key in one transaction and
// reports whether it did. It does nothing once any key exists, or once an org
// other than o does. An installation that crashed between the old separate
// inserts, leaving o without a key, is completed instead of being skipped.
func (s *sqlStore) Bootstrap(ctx context.Context, o *Org, p *Project, k *APIKey) (bool, error) {
	created := false
	err := s.inTx(ctx, func(t *sqlStore) error {
		if t.dialect == "postgres" {
			if _, err := t.exec(ctx, `SELECT pg_advisory_xact_lock(?)`, migrationLockKey); err != nil {
				return err
			}
		}
		var others int
		if err := t.queryRow(ctx, `SELECT (SELECT COUNT(*) FROM api_keys) + (SELECT COUNT(*) FROM orgs WHERE id <> ?)`,
			o.ID).Scan(&others); err != nil {
			return err
		}
		if others > 0 {
			return nil
		}
		if _, err := t.GetOrg(ctx, o.ID); err == ErrNotFound {
			if err := t.CreateOrg(ctx, o); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		if _, err := t.GetProject(ctx, p.ID); err == ErrNotFound {
			if err := t.CreateProject(ctx, p); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		if err := t.CreateAPIKey(ctx, k); err != nil {
			return err
		}
		created = true
		return nil
	})
	return created && err == nil, err
}
