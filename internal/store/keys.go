package store

import (
	"context"
	"encoding/json"
	"sort"
	"time"
)

// ---- API keys ----

const keyCols = `id, org_id, project_id, key_hash, kind, created_at, revoked_at, revoked_by, label, expires_at, last_used_at`

func scanKey(row rowScanner) (*APIKey, error) {
	var k APIKey
	var created, lastUsed int64
	var revoked, expires any
	if err := row.Scan(&k.ID, &k.OrgID, &k.ProjectID, &k.KeyHash, &k.Kind, &created,
		&revoked, &k.RevokedBy, &k.Label, &expires, &lastUsed); err != nil {
		return nil, mapErr(err)
	}
	k.CreatedAt = fromMS(created)
	k.RevokedAt = scanNullTime(revoked)
	k.ExpiresAt = scanNullTime(expires)
	if lastUsed > 0 {
		t := fromMS(lastUsed)
		k.LastUsedAt = &t
	}
	return &k, nil
}

func (s *sqlStore) CreateAPIKey(ctx context.Context, k *APIKey) error {
	_, err := s.exec(ctx, `INSERT INTO api_keys (id, org_id, project_id, key_hash, kind, created_at, revoked_at, label, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		k.ID, k.OrgID, k.ProjectID, k.KeyHash, k.Kind, ms(k.CreatedAt), nullTime(k.RevokedAt), k.Label, nullTime(k.ExpiresAt))
	return mapErr(err)
}

func (s *sqlStore) GetAPIKeyByHash(ctx context.Context, hash string) (*APIKey, error) {
	return scanKey(s.queryRow(ctx, `SELECT `+keyCols+` FROM api_keys WHERE key_hash = ?`, hash))
}

func (s *sqlStore) GetAPIKey(ctx context.Context, id string) (*APIKey, error) {
	return scanKey(s.queryRow(ctx, `SELECT `+keyCols+` FROM api_keys WHERE id = ?`, id))
}

func (s *sqlStore) RevokeAPIKey(ctx context.Context, id string) error {
	return s.RevokeOrgAPIKey(ctx, "", id, "")
}

// RevokeOrgAPIKey is idempotent: revoking a revoked key succeeds and keeps the
// first revocation's time and author.
func (s *sqlStore) RevokeOrgAPIKey(ctx context.Context, orgID, id, revokedBy string) error {
	n, err := s.execAffected(ctx, `UPDATE api_keys SET
	  revoked_by = CASE WHEN revoked_at IS NULL THEN ? ELSE revoked_by END,
	  revoked_at = COALESCE(revoked_at, ?)
	WHERE id = ? AND (org_id = ? OR ? = '')`, revokedBy, ms(time.Now()), id, orgID, orgID)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *sqlStore) ListAPIKeys(ctx context.Context, orgID string) ([]*APIKey, error) {
	rows, err := s.query(ctx, `SELECT `+keyCols+` FROM api_keys WHERE org_id = ? ORDER BY created_at`, orgID)
	return collect(rows, err, scanKey)
}

func (s *sqlStore) TouchAPIKeys(ctx context.Context, used map[string]time.Time) error {
	if len(used) == 0 {
		return nil
	}
	// Fixed order: two replicas updating the same keys in opposite orders would
	// deadlock on Postgres.
	ids := make([]string, 0, len(used))
	for id := range used {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return s.inTx(ctx, func(t *sqlStore) error {
		for _, id := range ids {
			at := ms(used[id])
			if _, err := t.exec(ctx, `UPDATE api_keys SET last_used_at = ? WHERE id = ? AND last_used_at < ?`, at, id, at); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- audit log ----

// AppendAudit records an administrative action. Call it on the Store passed to
// a Tx callback together with the change itself, so neither exists without the
// other.
func (s *sqlStore) AppendAudit(ctx context.Context, e *AuditEntry) error {
	detail := "{}"
	if len(e.Detail) > 0 {
		detail = string(e.Detail)
	}
	_, err := s.exec(ctx, `INSERT INTO audit_log (id, ts, actor, action, target_type, target_id, org_id, request_id, remote_ip, detail)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, ms(e.TS), e.Actor, e.Action, e.TargetType, e.TargetID, e.OrgID, e.RequestID, e.RemoteIP, detail)
	return mapErr(err)
}

func (s *sqlStore) ListAudit(ctx context.Context, f AuditFilter) ([]*AuditEntry, error) {
	var where []string
	var args []any
	if f.OrgID != "" {
		where, args = append(where, `org_id = ?`), append(args, f.OrgID)
	}
	rows, err := s.queryPage(ctx, `id, ts, actor, action, target_type, target_id, org_id, request_id, remote_ip, detail`,
		`audit_log`, `ts`, where, args, f.Page)
	return collect(rows, err, func(row rowScanner) (*AuditEntry, error) {
		var e AuditEntry
		var ts int64
		var detail string
		if err := row.Scan(&e.ID, &ts, &e.Actor, &e.Action, &e.TargetType, &e.TargetID,
			&e.OrgID, &e.RequestID, &e.RemoteIP, &detail); err != nil {
			return nil, err
		}
		e.TS = fromMS(ts)
		e.Detail = json.RawMessage(detail)
		return &e, nil
	})
}

// ---- images ----

const imageCols = `id, name, rootfs_path, kernel_path, created_at`

func scanImage(row rowScanner) (*Image, error) {
	var img Image
	var created int64
	if err := row.Scan(&img.ID, &img.Name, &img.RootfsPath, &img.KernelPath, &created); err != nil {
		return nil, mapErr(err)
	}
	img.CreatedAt = fromMS(created)
	return &img, nil
}

// PutImage registers an image. Names are unique; reusing one is ErrConflict,
// because repointing a name would silently change what every template built on
// it boots.
func (s *sqlStore) PutImage(ctx context.Context, img *Image) error {
	_, err := s.exec(ctx, `INSERT INTO images (`+imageCols+`) VALUES (?, ?, ?, ?, ?)`,
		img.ID, img.Name, img.RootfsPath, img.KernelPath, ms(img.CreatedAt))
	return mapErr(err)
}

func (s *sqlStore) GetImage(ctx context.Context, id string) (*Image, error) {
	return scanImage(s.queryRow(ctx, `SELECT `+imageCols+` FROM images WHERE id = ?`, id))
}

func (s *sqlStore) GetImageByName(ctx context.Context, name string) (*Image, error) {
	return scanImage(s.queryRow(ctx, `SELECT `+imageCols+` FROM images WHERE name = ?`, name))
}

func (s *sqlStore) ListImages(ctx context.Context) ([]*Image, error) {
	rows, err := s.query(ctx, `SELECT `+imageCols+` FROM images ORDER BY name`)
	return collect(rows, err, scanImage)
}

func (s *sqlStore) DeleteImage(ctx context.Context, id string) error {
	n, err := s.execAffected(ctx, `DELETE FROM images WHERE id = ?
	  AND NOT EXISTS (SELECT 1 FROM templates t WHERE t.image = images.name)`, id)
	if err != nil || n > 0 {
		return err
	}
	if _, err := s.GetImage(ctx, id); err != nil {
		return err
	}
	return ErrConflict
}
