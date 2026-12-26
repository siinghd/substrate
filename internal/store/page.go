package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Cursor is a position in a newest-first listing: the sort key of the last row
// already returned. The id breaks ties, so rows that share a timestamp are
// neither skipped nor repeated.
type Cursor struct {
	TSMillis int64
	ID       string
}

// ErrBadCursor is a client error: the cursor was not one we issued.
var ErrBadCursor = errors.New("malformed cursor")

// NewCursor points just after a row with this timestamp and id.
func NewCursor(ts time.Time, id string) Cursor { return Cursor{TSMillis: ms(ts), ID: id} }

// String is the opaque form handed to clients.
func (c Cursor) String() string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(c.TSMillis, 10) + "|" + c.ID))
}

// ParseCursor reads a client's cursor. Empty means the first page (nil).
func ParseCursor(s string) (*Cursor, error) {
	if s == "" {
		return nil, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, ErrBadCursor
	}
	ts, id, ok := strings.Cut(string(b), "|")
	n, err := strconv.ParseInt(ts, 10, 64)
	if !ok || err != nil || id == "" {
		return nil, ErrBadCursor
	}
	return &Cursor{TSMillis: n, ID: id}, nil
}

const (
	defaultPageLimit = 100
	maxPageLimit     = 1000
)

// Page selects one page of a newest-first listing. Limit 0 means 100.
type Page struct {
	Limit  int
	Cursor *Cursor
}

// queryPage selects cols from table, newest first, restricted by where (a list
// of "column = ?" terms matching args) and by the page.
func (s *sqlStore) queryPage(ctx context.Context, cols, table, tsCol string, where []string, args []any, pg Page) (*sql.Rows, error) {
	if pg.Cursor != nil {
		where = append(where, `(`+tsCol+`, id) < (?, ?)`)
		args = append(args, pg.Cursor.TSMillis, pg.Cursor.ID)
	}
	q := `SELECT ` + cols + ` FROM ` + table
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, ` AND `)
	}
	limit := pg.Limit
	if limit <= 0 {
		limit = defaultPageLimit
	}
	limit = min(limit, maxPageLimit)
	return s.query(ctx, q+` ORDER BY `+tsCol+` DESC, id DESC LIMIT ?`, append(args, limit)...)
}

func (s *sqlStore) ListOrgsPage(ctx context.Context, pg Page) ([]*Org, error) {
	rows, err := s.queryPage(ctx, orgCols, `orgs`, `created_at`, nil, nil, pg)
	return collect(rows, err, scanOrg)
}

func (s *sqlStore) ListProjectsPage(ctx context.Context, orgID string, pg Page) ([]*Project, error) {
	rows, err := s.queryPage(ctx, projectCols, `projects`, `created_at`, []string{`org_id = ?`}, []any{orgID}, pg)
	return collect(rows, err, scanProject)
}

func (s *sqlStore) ListAPIKeysPage(ctx context.Context, orgID string, pg Page) ([]*APIKey, error) {
	rows, err := s.queryPage(ctx, keyCols, `api_keys`, `created_at`, []string{`org_id = ?`}, []any{orgID}, pg)
	return collect(rows, err, scanKey)
}

func (s *sqlStore) ListTemplatesPage(ctx context.Context, projectID string, pg Page) ([]*Template, error) {
	rows, err := s.queryPage(ctx, templateCols, `templates`, `created_at`, []string{`project_id = ?`}, []any{projectID}, pg)
	return collect(rows, err, scanTemplate)
}

func (s *sqlStore) ListExecsPage(ctx context.Context, sandboxID string, pg Page) ([]*Exec, error) {
	rows, err := s.queryPage(ctx, execCols, `execs`, `created_at`, []string{`sandbox_id = ?`}, []any{sandboxID}, pg)
	return collect(rows, err, scanExec)
}
