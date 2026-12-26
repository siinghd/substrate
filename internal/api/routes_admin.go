package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/store"
)

// registerAdminRoutes adds the operator surface (/v1/admin) and the routes
// through which a tenant manages its own account.
func (s *Server) registerAdminRoutes(mux *http.ServeMux) {
	// requireAdmin comes before the idempotency check, so that a tenant key
	// always gets the same 404 and cannot tell that these routes exist.
	adminRead := func(pattern string, h http.HandlerFunc) {
		mux.Handle(pattern, withRequestID(s.authMiddleware(requireAdmin(h))))
	}
	adminWrite := func(pattern string, h http.HandlerFunc) {
		adminRead(pattern, s.once(h))
	}

	adminWrite("POST /v1/admin/orgs", s.handleAdminCreateOrg)
	adminRead("GET /v1/admin/orgs", s.handleAdminListOrgs)
	adminWrite("POST /v1/admin/orgs/{id}/suspend", s.handleAdminSuspendOrg)
	adminWrite("PUT /v1/admin/orgs/{id}/quota", s.handleAdminSetQuota)
	adminWrite("PUT /v1/admin/orgs/{id}/plan", s.handleAdminAssignPlan)
	adminRead("GET /v1/admin/orgs/{id}/quota", s.handleAdminGetQuota)
	adminRead("GET /v1/admin/orgs/{id}/plan", s.handleAdminGetOrgPlan)
	adminRead("GET /v1/admin/orgs/{id}/invoice", s.handleAdminInvoice)
	adminRead("GET /v1/admin/orgs/{id}/invoices", s.handleAdminListInvoices)
	adminWrite("POST /v1/admin/projects", s.handleAdminCreateProject)
	adminRead("GET /v1/admin/projects", s.handleAdminListProjects)
	// Creating a key does its own idempotency: see mintKey.
	adminRead("POST /v1/admin/keys", s.handleAdminCreateKey)
	adminRead("GET /v1/admin/keys", s.handleAdminListKeys)
	adminWrite("DELETE /v1/admin/keys/{id}", s.handleAdminRevokeKey)
	adminWrite("POST /v1/admin/plans", s.handleAdminPutPlan)
	adminRead("GET /v1/admin/plans", s.handleAdminListPlans)
	adminWrite("POST /v1/admin/images", s.handleAdminCreateImage)
	adminRead("GET /v1/admin/images", s.handleAdminListImages)
	adminWrite("DELETE /v1/admin/images/{id}", s.handleAdminDeleteImage)
	adminRead("GET /v1/admin/audit", s.handleAdminListAudit)
	adminRead("GET /v1/admin/overview", s.handleAdminOverview)
	adminRead("GET /v1/admin/sandboxes", s.handleAdminListSandboxes)

	tenant := func(pattern string, h http.HandlerFunc) {
		mux.Handle(pattern, withRequestID(s.authMiddleware(h)))
	}
	tenant("POST /v1/keys", requireOrgKey(s.handleCreateOwnKey))
	tenant("GET /v1/keys", requireOrgKey(s.handleListOwnKeys))
	tenant("DELETE /v1/keys/{id}", requireOrgKey(s.once(s.handleRevokeOwnKey)))
	tenant("GET /v1/plan", requireTenantKey(s.handleGetPlan))
	tenant("GET /v1/usage/egress", requireTenantKey(s.handleGetEgress))
}

// once makes a mutating handler safe to retry with the same Idempotency-Key.
func (s *Server) once(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { s.idempotent(w, r, h) }
}

// withRequestID makes sure an audit record can always be matched to a request,
// also where the binary did not install the middleware for the whole server.
func withRequestID(next http.Handler) http.Handler {
	assign := metrics.RequestIDMiddleware(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if metrics.RequestIDFrom(r.Context()) != "" {
			next.ServeHTTP(w, r)
			return
		}
		assign.ServeHTTP(w, r)
	})
}

// requireOrgKey admits only a key that covers the whole organisation. A project
// key that could mint keys would outlive its own revocation.
func requireOrgKey(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if p := principal(r); p == nil || p.Kind != auth.KindOrg || p.OrgID == "" {
			writeErr(w, errForbidden("this route needs an organisation key (sk_)"))
			return
		}
		next(w, r)
	}
}

// requireTenantKey admits organisation and project keys, not sandbox tokens.
func requireTenantKey(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := principal(r)
		if p == nil || p.OrgID == "" || (p.Kind != auth.KindOrg && p.Kind != auth.KindProject) {
			writeErr(w, errForbidden("this route needs an organisation or project key"))
			return
		}
		next(w, r)
	}
}

const maxAdminBody = 1 << 16

// readStrict decodes a small JSON body and refuses fields it does not know. A
// misspelled expires_at would otherwise create a key that never expires.
func readStrict(w http.ResponseWriter, r *http.Request, dst any, example string) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminBody))
	dec.DisallowUnknownFields()
	err := dec.Decode(dst)
	if err == nil {
		if _, extra := dec.Token(); extra != io.EOF {
			err = errors.New("unexpected data after the JSON object")
		}
	}
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		writeErr(w, &apiError{Status: 413, Code: "body_too_large", Message: "JSON body exceeds 64KiB"})
		return false
	}
	if err != nil {
		writeErr(w, errBadRequest("invalid JSON body: "+err.Error(), "send "+example))
		return false
	}
	return true
}

// cleanText trims a display string and checks it. Control characters are
// refused because these values end up in terminals and logs.
func cleanText(field, v string, minLen, maxLen int) (string, *apiError) {
	v = strings.TrimSpace(v)
	if len(v) < minLen || len(v) > maxLen {
		return "", errBadRequest(field+" must be "+strconv.Itoa(minLen)+"-"+strconv.Itoa(maxLen)+" bytes", "")
	}
	if strings.ContainsFunc(v, unicode.IsControl) {
		return "", errBadRequest(field+" contains control characters", "")
	}
	return v, nil
}

const (
	adminPageDefault = 100
	adminPageMax     = 500
)

// adminPage reads ?limit= and ?cursor=. The returned page asks for one row more
// than the client did, which is how adminList knows whether to offer a cursor.
func adminPage(r *http.Request) (store.Page, *apiError) {
	q := r.URL.Query()
	limit := adminPageDefault
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > adminPageMax {
			return store.Page{}, errBadRequest("limit must be between 1 and "+strconv.Itoa(adminPageMax), "follow next_cursor for more rows")
		}
		limit = n
	}
	cursor, err := store.ParseCursor(q.Get("cursor"))
	if err != nil {
		return store.Page{}, errBadRequest("malformed cursor", "pass next_cursor from the previous page unchanged")
	}
	return store.Page{Limit: limit + 1, Cursor: cursor}, nil
}

func adminList[T any](field string, rows []T, pg store.Page, at func(T) store.Cursor) map[string]any {
	body := map[string]any{}
	if limit := pg.Limit - 1; len(rows) > limit {
		rows = rows[:limit]
		body["next_cursor"] = at(rows[limit-1]).String()
	}
	body[field] = notNil(rows)
	return body
}

// notNil makes an empty list encode as [] rather than null.
func notNil[T any](rows []T) []T {
	if rows == nil {
		return []T{}
	}
	return rows
}
