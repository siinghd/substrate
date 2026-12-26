package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/store"
)

// audited makes an administrative change and its audit record in one
// transaction, so that neither can exist without the other. change describes
// itself by filling in the entry's target, org and detail.
//
// change must use only the Store it is given: writing through s.store inside
// the transaction deadlocks on SQLite.
func (s *Server) audited(r *http.Request, action string, change func(tx store.Store, e *store.AuditEntry) error) error {
	actor, err := s.auditActor(r)
	if err != nil {
		return err
	}
	return s.store.Tx(r.Context(), func(tx store.Store) error {
		e := &store.AuditEntry{
			ID: ids.New("aud"), TS: time.Now(), Actor: actor, Action: action,
			RequestID: metrics.RequestIDFrom(r.Context()), RemoteIP: s.callerIP(r),
		}
		if err := change(tx, e); err != nil {
			return err
		}
		return tx.AppendAudit(r.Context(), e)
	})
}

// auditDetail renders the free-form part of an audit entry. Never pass key
// material: these rows are kept for ever and are readable through the API.
func auditDetail(v map[string]any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return nil // only strings, numbers and booleans are ever passed
	}
	return b
}

// auditActor names the caller without revealing the credential. The admin key
// has no name, so a fingerprint tells a rotated key from its predecessor.
func (s *Server) auditActor(r *http.Request) (string, error) {
	hash := auth.HashKey(presentedToken(r))
	if p := principal(r); p != nil && p.Kind == auth.KindAdmin {
		return "admin:" + hash[:8], nil
	}
	key, err := s.store.GetAPIKeyByHash(r.Context(), hash)
	if err != nil {
		return "", err
	}
	return "key:" + key.ID, nil
}

func presentedToken(r *http.Request) string {
	if t := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "); t != "" {
		return t
	}
	return r.Header.Get("X-Sandbox-Token")
}

// callerIP is the client's address for the audit record. X-Forwarded-For is
// read only when it was written by a configured proxy, and only back to the
// first address that is not one: everything before that is the client's word.
func (s *Server) callerIP(r *http.Request) string {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	ip := peer.Addr().Unmap()
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && s.isTrustedProxy(ip); i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		ip = hop.Unmap()
	}
	return ip.String()
}

func (s *Server) isTrustedProxy(ip netip.Addr) bool {
	for _, c := range s.cfg.API.TrustedProxies {
		if prefix, err := netip.ParsePrefix(c); err == nil && prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// writeChangeErr answers a failed change: an *apiError as it is, anything else
// as an internal error whose cause goes to the log.
func (s *Server) writeChangeErr(w http.ResponseWriter, r *http.Request, err error) {
	var ae *apiError
	if errors.As(err, &ae) {
		writeErr(w, ae)
		return
	}
	if !errors.Is(err, context.Canceled) {
		s.log.Error("request failed", "method", r.Method, "path", r.URL.Path, "err", err.Error())
	}
	writeErr(w, errInternal(err))
}

func (s *Server) handleAdminListAudit(w http.ResponseWriter, r *http.Request) {
	pg, aerr := adminPage(r)
	if aerr != nil {
		writeErr(w, aerr)
		return
	}
	entries, err := s.store.ListAudit(r.Context(), store.AuditFilter{OrgID: r.URL.Query().Get("org_id"), Page: pg})
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, adminList("entries", entries, pg, func(e *store.AuditEntry) store.Cursor {
		return store.NewCursor(e.TS, e.ID)
	}))
}
