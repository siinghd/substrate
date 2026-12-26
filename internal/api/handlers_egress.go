package api

import (
	"net/http"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/store"
)

// handleGetEgress reports the caller's outbound traffic this month. A project
// key learns whether the organisation is over its quota, because that blocks
// its sandboxes too, but not how much the other projects sent.
func (s *Server) handleGetEgress(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	st, err := s.store.OrgEgressState(r.Context(), p.OrgID, time.Now())
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, egressView(st, p.Kind == auth.KindOrg))
}

func egressView(st *store.EgressState, withTotals bool) map[string]any {
	status := "ok"
	switch {
	case st.Exceeded():
		status = "exceeded"
	case st.Warning():
		status = "warning"
	}
	v := map[string]any{"period": st.Period, "status": status}
	if withTotals {
		v["org_id"] = st.OrgID
		v["tx_bytes"] = st.TxBytes
		v["quota_bytes"] = st.QuotaBytes
	}
	return v
}

// handleAdminGetQuota shows how much of its egress quota an org has used.
func (s *Server) handleAdminGetQuota(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.store.GetOrg(r.Context(), id); err != nil {
		s.writeChangeErr(w, r, orgErr(id, err))
		return
	}
	st, err := s.store.OrgEgressState(r.Context(), id, time.Now())
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, egressView(st, true))
}

// handleAdminSetQuota sets an org's own monthly egress quota.
func (s *Server) handleAdminSetQuota(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		// A pointer: 0 has a meaning of its own, so leaving it out is an error.
		EgressQuotaBytes *int64 `json:"egress_quota_bytes"`
	}
	const example = `{"egress_quota_bytes": N}, where 0 uses the plan's quota and -1 removes the limit`
	if !readStrict(w, r, &req, example) {
		return
	}
	if req.EgressQuotaBytes == nil || *req.EgressQuotaBytes < store.UnlimitedEgress {
		writeErr(w, errBadRequest("egress_quota_bytes must be a number of bytes, 0 or -1", "send "+example))
		return
	}
	var state *store.EgressState
	err := s.audited(r, "org.set_egress_quota", func(tx store.Store, e *store.AuditEntry) error {
		org, err := tx.GetOrg(r.Context(), id)
		if err != nil {
			return orgErr(id, err)
		}
		e.TargetType, e.TargetID, e.OrgID = "org", id, id
		e.Detail = auditDetail(map[string]any{"egress_quota_bytes": *req.EgressQuotaBytes, "previous": org.EgressQuotaBytes})
		if err := tx.SetOrgEgressQuota(r.Context(), id, *req.EgressQuotaBytes); err != nil {
			return err
		}
		state, err = tx.OrgEgressState(r.Context(), id, time.Now())
		return err
	})
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, egressView(state, true))
}
