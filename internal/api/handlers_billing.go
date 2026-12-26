package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/billing"
	"github.com/substrate-sh/substrate/internal/store"
)

// planFromConfig is the node-wide price list as it is now. It applies to every
// org that has no plan assigned; what it was earlier is in the store, see
// defaultPlan.
func (s *Server) planFromConfig() billing.Plan { return billing.PlanFromConfig(s.cfg.Billing) }

// handleInvoice prices the CALLER'S OWN usage for a period.
//
// Scoped to the principal's org, never to a query parameter: an org_id taken
// from the request would let any tenant read another tenant's usage and
// spending, which is exactly the cross-tenant read the cell proxy already
// counts refusals of.
func (s *Server) handleInvoice(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p == nil || p.OrgID == "" {
		writeErr(w, errUnauthorized())
		return
	}
	projectID := ""
	if p.Kind != auth.KindOrg {
		if projectID = p.ProjectID; projectID == "" {
			// Never fall through to the whole org's bill.
			writeErr(w, errForbidden("this key has no project"))
			return
		}
	}
	s.writeInvoice(w, r, p.OrgID, projectID)
}

func (s *Server) handleAdminInvoice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.store.GetOrg(r.Context(), id); err != nil {
		s.writeChangeErr(w, r, orgErr(id, err))
		return
	}
	s.writeInvoice(w, r, id, "")
}

func (s *Server) handleAdminListInvoices(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.store.GetOrg(r.Context(), id); err != nil {
		s.writeChangeErr(w, r, orgErr(id, err))
		return
	}
	// One a month, so this limit is decades away and needs no paging.
	invs, err := s.store.ListInvoices(r.Context(), id, 1000)
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"invoices": notNil(invs)})
}

// writeInvoice prices one org, or one project of it, for the requested period.
func (s *Server) writeInvoice(w http.ResponseWriter, r *http.Request, orgID, projectID string) {
	from, to, err := parsePeriod(r)
	if err != nil {
		writeErr(w, errBadRequest(err.Error(), "pass ?from=RFC3339&to=RFC3339, at most 366 days apart"))
		return
	}
	if projectID == "" {
		// A month that has been invoiced is answered from the stored invoice:
		// it must not change, and it outlives the usage it was computed from.
		final, err := s.store.GetInvoice(r.Context(), orgID, from)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.writeChangeErr(w, r, err)
			return
		}
		if err == nil && final.PeriodStart.Equal(from) && final.PeriodEnd.Equal(to) {
			writeJSON(w, http.StatusOK, final.Body)
			return
		}
	}
	inv, err := billing.BuildInvoice(r.Context(), s.store, billing.InvoiceRequest{
		OrgID: orgID, ProjectID: projectID, Fallback: s.planFromConfig(), From: from, To: to,
	})
	switch {
	case errors.Is(err, billing.ErrPeriodNotRetained):
		// Refused, not priced: the total would be too low without saying so.
		writeErr(w, &apiError{Status: 400, Code: "period_not_retained", Message: err.Error(),
			Fix: "start the period later, or request a finalised calendar month exactly"})
	case errors.Is(err, billing.ErrMixedCurrencies):
		writeErr(w, &apiError{Status: 400, Code: "mixed_currencies", Message: err.Error(),
			Fix: "request the months before and after the currency change separately"})
	case err != nil:
		s.writeChangeErr(w, r, err)
	default:
		inv.Lines = notNil(inv.Lines)
		writeJSON(w, http.StatusOK, inv)
	}
}

// parsePeriod reads and BOUNDS the billing window.
//
// An unbounded range is an unbounded scan of the usage table on a request
// path: the one place a tenant can make the database do arbitrary work.
func parsePeriod(r *http.Request) (time.Time, time.Time, error) {
	now := time.Now().UTC()
	// The period is half-open, and a sample taken this instant belongs to it.
	to := now.Add(time.Millisecond)
	from := now.AddDate(0, -1, 0)
	if v := r.URL.Query().Get("from"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return time.Time{}, time.Time{}, errParse("from")
		}
		from = t.UTC()
	}
	if v := r.URL.Query().Get("to"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return time.Time{}, time.Time{}, errParse("to")
		}
		to = t.UTC()
	}
	if !to.After(from) {
		return time.Time{}, time.Time{}, errParse("to must be after from")
	}
	if to.Sub(from) > 366*24*time.Hour {
		return time.Time{}, time.Time{}, errParse("period longer than 366 days")
	}
	return from, to, nil
}

type parseErr string

func (e parseErr) Error() string { return string(e) }
func errParse(what string) error { return parseErr("invalid billing period: " + what) }
