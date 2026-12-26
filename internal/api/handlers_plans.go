package api

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/billing"
	"github.com/substrate-sh/substrate/internal/store"
)

var (
	planID       = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	currencyCode = regexp.MustCompile(`^[A-Za-z]{3}$`)
)

// handleAdminPutPlan stores a new version of a plan. Versions never change, so
// an invoice priced by one renders the same for ever; orgs stay on the version
// they were assigned until they are moved.
func (s *Server) handleAdminPutPlan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID               string          `json:"id"`
		Name             string          `json:"name"`
		Currency         string          `json:"currency"`
		Prices           []billing.Price `json:"prices"`
		IncludedCents    int64           `json:"included_cents"`
		MinimumCents     int64           `json:"minimum_cents"`
		EgressQuotaBytes int64           `json:"egress_quota_bytes"`
	}
	if !readStrict(w, r, &req, `{"id":"pro","currency":"usd","prices":[{"unit":"cpu_second","nano_cents":1000000}]}`) {
		return
	}
	if !planID.MatchString(req.ID) {
		writeErr(w, errBadRequest("id must be 1-64 of a-z 0-9 . _ - and start with a letter or digit", ""))
		return
	}
	if !currencyCode.MatchString(req.Currency) {
		writeErr(w, errBadRequest("currency must be a three-letter code", "for example usd"))
		return
	}
	name, bad := cleanText("name", req.Name, 0, 128)
	if bad != nil {
		writeErr(w, bad)
		return
	}
	if name == "" {
		name = req.ID
	}
	if req.IncludedCents < 0 || req.MinimumCents < 0 || req.EgressQuotaBytes < store.UnlimitedEgress {
		writeErr(w, errBadRequest("amounts must not be negative", "egress_quota_bytes also accepts -1 for unlimited"))
		return
	}
	plan, err := billing.Plan{ID: req.ID, Name: name, Currency: req.Currency, Prices: req.Prices,
		IncludedCents: req.IncludedCents, MinimumCents: req.MinimumCents}.ToStore()
	if err != nil {
		writeErr(w, errBadRequest(err.Error(), "units are sandbox_second, cpu_second, gib_hour and egress_gb"))
		return
	}
	plan.EgressQuotaBytes, plan.CreatedAt = req.EgressQuotaBytes, time.Now()
	err = s.audited(r, "plan.create_version", func(tx store.Store, e *store.AuditEntry) error {
		err := tx.PutPlanVersion(r.Context(), plan)
		if errors.Is(err, store.ErrConflict) {
			return &apiError{Status: 409, Code: "plan_changed", Message: "another request added a version of this plan", Fix: "read the plan and retry"}
		}
		if err != nil {
			return err
		}
		e.TargetType, e.TargetID = "plan", plan.ID
		e.Detail = auditDetail(map[string]any{"version": plan.Version, "currency": plan.Currency, "prices": plan.Prices,
			"included_cents": plan.IncludedCents, "minimum_cents": plan.MinimumCents, "egress_quota_bytes": plan.EgressQuotaBytes})
		return nil
	})
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, plan)
}

func (s *Server) handleAdminListPlans(w http.ResponseWriter, r *http.Request) {
	plans, err := s.store.ListPlans(r.Context())
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"plans": notNil(plans)})
}

// handleAdminAssignPlan puts an org on a plan version from an instant onwards.
func (s *Server) handleAdminAssignPlan(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("id")
	var req struct {
		PlanID        string     `json:"plan_id"`
		PlanVersion   int        `json:"plan_version"`
		EffectiveFrom *time.Time `json:"effective_from"`
	}
	if !readStrict(w, r, &req, `{"plan_id":"pro","plan_version":1,"effective_from":"2027-01-01T00:00:00Z"}`) {
		return
	}
	a := store.PlanAssignment{OrgID: orgID, PlanID: req.PlanID, PlanVersion: req.PlanVersion, EffectiveFrom: time.Now()}
	if req.EffectiveFrom != nil {
		a.EffectiveFrom = *req.EffectiveFrom
	}
	// The store keeps milliseconds; answer with what it will hold.
	a.EffectiveFrom = a.EffectiveFrom.UTC().Truncate(time.Millisecond)
	if a.EffectiveFrom.Unix() <= 0 {
		writeErr(w, errBadRequest("effective_from is not a sensible date", ""))
		return
	}
	err := s.audited(r, "org.assign_plan", func(tx store.Store, e *store.AuditEntry) error {
		if _, err := tx.GetOrg(r.Context(), orgID); err != nil {
			return orgErr(orgID, err)
		}
		plan, err := tx.GetPlan(r.Context(), req.PlanID, req.PlanVersion)
		if errors.Is(err, store.ErrNotFound) {
			return errBadRequest("no such plan or version", "list them with GET /v1/admin/plans")
		}
		if err != nil {
			return err
		}
		a.PlanVersion, a.Plan = plan.Version, plan
		if err := s.checkLeavingDefaultPlan(r.Context(), tx, a); err != nil {
			return err
		}
		if err := tx.AssignPlan(r.Context(), a); err != nil {
			return assignErr(err)
		}
		e.TargetType, e.TargetID, e.OrgID = "org", orgID, orgID
		e.Detail = auditDetail(map[string]any{"plan_id": a.PlanID, "plan_version": a.PlanVersion, "effective_from": a.EffectiveFrom})
		return nil
	})
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func assignErr(err error) error {
	switch {
	case errors.Is(err, store.ErrPeriodInvoiced):
		return &apiError{Status: 409, Code: "period_invoiced", Message: err.Error(), Fix: "use an effective_from after the last invoice"}
	case errors.Is(err, store.ErrCurrencyChange):
		return &apiError{Status: 409, Code: "currency_change", Message: err.Error(), Fix: "set effective_from to 00:00 UTC on the first of a month"}
	}
	return err
}

// checkLeavingDefaultPlan: until its first assignment an org is on the default
// plan, and moving to another currency mid-month would leave that month
// impossible to invoice. The store checks the same, but only against recorded
// plans; a node of a fleet records none.
func (s *Server) checkLeavingDefaultPlan(ctx context.Context, tx store.Store, a store.PlanAssignment) error {
	at := a.EffectiveFrom
	if at.Equal(time.Date(at.Year(), at.Month(), 1, 0, 0, 0, 0, time.UTC)) {
		return nil
	}
	// An assignment at this very instant is being replaced and does not count.
	before := at.Add(-time.Millisecond)
	assigned, err := tx.PlansForPeriod(ctx, a.OrgID, before, at)
	if err != nil || len(assigned) > 0 {
		return err
	}
	inForce, err := s.defaultPlan(ctx, tx, before)
	if err != nil {
		return err
	}
	if !strings.EqualFold(a.Plan.Currency, inForce.Currency) {
		return assignErr(store.ErrCurrencyChange)
	}
	return nil
}

// defaultPlan is the price list at an instant for orgs without a plan of their
// own. It can differ from the config file, whose new currency may still be
// waiting for the next month.
func (s *Server) defaultPlan(ctx context.Context, st store.Store, at time.Time) (billing.Plan, error) {
	recorded, err := st.DefaultPlans(ctx)
	if err != nil {
		return billing.Plan{}, err
	}
	for _, d := range slices.Backward(recorded) {
		if !d.EffectiveFrom.After(at) {
			return billing.PlanFromStore(d.Plan)
		}
	}
	return s.planFromConfig(), nil
}

// currentPlan is the plan an org is on now.
func (s *Server) currentPlan(ctx context.Context, orgID string) (billing.Plan, error) {
	now := time.Now()
	assigned, err := s.store.PlansForPeriod(ctx, orgID, now, now.Add(time.Millisecond))
	if err != nil {
		return billing.Plan{}, err
	}
	if len(assigned) == 0 {
		return s.defaultPlan(ctx, s.store, now)
	}
	return billing.PlanFromStore(assigned[0].Plan)
}

func (s *Server) handleAdminGetOrgPlan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.store.GetOrg(r.Context(), id); err != nil {
		s.writeChangeErr(w, r, orgErr(id, err))
		return
	}
	s.writePlan(w, r, id, true)
}

func (s *Server) handleGetPlan(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	s.writePlan(w, r, p.OrgID, p.Kind == auth.KindOrg)
}

// writePlan shows a plan. The credit and the minimum belong to the org as a
// whole, so a project key is not shown them, as on its invoice.
func (s *Server) writePlan(w http.ResponseWriter, r *http.Request, orgID string, orgTerms bool) {
	plan, err := s.currentPlan(r.Context(), orgID)
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	v := map[string]any{
		"id": plan.ID, "version": plan.Version, "name": plan.Name,
		"currency": strings.ToUpper(plan.Currency), "prices": notNil(plan.Prices),
	}
	if orgTerms {
		v["included_cents"], v["minimum_cents"] = plan.IncludedCents, plan.MinimumCents
	}
	writeJSON(w, http.StatusOK, v)
}
