package api

import (
	"net/http"
	"slices"

	"github.com/substrate-sh/substrate/internal/store"
	"github.com/substrate-sh/substrate/internal/version"
)

// What the operator console needs beyond the lists of single organisations. Both
// routes only read: the lever against a tenant is suspending its organisation.

const overviewOrgs = 10

// handleAdminOverview says what this server is and how full it is.
func (s *Server) handleAdminOverview(w http.ResponseWriter, r *http.Request) {
	counts, err := s.store.CountSandboxesByState(r.Context())
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	largest, err := s.store.LargestOrgs(r.Context(), overviewOrgs)
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	body := map[string]any{"mode": s.cfg.Mode, "version": version.Version, "sandboxes": counts, "largest_orgs": notNil(largest)}
	// A cell runs no sandboxes itself. Its machines are in /v1/admin/nodes.
	if s.sup != nil {
		body["node"] = map[string]any{
			"id": s.cfg.Node.ID, "name": s.cfg.Node.Name, "region": s.cfg.Node.Region,
			"driver": s.cfg.Driver.Name, "isolation": s.driverTier(),
			"live_sandboxes":      s.sup.LiveCount(),
			"mem_total_mib":       s.sup.Capacity().TotalMiB,
			"mem_schedulable_mib": s.sup.SchedulableMiB(),
			"mem_reserved_mib":    s.sup.ReservedMiB(),
		}
	}
	writeJSON(w, http.StatusOK, body)
}

var sandboxStates = []store.SandboxState{store.StateCreating, store.StateRunning, store.StatePaused,
	store.StateArchived, store.StateDestroying, store.StateDestroyed, store.StateError}

// handleAdminListSandboxes lists the sandboxes of every organisation.
func (s *Server) handleAdminListSandboxes(w http.ResponseWriter, r *http.Request) {
	pg, aerr := adminPage(r)
	if aerr != nil {
		writeErr(w, aerr)
		return
	}
	q := r.URL.Query()
	state := q.Get("state")
	if state != "" && !slices.Contains(sandboxStates, store.SandboxState(state)) {
		writeErr(w, errBadRequest("unknown state "+state, "use creating, running, paused, archived, destroying, destroyed or error"))
		return
	}
	rows, err := s.store.ListSandboxes(r.Context(), store.SandboxFilter{
		OrgID: q.Get("org_id"), ProjectID: q.Get("project_id"), State: state,
		ExcludeDestroyed: state == "" && q.Get("include_destroyed") != "true",
		Limit:            pg.Limit, Cursor: pg.Cursor,
	})
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	body := adminList("sandboxes", rows, pg, func(sb *store.Sandbox) store.Cursor {
		return store.NewCursor(sb.CreatedAt, sb.ID)
	})
	shown := body["sandboxes"].([]*store.Sandbox)
	views := make([]map[string]any, 0, len(shown))
	for _, sb := range shown {
		views = append(views, adminSandboxView(sb))
	}
	body["sandboxes"] = views
	writeJSON(w, http.StatusOK, body)
}

// adminSandboxView is what an operator may know about a tenant's sandbox: that
// it exists, whose it is and what it takes. Not its environment, which holds the
// tenant's secrets.
func adminSandboxView(sb *store.Sandbox) map[string]any {
	v := sandboxView(sb)
	delete(v, "env")
	v["org_id"], v["project_id"] = sb.OrgID, sb.ProjectID
	if sb.NodeID != "" {
		v["node_id"] = sb.NodeID
	}
	if sb.PausedAt != nil && sb.State == store.StatePaused {
		v["paused_at"] = *sb.PausedAt
	}
	return v
}
