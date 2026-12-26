package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestDestroyedIsPermanent: a handler that loaded the row before the owner's
// DELETE used to write the whole old row back, and the sandbox ran on.
func TestDestroyedIsPermanent(t *testing.T) { eachDialect(t, testDestroyedIsPermanent) }

func testDestroyedIsPermanent(t *testing.T, s Store) {
	ctx := context.Background()
	for i, state := range []SandboxState{StateDestroying, StateDestroyed} {
		id := fmt.Sprintf("sb_%d", i)
		must(t, s.CreateSandbox(ctx, newSandbox("o", "p", id)))
		stale, err := s.GetSandbox(ctx, id)
		must(t, err)
		must(t, s.TransitionSandbox(ctx, id, nil, SandboxPatch{State: ptr(state)}))

		stale.State, stale.Desired = StateRunning, "running"
		if err := s.UpdateSandbox(ctx, stale); !errors.Is(err, ErrDestroyed) {
			t.Errorf("%s: stale whole-row write: %v, want ErrDestroyed", state, err)
		}
		for name, p := range map[string]SandboxPatch{
			"start":          {State: ptr(StateRunning)},
			"desire running": {Desired: ptr("running")},
			"set pause ref":  {PauseRef: ptr("/x")},
			"fail":           {State: ptr(StateError), Error: ptr("late failure")},
		} {
			if err := s.TransitionSandbox(ctx, id, nil, p); !errors.Is(err, ErrDestroyed) {
				t.Errorf("%s: %s: %v, want ErrDestroyed", state, name, err)
			}
		}
		got, err := s.GetSandbox(ctx, id)
		must(t, err)
		if got.State != state || got.Desired != DesiredDestroyed || got.PauseRef != "" {
			t.Errorf("row changed: %+v", got)
		}
		// Finishing, or asking again, is always allowed.
		must(t, s.TransitionSandbox(ctx, id, nil, SandboxPatch{Desired: ptr(DesiredDestroyed)}))
		stale.State, stale.Desired = StateDestroying, DesiredDestroyed
		must(t, s.UpdateSandbox(ctx, stale))
		must(t, s.TransitionSandbox(ctx, id, nil, SandboxPatch{State: ptr(StateDestroyed)}))
		stale.State = StateDestroying
		must(t, s.UpdateSandbox(ctx, stale))
		if got, _ := s.GetSandbox(ctx, id); got.State != StateDestroyed {
			t.Errorf("destroyed went back to %s", got.State)
		}
		if err := s.TransitionSandbox(ctx, id, nil, SandboxPatch{State: ptr(StateDestroying)}); !errors.Is(err, ErrDestroyed) {
			t.Errorf("destroyed -> destroying: %v", err)
		}
	}
}

func TestTransitionSandbox(t *testing.T) { eachDialect(t, testTransitionSandbox) }

func testTransitionSandbox(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.CreateSandbox(ctx, newSandbox("o", "p", "sb_1")))
	// Activity recorded by someone else in the meantime must survive.
	must(t, s.TouchSandbox(ctx, "sb_1", 12345))

	at := time.Now()
	must(t, s.TransitionSandbox(ctx, "sb_1", []SandboxState{StateRunning},
		SandboxPatch{State: ptr(StatePaused), PauseRef: ptr("mem|snap"), PausedAt: &at}))
	got, err := s.GetSandbox(ctx, "sb_1")
	must(t, err)
	if got.State != StatePaused || got.PauseRef != "mem|snap" || got.PausedAt == nil || got.LastActivityMS != 12345 {
		t.Fatalf("after pause: %+v", got)
	}

	err = s.TransitionSandbox(ctx, "sb_1", []SandboxState{StateRunning}, SandboxPatch{State: ptr(StateArchived)})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("transition from the wrong state: %v, want ErrConflict", err)
	}

	must(t, s.TransitionSandbox(ctx, "sb_1", []SandboxState{StatePaused}, SandboxPatch{State: ptr(StateRunning),
		PauseRef: ptr(""), PausedAt: &time.Time{}, StartedAt: &at, DiskInitialised: ptr(true)}))
	got, err = s.GetSandbox(ctx, "sb_1")
	must(t, err)
	if got.PauseRef != "" || got.PausedAt != nil || !got.DiskInitialised || got.StartedAt == nil {
		t.Fatalf("after resume: %+v", got)
	}
	if err := s.TransitionSandbox(ctx, "sb_none", nil, SandboxPatch{State: ptr(StateRunning)}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown sandbox: %v", err)
	}
	if err := s.UpdateSandbox(ctx, newSandbox("o", "p", "sb_none")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("whole-row update of an unknown sandbox: %v", err)
	}
}

// TestProjectLimits: zero means no limit, for the project and for the operator,
// and a ceiling that was lowered holds for projects from before.
func TestProjectLimits(t *testing.T) {
	eachDialect(t, func(t *testing.T, s Store) {
		ctx := context.Background()
		must(t, s.CreateOrg(ctx, &Org{ID: "org_1", CreatedAt: time.Now()}))
		for i, tc := range []struct{ own, ceiling, want int }{{0, 0, 4}, {0, 2, 2}, {3, 2, 2}, {2, 3, 2}, {2, 0, 2}} {
			project := fmt.Sprintf("prj_%d", i)
			must(t, s.CreateProject(ctx, &Project{ID: project, OrgID: "org_1", MaxSandboxes: tc.own, CreatedAt: time.Now()}))
			created := 0
			for n := range 4 {
				err := s.CreateSandboxWithinLimits(ctx, newSandbox("org_1", project, fmt.Sprintf("sb_%d_%d", i, n)), CreateLimits{PerProject: tc.ceiling})
				if err == nil {
					created++
				} else if !errors.Is(err, ErrQuota) {
					t.Fatal(err)
				}
			}
			if created != tc.want {
				t.Errorf("project maximum %d, ceiling %d: %d of 4 created, want %d", tc.own, tc.ceiling, created, tc.want)
			}
		}
	})
}

// TestQuotaHoldsUnderConcurrentCreates: count and insert were two statements,
// so parallel creates all counted the same number and all passed.
func TestQuotaHoldsUnderConcurrentCreates(t *testing.T) {
	eachDialect(t, testQuotaHoldsUnderConcurrentCreates)
}

func testQuotaHoldsUnderConcurrentCreates(t *testing.T, s Store) {
	ctx := context.Background()
	for _, tc := range []struct {
		scope    string
		max      int
		lim      CreateLimits
		projects int
	}{
		{"project", 3, CreateLimits{}, 1},
		{"user", 100, CreateLimits{PerUser: 3}, 1},
		{"node", 100, CreateLimits{NodeMemMiB: 3*512 + 100}, 4}, // spans projects
	} {
		t.Run(tc.scope, func(t *testing.T) {
			// Rows from the previous case would use up node memory.
			sbs, err := s.ListSandboxes(ctx, SandboxFilter{})
			must(t, err)
			for _, sb := range sbs {
				must(t, s.DeleteSandbox(ctx, sb.ID))
			}
			org := "org_" + tc.scope
			must(t, s.CreateOrg(ctx, &Org{ID: org, CreatedAt: time.Now()}))
			for p := 0; p < tc.projects; p++ {
				must(t, s.CreateProject(ctx, &Project{ID: fmt.Sprintf("%s_p%d", org, p), OrgID: org, MaxSandboxes: tc.max, CreatedAt: time.Now()}))
			}

			const n = 24
			errs := make([]error, n)
			var wg sync.WaitGroup
			for i := range errs {
				wg.Add(1)
				go func() {
					defer wg.Done()
					sb := newSandbox(org, fmt.Sprintf("%s_p%d", org, i%tc.projects), fmt.Sprintf("sb_%s_%d", tc.scope, i))
					sb.ExternalUserID = "u1"
					errs[i] = s.CreateSandboxWithinLimits(ctx, sb, tc.lim)
				}()
			}
			wg.Wait()
			created := 0
			for _, err := range errs {
				var q *QuotaError
				switch {
				case err == nil:
					created++
				case !errors.As(err, &q) || !errors.Is(err, ErrQuota) || q.Scope != tc.scope:
					t.Fatalf("unexpected error: %v", err)
				}
			}
			if created != 3 {
				t.Fatalf("%d sandboxes created against a limit of 3", created)
			}
		})
	}
}

func TestCreateFailsClosed(t *testing.T) { eachDialect(t, testCreateFailsClosed) }

func testCreateFailsClosed(t *testing.T, s Store) {
	ctx := context.Background()
	if err := s.CreateSandboxWithinLimits(ctx, newSandbox("org_1", "prj_1", "sb_1"), CreateLimits{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown org: %v", err)
	}
	seedTenant(t, s, "org_1", "prj_1", 5)
	seedTenant(t, s, "org_2", "prj_2", 5)
	if err := s.CreateSandboxWithinLimits(ctx, newSandbox("org_1", "prj_2", "sb_1"), CreateLimits{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another org's project: %v", err)
	}
	must(t, s.SetOrgSuspended(ctx, "org_1", true, "abuse"))
	if err := s.CreateSandboxWithinLimits(ctx, newSandbox("org_1", "prj_1", "sb_1"), CreateLimits{}); !errors.Is(err, ErrOrgSuspended) {
		t.Fatalf("suspended org: %v", err)
	}
	ids, err := s.SandboxIDsForOrgs(ctx, []string{"org_1", "org_2"})
	if err != nil || len(ids) != 0 {
		t.Fatalf("a refused create left a row: %v %v", ids, err)
	}
	must(t, s.CreateSandboxWithinLimits(ctx, newSandbox("org_2", "prj_2", "sb_2"), CreateLimits{}))
	if ids, err = s.SandboxIDsForOrgs(ctx, []string{"org_1", "org_2"}); err != nil || len(ids) != 1 || ids[0] != "sb_2" {
		t.Fatalf("ids: %v %v", ids, err)
	}
}

// TestReconcileRowCarriesActivity: without it the dispatcher had to load every
// live sandbox's full row, every tick, to learn that it was not idle.
func TestReconcileRowCarriesActivity(t *testing.T) { eachDialect(t, testReconcileRowCarriesActivity) }

func testReconcileRowCarriesActivity(t *testing.T, s Store) {
	ctx := context.Background()
	seedTenant(t, s, "org_1", "prj_1", 5)
	sb := newSandbox("org_1", "prj_1", "sb_1")
	sb.TTLIdleSecs, sb.LastActivityMS = 86400, 111
	must(t, s.CreateSandbox(ctx, sb))
	must(t, s.TouchSandbox(ctx, "sb_1", 222))
	must(t, s.SetOrgSuspended(ctx, "org_1", true, ""))
	rows, err := s.SandboxesForReconcile(ctx)
	must(t, err)
	if len(rows) != 1 || rows[0].LastActivityMS != 222 || rows[0].TTLIdleSecs != 86400 || !rows[0].OrgSuspended {
		t.Fatalf("rows: %+v", rows)
	}
}

// TestSandboxPagesVisitEachRowOnce with timestamps shared by many rows and new
// rows arriving during the walk.
func TestSandboxPagesVisitEachRowOnce(t *testing.T) { eachDialect(t, testSandboxPagesVisitEachRowOnce) }

func testSandboxPagesVisitEachRowOnce(t *testing.T, s Store) {
	ctx := context.Background()
	const n = 123
	must(t, s.Tx(ctx, func(tx Store) error {
		for i := 0; i < n; i++ {
			sb := newSandbox("o", "p", fmt.Sprintf("sb_%03d", (i*37)%n))
			sb.CreatedAt = jan1.Add(time.Duration(i/40) * time.Second)
			if err := tx.CreateSandbox(ctx, sb); err != nil {
				return err
			}
		}
		gone := newSandbox("o", "p", "sb_gone")
		gone.State = StateDestroyed
		return tx.CreateSandbox(ctx, gone)
	}))
	seen := map[string]int{}
	var cur *Cursor
	for page := 0; ; page++ {
		sbs, err := s.ListSandboxes(ctx, SandboxFilter{ProjectID: "p", ExcludeDestroyed: true, Limit: 10, Cursor: cur})
		must(t, err)
		if len(sbs) == 0 {
			break
		}
		for _, sb := range sbs {
			seen[sb.ID]++
		}
		last := sbs[len(sbs)-1]
		cur, err = ParseCursor(NewCursor(last.CreatedAt, last.ID).String())
		must(t, err)
		must(t, s.CreateSandbox(ctx, newSandbox("o", "p", fmt.Sprintf("sb_new_%d", page))))
	}
	if len(seen) != n {
		t.Fatalf("visited %d distinct sandboxes, want %d", len(seen), n)
	}
	for id, c := range seen {
		if c != 1 {
			t.Fatalf("%s returned %d times", id, c)
		}
	}
}

func TestParseCursorRejectsGarbage(t *testing.T) {
	for _, bad := range []string{"!!", "YWJj", "MTIz", Cursor{TSMillis: 5}.String()} {
		if _, err := ParseCursor(bad); !errors.Is(err, ErrBadCursor) {
			t.Errorf("ParseCursor(%q) = %v", bad, err)
		}
	}
	if c, err := ParseCursor(""); c != nil || err != nil {
		t.Errorf("empty cursor: %v %v", c, err)
	}
}

// TestListPages covers the listings that share queryPage, and events.
func TestListPages(t *testing.T) { eachDialect(t, testListPages) }

func testListPages(t *testing.T, s Store) {
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		id := fmt.Sprint(i)
		must(t, s.CreateOrg(ctx, &Org{ID: "org_" + id, CreatedAt: jan1}))
		must(t, s.CreateProject(ctx, &Project{ID: "prj_" + id, OrgID: "org_0", CreatedAt: jan1}))
		must(t, s.CreateAPIKey(ctx, &APIKey{ID: "key_" + id, OrgID: "org_0", KeyHash: id, Kind: "org", CreatedAt: jan1}))
		must(t, s.PutTemplate(ctx, &Template{ID: "tpl_" + id, ProjectID: "prj_0", CreatedAt: jan1}))
		must(t, s.CreateExec(ctx, &Exec{ID: "ex_" + id, SandboxID: "sb", State: "exited", CreatedAt: jan1}))
		must(t, s.AppendEvent(ctx, &Event{ID: "ev_" + id, TS: jan1, OrgID: "org_0", Type: "x"}))
		must(t, s.AppendAudit(ctx, &AuditEntry{ID: "aud_" + id, TS: jan1, OrgID: "org_0", Actor: "a", Action: "b"}))
	}
	for prefix, list := range map[string]func(Page) ([]string, error){
		"org": func(p Page) ([]string, error) {
			v, err := s.ListOrgsPage(ctx, p)
			return idsOf(v, func(o *Org) string { return o.ID }), err
		},
		"prj": func(p Page) ([]string, error) {
			v, err := s.ListProjectsPage(ctx, "org_0", p)
			return idsOf(v, func(o *Project) string { return o.ID }), err
		},
		"key": func(p Page) ([]string, error) {
			v, err := s.ListAPIKeysPage(ctx, "org_0", p)
			return idsOf(v, func(o *APIKey) string { return o.ID }), err
		},
		"tpl": func(p Page) ([]string, error) {
			v, err := s.ListTemplatesPage(ctx, "prj_0", p)
			return idsOf(v, func(o *Template) string { return o.ID }), err
		},
		"ex": func(p Page) ([]string, error) {
			v, err := s.ListExecsPage(ctx, "sb", p)
			return idsOf(v, func(o *Exec) string { return o.ID }), err
		},
		"ev": func(p Page) ([]string, error) {
			v, err := s.ListEvents(ctx, EventFilter{OrgID: "org_0", Limit: p.Limit, Cursor: p.Cursor})
			return idsOf(v, func(o *Event) string { return o.ID }), err
		},
		"aud": func(p Page) ([]string, error) {
			v, err := s.ListAudit(ctx, AuditFilter{OrgID: "org_0", Page: p})
			return idsOf(v, func(o *AuditEntry) string { return o.ID }), err
		},
	} {
		var got []string
		p := Page{Limit: 2}
		for {
			ids, err := list(p)
			must(t, err)
			if len(ids) == 0 {
				break
			}
			got = append(got, ids...)
			c := NewCursor(jan1, ids[len(ids)-1])
			p.Cursor = &c
		}
		want := fmt.Sprint([]string{prefix + "_4", prefix + "_3", prefix + "_2", prefix + "_1", prefix + "_0"})
		if fmt.Sprint(got) != want {
			t.Errorf("%s: %v, want %v", prefix, got, want)
		}
	}
}

func idsOf[T any](vs []T, id func(T) string) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = id(v)
	}
	return out
}

func TestSandboxTotals(t *testing.T) { eachDialect(t, testSandboxTotals) }

func testSandboxTotals(t *testing.T, s Store) {
	ctx := context.Background()
	if counts, err := s.CountSandboxesByState(ctx); err != nil || len(counts) != 0 {
		t.Fatalf("empty: %v, %v", counts, err)
	}
	if orgs, err := s.LargestOrgs(ctx, 5); err != nil || len(orgs) != 0 {
		t.Fatalf("empty: %v, %v", orgs, err)
	}
	must(t, s.CreateOrg(ctx, &Org{ID: "org_b", Name: "Big", CreatedAt: time.Now()}))
	for i, r := range []struct {
		org   string
		mem   int
		state SandboxState
	}{
		{"org_a", 100, StateRunning}, {"org_a", 100, StateCreating}, {"org_a", 9000, StatePaused},
		{"org_b", 300, StateRunning}, {"org_c", 50, StateRunning}, {"org_c", 50, StateDestroyed},
	} {
		sb := newSandbox(r.org, "p", fmt.Sprintf("sb_total%d", i))
		sb.MemMiB, sb.State = r.mem, r.state
		must(t, s.CreateSandbox(ctx, sb))
	}
	counts, err := s.CountSandboxesByState(ctx)
	must(t, err)
	if fmt.Sprint(counts) != "map[creating:1 destroyed:1 paused:1 running:3]" {
		t.Errorf("counts %v", counts)
	}
	orgs, err := s.LargestOrgs(ctx, 2)
	must(t, err)
	if fmt.Sprint(orgs) != "[{org_b Big 1 300} {org_a  2 200}]" {
		t.Errorf("largest %v", orgs)
	}
}

// Destroyed sandboxes stay for weeks, so they soon outnumber the rest. Without an
// index of its own the operator's list would read all of them.
func TestListOfAllOrgsSkipsDestroyed(t *testing.T) {
	s := openTestSQLite(t).(*sqlStore)
	var id, parent, unused int
	var plan string
	must(t, s.queryRow(context.Background(), `EXPLAIN QUERY PLAN SELECT id FROM sandboxes
		WHERE state <> 'destroyed' ORDER BY created_at DESC, id DESC LIMIT 101`).Scan(&id, &parent, &unused, &plan))
	if !strings.Contains(plan, "idx_sb_page_exists") {
		t.Errorf("the list uses %q", plan)
	}
}
