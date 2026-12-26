package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSandboxTokenEpoch(t *testing.T) { eachDialect(t, testSandboxTokenEpoch) }

func testSandboxTokenEpoch(t *testing.T, s Store) {
	seedContract(t, s)
	ctx := context.Background()
	now := time.Now()
	must(t, s.CreateSandbox(ctx, &Sandbox{ID: "sb_1", OrgID: "org_c", ProjectID: "prj_c", TemplateID: "tpl", State: StateRunning,
		Desired: "running", Tier: "hv", MemMiB: 1, VCPUs: 1, CreatedAt: now, UpdatedAt: now}))
	stale, err := s.GetSandbox(ctx, "sb_1")
	must(t, err)
	must(t, s.RevokeSandboxTokens(ctx, "sb_1"))
	must(t, s.RevokeSandboxTokens(ctx, "sb_1"))
	// Writing back a copy read earlier must not make the revoked tokens valid.
	must(t, s.UpdateSandbox(ctx, stale))
	got, err := s.GetSandbox(ctx, "sb_1")
	must(t, err)
	if stale.TokenEpoch != 0 || got.TokenEpoch != 2 {
		t.Errorf("epoch %d, then %d; want 0, then 2", stale.TokenEpoch, got.TokenEpoch)
	}
	if err := s.RevokeSandboxTokens(ctx, "sb_none"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown sandbox: %v", err)
	}
}

func TestSuspensionIsReversible(t *testing.T) { eachDialect(t, testSuspensionIsReversible) }

func testSuspensionIsReversible(t *testing.T, s Store) {
	seedContract(t, s)
	ctx := context.Background()
	now := time.Now()
	for id, edit := range map[string]func(*Sandbox){
		"sb_ttl":    func(sb *Sandbox) { sb.TTLAbsoluteSecs = 1000 },
		"sb_no_ttl": func(*Sandbox) {},
		"sb_dead":   func(sb *Sandbox) { sb.TTLAbsoluteSecs, sb.State, sb.Desired = 1000, StateDestroyed, DesiredDestroyed },
		"sb_other":  func(sb *Sandbox) { sb.TTLAbsoluteSecs, sb.OrgID = 1000, "org_other" },
	} {
		sb := &Sandbox{ID: id, OrgID: "org_c", ProjectID: "prj_c", TemplateID: "tpl", State: StatePaused,
			Desired: "running", Tier: "hv", MemMiB: 1, VCPUs: 1, CreatedAt: now, UpdatedAt: now}
		edit(sb)
		must(t, s.CreateSandbox(ctx, sb))
	}
	since := func() time.Time {
		t.Helper()
		org, err := s.GetOrg(ctx, "org_c")
		must(t, err)
		if org.SuspendedAt == nil {
			return time.Time{}
		}
		return *org.SuspendedAt
	}

	must(t, s.SetOrgSuspended(ctx, "org_c", true, "first"))
	first := since()
	time.Sleep(5 * time.Millisecond)
	must(t, s.SetOrgSuspended(ctx, "org_c", true, "second"))
	if got := since(); !got.Equal(first) {
		t.Errorf("suspending again moved the start of the grace period from %v to %v", first, got)
	}

	// Paused sandboxes normally need nothing from the reconciler, but these are
	// to be destroyed one day.
	rows, err := s.SandboxesForReconcile(ctx)
	must(t, err)
	if len(rows) != 2 || !hasID(rows, "sb_ttl") || !hasID(rows, "sb_no_ttl") {
		t.Errorf("reconcile rows %+v", rows)
	}
	for _, r := range rows {
		if !r.OrgSuspended || !r.OrgSuspendedAt.Equal(first) {
			t.Errorf("%s: suspended %v since %v, want since %v", r.ID, r.OrgSuspended, r.OrgSuspendedAt, first)
		}
	}

	// Pretend the suspension lasted for 5000 seconds, longer than the TTL.
	_, err = s.(*sqlStore).exec(ctx, `UPDATE orgs SET suspended_at = suspended_at - 5000000 WHERE id = 'org_c'`)
	must(t, err)
	must(t, s.SetOrgSuspended(ctx, "org_c", false, ""))
	must(t, s.SetOrgSuspended(ctx, "org_c", false, "")) // must not extend twice
	if !since().IsZero() {
		t.Error("still suspended")
	}
	for id, want := range map[string]int{"sb_ttl": 6000, "sb_no_ttl": 0, "sb_dead": 1000, "sb_other": 1000} {
		sb, err := s.GetSandbox(ctx, id)
		must(t, err)
		if sb.TTLAbsoluteSecs < want || sb.TTLAbsoluteSecs > want+30 {
			t.Errorf("%s: TTL %d, want about %d", id, sb.TTLAbsoluteSecs, want)
		}
	}
	rows, err = s.SandboxesForReconcile(ctx)
	must(t, err)
	if len(rows) != 0 {
		t.Errorf("rows after the suspension: %+v", rows)
	}
	if err := s.SetOrgSuspended(ctx, "org_none", false, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown org: %v", err)
	}
}
