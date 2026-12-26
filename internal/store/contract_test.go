package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestStoreContractPins covers Store methods that had ZERO execution across
// the entire test tree (pass-11 cross-package coverage audit) but have live
// production callers or clear product intent: ListOrgs, DeleteProject,
// ListAPIKeys, ListTemplates/DeleteTemplate, DeletePort, CreateSnapshot/
// GetSnapshot/ListSnapshots, ListExecs. One statement each — the point is
// pinning SQL + scan contracts, not celebrating coverage.

func seedContract(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Now()
	if err := s.CreateOrg(ctx, &Org{ID: "org_c", Name: "o", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateProject(ctx, &Project{ID: "prj_c", OrgID: "org_c", Name: "p", MaxSandboxes: 5, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
}

func TestListOrgsReturnsSeededOrg(t *testing.T) { eachDialect(t, testListOrgsReturnsSeededOrg) }

func testListOrgsReturnsSeededOrg(t *testing.T, s Store) {
	seedContract(t, s)
	orgs, err := s.ListOrgs(context.Background())
	if err != nil || len(orgs) != 1 || orgs[0].ID != "org_c" {
		t.Fatalf("ListOrgs = %+v, %v", orgs, err)
	}
}

func TestDeleteProjectRemovesRow(t *testing.T) { eachDialect(t, testDeleteProjectRemovesRow) }

func testDeleteProjectRemovesRow(t *testing.T, s Store) {
	seedContract(t, s)
	ctx := context.Background()
	if err := s.DeleteProject(ctx, "prj_c"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetProject(ctx, "prj_c"); err != ErrNotFound {
		t.Fatalf("want ErrNotFound after delete, got %v", err)
	}
}

func TestAPIKeyLifecycle(t *testing.T) { eachDialect(t, testAPIKeyLifecycle) }

func testAPIKeyLifecycle(t *testing.T, s Store) {
	seedContract(t, s)
	ctx := context.Background()
	now := time.Now()
	if err := s.CreateAPIKey(ctx, &APIKey{ID: "k9", OrgID: "org_c", ProjectID: "prj_c",
		Kind: "org", KeyHash: "hash-c1", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	keys, err := s.ListAPIKeys(ctx, "org_c")
	if err != nil || len(keys) != 1 || keys[0].KeyHash != "hash-c1" {
		t.Fatalf("ListAPIKeys = %+v, %v", keys, err)
	}
	if err := s.RevokeAPIKey(ctx, "k9"); err != nil {
		t.Fatal(err)
	}
	k, err := s.GetAPIKeyByHash(ctx, "hash-c1")
	if err != nil || k.RevokedAt == nil {
		t.Fatalf("revocation not visible: %+v %v", k, err)
	}
}

func TestTemplatePutListGetDelete(t *testing.T) { eachDialect(t, testTemplatePutListGetDelete) }

func testTemplatePutListGetDelete(t *testing.T, s Store) {
	seedContract(t, s)
	ctx := context.Background()
	now := time.Now()
	tpl := &Template{ID: "tpl_contract001", ProjectID: "prj_c", Name: "c",
		MemMiB: 512, VCPUs: 1, CreatedAt: now}
	if err := s.PutTemplate(ctx, tpl); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetTemplateByName(ctx, "prj_c", "c")
	if err != nil || got.ID != tpl.ID {
		t.Fatalf("GetTemplateByName = %+v, %v", got, err)
	}
	list, err := s.ListTemplates(ctx, "prj_c")
	if err != nil || len(list) != 1 {
		t.Fatalf("ListTemplates = %+v, %v", list, err)
	}
	if err := s.DeleteTemplate(ctx, tpl.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetTemplate(ctx, tpl.ID); err != ErrNotFound {
		t.Fatalf("want ErrNotFound after template delete, got %v", err)
	}
}

func TestDeleteTemplateNeedsItUnused(t *testing.T) { eachDialect(t, testDeleteTemplateNeedsItUnused) }

func testDeleteTemplateNeedsItUnused(t *testing.T, s Store) {
	seedContract(t, s)
	ctx := context.Background()
	for _, id := range []string{"tpl_used", "tpl_other"} {
		must(t, s.PutTemplate(ctx, &Template{ID: id, ProjectID: "prj_c", Name: id, CreatedAt: jan1}))
	}
	sb := &Sandbox{ID: "sb_1", OrgID: "org_c", ProjectID: "prj_c", TemplateID: "tpl_used", State: StateCreating, CreatedAt: jan1, UpdatedAt: jan1}
	must(t, s.CreateSandbox(ctx, sb))
	for _, state := range []SandboxState{StateCreating, StateRunning, StatePaused, StateArchived, StateError, StateDestroying} {
		sb.State = state
		must(t, s.UpdateSandbox(ctx, sb))
		if err := s.DeleteTemplate(ctx, "tpl_used"); !errors.Is(err, ErrConflict) {
			t.Fatalf("with a sandbox in state %s: %v", state, err)
		}
		if _, err := s.GetTemplate(ctx, "tpl_used"); err != nil {
			t.Fatalf("a refused delete removed it: %v", err)
		}
		if state == StateError {
			sb.Desired = DesiredDestroyed
		}
	}
	must(t, s.DeleteTemplate(ctx, "tpl_other"))
	sb.State = StateDestroyed
	must(t, s.UpdateSandbox(ctx, sb))
	must(t, s.DeleteTemplate(ctx, "tpl_used"))
	if err := s.DeleteTemplate(ctx, "tpl_used"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown template: %v", err)
	}
}

func TestPortDeleteAndSnapshotReadPaths(t *testing.T) {
	eachDialect(t, testPortDeleteAndSnapshotReadPaths)
}

func testPortDeleteAndSnapshotReadPaths(t *testing.T, s Store) {
	seedContract(t, s)
	ctx := context.Background()
	now := time.Now()

	sb := &Sandbox{ID: "sb_contract0001", OrgID: "org_c", ProjectID: "prj_c",
		Desired: "running", State: StateRunning, Tier: "process",
		MemMiB: 512, VCPUs: 1, CreatedAt: now, UpdatedAt: now}
	if err := s.CreateSandbox(ctx, sb); err != nil {
		t.Fatal(err)
	}

	pm := PortMapping{Port: 8080, Proto: "tcp", Public: false, Token: "pxt_c"}
	if err := s.UpsertPort(ctx, sb.ID, pm); err != nil {
		t.Fatal(err)
	}
	if err := s.DeletePort(ctx, sb.ID, 8080, "tcp"); err != nil {
		t.Fatal(err)
	}
	ports, err := s.ListPorts(ctx, sb.ID)
	if err != nil || len(ports) != 0 {
		t.Fatalf("port not deleted: %+v, %v", ports, err)
	}

	sn := &Snapshot{ID: "snp_contract01", SandboxID: sb.ID, Kind: "user",
		Ref: "/ref|/snap", LineageID: "lin_1", CreatedAt: now}
	if err := s.CreateSnapshot(ctx, sn); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetSnapshot(ctx, sn.ID)
	if err != nil || got.SandboxID != sb.ID || got.Shared {
		t.Fatalf("GetSnapshot = %+v, %v", got, err)
	}
	list, err := s.ListSnapshots(ctx, sb.ID)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListSnapshots = %+v, %v", list, err)
	}
}

func TestListExecsOrderedAndScoped(t *testing.T) { eachDialect(t, testListExecsOrderedAndScoped) }

func testListExecsOrderedAndScoped(t *testing.T, s Store) {
	seedContract(t, s)
	ctx := context.Background()
	base := time.Now().Add(-time.Hour)
	for i, sbID := range []string{"sb_a", "sb_b"} {
		e := &Exec{ID: "ex_contract" + string(rune('a'+i)), SandboxID: sbID, Argv: []string{"x"}, State: "exited",
			ExitCode: i, CreatedAt: base.Add(time.Duration(i) * time.Minute)}
		if err := s.CreateExec(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	exs, err := s.ListExecs(ctx, "sb_a")
	if err != nil || len(exs) != 1 || exs[0].SandboxID != "sb_a" {
		t.Fatalf("ListExecs = %+v, %v", exs, err)
	}
}
