package main

import (
	"context"
	"errors"
	"testing"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/store"
)

func testStore(t *testing.T) store.Store {
	t.Helper()
	st, err := store.OpenSQLite(databasePath(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestBootstrap(t *testing.T) {
	ctx, st := context.Background(), testStore(t)
	if err := bootstrap(ctx, st, "", false, testLog()); !errors.Is(err, errNoBootstrapKey) {
		t.Fatalf("no key outside development: %v", err)
	}
	const first = "sk_first_key_0123456789abcdef0123456789"
	if err := bootstrap(ctx, st, first, false, testLog()); err != nil {
		t.Fatal(err)
	}
	if k, err := st.GetAPIKeyByHash(ctx, auth.HashKey(first)); err != nil || k.ProjectID != "prj_default" || k.Kind != "org" {
		t.Fatalf("key %+v, err %v", k, err)
	}

	// Later starts work with no key, and a changed one must not become a second
	// way in: rotation goes through the admin API.
	const other = "sk_other_key_0123456789abcdef0123456789"
	for _, key := range []string{"", first, other} {
		if err := bootstrap(ctx, st, key, false, testLog()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.GetAPIKeyByHash(ctx, auth.HashKey(other)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a changed SUBSTRATE_API_KEY was stored: %v", err)
	}
}

func TestBootstrapDevKey(t *testing.T) {
	ctx, st := context.Background(), testStore(t)
	if err := bootstrap(ctx, st, "", true, testLog()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetAPIKeyByHash(ctx, auth.HashKey(devAPIKey)); err != nil {
		t.Fatal(err)
	}
}
