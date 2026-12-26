package main

import (
	"context"
	"errors"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/store"
)

const devAPIKey = "sk_dev_local_key"

var errNoBootstrapKey = errors.New("SUBSTRATE_API_KEY is required on a node without tenants " +
	"(or SUBSTRATE_INSECURE_DEV=1 for the well-known development key)")

// bootstrap creates the first organisation, project and key on an empty store.
// key is what the operator configured; config has checked its format.
func bootstrap(ctx context.Context, st store.Store, key string, dev bool, log *logging.Logger) error {
	if key == "" {
		orgs, err := st.ListOrgsPage(ctx, store.Page{Limit: 1})
		if err != nil {
			return err
		}
		if len(orgs) > 0 {
			return nil
		}
		if !dev {
			return errNoBootstrapKey
		}
		key = devAPIKey
	}
	now := time.Now()
	hash := auth.HashKey(key)
	org := &store.Org{ID: "org_local", Name: "local", CreatedAt: now}
	project := &store.Project{ID: "prj_default", OrgID: org.ID, Name: "default", MaxSandboxes: 1000, CreatedAt: now}
	// An sk_ key is one of the organisation everywhere else, and on a cell.
	created, err := st.Bootstrap(ctx, org, project, &store.APIKey{
		ID: "k_bootstrap", OrgID: org.ID, ProjectID: project.ID, Kind: "org", KeyHash: hash, CreatedAt: now,
	})
	if err != nil {
		return err
	}
	if created {
		log.Info("created the first organisation and API key", "org", org.ID, "project", project.ID)
		return nil
	}
	// The variable only counts on an empty store. Someone who corrects it and
	// restarts would otherwise see nothing but refused requests.
	k, err := st.GetAPIKeyByHash(ctx, hash)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err != nil || !k.Active(now) {
		log.Warn("SUBSTRATE_API_KEY matches no active key and is ignored: the node already has tenants",
			"fix", "issue a key with POST /v1/admin/keys and unset the variable")
	}
	return nil
}
