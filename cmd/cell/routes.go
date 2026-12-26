package main

import (
	"net/http"

	"github.com/substrate-sh/substrate/internal/cell"
)

// routes lists everything the cell answers. A route is either proxied to the
// node of the sandbox it is about, answered from the cell's own database by the
// same code a node uses (local), or the cell's own.
//
// local has no machines behind it, so a route must not be passed to it unless it
// works on records alone. That is why there is no catch-all.
func routes(s *cell.Server, local http.Handler) http.Handler {
	mux := http.NewServeMux()

	mux.Handle("GET /livez", local)
	mux.Handle("GET /healthz", local)
	mux.Handle("GET /readyz", local)

	// Sandboxes.
	mux.Handle("POST /v1/sandboxes", s.Tenant(cell.APIKeyOnly, s.CreateSandbox))
	mux.Handle("GET /v1/sandboxes", local)
	mux.Handle("GET /v1/sandboxes/{id}", s.Tenant(cell.AnyToken, s.Proxy(false)))
	mux.Handle("DELETE /v1/sandboxes/{id}", s.Tenant("destroy", s.Proxy(false)))
	mux.Handle("POST /v1/sandboxes/{id}/exec", s.Tenant("exec", s.Proxy(false)))
	mux.Handle("POST /v1/sandboxes/{id}/pause", s.Tenant("lifecycle", s.Proxy(false)))
	mux.Handle("POST /v1/sandboxes/{id}/resume", s.Tenant("lifecycle", s.Proxy(false)))
	mux.Handle("POST /v1/sandboxes/{id}/snapshots", s.Tenant("lifecycle", s.Proxy(false)))
	mux.Handle("GET /v1/sandboxes/{id}/fs/{path...}", s.Tenant("fs", s.Proxy(true)))
	mux.Handle("PUT /v1/sandboxes/{id}/fs/{path...}", s.Tenant("fs", s.Proxy(false)))
	mux.Handle("DELETE /v1/sandboxes/{id}/fs/{path...}", s.Tenant("fs", s.Proxy(false)))
	mux.Handle("POST /v1/sandboxes/{id}/ports", s.Tenant("ports", s.Proxy(false)))
	mux.Handle("DELETE /v1/sandboxes/{id}/ports/{port}", s.Tenant("ports", s.Proxy(false)))
	mux.Handle("GET /v1/execs/{id}", s.Tenant("exec", s.Proxy(false)))
	mux.Handle("GET /v1/execs/{id}/stream", s.Tenant("exec", s.Proxy(false)))
	mux.Handle("POST /v1/execs/{id}/stdin", s.Tenant("exec", s.Proxy(false)))
	mux.Handle("DELETE /v1/execs/{id}", s.Tenant("exec", s.Proxy(false)))

	// Tokens are checked here, so they are made and revoked here.
	mux.Handle("POST /v1/sandboxes/{id}/tokens", local)
	mux.Handle("DELETE /v1/sandboxes/{id}/tokens", local)

	// The tenant's account.
	mux.Handle("GET /v1/templates", local)
	mux.Handle("POST /v1/templates", s.Tenant(cell.APIKeyOnly, s.PutTemplate))
	mux.Handle("DELETE /v1/templates/{id}", s.Tenant(cell.APIKeyOnly, s.DeleteTemplate))
	mux.Handle("GET /v1/events", local)
	mux.Handle("GET /v1/usage", local)
	mux.Handle("GET /v1/usage/invoice", local)
	mux.Handle("GET /v1/usage/egress", local)
	mux.Handle("GET /v1/plan", local)
	mux.Handle("POST /v1/keys", local)
	mux.Handle("GET /v1/keys", local)
	mux.Handle("DELETE /v1/keys/{id}", local)
	mux.Handle("GET /v1/nodes", s.Tenant(cell.APIKeyOnly, s.ListNodes))

	// The operator.
	mux.Handle("POST /v1/admin/orgs", local)
	mux.Handle("GET /v1/admin/orgs", local)
	mux.Handle("POST /v1/admin/orgs/{id}/suspend", local)
	mux.Handle("PUT /v1/admin/orgs/{id}/quota", local)
	mux.Handle("PUT /v1/admin/orgs/{id}/plan", local)
	mux.Handle("GET /v1/admin/orgs/{id}/quota", local)
	mux.Handle("GET /v1/admin/orgs/{id}/plan", local)
	mux.Handle("GET /v1/admin/orgs/{id}/invoice", local)
	mux.Handle("GET /v1/admin/orgs/{id}/invoices", local)
	mux.Handle("POST /v1/admin/projects", local)
	mux.Handle("GET /v1/admin/projects", local)
	mux.Handle("POST /v1/admin/keys", local)
	mux.Handle("GET /v1/admin/keys", local)
	mux.Handle("DELETE /v1/admin/keys/{id}", local)
	mux.Handle("POST /v1/admin/plans", local)
	mux.Handle("GET /v1/admin/plans", local)
	mux.Handle("GET /v1/admin/audit", local)
	mux.Handle("GET /v1/admin/overview", local)
	mux.Handle("GET /v1/admin/sandboxes", local)
	mux.Handle("POST /v1/admin/images", s.Admin(s.ImagesOnNodes))
	mux.Handle("GET /v1/admin/images", s.Admin(s.ImagesOnNodes))
	mux.Handle("DELETE /v1/admin/images/{id}", s.Admin(s.ImagesOnNodes))
	mux.Handle("GET /v1/admin/nodes", s.Admin(s.AdminListNodes))
	mux.Handle("POST /v1/admin/nodes/{id}/drain", s.Admin(s.DrainNode))
	mux.Handle("DELETE /v1/admin/nodes/{id}", s.Admin(s.RemoveNode))
	mux.Handle("POST /v1/admin/enroll-tokens", s.Admin(s.CreateEnrollToken))
	mux.Handle("GET /v1/admin/enroll-tokens", s.Admin(s.ListEnrollTokens))
	mux.Handle("DELETE /v1/admin/enroll-tokens/{id}", s.Admin(s.DeleteEnrollToken))

	// Nodes.
	mux.Handle("POST /v1/node/enroll", http.HandlerFunc(s.EnrollNode))
	mux.Handle("POST /v1/node/renew", s.FromNode(s.RenewNode))
	mux.Handle("POST /v1/node/heartbeat", s.FromNode(s.NodeHeartbeat))
	mux.Handle("POST /v1/node/report", s.FromNode(s.NodeReport))
	return mux
}
