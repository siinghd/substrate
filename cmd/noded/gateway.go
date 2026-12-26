package main

import (
	"context"
	"fmt"
	"net/http"

	"github.com/substrate-sh/substrate/internal/gateway"
	"github.com/substrate-sh/substrate/internal/metrics"
)

// Previews are public and mostly unauthenticated. The limit is per visitor
// address and generous, because an office may share one.
const (
	gatewayRPS   = 200
	gatewayBurst = 400
)

func (n *node) buildGateway() error {
	cfg := n.cfg
	if !cfg.Gateway.Enabled {
		return nil
	}
	proxies, err := metrics.ParsePrefixes(cfg.API.TrustedProxies)
	if err != nil {
		return fmt.Errorf("api.trusted_proxies: %w", err)
	}
	if (cfg.Gateway.TLSCert == "") != (cfg.Gateway.TLSKey == "") {
		return fmt.Errorf("gateway.tls_cert and gateway.tls_key must be set together")
	}
	if cfg.Gateway.TLSCert != "" {
		// Serve would report this too, but only after the node had called itself ready.
		if _, err := gateway.TLSConfig(cfg.Gateway.TLSCert, cfg.Gateway.TLSKey, nil); err != nil {
			return fmt.Errorf("gateway: %w", err)
		}
	}
	var guestIP func(string) (string, bool)
	if n.net != nil {
		guestIP = n.net.GuestIP
	}
	n.gw = gateway.New(newStoreResolver(n.st, cfg, n.log, guestIP),
		cfg.Gateway.BaseDomain, cfg.Gateway.TLSCert, cfg.Gateway.TLSKey,
		gateway.WithResume(n.sup.Wake),
		gateway.WithActivity(n.sup.Touch),
		gateway.WithPublicURL(cfg.Gateway.PublicURL),
		gateway.WithTrustedProxies(proxies),
		gateway.WithWarn(func(msg string, kv ...any) { n.log.Warn(msg, kv...) }),
	)
	return nil
}

func (n *node) gatewayHandler() http.Handler {
	// buildGateway has already refused a list that does not parse.
	proxies, _ := metrics.ParsePrefixes(n.cfg.API.TrustedProxies)
	key := func(r *http.Request) string { return metrics.ClientKey(r, proxies) }
	return limitVisitors(metrics.NewRateLimiter(gatewayRPS, gatewayBurst), key, paceBody(n.gw, bodyStall))
}

// limitVisitors is not metrics.RateLimitMiddleware, which lets paths such as
// /metrics through: on a preview host those belong to the tenant's own site and
// would be a way around the limit.
//
// It is the outermost handler, so that a refused request costs next to nothing.
func limitVisitors(limiter *metrics.RateLimiter, key func(*http.Request) string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !limiter.Allow(key(r)) {
			metrics.WriteRateLimited(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type routeCache interface {
	Invalidate(sandboxID string, port int)
	InvalidateSandbox(sandboxID string)
}

// routeChanged makes the gateway forget a route, and cut the connections
// already open through it. Port 0 means every port of the sandbox.
func routeChanged(gw routeCache) func(sandboxID string, port int) {
	return func(sandboxID string, port int) {
		if port == 0 {
			gw.InvalidateSandbox(sandboxID)
			return
		}
		gw.Invalidate(sandboxID, port)
	}
}

// suspendOrg is how automation suspends an organisation.
func (n *node) suspendOrg(ctx context.Context, orgID, reason string) error {
	if err := n.st.SetOrgSuspended(ctx, orgID, true, reason); err != nil {
		return err
	}
	// Stops the sandboxes and, through the route hook, cuts open previews.
	n.api.OrgSuspensionChanged(ctx, orgID)
	return nil
}
