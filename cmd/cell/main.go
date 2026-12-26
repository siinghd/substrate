// Command cell is the hosted control plane: it keeps the tenants, the nodes and
// where each sandbox is in Postgres, and serves the v1 API for all of them.
//
//	main.go         command line, start-up and shutdown
//	routes.go       every route of the control plane
//	maintenance.go  backups, invoices, retention, metric history
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	stdlog "log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/substrate-sh/substrate/internal/api"
	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/cell"
	"github.com/substrate-sh/substrate/internal/cell/link"
	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/connlimit"
	"github.com/substrate-sh/substrate/internal/console"
	"github.com/substrate-sh/substrate/internal/gateway"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/store"
	"github.com/substrate-sh/substrate/internal/version/buildinfo"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(command(ctx, os.Args[1:]))
}

func command(ctx context.Context, args []string) int {
	if len(args) > 0 && args[0] == "generate-ca" {
		if err := generateCA(args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, "cell generate-ca:", err)
			return 1
		}
		return 0
	}
	cfg, code := config.FromCommandLine("cell", args, config.LoadCell, os.Stdout, os.Stderr)
	if cfg == nil {
		return code
	}
	if err := run(ctx, cfg, logging.New(cfg.Log.Level)); err != nil {
		fmt.Fprintln(os.Stderr, "cell:", err)
		return 1
	}
	return 0
}

// generateCA writes the CA of the connections between the cell and its nodes. It
// never replaces one: every node would have to enrol again.
func generateCA(args []string) error {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: cell generate-ca <directory>")
	}
	cert, key, err := link.GenerateCA(time.Now())
	if err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{{"node-ca.key", key, 0o600}, {"node-ca.crt", cert, 0o644}} {
		path := filepath.Join(args[0], f.name)
		out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, f.mode)
		if err != nil {
			return err
		}
		_, err = out.Write(f.data)
		if err := errors.Join(err, out.Close()); err != nil {
			return err
		}
		fmt.Println("wrote", path)
	}
	return nil
}

const (
	requestGraceMax = 30 * time.Second
	tasksGrace      = 5 * time.Second
	dbConnLifetime  = 30 * time.Minute

	// maxConns bounds the open connections of one public listener. The API and
	// the gateway have one each, so a flood of previews leaves the API reachable.
	maxConns = 8192
	// maxPreviewConnsPerAddr is one remote address's share of the gateway. A
	// browser opens about six, and an office behind one address still has room.
	maxPreviewConnsPerAddr = 256
	// maxAPIConnsPerAddr is far larger: over HTTP/1.1 a tenant's backend needs one
	// connection per output stream, and nodes report to this listener as well,
	// often many of them from one address.
	maxAPIConnsPerAddr = maxConns / 2
)

func run(ctx context.Context, cfg *config.Config, log *logging.Logger) error {
	st, err := store.OpenPostgres(cfg.Cell.DatabaseURL)
	if err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	defer st.Close()
	db, err := store.PostgresDB(st)
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(cfg.Cell.DBMaxConns)
	db.SetMaxIdleConns(cfg.Cell.DBMaxConns / 2)
	db.SetConnMaxLifetime(dbConnLifetime) // so that a database failover is noticed
	if err := bootstrap(ctx, st, cfg.API.BootstrapKey, log); err != nil {
		return fmt.Errorf("bootstrap: %w", err)
	}
	if err := recordPrices(ctx, cfg, log, st, time.Now()); err != nil {
		return err
	}
	if cfg.API.AdminKey == "" {
		log.Warn("SUBSTRATE_ADMIN_KEY is not set: the admin API is off, so no node or tenant can be added")
	}
	if cfg.Cell.EnrollToken != "" {
		log.Warn("SUBSTRATE_ENROLL_TOKEN is ignored on the cell: tokens are made with POST /v1/admin/enroll-tokens, one per node")
	}
	var ca *link.CA
	if cfg.Cell.NodeCACert != "" {
		if ca, err = link.LoadCA(cfg.Cell.NodeCACert, cfg.Cell.NodeCAKey); err != nil {
			return err
		}
	} else {
		log.Warn("cell.allow_plaintext_dev: traffic to nodes is NOT encrypted")
	}
	if err := buildinfo.Register(prometheus.DefaultRegisterer); err != nil {
		return err
	}

	records := api.NewServer(cfg, log, st, nil)
	local := records.Routes()
	srv, err := cell.NewServer(cfg, log, st, cell.NewRegistry(db), ca, local)
	if err != nil {
		return err
	}
	servers, err := listen(cfg, log, srv, records, local, ca)
	if err != nil {
		return err
	}

	tasks, stopTasks := context.WithCancel(context.Background())
	defer stopTasks()
	wait := startMaintenance(tasks, cfg, log, st, srv)

	failed := make(chan error, len(servers))
	for _, s := range servers {
		log.Info("listening", "server", s.name, "addr", s.ln.Addr().String())
		go func() {
			if err := s.serve(); !errors.Is(err, http.ErrServerClosed) {
				failed <- fmt.Errorf("%s server: %w", s.name, err)
			}
		}()
	}
	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case err = <-failed:
		log.Error("shutting down after a failure", "err", err.Error())
	}

	records.SetDraining(true)
	grace := min(time.Duration(cfg.API.ShutdownGraceSecs)*time.Second, requestGraceMax)
	drain, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	for _, s := range servers {
		// Streams and previews last as long as their clients like, so they are cut
		// when the time is up. Requests that change something go on in Close.
		if serr := s.http.Shutdown(drain); serr != nil {
			s.http.Close()
		}
	}
	stopTasks()
	end, cancelEnd := context.WithTimeout(context.Background(), tasksGrace)
	defer cancelEnd()
	srv.Close(end)
	if werr := records.Wait(end); werr != nil {
		log.Warn("background work did not finish", "err", werr.Error())
	}
	wait(end)
	log.Info("cell stopped")
	return err
}

type server struct {
	name string
	ln   net.Listener
	http *http.Server
}

func (s *server) serve() error {
	if s.http.TLSConfig != nil {
		return s.http.ServeTLS(s.ln, "", "")
	}
	return s.http.Serve(s.ln)
}

// listen takes every port before anything is served.
func listen(cfg *config.Config, log *logging.Logger, srv *cell.Server, records *api.Server, local http.Handler, ca *link.CA) (_ []*server, err error) {
	var all []*server
	defer func() {
		if err != nil {
			for _, s := range all {
				s.ln.Close()
			}
		}
	}()
	proxies, err := metrics.ParsePrefixes(cfg.API.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("api.trusted_proxies: %w", err)
	}
	// perAddr is 0 for a listener that is not public.
	add := func(name, addr, cert, key string, perAddr int, h http.Handler) (*server, error) {
		// No ReadTimeout or WriteTimeout: they would cut uploads and streams that
		// are working. Bodies are limited where they are read.
		s := &server{name: name, http: &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
			MaxHeaderBytes: 64 << 10, ErrorLog: stdlog.New(debugWriter{log, name}, "", 0)}}
		if cert != "" {
			tlsConfig, err := gateway.TLSConfig(cert, key, func(err error) {
				log.Error("certificate not reloaded; still serving the previous one", "server", name, "err", err.Error())
			})
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			s.http.TLSConfig = tlsConfig
		}
		var err error
		if s.ln, err = net.Listen("tcp", addr); err != nil {
			return nil, fmt.Errorf("%s listen: %w", name, err)
		}
		if perAddr > 0 {
			s.ln = connlimit.Listen(s.ln, connlimit.Limits{Total: maxConns, PerAddr: perAddr, Exempt: proxies,
				Refused: func(remote net.Addr, reason string) {
					log.Warn("refusing connections", "server", name, "reason", reason, "remote", remote.String(),
						"fix", "if this is your proxy, add it to api.trusted_proxies")
				}})
		}
		all = append(all, s)
		return s, nil
	}

	handler := metrics.RequestIDMiddleware(metrics.HTTPMiddleware(routes(srv, local)))
	apiServer, err := add("api", cfg.Cell.ListenHTTP, cfg.Cell.TLSCert, cfg.Cell.TLSKey, maxAPIConnsPerAddr, handler)
	if err != nil {
		return nil, err
	}
	if tlsConfig := apiServer.http.TLSConfig; tlsConfig != nil && ca != nil {
		// Tenants have no certificate. The node routes insist on one.
		tlsConfig.ClientAuth, tlsConfig.ClientCAs = tls.VerifyClientCertIfGiven, ca.Pool
	}
	if cfg.Gateway.Enabled {
		if _, err := add("gateway", cfg.Gateway.Listen, cfg.Gateway.TLSCert, cfg.Gateway.TLSKey, maxPreviewConnsPerAddr, srv.Preview()); err != nil {
			return nil, err
		}
	}
	if cfg.API.MetricsListen != "" {
		mux := http.NewServeMux()
		mux.Handle("/metrics", records.MetricsHandler())
		if _, err := add("metrics", cfg.API.MetricsListen, "", "", 0, mux); err != nil {
			return nil, err
		}
	}
	if cfg.API.ConsoleListen != "" {
		if _, err := add("console", cfg.API.ConsoleListen, "", "", 0, console.Handler(handler)); err != nil {
			return nil, err
		}
	}
	return all, nil
}

// debugWriter keeps net/http's messages in the JSON log. Most are failed TLS
// handshakes of scanners.
type debugWriter struct {
	log  *logging.Logger
	name string
}

func (w debugWriter) Write(p []byte) (int, error) {
	w.log.Debug("http server", "server", w.name, "msg", strings.TrimSpace(string(p)))
	return len(p), nil
}

// bootstrap creates the first organisation, project and key on an empty database.
// Several replicas may do this at once.
func bootstrap(ctx context.Context, st store.Store, key string, log *logging.Logger) error {
	if key == "" {
		orgs, err := st.ListOrgsPage(ctx, store.Page{Limit: 1})
		if err == nil && len(orgs) == 0 {
			log.Info("there is no tenant yet; create one with POST /v1/admin/orgs")
		}
		return err
	}
	now := time.Now()
	hash := auth.HashKey(key)
	created, err := st.Bootstrap(ctx, &store.Org{ID: "org_cell", Name: "cell", CreatedAt: now},
		&store.Project{ID: "prj_cell", OrgID: "org_cell", Name: "default", MaxSandboxes: 1000, CreatedAt: now},
		&store.APIKey{ID: "k_cell", OrgID: "org_cell", ProjectID: "prj_cell", Kind: "org", KeyHash: hash, CreatedAt: now})
	if err != nil {
		return err
	}
	if created {
		log.Info("created the first organisation and API key", "org", "org_cell", "project", "prj_cell")
		return nil
	}
	k, err := st.GetAPIKeyByHash(ctx, hash)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err != nil || !k.Active(now) {
		log.Warn("SUBSTRATE_API_KEY matches no active key and is ignored: the cell already has tenants",
			"fix", "issue a key with POST /v1/admin/keys and unset the variable")
	}
	return nil
}
