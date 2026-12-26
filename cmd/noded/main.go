// Command noded is the substrate node agent (plan §5.3): one static binary
// that supervises VMMs, programs networking, serves the v1 REST API in
// standalone mode, and dials out to a control-plane cell in fleet mode.
//
//	main.go         command line
//	node.go         start-up order and what a running node consists of
//	datadir.go      data directory: permissions, lock, database files
//	bootstrap.go    first organisation and key
//	driver.go       isolation driver
//	agent.go        guest agent binary
//	machines.go     what survived the last process; capacity
//	network.go      per-sandbox networking
//	servers.go      API and metrics listeners
//	gateway.go      preview listener
//	resolver.go     preview routes
//	metering.go     usage samples, egress quota, abuse signals
//	maintenance.go  retention, metric history
//	invoices.go     monthly invoices
//	backup.go       scheduled backups
//	backupcmd.go    noded backup
//	restore.go      noded restore
//	shutdown.go     drain order and budgets
//	celllink.go     identity in a fleet; the connection to the cell
//	cell.go         reporting to the cell and doing what it says
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"syscall"

	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/store"
)

func main() { os.Exit(command(os.Args[1:])) }

func command(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if len(args) > 0 {
		switch args[0] {
		case "backup":
			return backupCommand(ctx, args[1:], os.Stdout, os.Stderr)
		case "restore":
			return restoreCommand(ctx, args[1:], os.Stdout, os.Stderr)
		}
	}
	args, allowNewer := takeFlag(args, "--allow-newer-schema")
	cfg, code := config.FromCommandLine("noded", args, config.LoadNode, os.Stdout, os.Stderr)
	if cfg == nil {
		return code
	}
	log := logging.New(cfg.Log.Level)
	if err := run(ctx, cfg, log, store.OpenOptions{AllowNewerSchema: allowNewer}); err != nil {
		fmt.Fprintln(os.Stderr, "noded:", err)
		return 1
	}
	return 0
}

// takeFlag removes an on/off flag that only noded has from the arguments it
// shares with the cell. The flag runs an older noded on a database that a newer
// one has migrated, for a rollback without restoring a backup.
func takeFlag(args []string, name string) ([]string, bool) {
	i := slices.Index(args, name)
	if i < 0 {
		return args, false
	}
	return slices.Delete(slices.Clone(args), i, i+1), true
}
