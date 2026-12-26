package main

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/vmm"
	fc "github.com/substrate-sh/substrate/internal/vmm/firecracker"
	gvisordrv "github.com/substrate-sh/substrate/internal/vmm/gvisor"
	procdrv "github.com/substrate-sh/substrate/internal/vmm/process"
)

// Without this, noded would sweep away the files of every sandbox at each start;
// see recoverMachines.
var _ recoverer = (*gvisordrv.Driver)(nil)

const netnsDir = "/var/run/netns"

func buildDriver(ctx context.Context, cfg *config.Config, log *logging.Logger) (vmm.Driver, error) {
	debug := func(msg string, kv ...any) { log.Debug(msg, kv...) }
	if cfg.Driver.Name == "firecracker" {
		return fc.NewDriver(fc.Config{
			FirecrackerBin: cfg.Driver.FirecrackerBin,
			JailerBin:      cfg.Driver.JailerBin,
			JailBaseDir:    cfg.Node.JailDir,
			NetnsDir:       netnsDir,
			TemplateRoots:  cfg.Driver.TemplateRoots,
			KernelImage:    cfg.Driver.KernelImage,
			Log:            log,
		}), nil
	}

	// The other tiers share the substrate-shim agent; only containment differs.
	agent, err := agentBinary(ctx, cfg, log)
	if err != nil {
		return nil, err
	}
	switch cfg.Driver.Name {
	case "gvisor":
		return gvisordrv.NewDriver(gvisordrv.Config{
			RunscBin:       cfg.Driver.RunscBin,
			ShimBin:        agent,
			StateDir:       filepath.Join(cfg.Node.DataDir, "gvisor-state"),
			BundleDir:      filepath.Join(cfg.Node.DataDir, "gvisor"),
			TemplateDir:    filepath.Join(cfg.Node.DataDir, "gvisor-templates"),
			DiskDir:        filepath.Join(cfg.Node.DataDir, "gvisor-disks"),
			DiskReserveMiB: minFreeDiskMiB,
			DiskOvercommit: cfg.Driver.GvisorDiskOvercommitRatio,
			SockDir:        cfg.Driver.GvisorSockDir,
			Platform:       cfg.Driver.GvisorPlatform,
			RefuseOldRunsc: !cfg.Driver.GvisorKeepOldRunsc,
			OverlaySizeMiB: cfg.Driver.GvisorOverlaySizeMiB,
			TemplateRoots:  cfg.Driver.TemplateRoots,
			DNS:            cfg.Network.DNSServers,
			Log:            debug,
			Warn:           func(msg string, kv ...any) { log.Warn(msg, kv...) },
		}), nil
	case "process":
		if err := checkSocketPath(cfg.Node.DataDir); err != nil {
			return nil, err
		}
		d := procdrv.NewDriver(agent, procdrv.WithTemplateRoots(cfg.Driver.TemplateRoots...),
			procdrv.WithSandboxRoot(filepath.Join(cfg.Node.DataDir, "sandboxes")))
		d.SetLogger(debug)
		d.SetWarnLogger(func(msg string, kv ...any) { log.Warn(msg, kv...) })
		return d, nil
	default:
		// Falling back to a tier would mean running tenants without isolation.
		return nil, fmt.Errorf("unknown driver %q", cfg.Driver.Name)
	}
}

// checkSocketPath fails at boot what would otherwise fail every create with an
// agent that never appears: Linux limits a unix socket path to 107 bytes.
func checkSocketPath(dataDir string) error {
	const limit = 107
	sock := filepath.Join(dataDir, "sandboxes", "sb_0123456789abc", "agent.sock")
	if len(sock) > limit {
		return fmt.Errorf("node.data_dir is %d characters too long for the agent sockets below it", len(sock)-limit)
	}
	return nil
}

// checkDriver refuses to start a node whose runtime is missing. It would report
// healthy, be sent work, and fail every create.
func checkDriver(ctx context.Context, drv vmm.Driver) error {
	r, ok := drv.(vmm.Readier)
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := r.Ready(ctx); err != nil {
		return fmt.Errorf("driver %s cannot run sandboxes here: %w", drv.Name(), err)
	}
	return nil
}
