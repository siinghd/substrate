package main

import (
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/logging"
)

func insecureDev() bool { return os.Getenv("SUBSTRATE_INSECURE_DEV") == "1" }

// agentBinary returns the guest agent for the gvisor and process tiers.
//
// The installed file is used where it is. Copying it into the data directory
// once left every sandbox on the old agent after an upgrade. In development,
// where nothing is installed, the agent is built from the source tree on every
// start; production never runs a compiler.
func agentBinary(ctx context.Context, cfg *config.Config, log *logging.Logger) (string, error) {
	path := cfg.Driver.AgentBin
	_, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) && insecureDev() && path == config.Defaults().Driver.AgentBin {
		path = filepath.Join(cfg.Node.DataDir, "artifacts", "substrate-shim")
		log.Info("building the guest agent from source (development only)", "path", path)
		err = buildAgent(ctx, path)
	}
	if err != nil {
		return "", fmt.Errorf("guest agent: %w; install substrate-shim and set driver.agent_bin to it", err)
	}
	if err := checkAgent(path, log); err != nil {
		return "", fmt.Errorf("driver.agent_bin %s: %w", path, err)
	}
	return path, nil
}

// checkAgent refuses a file that is not the agent. With anything else in its
// place, every create would wait 30 seconds for an agent that never connects.
func checkAgent(path string, log *logging.Logger) error {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return fmt.Errorf("not a substrate-shim binary: %w", err)
	}
	if !strings.HasSuffix(info.Path, "/cmd/shim") {
		return fmt.Errorf("this is %s, not substrate-shim", info.Path)
	}
	sum, err := fileSHA256(path)
	if err != nil {
		return err
	}
	revision := vcsRevision(info)
	log.Info("guest agent", "path", path, "sha256", sum, "revision", revision)
	if own, ok := debug.ReadBuildInfo(); ok {
		if mine := vcsRevision(own); mine != "" && revision != "" && mine != revision {
			log.Warn("noded and the guest agent are from different builds; install both from one release",
				"noded", mine, "agent", revision)
		}
	}
	return nil
}

func vcsRevision(info *debug.BuildInfo) string {
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" {
			return s.Value
		}
	}
	return ""
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func buildAgent(ctx context.Context, dest string) error {
	src, err := sourceTree()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	// Renamed into place: an agent that still runs keeps the file it has open.
	tmp := dest + ".new"
	cmd := exec.CommandContext(ctx, "go", "build", "-o", tmp, "./cmd/shim")
	cmd.Dir = src
	// The binary is mounted into tenant images, which may have no libc or loader.
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("go build ./cmd/shim: %w: %s", err, out)
	}
	return os.Rename(tmp, dest)
}

func sourceTree() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "cmd", "shim", "main.go")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("not installed, and noded was not started inside the source tree")
		}
		dir = parent
	}
}
