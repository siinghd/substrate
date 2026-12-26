package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/substrate-sh/substrate/internal/config"
)

// F66: production has no Go toolchain, and must not use one if it does.
func TestAgentIsNeverBuiltInProduction(t *testing.T) {
	t.Setenv("SUBSTRATE_INSECURE_DEV", "")
	cfg := config.Defaults()
	cfg.Node.DataDir = t.TempDir()
	if _, err := os.Stat(cfg.Driver.AgentBin); err == nil {
		t.Skip("an agent is installed on this machine")
	}
	_, err := agentBinary(context.Background(), cfg, testLog())
	if err == nil || !strings.Contains(err.Error(), "driver.agent_bin") {
		t.Fatalf("err = %v, want one that names driver.agent_bin", err)
	}
}

// A path the operator chose is never replaced by a build, not even in development.
func TestMissingConfiguredAgentIsAnError(t *testing.T) {
	t.Setenv("SUBSTRATE_INSECURE_DEV", "1")
	cfg := config.Defaults()
	cfg.Node.DataDir = t.TempDir()
	cfg.Driver.AgentBin = filepath.Join(t.TempDir(), "substrate-shim")
	if path, err := agentBinary(context.Background(), cfg, testLog()); err == nil {
		t.Fatalf("used %s instead", path)
	}
}

// F125: whatever was at the staged path was used, even a script printing OLD.
func TestStaleAgentIsReplacedAndImpostorsRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the agent")
	}
	t.Setenv("SUBSTRATE_INSECURE_DEV", "1")
	cfg := config.Defaults()
	cfg.Node.DataDir = t.TempDir()
	if _, err := os.Stat(cfg.Driver.AgentBin); err == nil {
		t.Skip("an agent is installed on this machine")
	}
	stale := filepath.Join(cfg.Node.DataDir, "artifacts", "substrate-shim")
	if err := os.MkdirAll(filepath.Dir(stale), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, stale, "#!/bin/sh\necho OLD\n", 0o755)
	if err := checkAgent(stale, testLog()); err == nil {
		t.Error("a script passed for the agent")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := checkAgent(self, testLog()); err == nil {
		t.Error("another Go program passed for the agent")
	}

	path, err := agentBinary(context.Background(), cfg, testLog())
	if err != nil {
		t.Fatal(err)
	}
	if err := checkAgent(path, testLog()); err != nil {
		t.Fatalf("the stale agent is still in place: %v", err)
	}
}
