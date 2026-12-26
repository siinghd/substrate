package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
)

// envVar binds one environment variable to a setting. key is the YAML key it
// overrides, or empty for a value that may only come from the environment.
type envVar struct {
	name string
	key  string
	dst  any // *string or *int
}

func envVars(cfg *Config) []envVar {
	return []envVar{
		{"SUBSTRATE_MODE", "mode", &cfg.Mode},
		{"SUBSTRATE_NODE_ID", "node.id", &cfg.Node.ID},
		{"SUBSTRATE_ADVERTISE_ADDR", "node.advertise_addr", &cfg.Node.AdvertiseAddr},
		{"SUBSTRATE_REGION", "node.region", &cfg.Node.Region},
		{"SUBSTRATE_DATA_DIR", "node.data_dir", &cfg.Node.DataDir},
		{"SUBSTRATE_LISTEN", "api.listen", &cfg.API.Listen},
		{"SUBSTRATE_JWT_SECRET", "", &cfg.API.JWTSecret},
		{"SUBSTRATE_ADMIN_KEY", "", &cfg.API.AdminKey},
		{"SUBSTRATE_API_KEY", "", &cfg.API.BootstrapKey},
		{"SUBSTRATE_DRIVER", "driver.name", &cfg.Driver.Name},
		{"SUBSTRATE_FIRECRACKER_BIN", "driver.firecracker_bin", &cfg.Driver.FirecrackerBin},
		{"SUBSTRATE_JAILER_BIN", "driver.jailer_bin", &cfg.Driver.JailerBin},
		{"SUBSTRATE_KERNEL_IMAGE", "driver.kernel_image", &cfg.Driver.KernelImage},
		{"SUBSTRATE_NODE_BLOCK", "network.node_block_cidr", &cfg.Network.NodeBlockCIDR},
		{"SUBSTRATE_GATEWAY_LISTEN", "gateway.listen", &cfg.Gateway.Listen},
		{"SUBSTRATE_GATEWAY_DOMAIN", "gateway.base_domain", &cfg.Gateway.BaseDomain},
		{"SUBSTRATE_DB_URL", "cell.database_url", &cfg.Cell.DatabaseURL},
		{"SUBSTRATE_CELL_HTTP", "cell.listen_http", &cfg.Cell.ListenHTTP},
		{"SUBSTRATE_CELL_NODES", "cell.listen_nodes", &cfg.Cell.ListenNodes},
		{"SUBSTRATE_CELL_URL", "", &cfg.Cell.URL},
		{"SUBSTRATE_ENROLL_TOKEN", "", &cfg.Cell.EnrollToken},
		{"SUBSTRATE_NODE_SECRET", "", &cfg.Cell.NodeSecret},
		{"SUBSTRATE_IDLE_PAUSE_SECS", "limits.default_idle_pause_secs", &cfg.Limits.DefaultIdlePauseSecs},
		{"SUBSTRATE_MAX_SB_PER_PROJECT", "limits.max_sandboxes_per_project", &cfg.Limits.MaxSandboxesPerProject},
	}
}

// removedEnv once set keys that nothing read. An environment has no unknown-key
// check, so they are named here to fail like their YAML counterparts.
var removedEnv = []string{"SUBSTRATE_PUBLIC_BASE_URL", "SUBSTRATE_CACHE_GB",
	// Nodes get credentials of their own at enrolment, and the enrolment token
	// says whose machine it is.
	"SUBSTRATE_NODE_API_KEY", "SUBSTRATE_BYO"}

// switchEnv are on/off variables read directly by the binaries. Only "1" turns
// them on, so "true" would silently mean off.
var switchEnv = []string{"SUBSTRATE_INSECURE_DEV"}

func applyEnv(cfg *Config) error {
	var errs []error
	for _, name := range removedEnv {
		if os.Getenv(name) != "" {
			errs = append(errs, fmt.Errorf("%s has no effect and is no longer accepted; unset it", name))
		}
	}
	for _, name := range switchEnv {
		if v := os.Getenv(name); v != "" && v != "0" && v != "1" {
			errs = append(errs, fmt.Errorf("%s must be 0 or 1, got %q", name, v))
		}
	}
	for _, e := range envVars(cfg) {
		v := os.Getenv(e.name)
		if v == "" {
			continue
		}
		switch dst := e.dst.(type) {
		case *string:
			*dst = v
		case *int:
			n, err := strconv.Atoi(v)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s must be a whole number, got %q", e.name, v))
				continue
			}
			*dst = n
		}
	}
	return errors.Join(errs...)
}

// insecureDev reports whether the operator opted out of production checks.
func insecureDev() bool { return os.Getenv("SUBSTRATE_INSECURE_DEV") == "1" }
