// Package buildinfo exports the running version as a metric. It is separate
// from version so that the CLI and the guest agent do not link Prometheus.
package buildinfo

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/substrate-sh/substrate/internal/version"
)

// Register adds the gauge substrate_build_info, which is always 1.
func Register(r prometheus.Registerer) error {
	return r.Register(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Namespace: "substrate", Name: "build_info",
		Help:        "Always 1; the labels identify the running build.",
		ConstLabels: prometheus.Labels{"version": version.Version, "commit": version.Commit},
	}, func() float64 { return 1 }))
}
