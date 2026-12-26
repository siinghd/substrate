package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/substrate-sh/substrate/internal/store"
)

// What all sandboxes of this node use together. The sampler reads it for
// billing anyway; without these the operator would have to ask the database.
var (
	countSandboxCPU = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: "substrate", Name: "sandbox_cpu_seconds_total",
		Help: "CPU time used by sandboxes",
	})
	gaugeSandboxMemory = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "substrate", Name: "sandbox_memory_bytes",
		Help: "Memory that running sandboxes use",
	})
	countSandboxNetwork = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "substrate", Name: "sandbox_network_bytes_total",
		Help: "Network traffic of sandboxes by direction (received | sent)",
	}, []string{"direction"})
	gaugeMemoryPromised = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "substrate", Name: "memory_promised_bytes",
		Help: "Memory promised to sandboxes that run or start",
	})
	gaugeMemorySchedulable = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "substrate", Name: "memory_schedulable_bytes",
		Help: "Memory that may be promised to sandboxes",
	})
)

// SetMemory reports how full the node is.
func SetMemory(promisedMiB, schedulableMiB int) {
	gaugeMemoryPromised.Set(float64(promisedMiB) * (1 << 20))
	gaugeMemorySchedulable.Set(float64(schedulableMiB) * (1 << 20))
}

// countUsage adds samples to the totals. A counter panics on a negative amount,
// and a wrong reading must not end the sampler that bills everybody.
func countUsage(batch []store.UsageSample) {
	for _, u := range batch {
		countSandboxCPU.Add(float64(max(u.CPUUS, 0)) / 1e6)
		countSandboxNetwork.WithLabelValues("received").Add(float64(max(u.RxBytes, 0)))
		countSandboxNetwork.WithLabelValues("sent").Add(float64(max(u.TxBytes, 0)))
	}
}
