package firecracker

import (
	"context"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// counters returns the driver's non-zero series as "family/label": value.
func counters(t *testing.T) map[string]float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, f := range families {
		name := strings.TrimPrefix(f.GetName(), "substrate_")
		switch name {
		case "sandbox_starts_total", "sandbox_stops_total", "driver_errors_total", "agent_reconnects_total":
		default:
			continue
		}
		for _, m := range f.GetMetric() {
			key, tier := name, ""
			for _, l := range m.GetLabel() {
				if l.GetName() == "tier" {
					tier = l.GetValue()
				} else {
					key += "/" + l.GetValue()
				}
			}
			if tier == "hv" {
				out[key] = m.GetCounter().GetValue()
			}
		}
	}
	return out
}

func TestDriverCounters(t *testing.T) {
	const starts, stops, errs = "sandbox_starts_total/", "sandbox_stops_total/", "driver_errors_total/"
	ctx := context.Background()
	for name, tc := range map[string]struct {
		do   func(e *env)
		want map[string]float64
	}{
		"killed once": {func(e *env) {
			m := e.create("sb_count00000001")
			for range 2 {
				if err := m.Kill(); err != nil {
					t.Fatal(err)
				}
			}
		}, map[string]float64{starts + "ok": 1, stops + "killed": 1}},
		"crash": {func(e *env) {
			m := e.create("sb_count00000001")
			sigkill(t, pidOf(t, m))
			e.eventually("Done", func() bool { return isDone(m) })
		}, map[string]float64{starts + "ok": 1, stops + "exited": 1}},
		"pause and resume": {func(e *env) {
			ref := e.pause(e.create("sb_count00000001"))
			if err := e.mustRestore("sb_count00000001", ref).Kill(); err != nil {
				t.Fatal(err)
			}
		}, map[string]float64{starts + "ok": 2, stops + "paused": 1, stops + "killed": 1}},
		"failed pause": {func(e *env) {
			m := e.create("sb_count00000001")
			e.inject("fail-snapshot")
			if _, err := m.Pause(ctx, ""); err == nil {
				t.Fatal("pause succeeded")
			}
			// The guest runs again, so what ends it now is not the pause.
			sigkill(t, pidOf(t, m))
			e.eventually("Done", func() bool { return isDone(m) })
		}, map[string]float64{starts + "ok": 1, errs + "pause": 1, stops + "exited": 1}},
		// The second attempt finds the image spent and boots the disk: one start.
		"failed resume, then a cold boot": {func(e *env) {
			ref := e.pause(e.create("sb_count00000001"))
			stop := e.inject("fail-resume")
			if _, err := e.restore("sb_count00000001", ref); err == nil {
				t.Fatal("restore succeeded")
			}
			stop()
			if err := e.mustRestore("sb_count00000001", ref).Kill(); err != nil {
				t.Fatal(err)
			}
		}, map[string]float64{starts + "ok": 2, starts + "error": 1, errs + "resume": 1, stops + "paused": 1, stops + "killed": 1}},
		"failed load": {func(e *env) {
			ref := e.pause(e.create("sb_count00000001"))
			e.inject("fail-load")
			if _, err := e.restore("sb_count00000001", ref); err == nil {
				t.Fatal("restore succeeded")
			}
		}, map[string]float64{starts + "ok": 1, starts + "error": 1, errs + "snapshot_load": 1, stops + "paused": 1}},
		"failed reseed": {func(e *env) {
			ref := e.pause(e.create("sb_count00000001"))
			e.inject("guest-bad-reseed")
			if _, err := e.restore("sb_count00000001", ref); err == nil {
				t.Fatal("restore succeeded")
			}
		}, map[string]float64{starts + "ok": 1, starts + "error": 1, errs + "reseed": 1, stops + "paused": 1}},
		"failed launch":   {failedCreate(t, "die-at-start"), map[string]float64{starts + "error": 1, errs + "launch": 1}},
		"no agent":        {failedCreate(t, "guest-down"), map[string]float64{starts + "error": 1, errs + "agent_connect": 1}},
		"agent is silent": {failedCreate(t, "guest-mute"), map[string]float64{starts + "error": 1, errs + "handshake": 1}},
		"failed kill": {func(e *env) {
			m := &machine{drv: e.d, spec: e.spec("sb_count00000001"), proc: unkillable(), log: e.d.log, done: make(chan struct{})}
			if err := m.Kill(); err == nil {
				t.Fatal("kill succeeded")
			}
		}, map[string]float64{errs + "kill": 1}},
		"failed cleanup": {func(e *env) {
			if err := e.d.Cleanup(ctx, "../x"); err == nil {
				t.Fatal("cleanup succeeded")
			}
		}, map[string]float64{errs + "delete": 1}},
		"agent reconnects": {func(e *env) {
			m := e.create("sb_count00000001")
			old := m.session()
			stop := e.inject("drop-guest")
			<-old.Done()
			stop()
			e.eventually("a new session", func() bool { return m.session() != old })
			if err := m.Kill(); err != nil {
				t.Fatal(err)
			}
		}, map[string]float64{starts + "ok": 1, "agent_reconnects_total": 1, stops + "killed": 1}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.eventually("machines of earlier tests to end", func() bool { return supervisors() == 0 })
			before := counters(t)
			tc.do(e)
			got := counters(t)
			for key, n := range before {
				got[key] -= n
			}
			maps.DeleteFunc(got, func(_ string, n float64) bool { return n == 0 })
			if !maps.Equal(got, tc.want) {
				t.Errorf("counted %v, want %v", got, tc.want)
			}
		})
	}
}

func failedCreate(t *testing.T, fault string) func(e *env) {
	return func(e *env) {
		e.d.guestWait = 300 * time.Millisecond
		e.inject(fault)
		if _, err := e.d.Create(context.Background(), e.spec("sb_count00000001")); err == nil {
			t.Fatal("create succeeded")
		}
	}
}
