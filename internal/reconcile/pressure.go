package reconcile

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// MemoryReading is the state of the host's memory.
type MemoryReading struct {
	TotalMiB     int
	AvailableMiB int
	// StallPercent is the share of the last 10s in which every task was waiting
	// for memory; 0 on kernels without pressure information.
	StallPercent float64
}

// PressureConfig tunes WatchMemory. Zero values take the defaults.
type PressureConfig struct {
	MinAvailableMiB int           // default: 10% of total
	Interval        time.Duration // default: 1s
	Cooldown        time.Duration // between two pauses, default: 10s
	Read            func() (MemoryReading, error)
}

// stallThreshold is the StallPercent that counts as pressure when memory is
// already getting low.
const stallThreshold = 20.0

// WatchMemory relieves memory pressure until ctx ends: it pauses one sandbox per
// cooldown and refuses new starts while the host is short. On tiers without
// pause, refusing is all it can do. Run it once, in its own goroutine.
func (s *Supervisor) WatchMemory(ctx context.Context, cfg PressureConfig) {
	if cfg.Interval <= 0 {
		cfg.Interval = time.Second
	}
	if cfg.Cooldown <= 0 {
		cfg.Cooldown = 10 * time.Second
	}
	if cfg.Read == nil {
		cfg.Read = ReadMemory
	}
	t := time.NewTicker(cfg.Interval)
	defer t.Stop()
	var w pressureState
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.checkMemory(ctx, cfg, &w)
		}
	}
}

type pressureState struct {
	lastPause time.Time
	readError bool
}

func (s *Supervisor) checkMemory(ctx context.Context, cfg PressureConfig, w *pressureState) {
	r, err := cfg.Read()
	if err != nil {
		// Keep the last verdict: not knowing is no reason to admit more.
		if !w.readError {
			s.log.Error("cannot read host memory; pressure protection is not working", "err", err.Error())
		}
		w.readError = true
		return
	}
	w.readError = false

	floor := cfg.MinAvailableMiB
	if floor <= 0 {
		floor = r.TotalMiB / 10
	}
	// Stalls alone are not enough. A tenant thrashing inside its own limit also
	// raises them, and must not get its neighbours paused.
	short := r.AvailableMiB < floor || (r.AvailableMiB < 2*floor && r.StallPercent >= stallThreshold)
	if s.pressure.Swap(short) != short {
		s.log.Warn("memory pressure changed", "under_pressure", short, "available_mib", r.AvailableMiB, "floor_mib", floor)
	}
	now := s.nowFn()
	if !short || !s.CanPause() || (!w.lastPause.IsZero() && now.Sub(w.lastPause) < cfg.Cooldown) {
		return
	}
	if s.PressurePause(ctx) {
		w.lastPause = now
	}
}

// PressurePause pauses the least recently used live sandbox: pausing loses
// nothing, while the kernel's OOM killer would pick a victim of its own. It
// reports whether it paused one. Sandboxes in use are never chosen.
//
// Selection only reads memory. A query for every running row at the moment the
// host runs out would add to the problem.
func (s *Supervisor) PressurePause(ctx context.Context) bool {
	type candidate struct {
		id     string
		row    int64
		create time.Time
	}
	s.mu.RLock()
	candidates := make([]candidate, 0, len(s.live))
	for id, e := range s.live {
		if e.m.Caps().Pause && !e.stopping {
			candidates = append(candidates, candidate{id, e.lastActivityMS, e.createdAt})
		}
	}
	s.mu.RUnlock()

	now := s.nowFn()
	victim, oldest := "", now
	for _, c := range candidates {
		// A running exec makes the last activity "now", so it is never before.
		if last := s.lastActive(c.id, c.row, c.create); last.Before(oldest) && s.pauses.ready(c.id, now) {
			victim, oldest = c.id, last
		}
	}
	if victim == "" {
		return false
	}
	// Bounds the wait for its lock only: a sandbox in the middle of something
	// else must not hold up the watcher.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := s.pause(ctx, victim, "memory_pressure", nil); err != nil {
		s.log.Warn("pause under memory pressure failed", "sandbox", victim, "err", err.Error())
		return false
	}
	return true
}

// ReadMemory reads the host's memory state from /proc.
func ReadMemory() (MemoryReading, error) {
	info, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return MemoryReading{}, err
	}
	r, err := parseMeminfo(string(info))
	if err != nil {
		return MemoryReading{}, err
	}
	psi, err := os.ReadFile("/proc/pressure/memory")
	if err != nil {
		return r, nil // optional: the kernel may be built or booted without it
	}
	r.StallPercent = parseStall(string(psi))
	return r, nil
}

func parseMeminfo(s string) (MemoryReading, error) {
	kb := map[string]int{}
	for sc := bufio.NewScanner(strings.NewReader(s)); sc.Scan(); {
		name, rest, _ := strings.Cut(sc.Text(), ":")
		if name != "MemTotal" && name != "MemAvailable" {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), "kB")))
		if err != nil {
			return MemoryReading{}, fmt.Errorf("meminfo %s: %w", name, err)
		}
		kb[name] = n
	}
	if len(kb) != 2 {
		return MemoryReading{}, errors.New("meminfo: MemTotal or MemAvailable is missing")
	}
	return MemoryReading{TotalMiB: kb["MemTotal"] >> 10, AvailableMiB: kb["MemAvailable"] >> 10}, nil
}

// parseStall returns avg10 of the "full" line, or 0 if there is none.
func parseStall(s string) float64 {
	for _, line := range strings.Split(s, "\n") {
		rest, ok := strings.CutPrefix(line, "full avg10=")
		if !ok {
			continue
		}
		v, _, _ := strings.Cut(rest, " ")
		pct, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return 0
		}
		return pct
	}
	return 0
}
