package reconcile

import (
	"errors"
	"fmt"
	"syscall"

	"github.com/substrate-sh/substrate/internal/store"
)

// errNoMemory is an ErrNoCapacity that ends when other sandboxes give memory back.
var errNoMemory = fmt.Errorf("%w: not enough memory", ErrNoCapacity)

// Capacity describes what this node may promise to sandboxes.
type Capacity struct {
	TotalMiB   int // 0 = read MemTotal from the host
	ReserveMiB int // kept back for the host and the node agent
	// OvercommitRatio multiplies the rest. It is ignored on tiers that cannot
	// pause, because nothing there can give memory back.
	OvercommitRatio float64
	// MinFreeDiskMiB refuses sandboxes that have no disk yet while the data
	// directory has less than this free. 0 disables the check.
	MinFreeDiskMiB int
}

// SetCapacity turns on admission control. Call it at wiring time, before
// anything starts; without it the supervisor admits everything.
func (s *Supervisor) SetCapacity(c Capacity) error {
	if c.TotalMiB <= 0 {
		r, err := ReadMemory()
		if err != nil {
			return fmt.Errorf("node memory is not configured and cannot be read: %w", err)
		}
		c.TotalMiB = r.TotalMiB
	}
	if !s.CanPause() || !(c.OvercommitRatio > 1) {
		c.OvercommitRatio = 1
	}
	schedulable := int(float64(c.TotalMiB-c.ReserveMiB) * c.OvercommitRatio)
	if schedulable <= 0 {
		return fmt.Errorf("no memory left for sandboxes: total %d MiB, reserve %d MiB", c.TotalMiB, c.ReserveMiB)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.capacity, s.schedulableMiB = c, schedulable
	return nil
}

// Capacity returns the capacity in effect: the probed total, and the ratio this
// tier actually honours. A node must report these to its cell, not its raw
// configuration.
func (s *Supervisor) Capacity() Capacity {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.capacity
}

// SchedulableMiB is the sandbox memory this node accepts in total; 0 means no
// limit is set.
func (s *Supervisor) SchedulableMiB() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.schedulableMiB
}

// ReservedMiB is the memory promised to sandboxes that run or are starting.
func (s *Supervisor) ReservedMiB() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.reservedLocked()
}

func (s *Supervisor) reservedLocked() int {
	sum := 0
	for _, mib := range s.reserved {
		sum += mib
	}
	for _, set := range []map[string]*liveMachine{s.live, s.doomed} {
		for id, e := range set {
			if _, counted := s.reserved[id]; !counted {
				sum += e.memMiB
			}
		}
	}
	return sum
}

// admit reserves memory for a start. The reservation lasts until release, by
// which time a started machine counts for itself.
func (s *Supervisor) admit(sb *store.Sandbox) (release func(), err error) {
	s.mu.RLock()
	_, held := s.reserved[sb.ID]
	floor := s.capacity.MinFreeDiskMiB
	s.mu.RUnlock()
	if held {
		return func() {}, nil // Snapshot kept this sandbox's place
	}
	if s.pressure.Load() {
		return nil, fmt.Errorf("%w: the node is short of it", errNoMemory)
	}
	if floor > 0 && !sb.DiskInitialised {
		free, err := s.freeDiskMiB(s.dataDir)
		if err != nil {
			return nil, fmt.Errorf("check free disk: %w", err)
		}
		if free < floor {
			return nil, fmt.Errorf("%w: the node is short of disk", ErrNoCapacity)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.schedulableMiB > 0 && sb.MemMiB > s.schedulableMiB {
		return nil, fmt.Errorf("%w: %d MiB are more than all memory for sandboxes", ErrNoCapacity, sb.MemMiB)
	}
	if s.schedulableMiB > 0 && s.reservedLocked()+sb.MemMiB > s.schedulableMiB {
		return nil, fmt.Errorf("%w for %d MiB", errNoMemory, sb.MemMiB)
	}
	return s.reserveLocked(sb.ID, sb.MemMiB), nil
}

func (s *Supervisor) reserveLocked(id string, memMiB int) (release func()) {
	s.reserved[id] = memMiB
	return func() {
		s.mu.Lock()
		delete(s.reserved, id)
		s.mu.Unlock()
	}
}

func freeDiskMiB(path string) (int, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	if st.Bsize <= 0 {
		return 0, errors.New("statfs: invalid block size")
	}
	return int(st.Bavail * uint64(st.Bsize) >> 20), nil
}
