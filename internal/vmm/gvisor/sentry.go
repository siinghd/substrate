package gvisor

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// liveness is deliberately three-valued. Acting on "unknown" as if it were
// "gone" stops a healthy sandbox and everything running in it.
type liveness int

const (
	unknown liveness = iota
	running
	gone
)

// sentry identifies the sandbox's host process. The start time is part of the
// identity because the host reuses pids.
type sentry struct {
	pid       int
	startTime uint64 // clock ticks since boot; 0 if it could not be read
}

func newSentry(pid int) sentry {
	if pid <= 0 {
		return sentry{}
	}
	_, start, err := procStat(pid)
	if err != nil {
		start = 0
	}
	return sentry{pid: pid, startTime: start}
}

func (s sentry) liveness() liveness {
	if s.pid <= 0 || s.startTime == 0 {
		return unknown
	}
	state, start, err := procStat(s.pid)
	switch {
	case errors.Is(err, os.ErrNotExist), errors.Is(err, unix.ESRCH):
		return gone
	case err != nil:
		return unknown
	case start != s.startTime, state == 'Z', state == 'X':
		return gone
	default:
		return running
	}
}

// procStat reads the state and start time (fields 3 and 22) of a process.
func procStat(pid int) (state byte, start uint64, err error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, 0, err
	}
	// The command name may contain spaces and parentheses, so count fields
	// from the last closing one.
	f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
	if len(f) < 20 {
		return 0, 0, fmt.Errorf("malformed /proc/%d/stat", pid)
	}
	start, err = strconv.ParseUint(f[19], 10, 64)
	return f[0][0], start, err
}
