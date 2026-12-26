package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// bindToOwner makes the agent exit when its owner does. On the process tier the
// sandbox is only this process and its children, so nothing else would ever stop
// them once the node agent is gone.
//
// The owner holds the write end of our stdin and never writes to it. The kernel
// closes it however the owner dies, SIGKILL included, which neither a signal
// handler nor a connection timeout can promise. (A parent-death signal cannot
// either: it fires when the parent's THREAD exits, which Go does at will.)
func bindToOwner() error {
	// Processes that daemonize out of an exec reparent to us instead of init, so
	// they can still be found below.
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("become subreaper: %w", err)
	}
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		killDescendants()
		os.Exit(0)
	}()
	return nil
}

// killDescendants repeats until a scan finds nothing, because a process can fork
// between being listed and being killed. It gives up after a bounded time: a
// process in uninterruptible sleep must not keep the agent alive.
func killDescendants() {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pids := descendants(os.Getpid())
		if len(pids) == 0 {
			return
		}
		for _, pid := range pids {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// descendants lists the live processes below root.
func descendants(root int) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	children := map[int][]int{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		stat, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// "pid (comm) state ppid ...": comm may itself contain parentheses.
		fields := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
		if len(fields) < 2 || fields[0] == "Z" {
			continue
		}
		if ppid, err := strconv.Atoi(fields[1]); err == nil {
			children[ppid] = append(children[ppid], pid)
		}
	}
	var out []int
	for queue := []int{root}; len(queue) > 0; queue = queue[1:] {
		out = append(out, children[queue[0]]...)
		queue = append(queue, children[queue[0]]...)
	}
	return out
}
