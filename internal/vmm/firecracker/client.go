// Package firecracker drives Firecracker microVMs through its API socket,
// wrapped in the jailer (plan §7.2), with GA full snapshots for pause/restore
// (§3.2) and the VMGenID-based uniqueness protocol on every restore (§7.4).
//
// Every argument, path and JSON field in this package was checked against the
// v1.18 release line (see supportedLine); the test doubles in
// fakejailer_test.go and fakevmm_test.go encode the same sources.
package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// callTimeout bounds every API call that only changes state in memory.
// Snapshot creation writes all of guest RAM and gets its own bound.
const callTimeout = 30 * time.Second

type dialFunc func(ctx context.Context) (net.Conn, error)

// Client talks to one Firecracker instance's API unix socket.
type Client struct {
	dial dialFunc
	hc   *http.Client
}

// NewClient takes a dialer, not a path: the socket sits in a directory the
// jailed VMM can write to, so how it is opened matters. See dialInJail.
func NewClient(dial dialFunc) *Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) },
	}
	return &Client{dial: dial, hc: &http.Client{Transport: tr}}
}

// Close drops pooled connections. The client stays usable.
func (c *Client) Close() { c.hc.CloseIdleConnections() }

// do makes one API call and, when out is non-nil, decodes the reply into it.
func (c *Client) do(ctx context.Context, timeout time.Duration, method, path string, body, out any) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("fc %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("fc %s %s: read reply: %w", method, path, err)
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("fc %s %s: %d: %s", method, path, resp.StatusCode, truncateLog(raw))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("fc %s %s: decode reply: %w", method, path, err)
	}
	return nil
}

// ---- typed wrappers over the Firecracker REST surface ----
//
// Firecracker rejects unknown fields, so these carry only what v1.18 accepts.

type BootSource struct {
	KernelImagePath string `json:"kernel_image_path"`
	BootArgs        string `json:"boot_args,omitempty"`
}

type MachineConfig struct {
	MemSizeMib int  `json:"mem_size_mib"`
	VcpuCount  int  `json:"vcpu_count"`
	SMT        bool `json:"smt"`
}

type Drive struct {
	DriveID      string `json:"drive_id"`
	PathOnHost   string `json:"path_on_host"`
	IsReadOnly   bool   `json:"is_read_only"`
	IsRootDevice bool   `json:"is_root_device"`
}

type NetworkInterface struct {
	IfaceID     string `json:"iface_id"`
	GuestMac    string `json:"guest_mac"`
	HostDevName string `json:"host_dev_name"`
}

type Vsock struct {
	GuestCID uint32 `json:"guest_cid"`
	UDSPath  string `json:"uds_path"`
}

type VMState struct {
	State string `json:"state"` // Paused | Resumed
}

type SnapshotCreate struct {
	MemFilePath  string `json:"mem_file_path"`
	SnapshotPath string `json:"snapshot_path"`
	Type         string `json:"snapshot_type"` // Full | Diff
}

type MemBackend struct {
	BackendType string `json:"backend_type"` // File | Uffd
	BackendPath string `json:"backend_path"`
}

type SnapshotLoad struct {
	SnapshotPath string     `json:"snapshot_path"`
	MemBackend   MemBackend `json:"mem_backend"`
}

// InstanceInfo is the reply to GET /. State is "Not started", "Running" or
// "Paused".
type InstanceInfo struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

func (c *Client) PutBootSource(ctx context.Context, b BootSource) error {
	return c.do(ctx, callTimeout, http.MethodPut, "/boot-source", b, nil)
}

func (c *Client) PutMachineConfig(ctx context.Context, m MachineConfig) error {
	return c.do(ctx, callTimeout, http.MethodPut, "/machine-config", m, nil)
}

func (c *Client) GetMachineConfig(ctx context.Context) (MachineConfig, error) {
	var m MachineConfig
	err := c.do(ctx, callTimeout, http.MethodGet, "/machine-config", nil, &m)
	return m, err
}

func (c *Client) GetInstanceInfo(ctx context.Context) (InstanceInfo, error) {
	var i InstanceInfo
	err := c.do(ctx, callTimeout, http.MethodGet, "/", nil, &i)
	return i, err
}

func (c *Client) PutDrive(ctx context.Context, d Drive) error {
	return c.do(ctx, callTimeout, http.MethodPut, "/drives/"+d.DriveID, d, nil)
}

func (c *Client) PutNetworkInterface(ctx context.Context, n NetworkInterface) error {
	return c.do(ctx, callTimeout, http.MethodPut, "/network-interfaces/"+n.IfaceID, n, nil)
}

func (c *Client) PutVsock(ctx context.Context, v Vsock) error {
	return c.do(ctx, callTimeout, http.MethodPut, "/vsock", v, nil)
}

func (c *Client) StartInstance(ctx context.Context) error {
	return c.do(ctx, callTimeout, http.MethodPut, "/actions", map[string]string{"action_type": "InstanceStart"}, nil)
}

func (c *Client) PatchVM(ctx context.Context, s VMState) error {
	return c.do(ctx, callTimeout, http.MethodPatch, "/vm", s, nil)
}

// CreateSnapshot writes and fsyncs all of guest RAM, so the caller sizes the
// timeout. See snapshotTimeout.
func (c *Client) CreateSnapshot(ctx context.Context, sc SnapshotCreate, timeout time.Duration) error {
	return c.do(ctx, timeout, http.MethodPut, "/snapshot/create", sc, nil)
}

func (c *Client) LoadSnapshot(ctx context.Context, sl SnapshotLoad) error {
	return c.do(ctx, callTimeout, http.MethodPut, "/snapshot/load", sl, nil)
}

// WaitReady returns once the API socket accepts a connection. A socket file on
// its own proves nothing: a killed VMM leaves its file behind.
// alive aborts the wait early when the VMM has already exited.
func (c *Client) WaitReady(ctx context.Context, timeout time.Duration, alive func() bool) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		conn, err := c.dial(ctx)
		if err == nil {
			return conn.Close()
		}
		if !alive() {
			return fmt.Errorf("firecracker exited before its api socket was ready")
		}
		if !sleepCtx(ctx, 5*time.Millisecond) {
			return fmt.Errorf("api socket never became ready: %w (last error: %v)", ctx.Err(), err)
		}
	}
}

// sleepCtx waits for dur and reports false if ctx ended first.
func sleepCtx(ctx context.Context, dur time.Duration) bool {
	t := time.NewTimer(dur)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func truncateLog(b []byte) string {
	const max = 300
	b = bytes.TrimSpace(b)
	if len(b) > max {
		return string(b[:max]) + "..."
	}
	return string(b)
}

// ResumeAfterSnapshot resumes a guest while an earlier snapshot request may still
// be running. Firecracker handles requests one at a time, so this one can queue.
func (c *Client) ResumeAfterSnapshot(ctx context.Context, timeout time.Duration) error {
	return c.do(ctx, timeout, http.MethodPatch, "/vm", VMState{State: "Resumed"}, nil)
}
