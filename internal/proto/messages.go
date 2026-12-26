package proto

import (
	"encoding/json"
	"slices"
)

// Version is the SGP protocol version this build speaks, in both directions.
const Version = 1

// Features an agent advertises in Hello. The host uses newer behaviour only
// when the agent names it, because an agent frozen in a snapshot can be older
// than the node that restores it.
const (
	// FeatureStdinClose: a FIN on an exec stream is plain end of input, and
	// signals sent after it still arrive. Older guestd builds killed the exec.
	FeatureStdinClose = "stdin_close"
	// FeatureStdinFlow: the agent reports how much stdin the process has read,
	// so the host can refuse input instead of overrunning the agent.
	FeatureStdinFlow = "stdin_flow"
	// FeatureTimeSync: the agent handles TIME_SYNC and Reseed.HostUnixNanos.
	FeatureTimeSync = "timesync"
	// FeatureReseedEntropy: the agent reseeds its kernel RNG from
	// Reseed.Entropy. Only an agent that owns its kernel advertises it.
	FeatureReseedEntropy = "reseed_entropy"
)

// StdinWindow is how much stdin an exec may have accepted but not yet passed to
// the process. It bounds the agent's memory and is what keeps a process that
// never reads from blocking the connection.
const StdinWindow = 1 << 20

// TagStdin, TagStdout and TagStderr are byte 0 of every binary EXEC_DATA
// payload. The agents' own spawn errors use TagStderr.
const (
	TagStdin  byte = 0
	TagStdout byte = 1
	TagStderr byte = 2
)

type Hello struct {
	Proto    int      `json:"proto"`
	Agent    string   `json:"agent"`
	Version  string   `json:"version"`
	BootID   string   `json:"boot_id"`
	Features []string `json:"features"`
	// Token authenticates the AGENT to the host on tiers where the host
	// listens and the agent dials in (gVisor). The socket is bind-mounted into
	// the sandbox, so once the host keeps its listener open to allow
	// reconnects, guest code could otherwise dial it and impersonate the
	// agent -- and an agent is what reports the sandbox's own CPU and memory
	// usage, so impersonation is a billing-integrity problem, not just noise.
	//
	// Optional and omitempty: the vsock tiers do not use it and guestd does
	// not send it. The host requires it only when it issued one.
	Token string `json:"token,omitempty"`
}

// Has reports whether the agent advertised feature.
func (h *Hello) Has(feature string) bool {
	return h != nil && slices.Contains(h.Features, feature)
}

type ExecRequest struct {
	ExecID string            `json:"exec_id"`
	Argv   []string          `json:"argv"`
	Cwd    string            `json:"cwd,omitempty"`
	Env    map[string]string `json:"env,omitempty"`
	TTY    bool              `json:"tty,omitempty"`
	Rows   uint16            `json:"rows,omitempty"`
	Cols   uint16            `json:"cols,omitempty"`
	User   string            `json:"user,omitempty"`
}

// ExecDataMeta is the payload of a non-binary EXEC_DATA frame, agent to host.
// FD "out" or "err" with EOF announces the end of that output. FD "in" reports
// on stdin: Bytes is the total consumed so far, Error means the process no
// longer accepts input.
type ExecDataMeta struct {
	ExecID string `json:"exec_id"`
	FD     string `json:"fd"`
	EOF    bool   `json:"eof,omitempty"`
	Bytes  int64  `json:"bytes,omitempty"`
	Error  string `json:"error,omitempty"`
}

type ExecExit struct {
	ExecID string `json:"exec_id"`
	Code   int    `json:"code"`
	Killed bool   `json:"killed,omitempty"`
}

type ExecSignal struct {
	ExecID string `json:"exec_id"`
	Signal string `json:"signal"`
}

type ExecResize struct {
	ExecID string `json:"exec_id"`
	Rows   uint16 `json:"rows"`
	Cols   uint16 `json:"cols"`
}

type FsRequest struct {
	Op     string `json:"op"`
	Path   string `json:"path"`
	Offset int64  `json:"offset,omitempty"`
	// Length is the byte limit of a read, or the exact payload size of a write
	// (0 when unknown); the agent refuses a write that does not match it.
	Length int64  `json:"length,omitempty"`
	Mode   uint32 `json:"mode,omitempty"`
	Append bool   `json:"append,omitempty"`
}

type FsEntry struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	Dir  bool   `json:"dir"`
}

type FsResponse struct {
	OK      bool      `json:"ok"`
	Error   string    `json:"error,omitempty"`
	Size    int64     `json:"size,omitempty"`
	Entries []FsEntry `json:"entries,omitempty"`
}

type PortAnnounce struct {
	Port  uint16 `json:"port"`
	Proto string `json:"proto"`
}

type PortsAnnounce struct {
	Ports []PortAnnounce `json:"ports"`
}

type GuestMetrics struct {
	MemTotalKB uint64 `json:"mem_total_kb"`
	MemAvailKB uint64 `json:"mem_avail_kb"`
	Load1      uint32 `json:"load1"`
	PIDs       uint32 `json:"pids"`
	UptimeS    uint64 `json:"uptime_s"`
}

type Reseed struct {
	VMGenID string `json:"vmgenid"`
	// Entropy is fresh host randomness, hex encoded. The guest's own RNG was
	// frozen in the snapshot, so it cannot be the source of a new identity.
	Entropy string `json:"entropy,omitempty"`
	// HostUnixNanos is the host's wall clock: a guest paused for days wakes with
	// the time at which it was paused.
	HostUnixNanos int64 `json:"host_unix_nanos,omitempty"`
}

type ReseedAck struct {
	MachineID      string `json:"machine_id"`
	SSHFingerprint string `json:"ssh_fingerprint"`
	// Error is set when any part of the reseed failed. The guest may then still
	// carry the identity of the snapshot and must not be put into service.
	Error string `json:"error,omitempty"`
}

// TimeSync is sent after every HELLO; the agent steps its clock if it is off by
// more than a second. There is no reply beyond the stream's FIN.
type TimeSync struct {
	HostUnixNanos int64 `json:"host_unix_nanos"`
}

func Encode(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func Decode[T any](payload []byte) (T, error) {
	var v T
	err := json.Unmarshal(payload, &v)
	return v, err
}
