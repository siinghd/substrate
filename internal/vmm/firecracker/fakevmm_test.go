package firecracker

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/substrate-sh/substrate/internal/proto"
)

var firecrackerArgKinds = map[string]argKind{
	"api-sock": valueArg, "id": valueArg, "seccomp-filter": valueArg, "no-seccomp": flagArg,
	"start-time-us": valueArg, "start-time-cpu-us": valueArg, "parent-cpu-time-us": valueArg,
	"config-file": valueArg, "metadata": valueArg, "no-api": flagArg, "log-path": valueArg,
	"level": valueArg, "module": valueArg, "show-level": flagArg, "show-log-origin": flagArg,
	"metrics-path": valueArg, "boot-timer": flagArg, "version": flagArg, "snapshot-version": flagArg,
	"describe-snapshot": valueArg, "http-api-max-payload-size": valueArg,
	"mmds-size-limit": valueArg, "enable-pci": flagArg,
}

// fakeFirecracker is a Firecracker process whose working directory is its root.
func fakeFirecracker(args []string) error {
	ctl := os.Getenv("FC_FAKE_CTL")
	jailed := os.Getenv("FC_FAKE_JAILED") != ""
	if jailed {
		// The jailer writes this just before it execs, with create_new.
		if err := createNew("firecracker.pid", fmt.Sprint(os.Getpid())); err != nil {
			return err
		}
	}
	a, err := parseArgs(args, firecrackerArgKinds)
	if err != nil {
		if jailed {
			_ = appendLine("fc.log", err.Error())
		}
		return err
	}
	if a.has("version") {
		v := fakeVersion
		if b, err := os.ReadFile(filepath.Join(ctl, "fc-version")); err == nil {
			v = string(b)
		}
		fmt.Printf("Firecracker %s\n\n", v)
		return nil
	}
	if !jailed {
		return errors.New("fake firecracker: must be started by the jailer")
	}
	if err := checkInstanceID(a.one("id", "anonymous-instance")); err != nil {
		return err
	}
	if p := a.one("log-path", ""); p != "" {
		if err := appendLine(rel(p), "Running Firecracker "+fakeVersion); err != nil {
			return err
		}
	}
	go exitWhenGone(ctl)
	if _, err := os.Stat(filepath.Join(ctl, "die-at-start")); err == nil {
		_ = appendLine("fc.log", "injected startup failure")
		return errors.New("injected startup failure")
	}
	// bind() fails with EADDRINUSE on a leftover socket file, as does this.
	ln, err := net.Listen("unix", rel(a.one("api-sock", "/run/firecracker.socket")))
	if err != nil {
		return err
	}
	v := &fakeVMM{ctl: ctl, id: a.one("id", ""), state: "Not started"}
	return http.Serve(ln, v)
}

// rel maps a chroot-absolute path to one relative to the working directory.
func rel(p string) string { return strings.TrimPrefix(filepath.Clean(p), "/") }

// apiCall is one request as the fake saw it. Rejected is empty on success.
type apiCall struct {
	ID, Method, Path, Body, Rejected string
}

func (c apiCall) key() string { return c.Method + " " + c.Path }

// fakeVMM enforces Firecracker's API: the states calls are allowed in
// (rpc_interface.rs), and strict decoding, because the real structs carry
// deny_unknown_fields.
type fakeVMM struct {
	ctl, id string

	mu     sync.Mutex
	state  string // "Not started" | "Running" | "Paused", as GET / prints them
	kernel string
	cfg    fakeConfig
	loaded string // memory file this VM is mapped from
}

// fakeConfig is what a snapshot carries.
type fakeConfig struct {
	MemMiB  int
	VCPUs   int
	Disk    string
	Vsock   string
	CID     uint32
	TapName string
}

// Request bodies, as declared in vmm_config/*.rs.
type (
	reqBootSource struct {
		KernelImagePath *string `json:"kernel_image_path"`
		InitrdPath      *string `json:"initrd_path"`
		BootArgs        *string `json:"boot_args"`
	}
	reqMachineConfig struct {
		VcpuCount       *int    `json:"vcpu_count"`
		MemSizeMib      *int    `json:"mem_size_mib"`
		SMT             bool    `json:"smt"`
		CPUTemplate     *string `json:"cpu_template"`
		TrackDirtyPages bool    `json:"track_dirty_pages"`
		HugePages       string  `json:"huge_pages"`
	}
	reqDrive struct {
		DriveID      *string `json:"drive_id"`
		PartUUID     *string `json:"partuuid"`
		IsRootDevice *bool   `json:"is_root_device"`
		CacheType    string  `json:"cache_type"`
		IsReadOnly   *bool   `json:"is_read_only"`
		PathOnHost   *string `json:"path_on_host"`
		IOEngine     *string `json:"io_engine"`
	}
	reqNetIface struct {
		IfaceID     *string `json:"iface_id"`
		HostDevName *string `json:"host_dev_name"`
		GuestMAC    *string `json:"guest_mac"`
		MTU         *uint16 `json:"mtu"`
	}
	reqVsock struct {
		VsockID  *string `json:"vsock_id"`
		GuestCID *uint32 `json:"guest_cid"`
		UDSPath  *string `json:"uds_path"`
	}
	reqAction struct {
		ActionType *string `json:"action_type"`
	}
	reqVM struct {
		State *string `json:"state"`
	}
	reqSnapshotCreate struct {
		SnapshotType      string  `json:"snapshot_type"`
		SnapshotPath      *string `json:"snapshot_path"`
		MemFilePath       *string `json:"mem_file_path"`
		SyncSnapshotFiles *bool   `json:"sync_snapshot_files"`
	}
	reqMemBackend struct {
		BackendPath *string `json:"backend_path"`
		BackendType *string `json:"backend_type"`
	}
	reqSnapshotLoad struct {
		SnapshotPath        *string        `json:"snapshot_path"`
		MemFilePath         *string        `json:"mem_file_path"`
		MemBackend          *reqMemBackend `json:"mem_backend"`
		EnableDiffSnapshots bool           `json:"enable_diff_snapshots"`
		TrackDirtyPages     bool           `json:"track_dirty_pages"`
		ResumeVM            bool           `json:"resume_vm"`
	}
)

func strict[T any](body []byte) (T, error) {
	var v T
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return v, fmt.Errorf("an error occurred when deserializing the json body of a request: %w", err)
	}
	return v, nil
}

func missing(field string) error { return fmt.Errorf("missing field `%s`", field) }

func (v *fakeVMM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	v.mu.Lock() // the real VMM handles one request at a time
	defer v.mu.Unlock()
	reply, err := v.handle(r.Method, r.URL.Path, body)

	call := apiCall{ID: v.id, Method: r.Method, Path: r.URL.Path, Body: string(body)}
	if err != nil {
		call.Rejected = err.Error()
	}
	line, _ := json.Marshal(call)
	if lerr := appendLine(filepath.Join(v.ctl, "calls"), string(line)); lerr != nil {
		err = lerr
	}
	switch {
	case err != nil:
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"fault_message": err.Error()})
	case reply != nil:
		_ = json.NewEncoder(w).Encode(reply)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (v *fakeVMM) injected(name string) bool {
	_, err := os.Stat(filepath.Join(v.ctl, name))
	return err == nil
}

func (v *fakeVMM) handle(method, path string, body []byte) (any, error) {
	key := method + " " + path
	started := v.state != "Not started"
	switch key {
	case "GET /":
		return map[string]string{"id": v.id, "state": v.state, "vmm_version": fakeVersion[1:], "app_name": "Firecracker"}, nil
	case "GET /machine-config":
		return map[string]any{"vcpu_count": v.cfg.VCPUs, "mem_size_mib": v.cfg.MemMiB, "smt": false, "track_dirty_pages": false}, nil
	case "PATCH /vm":
		return nil, v.patchVM(body, started)
	case "PUT /snapshot/create":
		return nil, v.createSnapshot(body, started)
	}
	// Everything else configures or starts the VM.
	if started {
		return nil, errors.New("the requested operation is not supported after starting the microVM")
	}
	switch {
	case key == "PUT /boot-source":
		return nil, v.bootSource(body)
	case key == "PUT /machine-config":
		return nil, v.machineConfig(body)
	case method == "PUT" && strings.HasPrefix(path, "/drives/"):
		return nil, v.drive(strings.TrimPrefix(path, "/drives/"), body)
	case method == "PUT" && strings.HasPrefix(path, "/network-interfaces/"):
		return nil, v.netIface(strings.TrimPrefix(path, "/network-interfaces/"), body)
	case key == "PUT /vsock":
		return nil, v.vsock(body)
	case key == "PUT /actions":
		return nil, v.action(body)
	case key == "PUT /snapshot/load":
		return nil, v.loadSnapshot(body)
	}
	return nil, fmt.Errorf("invalid request method and/or path: %s", key)
}

func (v *fakeVMM) bootSource(body []byte) error {
	b, err := strict[reqBootSource](body)
	if err != nil {
		return err
	}
	if b.KernelImagePath == nil {
		return missing("kernel_image_path")
	}
	if err := mustRegular(*b.KernelImagePath); err != nil {
		return fmt.Errorf("the kernel file cannot be opened: %w", err)
	}
	v.kernel = *b.KernelImagePath
	return nil
}

func (v *fakeVMM) machineConfig(body []byte) error {
	b, err := strict[reqMachineConfig](body)
	if err != nil {
		return err
	}
	if b.VcpuCount == nil || b.MemSizeMib == nil {
		return missing("vcpu_count or mem_size_mib")
	}
	if *b.VcpuCount < 1 || *b.VcpuCount > 32 {
		return errors.New("the vCPU number is invalid")
	}
	if *b.MemSizeMib <= 0 {
		return errors.New("the memory size (MiB) is invalid")
	}
	v.cfg.VCPUs, v.cfg.MemMiB = *b.VcpuCount, *b.MemSizeMib
	return nil
}

func (v *fakeVMM) drive(id string, body []byte) error {
	b, err := strict[reqDrive](body)
	if err != nil {
		return err
	}
	if b.DriveID == nil || b.IsRootDevice == nil {
		return missing("drive_id or is_root_device")
	}
	if *b.DriveID != id {
		return errors.New("the id from the path does not match the id from the body")
	}
	if b.PathOnHost == nil {
		return errors.New("unable to create the virtio block device: no path_on_host")
	}
	if err := mustRegular(*b.PathOnHost); err != nil {
		return fmt.Errorf("unable to create the virtio block device: %w", err)
	}
	if *b.IsRootDevice {
		v.cfg.Disk = *b.PathOnHost
	}
	return nil
}

func (v *fakeVMM) netIface(id string, body []byte) error {
	b, err := strict[reqNetIface](body)
	if err != nil {
		return err
	}
	if b.IfaceID == nil || b.HostDevName == nil {
		return missing("iface_id or host_dev_name")
	}
	if *b.IfaceID != id {
		return errors.New("the id from the path does not match the id from the body")
	}
	if b.GuestMAC != nil {
		if _, err := net.ParseMAC(*b.GuestMAC); err != nil {
			return err
		}
	}
	if *b.HostDevName == "" {
		return errors.New("open tap device failed")
	}
	v.cfg.TapName = *b.HostDevName
	return nil
}

func (v *fakeVMM) vsock(body []byte) error {
	b, err := strict[reqVsock](body)
	if err != nil {
		return err
	}
	if b.GuestCID == nil || b.UDSPath == nil {
		return missing("guest_cid or uds_path")
	}
	if *b.GuestCID < 3 { // swagger: minimum 3
		return errors.New("guest_cid is reserved")
	}
	v.cfg.CID, v.cfg.Vsock = *b.GuestCID, *b.UDSPath
	return v.listenVsock()
}

func (v *fakeVMM) action(body []byte) error {
	b, err := strict[reqAction](body)
	if err != nil {
		return err
	}
	if b.ActionType == nil {
		return missing("action_type")
	}
	if *b.ActionType != "InstanceStart" {
		return errors.New("the requested operation is not supported before starting the microVM")
	}
	if v.kernel == "" {
		return errors.New("cannot start microvm without kernel configuration")
	}
	if v.cfg.Disk == "" {
		return errors.New("guest panics: no root device") // accepted by the real API, then never boots
	}
	v.state = "Running"
	return nil
}

func (v *fakeVMM) patchVM(body []byte, started bool) error {
	b, err := strict[reqVM](body)
	if err != nil {
		return err
	}
	if b.State == nil {
		return missing("state")
	}
	if !started {
		return errors.New("the requested operation is not supported before starting the microVM")
	}
	// Repeating either call is allowed: snapshot-support.md, "successive calls".
	switch *b.State {
	case "Paused":
		v.state = "Paused"
	case "Resumed":
		if v.injected("fail-resume") {
			return errors.New("injected resume failure")
		}
		v.state = "Running"
	default:
		return fmt.Errorf("unknown variant `%s`, expected `Paused` or `Resumed`", *b.State)
	}
	return nil
}

func (v *fakeVMM) createSnapshot(body []byte, started bool) error {
	b, err := strict[reqSnapshotCreate](body)
	if err != nil {
		return err
	}
	if b.SnapshotPath == nil || b.MemFilePath == nil {
		return missing("snapshot_path or mem_file_path")
	}
	if b.SnapshotType != "" && b.SnapshotType != "Full" && b.SnapshotType != "Diff" {
		return fmt.Errorf("unknown variant `%s`", b.SnapshotType)
	}
	if !started {
		return errors.New("the requested operation is not supported before starting the microVM")
	}
	if v.state != "Paused" {
		return errors.New("save/restore of a running microVM is not allowed: it is not paused")
	}
	if *b.MemFilePath == v.loaded {
		// The real one truncates the file its own guest memory is mapped from.
		return errors.New("fake: this would destroy the running guest's memory")
	}
	if v.injected("hang-snapshot") {
		waitWhile(func() bool { return v.injected("hang-snapshot") })
	}
	if v.injected("fail-snapshot") {
		return errors.New("injected snapshot failure")
	}
	state, _ := json.Marshal(v.cfg)
	if err := os.WriteFile(rel(*b.SnapshotPath), state, 0o644); err != nil {
		return err
	}
	return os.WriteFile(rel(*b.MemFilePath), []byte("guest memory"), 0o644)
}

func (v *fakeVMM) loadSnapshot(body []byte) error {
	b, err := strict[reqSnapshotLoad](body)
	if err != nil {
		return err
	}
	if b.SnapshotPath == nil {
		return missing("snapshot_path")
	}
	if (b.MemBackend == nil) == (b.MemFilePath == nil) {
		return errors.New("exactly one of `mem_backend` and `mem_file_path` is required")
	}
	if b.MemBackend == nil || b.EnableDiffSnapshots {
		return errors.New("fake: deprecated field used")
	}
	if b.MemBackend.BackendPath == nil || b.MemBackend.BackendType == nil {
		return missing("backend_path or backend_type")
	}
	if t := *b.MemBackend.BackendType; t != "File" && t != "Uffd" {
		return fmt.Errorf("unknown variant `%s`, expected `File` or `Uffd`", t)
	}
	if v.kernel != "" || v.cfg != (fakeConfig{}) {
		return errors.New("loading a microVM snapshot not allowed after configuring boot-specific resources")
	}
	if v.injected("fail-load") {
		return errors.New("injected load failure")
	}
	if err := mustRegular(*b.MemBackend.BackendPath); err != nil {
		return err
	}
	raw, err := os.ReadFile(rel(*b.SnapshotPath))
	if err != nil {
		return err
	}
	var cfg fakeConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("corrupt snapshot: %w", err)
	}
	if err := mustRegular(cfg.Disk); err != nil {
		return fmt.Errorf("cannot restore devices: %w", err)
	}
	v.cfg, v.loaded, v.state = cfg, *b.MemBackend.BackendPath, "Paused"
	if b.ResumeVM {
		v.state = "Running"
	}
	return v.listenVsock()
}

// listenVsock binds the vsock device's host socket, which fails on a leftover
// file, and answers CONNECT requests by joining the caller to a guest agent.
func (v *fakeVMM) listenVsock() error {
	ln, err := net.Listen("unix", rel(v.cfg.Vsock))
	if err != nil {
		return fmt.Errorf("cannot create backend for vsock device: %w", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go v.serveVsock(c)
		}
	}()
	return nil
}

func (v *fakeVMM) serveVsock(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	var port uint32
	if _, serr := fmt.Sscanf(line, "CONNECT %d\n", &port); err != nil || serr != nil || port != guestdVsockPort {
		return
	}
	if v.injected("guest-down") {
		return // no listener in the guest: the connection is just closed
	}
	if v.injected("guest-bad-reseed") {
		fmt.Fprintf(c, "OK %d\n", 1<<30)
		serveBadReseed(struct {
			io.Reader
			io.WriteCloser
		}{br, c})
		return
	}
	guest, err := net.Dial("unix", filepath.Join(v.ctl, "guest.sock"))
	if err != nil {
		return
	}
	defer guest.Close()
	fmt.Fprintf(c, "OK %d\n", 1<<30)
	if v.injected("guest-mute") {
		_, _ = io.Copy(io.Discard, br) // connected, but never says HELLO
		return
	}
	// Dropping connections on request models a dead mux with a live guest.
	go func() {
		waitWhile(func() bool { return !v.injected("drop-guest") })
		c.Close()
		guest.Close()
	}()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(guest, br); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, guest); done <- struct{}{} }()
	<-done
}

// serveBadReseed is a guestd that could not reseed, which it reports in the
// machine id field.
func serveBadReseed(c io.ReadWriteCloser) {
	mux := proto.NewMux(c, false)
	if st, err := mux.Open(proto.OpHello, proto.Encode(proto.Hello{Proto: 1})); err == nil {
		st.Close()
	}
	for {
		st, err := mux.Accept()
		if err != nil {
			return
		}
		if f, err := st.Recv(); err == nil && f.Op == proto.OpReseed {
			_ = st.SendFin(proto.OpReseedAck, proto.Encode(proto.ReseedAck{MachineID: "error: injected"}))
		}
		st.Close()
	}
}

func mustRegular(p string) error {
	fi, err := os.Stat(rel(p))
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", p)
	}
	return nil
}
