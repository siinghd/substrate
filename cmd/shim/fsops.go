package main

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/substrate-sh/substrate/internal/proto"
)

const (
	maxRead    = 32 << 20 // of one read request
	maxEntries = 2000     // of one listing
)

func (s *server) fs(stream *proto.Stream, first proto.Frame) {
	defer stream.Close()
	resp, err := s.fsOp(stream, first)
	if errors.Is(err, errIncomplete) {
		return // the host is gone; there is nobody to answer
	}
	if err != nil {
		resp = proto.FsResponse{Error: errText(err)}
	} else {
		resp.OK = true
	}
	payload := proto.Encode(resp)
	// 2000 long names can exceed a frame. A shorter listing is what the entry
	// limit already means; an unsendable one would leave the host waiting.
	for len(payload) > proto.MaxFrameSize {
		resp.Entries = resp.Entries[:len(resp.Entries)/2]
		resp.Size = int64(len(resp.Entries))
		payload = proto.Encode(resp)
	}
	stream.SendFin(proto.OpFsResp, payload)
}

var (
	errIncomplete = errors.New("upload interrupted")
	errEscape     = errors.New("path escapes sandbox")
	errIsDir      = errors.New("is a directory")
	errNotRegular = errors.New("not a regular file")
)

func (s *server) fsOp(stream *proto.Stream, first proto.Frame) (proto.FsResponse, error) {
	var none proto.FsResponse
	req, err := proto.Decode[proto.FsRequest](first.Payload)
	if err != nil {
		return none, errors.New("bad request")
	}
	path := s.resolve(req.Path)
	if req.Op == "remove" {
		path = s.resolveParent(req.Path) // a link itself, not what it points to
	}
	if path == "" {
		return none, errEscape
	}
	switch req.Op {
	case "read":
		return sendFile(stream, path, req.Offset, req.Length)
	case "write":
		data, err := recvUpload(stream, req.Length)
		if err != nil {
			return none, err
		}
		return proto.FsResponse{Size: int64(len(data))}, writeFile(path, data, os.FileMode(req.Mode), req.Append)
	case "list":
		return listDir(path)
	case "remove":
		if path == s.root {
			return none, errors.New("refusing to remove the root directory")
		}
		// RemoveAll succeeds on a missing path; the caller should hear of it.
		if _, err := os.Lstat(path); err != nil {
			return none, err
		}
		return none, os.RemoveAll(path)
	case "mkdir":
		return none, os.MkdirAll(path, 0o755)
	case "stat":
		fi, err := os.Stat(path)
		if err != nil {
			return none, err
		}
		return proto.FsResponse{Size: fi.Size(), Entries: []proto.FsEntry{
			{Name: filepath.Base(path), Size: fi.Size(), Dir: fi.IsDir()}}}, nil
	default:
		return none, errors.New("unknown op " + req.Op)
	}
}

// sendFile streams the file in chunks of at most one frame.
func sendFile(stream *proto.Stream, path string, offset, length int64) (proto.FsResponse, error) {
	var none proto.FsResponse
	f, err := os.Open(path)
	if err != nil {
		return none, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return none, err
	}
	if fi.IsDir() {
		return none, errIsDir
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return none, err
		}
	}
	want := int64(maxRead)
	if length > 0 {
		want = min(want, length)
	}
	r := io.LimitReader(f, want)
	buf := make([]byte, proto.MaxFrameSize)
	var sent int64
	for {
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			if stream.SendBinary(proto.OpFsData, buf[:n]) != nil {
				return none, errIncomplete
			}
			sent += int64(n)
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return proto.FsResponse{Size: sent}, nil
		}
		if err != nil {
			return none, err
		}
	}
}

// recvUpload collects a write's payload. Only a FIN means it is all there: a
// connection that drops half way must leave the target file alone.
func recvUpload(stream *proto.Stream, want int64) ([]byte, error) {
	var data []byte
	for {
		f, err := stream.Recv()
		if err != nil {
			return nil, errIncomplete
		}
		if f.Op == proto.OpFsData && f.Flags&proto.FlagBinary != 0 {
			data = append(data, f.Payload...)
		}
		if f.Flags&proto.FlagFin != 0 {
			break
		}
	}
	if want > 0 && int64(len(data)) != want {
		return nil, errors.New("upload does not have the announced length")
	}
	return data, nil
}

// writeFile replaces path atomically, or appends to it. mode applies to a file
// that is created; one that exists keeps its mode and owner, so that editing a
// script through the API does not make it unexecutable.
func writeFile(path string, data []byte, mode os.FileMode, appendTo bool) error {
	if mode == 0 {
		mode = 0o644
	}
	mode &= 0o7777
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	old, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		old = nil
	case err != nil:
		return err
	case old.IsDir():
		return errIsDir
	case old.Mode()&os.ModeSymlink != 0:
		old = nil // a dangling link, or resolve would have followed it
	case !old.Mode().IsRegular():
		return errNotRegular // replacing a device or fifo would break it
	}
	if appendTo {
		return appendFile(path, data, mode, old == nil)
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), ".substrate-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // fails harmlessly after the rename
	defer tmp.Close()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if old != nil {
		st := old.Sys().(*syscall.Stat_t)
		mode = os.FileMode(st.Mode & 0o7777)
		if int(st.Uid) != os.Geteuid() || int(st.Gid) != os.Getegid() {
			if err := tmp.Chown(int(st.Uid), int(st.Gid)); err != nil {
				return err
			}
		}
	}
	// The mode goes on last: chown clears setuid, and the umask does not apply
	// to an explicit chmod.
	if err := unix.Fchmod(int(tmp.Fd()), uint32(mode)); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func appendFile(path string, data []byte, mode os.FileMode, created bool) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if created {
		if err := unix.Fchmod(int(f.Fd()), uint32(mode)); err != nil {
			return err
		}
	}
	_, err = f.Write(data)
	return err
}

func listDir(path string) (proto.FsResponse, error) {
	entries, err := os.ReadDir(path) // sorted by name
	if err != nil {
		return proto.FsResponse{}, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	if len(entries) > maxEntries {
		entries = entries[:maxEntries]
	}
	resp := proto.FsResponse{Size: int64(len(entries))}
	for _, e := range entries {
		out := proto.FsEntry{Name: e.Name(), Dir: e.IsDir()}
		if info, err := e.Info(); err == nil {
			out.Size = info.Size()
		}
		resp.Entries = append(resp.Entries, out)
	}
	return resp, nil
}

// errText is the operating system's message alone. The full error names paths as
// the agent sees them, which on the process tier are host paths.
func errText(err error) string {
	var pe *fs.PathError
	var le *os.LinkError
	switch {
	case errors.As(err, &pe):
		return pe.Err.Error()
	case errors.As(err, &le):
		return le.Err.Error()
	}
	return err.Error()
}

// resolve maps an absolute guest path into the sandbox root, refusing
// escapes — including via symlinks planted in the workdir that point outside
// (a template can carry them). Symlinks are resolved first, as deep as the path
// exists; O(path depth).
//
// Known limitation (accepted for the non-isolated dev tier): resolve-then-open
// has a TOCTOU window against a concurrent symlink swap. Closing it properly
// needs openat2(RESOLVE_BENEATH) at every open site — scheduled with the
// hardened-tier work. This tier provides NO security boundary by design
// (plan §2.1); the hv tier is unaffected (paths never touch a shared host fs).
func (s *server) resolve(p string) string {
	if p == "" {
		return ""
	}
	full := filepath.Join(s.root, filepath.Clean("/"+p))
	// Resolve the deepest ancestor that exists: what is below it is created
	// later, and must be created where the symlinks above really lead.
	existing, missing := full, ""
	for {
		if resolved, err := filepath.EvalSymlinks(existing); err == nil {
			full = filepath.Join(resolved, missing)
			break
		}
		if existing == "/" {
			break
		}
		missing = filepath.Join(filepath.Base(existing), missing)
		existing = filepath.Dir(existing)
	}
	return s.contain(full)
}

// resolveParent resolves everything but the last component.
func (s *server) resolveParent(p string) string {
	clean := filepath.Clean("/" + p)
	if p == "" || clean == "/" {
		return s.resolve(p)
	}
	dir := s.resolve(filepath.Dir(clean))
	if dir == "" {
		return ""
	}
	return s.contain(filepath.Join(dir, filepath.Base(clean)))
}

func (s *server) contain(full string) string {
	// The prefix must not double the separator. With --root "/" (the gVisor
	// tier, where the sandbox IS the whole filesystem) s.root+"/" was "//",
	// which prefixes nothing, so EVERY path was rejected as escaping and the
	// entire fs surface returned "path escapes sandbox" on that tier while exec
	// kept working. Containment there is gVisor's job; this check is
	// defence-in-depth for roots that are a subdirectory.
	prefix := s.root
	if !strings.HasSuffix(prefix, string(filepath.Separator)) {
		prefix += string(filepath.Separator)
	}
	if full != s.root && !strings.HasPrefix(full, prefix) {
		return ""
	}
	return full
}
