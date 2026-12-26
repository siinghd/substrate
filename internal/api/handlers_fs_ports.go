package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/proto"
	"github.com/substrate-sh/substrate/internal/store"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// maxFsRead is what the agent returns for one read, whatever was asked for.
const maxFsRead = 32 << 20

const (
	defaultListEntries = 200
	maxListEntries     = 1000
)

// fsMachine loads the sandbox of a file request and makes sure it runs.
func (s *Server) fsMachine(w http.ResponseWriter, r *http.Request) (vmm.Machine, string, bool) {
	sb, ok := s.loadUsableSandbox(w, r)
	if !ok {
		return nil, "", false
	}
	m, ok := s.liveMachine(w, r, sb)
	return m, "/" + r.PathValue("path"), ok
}

func fsError(status int, err error) *apiError {
	return &apiError{Status: status, Code: "fs_error", Message: err.Error(),
		Fix: "paths are absolute inside the sandbox; list the parent to discover names"}
}

func (s *Server) handleFsRead(w http.ResponseWriter, r *http.Request) {
	m, path, ok := s.fsMachine(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	if q.Get("list") == "true" || strings.HasSuffix(path, "/") {
		s.listDir(w, r, m, path)
		return
	}

	offset, e := queryInt(q, "offset", 0)
	if e != nil {
		writeErr(w, e)
		return
	}
	length, e := queryInt(q, "length", 0) // 0 = to the end
	if e != nil {
		writeErr(w, e)
		return
	}
	st, err := m.Fs().Stat(r.Context(), path)
	if err != nil {
		writeErr(w, fsError(404, err))
		return
	}
	if st.Dir {
		writeErr(w, &apiError{Status: 400, Code: "is_directory", Message: path + " is a directory", Fix: "add ?list=true to list it"})
		return
	}
	want := int64(maxFsRead)
	if length > 0 {
		want = min(want, length)
	}
	if st.Size > 0 { // files in /proc claim to be empty
		want = min(want, max(st.Size-offset, 0))
	}
	owner := principal(r).OrgID
	if !s.fsBytes.acquire(owner, want) {
		writeErr(w, errFsBusy())
		return
	}
	held := want
	release := func(n int64) {
		s.fsBytes.release(owner, n)
		held -= n
	}
	defer func() { release(held) }()

	parts, size, e := readFileParts(r.Context(), m.Fs(), path, offset, want)
	if e != nil {
		writeErr(w, e)
		return
	}
	release(want - size)

	// Truncated means that the caller has less than it asked for and has to read
	// on from offset + the bytes it got.
	truncated := offset+size < st.Size && (length == 0 || size < length)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10)) // so that a cut-off read is noticed
	w.Header().Set("X-Substrate-File-Size", strconv.FormatInt(st.Size, 10))
	w.Header().Set("X-Substrate-Truncated", strconv.FormatBool(truncated))
	w.WriteHeader(200)
	sendFileParts(w, parts, release)
}

// Vars so that tests need not wait.
var (
	// fsAgentTimeout bounds how long file contents are held in memory for an
	// agent, which runs in the sandbox and may be the tenant's own program.
	fsAgentTimeout = time.Minute
	fsSendGrace    = 30 * time.Second
)

const (
	fsPartSize  = 1 << 20
	fsSendChunk = 64 << 10
)

// readFileParts reads up to want bytes. Each part has its own buffer, so that
// memory really is freed part by part while a slow client takes them.
func readFileParts(ctx context.Context, fs *vmm.FsClient, path string, offset, want int64) (parts [][]byte, size int64, e *apiError) {
	ctx, cancel := context.WithTimeout(ctx, fsAgentTimeout)
	defer cancel()
	for size < want {
		ask := min(want-size, fsPartSize)
		part, err := fs.Read(ctx, path, offset+size, ask)
		if err == nil && int64(len(part)) > ask {
			err = errors.New("the sandbox's agent returned more than was asked for")
		}
		if err != nil {
			return nil, 0, agentError(ctx, 404, err)
		}
		if len(part) > 0 {
			parts = append(parts, part)
			size += int64(len(part))
		}
		if int64(len(part)) < ask {
			break
		}
	}
	return parts, size, nil
}

func agentError(ctx context.Context, status int, err error) *apiError {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return &apiError{Status: 504, Code: "agent_timeout", Message: "the sandbox did not answer in time", Fix: "retry with a smaller range or file"}
	}
	return fsError(status, err)
}

// sendFileParts writes parts and calls sent after each. The servers have no
// write timeout, so a client that stops reading, or reads one byte now and then,
// has to be cut off here: until then it holds memory.
func sendFileParts(w http.ResponseWriter, parts [][]byte, sent func(int64)) {
	rc := http.NewResponseController(w)
	start, n := time.Now(), int64(0)
	for i, part := range parts {
		for rest := part; len(rest) > 0; {
			chunk := rest[:min(len(rest), fsSendChunk)]
			rest = rest[len(chunk):]
			// Writers that do not support deadlines have none.
			_ = rc.SetWriteDeadline(paceDeadline(start, n, fsSendGrace))
			if _, err := w.Write(chunk); err != nil {
				return // the deadline has already spoilt the connection
			}
			n += int64(len(chunk))
		}
		parts[i] = nil
		sent(int64(len(part)))
	}
	if n > 0 && rc.Flush() == nil {
		_ = rc.SetWriteDeadline(time.Time{}) // the connection may be used again
	}
}

func errFsBusy() *apiError {
	return &apiError{Status: 503, Code: "busy", Message: "too much file data in flight on this node", Fix: "retry shortly"}
}

func (s *Server) listDir(w http.ResponseWriter, r *http.Request, m vmm.Machine, path string) {
	q := r.URL.Query()
	limit, e := pageLimit(q, defaultListEntries, maxListEntries)
	if e != nil {
		writeErr(w, e)
		return
	}
	entries, err := m.Fs().List(r.Context(), path)
	if err != nil {
		writeErr(w, fsError(404, err))
		return
	}
	total := len(entries)
	slices.SortFunc(entries, func(a, b proto.FsEntry) int { return cmp.Compare(a.Name, b.Name) })
	if after := q.Get("after"); after != "" {
		first := slices.IndexFunc(entries, func(e proto.FsEntry) bool { return e.Name > after })
		if first < 0 {
			first = len(entries)
		}
		entries = entries[first:]
	}
	truncated := len(entries) > limit
	if truncated {
		entries = entries[:limit]
	}
	if entries == nil {
		entries = []proto.FsEntry{}
	}
	writeJSON(w, 200, map[string]any{"path": path, "entries": entries, "truncated": truncated, "count": total})
}

func (s *Server) handleFsWrite(w http.ResponseWriter, r *http.Request) {
	m, path, ok := s.fsMachine(w, r)
	if !ok {
		return
	}
	// The body has already been received in full (see idempotent), so its length
	// is known and is held in memory only while the agent takes it.
	if r.ContentLength > maxRequestBody {
		writeErr(w, &apiError{Status: 413, Code: "body_too_large",
			Message: "file write exceeds the 64MiB limit",
			Fix:     "write in chunks with ?append=true"})
		return
	}
	owner := principal(r).OrgID
	if !s.fsBytes.acquire(owner, r.ContentLength) {
		writeErr(w, errFsBusy())
		return
	}
	defer s.fsBytes.release(owner, r.ContentLength)
	body := make([]byte, r.ContentLength) // io.ReadAll would take up to twice that
	if _, err := io.ReadFull(r.Body, body); err != nil {
		writeErr(w, errBadRequest("unreadable body", ""))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), fsAgentTimeout)
	defer cancel()
	if err := m.Fs().Write(ctx, path, body, r.URL.Query().Get("append") == "true"); err != nil {
		writeErr(w, agentError(ctx, 400, err))
		return
	}
	writeJSON(w, 201, map[string]any{"path": path, "size": len(body)})
}

func (s *Server) handleFsDelete(w http.ResponseWriter, r *http.Request) {
	m, path, ok := s.fsMachine(w, r)
	if !ok {
		return
	}
	if err := m.Fs().Remove(r.Context(), path); err != nil {
		writeErr(w, fsError(404, err))
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": path})
}

// ---- ports / preview URLs ----

type portReq struct {
	Port   int  `json:"port"`
	Public bool `json:"public"`
}

func (s *Server) handleExposePort(w http.ResponseWriter, r *http.Request) {
	sb, ok := s.loadUsableSandbox(w, r)
	if !ok {
		return
	}
	var req portReq
	if !readJSON(w, r, &req) {
		return
	}
	if req.Port < 1 || req.Port > 65535 {
		writeErr(w, errBadRequest("port out of range", "1-65535"))
		return
	}
	p := principal(r)
	if req.Public && p.Kind == auth.KindSandbox {
		writeErr(w, errForbidden("sandbox tokens cannot make ports public"))
		return
	}
	tok := ids.PortToken()
	pm := store.PortMapping{Port: req.Port, Proto: "tcp", Public: req.Public, Token: tok}
	if err := s.store.UpsertPort(r.Context(), sb.ID, pm); err != nil {
		writeErr(w, s.storeErr(r, "port", err))
		return
	}
	s.routeChanged(sb.ID, req.Port) // it may have been public, or had another token
	preview := s.previewURL(sb.ID, req.Port)
	resp := map[string]any{"port": req.Port, "url": preview, "public": req.Public}
	if !req.Public {
		resp["token"] = tok
	}
	writeJSON(w, 201, resp)
}

func (s *Server) handleClosePort(w http.ResponseWriter, r *http.Request) {
	sb, ok := s.loadSandbox(w, r)
	if !ok {
		return
	}
	port, err := strconv.Atoi(r.PathValue("port"))
	if err != nil || port < 1 || port > 65535 {
		writeErr(w, errBadRequest("port out of range", "1-65535"))
		return
	}
	if err := s.store.DeletePort(r.Context(), sb.ID, port, "tcp"); err != nil {
		writeErr(w, s.storeErr(r, "port", err))
		return
	}
	s.routeChanged(sb.ID, port)
	writeJSON(w, 200, map[string]any{"closed": port})
}

type portView struct {
	Port      int    `json:"port"`
	Proto     string `json:"proto"`
	Listening bool   `json:"listening"` // a process in the sandbox accepts connections
	Exposed   bool   `json:"exposed"`   // reachable at URL
	Public    bool   `json:"public"`
	URL       string `json:"url,omitempty"`
}

// sandboxPorts lists the ports the sandbox announced and those that were
// exposed. The access tokens of exposed ports are shown only when they are made.
func (s *Server) sandboxPorts(ctx context.Context, sandboxID string) ([]portView, error) {
	exposed, err := s.store.ListPorts(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	out := make([]portView, 0, len(exposed))
	for _, p := range exposed {
		out = append(out, portView{Port: p.Port, Proto: p.Proto, Exposed: true, Public: p.Public, URL: s.previewURL(sandboxID, p.Port)})
	}
	if s.sup != nil {
		if m, live := s.sup.Get(sandboxID); live {
			for _, a := range m.Ports() {
				i := slices.IndexFunc(out, func(v portView) bool { return v.Port == a.Port && v.Proto == a.Proto })
				if i < 0 {
					out = append(out, portView{Port: a.Port, Proto: a.Proto, Listening: true})
				} else {
					out[i].Listening = true
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b portView) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.Proto, b.Proto))
	})
	return out, nil
}

// previewURL is the address a browser uses. Behind a TLS terminator the gateway
// cannot know its public scheme and port, so gateway.public_url wins over what
// the gateway itself listens on.
func (s *Server) previewURL(sandboxID string, port int) string {
	gw := s.cfg.Gateway
	scheme, publicPort := "http", ""
	if u, err := url.Parse(gw.PublicURL); err == nil && u.Host != "" {
		scheme, publicPort = u.Scheme, u.Port()
	} else {
		if gw.TLSCert != "" {
			scheme = "https"
		}
		if _, p, err := net.SplitHostPort(gw.Listen); err == nil {
			publicPort = p
		}
	}
	host := fmt.Sprintf("%d-%s.%s", port, sandboxID, gw.BaseDomain)
	isDefault := scheme == "http" && publicPort == "80" || scheme == "https" && publicPort == "443"
	if publicPort != "" && publicPort != "0" && !isDefault {
		host += ":" + publicPort
	}
	return scheme + "://" + host
}
