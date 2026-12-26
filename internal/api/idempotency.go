package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"syscall"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/store"
)

const (
	// mutationTimeout bounds a handler that no longer ends with its client.
	// Pausing a large sandbox writes its whole memory to disk.
	mutationTimeout = 10 * time.Minute
	// maxIdempotencyKey keeps the key usable as an index entry.
	maxIdempotencyKey = 255
)

// idempotencyHeartbeat must be well within store.IdempotencyStaleAfter. A var so
// that tests need not wait.
var idempotencyHeartbeat = 15 * time.Second

// idempotent runs a mutation at most once per Idempotency-Key and replays its
// response for 24 hours.
//
// A client that times out and retries is the case this exists for. So once
// claimed, the mutation no longer depends on the client's connection, its
// outcome is stored before it is sent, and a request that cannot get the claim
// never runs.
func (s *Server) idempotent(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
	s.idempotentUpTo(maxJSONBody, w, r, next)
}

// idempotentUpTo is idempotent with a limit on the request body.
func (s *Server) idempotentUpTo(maxBody int64, w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
	p := principal(r)
	key := r.Header.Get("Idempotency-Key")
	needsKey := (p.Kind == auth.KindOrg || p.Kind == auth.KindProject) && r.Method != http.MethodPut
	if key == "" && needsKey {
		// End users' tokens may omit it, and so may the operator's admin key,
		// which is used by hand. So may file writes, which did not
		// accept a key at first and mostly repeat harmlessly.
		writeErr(w, &apiError{
			Status: 400, Code: "idempotency_key_required",
			Message: "mutating requests require an Idempotency-Key header",
			Fix:     "SDKs set this automatically; generate a UUID per logical operation",
		})
		return
	}
	if len(key) > maxIdempotencyKey {
		writeErr(w, errBadRequest("Idempotency-Key is too long", "use at most 255 characters, such as a UUID"))
		return
	}

	// The body is read here to hash it, and then replayed to the handler. It must
	// NEVER be truncated: the handler would act on part of it. Without a key it
	// is still read here, so that a slow upload occupies disk and not memory.
	if r.ContentLength > maxBody {
		writeErr(w, errBodyOver(maxBody))
		return
	}
	body, err := s.bodies.receive(p.OrgID, r.Body, maxBody)
	if err != nil {
		writeErr(w, s.bodyErr(r, err, maxBody))
		return
	}
	defer body.Close()
	r.Body, r.ContentLength = body.reader(), body.size
	if key == "" {
		next(w, r)
		return
	}
	// The query is part of the request: ?close=1 or ?append=true changes what
	// the same body does.
	reqHash := hashBody([]byte(r.Method + " " + r.URL.RequestURI() + "\n" + body.hash))

	// Principal identity MUST be part of the key: one caller's response must
	// never be served to another, or to a token with other rights.
	idemKey := p.IdempotencyKey() + ":" + key
	claim, err := s.store.BeginIdempotency(r.Context(), idemKey, r.URL.Path, reqHash)
	if err != nil {
		// Running without a claim is how one retry becomes two sandboxes.
		s.log.Error("idempotency claim failed", "path", r.URL.Path, "err", err.Error())
		writeErr(w, errUnavailable("the idempotency record"))
		return
	}
	switch claim.State {
	case store.IdempotencyReplay:
		metrics.IncIdempotencyReplay()
		w.Header().Set("Idempotent-Replayed", "true")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(claim.Record.Status)
		io.WriteString(w, claim.Record.Body)
	case store.IdempotencyKeyReused:
		writeErr(w, &apiError{Status: 422, Code: "idempotency_key_reused",
			Message: "this Idempotency-Key was already used for a different request",
			Fix:     "generate a new key per logical operation"})
	case store.IdempotencyClaimed:
		id := hashBody([]byte(idemKey + "\n" + r.URL.Path + "\n" + reqHash))
		s.runClaimed(w, r.WithContext(context.WithValue(r.Context(), claimIDKey, id)), next, idemKey, claim.Token)
	default:
		w.Header().Set("Retry-After", "1")
		writeErr(w, &apiError{Status: 409, Code: "idempotency_in_progress",
			Message: "the first request with this Idempotency-Key is still running",
			Fix:     "retry with the same key to get its result"})
	}
}

const claimIDKey ctxKey = "idempotency claim"

// claimID identifies the claimed request a handler runs for, or is "". It stays
// the same when the request is retried, also after a crash of this process.
func claimID(ctx context.Context) string {
	id, _ := ctx.Value(claimIDKey).(string)
	return id
}

func errBodyOver(limit int64) *apiError {
	if limit == maxJSONBody {
		return &apiError{Status: 413, Code: "body_too_large",
			Message: "JSON body exceeds 4MiB",
			Fix:     "send large payloads through the fs endpoints, not the JSON body"}
	}
	return &apiError{Status: 413, Code: "body_too_large",
		Message: "file write exceeds the 64MiB limit",
		Fix:     "write in chunks with ?append=true"}
}

func (s *Server) bodyErr(r *http.Request, err error, limit int64) *apiError {
	var path *fs.PathError
	var errno syscall.Errno
	switch {
	case errors.Is(err, errBodyTooLarge):
		return errBodyOver(limit)
	case errors.Is(err, errSpoolFull):
		return errFsBusy()
	case errors.Is(err, errDiskLow), errors.As(err, &path), errors.As(err, &errno):
		s.log.Error("request body not received", "path", r.URL.Path, "err", err.Error())
		return errUnavailable("storage")
	}
	return errBadRequest("unreadable body", "")
}

func (s *Server) runClaimed(w http.ResponseWriter, r *http.Request, next http.HandlerFunc, key, token string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), mutationTimeout)
	defer cancel()
	s.spawn(func() { s.keepClaim(ctx, cancel, key, r.URL.Path, token) })

	rr := &responseRecorder{header: http.Header{}, status: http.StatusOK}
	returned := false
	defer func() {
		// Also runs when the handler panics.
		s.settleClaim(key, r.URL.Path, token, rr, returned)
		if returned {
			rr.replay(w)
		}
	}()
	next(rr, r.WithContext(ctx))
	returned = true
}

// keepClaim heartbeats until ctx ends. If the claim was lost, somebody else is
// already running this request, so ours stops.
func (s *Server) keepClaim(ctx context.Context, cancel context.CancelFunc, key, path, token string) {
	t := time.NewTicker(idempotencyHeartbeat)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		err := s.store.HeartbeatIdempotency(ctx, key, path, token)
		if errors.Is(err, store.ErrConflict) {
			s.log.Error("idempotency claim was lost; cancelling the request", "path", path)
			cancel()
			return
		}
		if err != nil && ctx.Err() == nil {
			s.log.Warn("idempotency heartbeat failed", "path", path, "err", err.Error())
		}
	}
}

// settleClaim stores a success for replay. Anything else is forgotten: denials
// and state-dependent failures (404, 409, 429) must run again when retried.
func (s *Server) settleClaim(key, path, token string, rr *responseRecorder, returned bool) {
	ctx, cancel := contextWithTimeout(5 * time.Second)
	defer cancel()
	var err error
	if returned && rr.status >= 200 && rr.status < 300 {
		err = s.store.FinishIdempotency(ctx, key, path, token, rr.status, rr.buf.String())
	} else {
		err = s.store.ReleaseIdempotency(ctx, key, path, token)
	}
	if err != nil {
		s.log.Error("idempotency record not settled", "path", path, "err", err.Error())
	}
}

// responseRecorder holds a mutation's response until its outcome is stored.
// Sent any earlier, a client's quick second request could find the first one
// still in progress. Mutations answer with small JSON objects, never streams.
type responseRecorder struct {
	header http.Header
	status int
	wrote  bool
	buf    bytes.Buffer
}

func (rr *responseRecorder) Header() http.Header { return rr.header }

func (rr *responseRecorder) WriteHeader(code int) {
	if !rr.wrote {
		rr.status, rr.wrote = code, true
	}
}

func (rr *responseRecorder) Write(p []byte) (int, error) {
	rr.WriteHeader(http.StatusOK)
	return rr.buf.Write(p)
}

func (rr *responseRecorder) replay(w http.ResponseWriter) {
	for k, v := range rr.header {
		w.Header()[k] = v
	}
	w.WriteHeader(rr.status)
	w.Write(rr.buf.Bytes())
}

func hashBody(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
