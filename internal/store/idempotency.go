package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"
)

// The claim protocol
//
//	BeginIdempotency   decides what one request may do
//	Heartbeat...       keeps a long-running claim from being taken over
//	Finish... / Release... end it, storing the response or allowing a retry
//
// Exactly one caller at a time holds the claim for a (key, path), identified by
// a random token. A holder that stalled long enough to lose its claim can no
// longer overwrite or delete its successor's.

const (
	// IdempotencyReplayWindow is how long a finished response is replayed.
	IdempotencyReplayWindow = 24 * time.Hour
	// IdempotencyStaleAfter is how long a claim survives without a heartbeat.
	// The holder must heartbeat well within it.
	IdempotencyStaleAfter = 60 * time.Second
)

type IdempotencyState int

const (
	// IdempotencyClaimed: run the handler, then Finish or Release with Token.
	IdempotencyClaimed IdempotencyState = iota + 1
	// IdempotencyReplay: answer with Record's status and body.
	IdempotencyReplay
	// IdempotencyInProgress: another request with this key is still running.
	IdempotencyInProgress
	// IdempotencyKeyReused: the key belongs to a request with a different body.
	IdempotencyKeyReused
)

type IdempotencyClaim struct {
	State  IdempotencyState
	Token  string             // set when claimed
	Record *IdempotencyRecord // set on replay
}

// BeginIdempotency claims (key, path) or reports why it cannot. Callers must
// treat an error as a refusal: running the request without a claim is how one
// retry becomes two sandboxes.
func (s *sqlStore) BeginIdempotency(ctx context.Context, key, path, reqHash string) (*IdempotencyClaim, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	token := hex.EncodeToString(raw)

	// Each pass either decides or loses a race to another request; a few
	// passes are enough for the row to settle.
	for attempt := 0; attempt < 5; attempt++ {
		now := time.Now()
		n, err := s.execAffected(ctx, `INSERT INTO idempotency (key, path, req_hash, status, body, created_at, claim_token, heartbeat_ms)
VALUES (?, ?, ?, 0, '', ?, ?, ?) ON CONFLICT (key, path) DO NOTHING`, key, path, reqHash, ms(now), token, ms(now))
		if err != nil {
			return nil, err
		}
		if n == 1 {
			return &IdempotencyClaim{State: IdempotencyClaimed, Token: token}, nil
		}

		rec := IdempotencyRecord{Key: key, Path: path}
		var created, heartbeat int64
		var holder string
		err = mapErr(s.queryRow(ctx, `SELECT req_hash, status, body, created_at, claim_token, heartbeat_ms
FROM idempotency WHERE key = ? AND path = ?`, key, path).
			Scan(&rec.ReqHash, &rec.Status, &rec.Body, &created, &holder, &heartbeat))
		if err == ErrNotFound {
			continue // released between the two statements
		}
		if err != nil {
			return nil, err
		}
		rec.CreatedAt = fromMS(created)

		finished := rec.Status != 0
		expired := finished && now.Sub(rec.CreatedAt) >= IdempotencyReplayWindow
		if !expired {
			if rec.ReqHash != reqHash {
				return &IdempotencyClaim{State: IdempotencyKeyReused}, nil
			}
			if finished {
				return &IdempotencyClaim{State: IdempotencyReplay, Record: &rec}, nil
			}
			lastSeen := fromMS(max(created, heartbeat))
			if now.Sub(lastSeen) < IdempotencyStaleAfter {
				return &IdempotencyClaim{State: IdempotencyInProgress}, nil
			}
		}

		// The row is dead: an expired response, or a claim whose holder stopped.
		// Take it over only if it is still exactly the row we judged.
		n, err = s.execAffected(ctx, `UPDATE idempotency
SET req_hash = ?, status = 0, body = '', created_at = ?, claim_token = ?, heartbeat_ms = ?
WHERE key = ? AND path = ? AND status = ? AND created_at = ? AND claim_token = ? AND heartbeat_ms = ?`,
			reqHash, ms(now), token, ms(now), key, path, rec.Status, created, holder, heartbeat)
		if err != nil {
			return nil, err
		}
		if n == 1 {
			return &IdempotencyClaim{State: IdempotencyClaimed, Token: token}, nil
		}
	}
	return &IdempotencyClaim{State: IdempotencyInProgress}, nil
}

// HeartbeatIdempotency extends a claim. ErrConflict means it was lost.
func (s *sqlStore) HeartbeatIdempotency(ctx context.Context, key, path, token string) error {
	return s.onClaim(ctx, `UPDATE idempotency SET heartbeat_ms = ? WHERE key = ? AND path = ? AND claim_token = ? AND status = 0`,
		ms(time.Now()), key, path, token)
}

// FinishIdempotency stores the response for replay. ErrConflict means the claim
// was lost and nothing was stored.
func (s *sqlStore) FinishIdempotency(ctx context.Context, key, path, token string, status int, body string) error {
	return s.onClaim(ctx, `UPDATE idempotency SET status = ?, body = ? WHERE key = ? AND path = ? AND claim_token = ? AND status = 0`,
		status, body, key, path, token)
}

// ReleaseIdempotency drops an unfinished claim so that a retry runs again.
func (s *sqlStore) ReleaseIdempotency(ctx context.Context, key, path, token string) error {
	return s.onClaim(ctx, `DELETE FROM idempotency WHERE key = ? AND path = ? AND claim_token = ? AND status = 0`,
		key, path, token)
}

func (s *sqlStore) onClaim(ctx context.Context, q string, args ...any) error {
	n, err := s.execAffected(ctx, q, args...)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrConflict
	}
	return nil
}

// ---- the older key-only interface ----

func (s *sqlStore) GetIdempotency(ctx context.Context, key, path string) (*IdempotencyRecord, error) {
	row := s.queryRow(ctx, `SELECT key, path, req_hash, status, body, created_at FROM idempotency WHERE key = ? AND path = ?`, key, path)
	var r IdempotencyRecord
	var created int64
	if err := row.Scan(&r.Key, &r.Path, &r.ReqHash, &r.Status, &r.Body, &created); err != nil {
		return nil, mapErr(err)
	}
	r.CreatedAt = fromMS(created)
	return &r, nil
}

func (s *sqlStore) PutIdempotency(ctx context.Context, rec *IdempotencyRecord) error {
	_, err := s.exec(ctx, `INSERT INTO idempotency (key, path, req_hash, status, body, created_at) VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(key, path) DO NOTHING`, rec.Key, rec.Path, rec.ReqHash, rec.Status, rec.Body, ms(rec.CreatedAt))
	return err
}

// ClaimIdempotency atomically reserves (key,path) for exactly one executor.
// Returns true when THIS caller won the claim; false when someone else holds
// it (in-flight or completed). A crashed executor's stale claim (>60s old,
// still status=0) can be stolen by a later caller so availability survives.
func (s *sqlStore) ClaimIdempotency(ctx context.Context, key, path, reqHash string) (bool, error) {
	now := time.Now()
	n, err := s.execAffected(ctx, `INSERT INTO idempotency (key, path, req_hash, status, body, created_at)
VALUES (?, ?, ?, 0, '', ?)
ON CONFLICT(key, path) DO NOTHING`, key, path, reqHash, ms(now))
	if err != nil || n == 1 {
		return n == 1 && err == nil, err
	}
	stale := ms(now.Add(-IdempotencyStaleAfter))
	n, err = s.execAffected(ctx, `UPDATE idempotency SET req_hash = ?, created_at = ?, claim_token = ''
WHERE key = ? AND path = ? AND status = 0 AND created_at < ? AND heartbeat_ms < ?`,
		reqHash, ms(now), key, path, stale, stale)
	return n == 1 && err == nil, err
}

// CompleteIdempotency fills in the winning execution's response. Non-2xx
// callers should use DeleteIdempotency instead so retries re-execute.
func (s *sqlStore) CompleteIdempotency(ctx context.Context, key, path string, status int, body, reqHash string) error {
	_, err := s.exec(ctx, `UPDATE idempotency SET status = ?, body = ?, req_hash = ?
WHERE key = ? AND path = ? AND status = 0`,
		status, body, reqHash, key, path)
	return err
}

func (s *sqlStore) DeleteIdempotency(ctx context.Context, key, path string) error {
	_, err := s.exec(ctx, `DELETE FROM idempotency WHERE key = ? AND path = ?`, key, path)
	return err
}
