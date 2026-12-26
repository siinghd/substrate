package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/substrate-sh/substrate/internal/store"
)

// pauseRecord remembers a finished pause until the store has it.
//
// Once the driver's Pause returns, the VMM is gone and its ref is the only way
// back to the guest's memory. If the store cannot take the ref at that moment,
// the row keeps saying "running" and the reconciler would cold-boot the sandbox.
type pauseRecord struct {
	Ref string `json:"ref"`
	// StartedAtMS ties the record to one run of the sandbox. A record left over
	// from an earlier run must never be used: it would put old memory on top of
	// a disk that has changed since.
	StartedAtMS int64 `json:"started_at_ms"`
}

func startedMS(sb *store.Sandbox) int64 {
	if sb.StartedAt == nil {
		return 0
	}
	return sb.StartedAt.UnixMilli()
}

// Kept outside the sandbox's workdir, which guest code may be able to write.
func (s *Supervisor) pauseRecordPath(id string) string {
	return filepath.Join(s.dataDir, "pause-records", id+".json")
}

// savePauseRecord always succeeds in memory; a failed file write only means that
// the record does not survive this process.
func (s *Supervisor) savePauseRecord(id string, rec pauseRecord) {
	s.mu.Lock()
	s.lostPauses[id] = rec
	s.mu.Unlock()
	if err := writeFileSynced(s.pauseRecordPath(id), rec); err != nil {
		s.log.Warn("could not write the pause record", "sandbox", id, "err", err.Error())
	}
}

func (s *Supervisor) loadPauseRecord(id string) (rec pauseRecord, found bool, err error) {
	s.mu.RLock()
	rec, found = s.lostPauses[id]
	s.mu.RUnlock()
	if found {
		return rec, true, nil
	}
	b, err := os.ReadFile(s.pauseRecordPath(id))
	if errors.Is(err, fs.ErrNotExist) {
		return rec, false, nil
	}
	if err != nil {
		return rec, false, fmt.Errorf("read pause record: %w", err)
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		return rec, false, fmt.Errorf("read pause record: %w", err)
	}
	return rec, true, nil
}

func (s *Supervisor) clearPauseRecord(id string) error {
	if err := removeSynced(s.pauseRecordPath(id)); err != nil {
		return fmt.Errorf("remove pause record: %w", err)
	}
	s.mu.Lock()
	delete(s.lostPauses, id)
	s.mu.Unlock()
	return nil
}

// recoverLostPause finishes a pause whose store write failed or was cut off by a
// crash, and returns the row as it is afterwards. The caller holds the lock and
// no machine is live.
func (s *Supervisor) recoverLostPause(ctx context.Context, sb *store.Sandbox) (*store.Sandbox, error) {
	rec, found, err := s.loadPauseRecord(sb.ID)
	if err != nil || !found {
		return sb, err
	}
	if sb.State != store.StatePaused && rec.StartedAtMS == startedMS(sb) {
		if err := s.persistPaused(ctx, sb.ID, rec.Ref); err != nil {
			return nil, err
		}
		s.log.Warn("recovered a pause that had not been recorded", "sandbox", sb.ID)
		if sb, err = s.store.GetSandbox(ctx, sb.ID); err != nil {
			return nil, err
		}
	}
	// It has to be gone before the sandbox runs again and changes its disk.
	return sb, s.clearPauseRecord(sb.ID)
}

func writeFileSynced(path string, v any) (err error) {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // a no-op once renamed
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

// removeSynced removes a file for good. One that does not exist is fine.
func removeSynced(path string) error {
	err := os.Remove(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
