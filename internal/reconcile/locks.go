package reconcile

import (
	"context"
	"sync"
)

// keyedLocks is one lock per sandbox id.
//
// It replaces a striped array of mutexes for two reasons. A sandbox stuck in the
// driver used to block every other id on its stripe, and a mutex cannot give up:
// shutdown and requests need to stop waiting when their time is over.
type keyedLocks struct {
	mu sync.Mutex
	m  map[string]*keyedLock
}

type keyedLock struct {
	held chan struct{} // capacity 1; full while the lock is held
	refs int           // holders plus waiters; the entry goes when it reaches 0
}

// lock waits for id's lock or for ctx to end. The lock is not reentrant.
func (k *keyedLocks) lock(ctx context.Context, id string) (unlock func(), err error) {
	// Checked first: select picks at random when both are ready, and an expired
	// request must reliably not start anything.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	k.mu.Lock()
	l := k.m[id]
	if l == nil {
		l = &keyedLock{held: make(chan struct{}, 1)}
		k.m[id] = l
	}
	l.refs++
	k.mu.Unlock()

	select {
	case l.held <- struct{}{}:
		return func() {
			<-l.held
			k.unref(id, l)
		}, nil
	case <-ctx.Done():
		k.unref(id, l)
		return nil, ctx.Err()
	}
}

func (k *keyedLocks) unref(id string, l *keyedLock) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if l.refs--; l.refs == 0 {
		delete(k.m, id)
	}
}
