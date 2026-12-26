package reconcile

import (
	"sync"
	"time"
)

// backoff spaces out repeated attempts per sandbox, doubling from base to max.
type backoff struct {
	base, max time.Duration

	mu sync.Mutex
	m  map[string]*attempts
}

type attempts struct {
	failures int
	next     time.Time
	template string
}

func newBackoff(base, max time.Duration) *backoff {
	return &backoff{base: base, max: max, m: map[string]*attempts{}}
}

// ready reports whether id may be tried at now.
func (b *backoff) ready(id string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	a := b.m[id]
	return a == nil || !now.Before(a.next)
}

// fail records a failure at now and returns how many there were in a row.
func (b *backoff) fail(id, template string, now time.Time) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	a := b.entry(id)
	a.failures++
	a.template = template
	wait := b.max
	// The shift is bounded so that it cannot overflow.
	if n := a.failures - 1; n < 16 {
		wait = min(b.base<<n, b.max)
	}
	a.next = now.Add(wait)
	return a.failures
}

// postpone delays the next attempt without counting a failure, for refusals
// that say nothing about the sandbox itself.
func (b *backoff) postpone(id string, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.entry(id).next = now.Add(b.base)
}

func (b *backoff) entry(id string) *attempts {
	a := b.m[id]
	if a == nil {
		a = &attempts{}
		b.m[id] = a
	}
	return a
}

func (b *backoff) reset(id string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.m, id)
}

// resetTemplate forgets the failures of every sandbox started from a template.
func (b *backoff) resetTemplate(template string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, a := range b.m {
		if a.template == template {
			delete(b.m, id)
		}
	}
}

func (b *backoff) failures(id string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if a := b.m[id]; a != nil {
		return a.failures
	}
	return 0
}

// countAtLeast returns how many sandboxes have failed n times or more.
func (b *backoff) countAtLeast(n int) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	c := 0
	for _, a := range b.m {
		if a.failures >= n {
			c++
		}
	}
	return c
}
