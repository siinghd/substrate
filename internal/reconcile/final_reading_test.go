package reconcile

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"
)

// TestFinalReadingBeforeEveryStop: once a machine is gone its CPU counter is
// gone too, so whatever stops one has to have it read first.
func TestFinalReadingBeforeEveryStop(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		noPause bool
		stop    func(w *world, id string)
	}{
		"destroy":  {stop: func(w *world, id string) { must(w.t, w.sup.Destroy(ctx, id)) }},
		"pause":    {stop: func(w *world, id string) { must(w.t, w.sup.Pause(ctx, id)) }},
		"suspend":  {noPause: true, stop: func(w *world, _ string) { w.suspend(true); w.tick() }},
		"shutdown": {noPause: true, stop: func(w *world, _ string) { shutdownWithin(w.t, w, 10*time.Second, 5*time.Second) }},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.drv.noPause = tc.noPause
			sb := w.seed("sb_1")
			w.start(sb)
			var mu sync.Mutex
			var read []string
			w.sup.SetFinalReadingHook(func(id string) {
				mu.Lock()
				defer mu.Unlock()
				if _, ok := w.sup.Get(id); !ok || w.drv.running() != 1 {
					t.Error("asked for a reading of a machine that is already gone")
				}
				read = append(read, id)
			})
			tc.stop(w, sb.ID)
			mu.Lock()
			defer mu.Unlock()
			if w.drv.running() != 0 || !slices.Equal(read, []string{sb.ID}) {
				t.Fatalf("%d machines left, readings of %v", w.drv.running(), read)
			}
		})
	}
}
