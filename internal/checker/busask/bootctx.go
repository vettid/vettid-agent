package busask

import (
	"context"
	"sync"
	"time"
)

// BootContext is a context that ends when the boot clock (CLOCK_BOOTTIME,
// which counts a suspend) reaches deadline, and the time left until then.
// Go's own timers count a different clock, so the timer here is armed for
// the time left and, when it fires, the boot clock is read again and the
// timer re-armed if the deadline is not yet reached. A clock that can't be
// read ends the context at once: nothing is guessed.
func BootContext(now func() (int64, error), deadline int64) (context.Context, context.CancelFunc, func() time.Duration) {
	ctx, cancel := context.WithCancel(context.Background())
	left := func() time.Duration {
		t, err := now()
		if err != nil || t >= deadline {
			return 0
		}
		return time.Duration(deadline - t)
	}
	var mu sync.Mutex
	var timer *time.Timer
	var fire func()
	fire = func() {
		d := left()
		if d <= 0 {
			cancel()
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if ctx.Err() == nil {
			timer = time.AfterFunc(d, fire)
		}
	}
	fire()
	stop := context.AfterFunc(ctx, func() {
		mu.Lock()
		defer mu.Unlock()
		if timer != nil {
			timer.Stop()
		}
	})
	return ctx, func() { stop(); cancel() }, left
}
