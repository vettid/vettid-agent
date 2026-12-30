//go:build linux

package checker

// The pass's one wait for the package manager's lock (AGENT-LINUX-RUNTIME
// §11.4): a pass makes one wait of at most 5 minutes in all, however many
// times the package check asks for the lock, and each wait takes the lesser
// of its own limit and what is left. The budget travels in the context, so
// the backends need no new argument; a context with none leaves each wait
// its own limit.

import (
	"context"
	"sync"
	"time"
)

// PassLockWait is the pass's whole wait for the package lock.
const PassLockWait = 5 * time.Minute

// LockBudget is the time left for waiting for the lock.
type LockBudget struct {
	mu   sync.Mutex
	left time.Duration
}

// NewLockBudget has d to spend.
func NewLockBudget(d time.Duration) *LockBudget { return &LockBudget{left: d} }

// Left is what remains.
func (b *LockBudget) Left() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.left
}

type lockBudgetKey struct{}

// WithLockBudget is ctx with b as the budget of the waits made under it.
func WithLockBudget(ctx context.Context, b *LockBudget) context.Context {
	return context.WithValue(ctx, lockBudgetKey{}, b)
}

// lockLimit is the lesser of a wait's own limit and the budget's time left.
func lockLimit(ctx context.Context, own time.Duration) time.Duration {
	if b, ok := ctx.Value(lockBudgetKey{}).(*LockBudget); ok {
		return min(own, b.Left())
	}
	return own
}

// lockCharge takes d off the budget.
func lockCharge(ctx context.Context, d time.Duration) {
	if b, ok := ctx.Value(lockBudgetKey{}).(*LockBudget); ok && d > 0 {
		b.mu.Lock()
		b.left = max(0, b.left-d)
		b.mu.Unlock()
	}
}
