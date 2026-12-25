package request

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/vaultconn"
)

// TestCatalogCheckNotInTime: a check's catalog request with no answer
// within the budget is withdrawn: the call answers ErrNotInTime, never
// pending nor vault_unreachable with an id; Status does not know its id;
// a silent vault still makes the session suspect; a late answer is
// dropped.
func TestCatalogCheckNotInTime(t *testing.T) {
	t.Run("silent", func(t *testing.T) {
		e, u := silentEnv(t, nil)
		out, err := e.c.CatalogCheck(context.Background())
		if out != nil || !errors.Is(err, ErrNotInTime) {
			t.Fatalf("CatalogCheck: %+v %v", out, err)
		}
		id := sentOnce(e)
		if id == "" {
			t.Fatal("nothing was sent")
		}
		if _, err := e.c.Status(context.Background(), id); !errors.Is(err, ErrExpired) {
			t.Errorf("Status of the withdrawn request: %v", err)
		}
		if u.count() != 1 {
			t.Errorf("OnUnanswered told %d times", u.count())
		}
	})
	t.Run("alive, slow", func(t *testing.T) {
		release := make(chan struct{})
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) {
			<-release
			return ok(`{"items":[]}`), nil
		}, nil)
		if out, err := e.c.CatalogCheck(context.Background()); out != nil || !errors.Is(err, ErrNotInTime) {
			t.Fatalf("CatalogCheck: %+v %v", out, err)
		}
		close(release)
		eventually(t, "the late answer dropped", func() bool {
			e.c.mu.Lock()
			defer e.c.mu.Unlock()
			return len(e.c.entries) == 0
		})
	})
	t.Run("in time", func(t *testing.T) {
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(`{"items":[]}`), nil }, nil)
		out, err := e.c.CatalogCheck(context.Background())
		if err != nil || out.Pending || out.Result == nil || out.Result.Catalog == nil {
			t.Fatalf("CatalogCheck: %+v %v", out, err)
		}
	})
}

// TestCallStartShared: requests made under WithCallStart share one
// budget from the call's start, so a check made first counts in the
// next request's wait; a start later than now is ignored.
func TestCallStartShared(t *testing.T) {
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return nil, nil }, func(o *Options) { o.Wait = 400 * time.Millisecond })
	begin := time.Now()
	ctx := WithCallStart(context.Background(), begin.Add(-300*time.Millisecond))
	out, err := e.c.Catalog(ctx)
	if err != nil || !out.Pending {
		t.Fatalf("Catalog: %+v %v", out, err)
	}
	if d := time.Since(begin); d > 250*time.Millisecond {
		t.Errorf("waited %v with 100 ms of the budget left", d)
	}
	begin = time.Now()
	if _, err := e.c.Catalog(WithCallStart(context.Background(), begin.Add(time.Hour))); err != nil {
		t.Fatalf("Catalog: %v", err)
	}
	if d := time.Since(begin); d < 350*time.Millisecond {
		t.Errorf("waited %v: a later start shortened the budget", d)
	}
}
