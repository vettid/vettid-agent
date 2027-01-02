//go:build linux

package checker

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

// hookClock is a clock whose waits are counted and can be made to do
// something: the test's stand-in for an administrator's fix during the wait.
type hookClock struct {
	fakeClock
	n       int
	onSleep func(n int)
}

func (c *hookClock) Sleep(ns int64) {
	c.fakeClock.Sleep(ns)
	c.n++
	if c.onSleep != nil {
		c.onSleep(c.n)
	}
}

// waitEnv is a pairing's pass env whose record is settled, so that the only
// waits of the pass are the stuck wait's, and a clock that counts them.
func waitEnv(t *testing.T) (*env, *hookClock, *logLines) {
	t.Helper()
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	e.settle()
	hc := &hookClock{fakeClock: fakeClock{ns: e.clock.ns}}
	e.cfg.Clock = hc
	l := &logLines{}
	e.cfg.Logf = l.logf
	return e, hc, l
}

type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *logLines) logf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(f, a...))
}

func (l *logLines) count(sub string) (n int) {
	for _, s := range l.lines {
		if strings.Contains(s, sub) {
			n++
		}
	}
	return
}

// A valid request whose removal fails is quarantined, as any entry is: req/
// is left empty of it, nothing is named, and the pass does not wait.
func TestPassQuarantinesAValidRequestItCannotUnlink(t *testing.T) {
	e, hc, l := waitEnv(t)
	id := e.request()
	failing(t, unix.EROFS, nil)
	Run(e.cfg)
	if n := e.names("req"); len(n) != 0 {
		t.Errorf("req/: %v", n)
	}
	if n := e.names("state/quarantine"); len(n) != 1 {
		t.Errorf("quarantine: %v", n)
	}
	r, ok := e.result(id)
	if !ok || !slices.Equal(r.NotChecked, []string{CodeNoBus}) {
		t.Errorf("result %+v %v", r, ok)
	}
	if hc.n != 0 || len(l.lines) != 0 {
		t.Errorf("waits %d, log %q", hc.n, l.lines)
	}
}

// An entry that can be neither removed nor moved is named in the pass's own
// results as req_stuck:<id> ("other" for a name that is no request's id), so
// a clear answer is never given beside it; the pass says so once and waits a
// minute in steps before it ends.
func TestPassNamesWhatItCannotRemoveOrMoveAndWaits(t *testing.T) {
	e, hc, l := waitEnv(t)
	id := e.request()
	odd := "not a request"
	if err := os.WriteFile(filepath.Join(e.dir("req"), odd), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	failing(t, unix.EROFS, unix.EROFS)
	Run(e.cfg)
	if n := e.names("req"); len(n) != 2 {
		t.Errorf("req/: %v", n)
	}
	r, ok := e.result(id)
	want := []string{CodeNoBus, "req_stuck:" + id, "req_stuck:other"}
	if !ok || r.Result != ResultNotChecked || !slices.Equal(r.NotChecked, want) {
		t.Errorf("result %+v %v, want codes %v", r, ok, want)
	}
	if hc.n != int(ReqWaitTotal/ReqWaitStep) || hc.slept() != int64(ReqWaitTotal) {
		t.Errorf("waited %d steps, %d ns", hc.n, hc.slept())
	}
	if l.count("can be neither removed nor moved") != 1 || strings.Contains(strings.Join(l.lines, "\n"), odd) {
		t.Errorf("log %q", l.lines)
	}
}

// A clear answer is not given beside a stuck entry, and an admin answer
// stays as it is.
func TestWithStuckCodesForAnAnswer(t *testing.T) {
	codes := []string{"req_stuck:other"}
	c := withStuckCodes(Answer{Result: ResultClear, ManagerPID: 5, ManagerStart: 6}, codes)
	if c.Result != ResultNotChecked || !slices.Equal(c.NotChecked, codes) || c.ManagerPID != 0 {
		t.Errorf("clear: %+v", c)
	}
	n := withStuckCodes(Answer{Result: ResultNotChecked, NotChecked: []string{"checker:no_bus"}}, codes)
	if !slices.Equal(n.NotChecked, []string{"checker:no_bus", "req_stuck:other"}) {
		t.Errorf("not checked: %+v", n)
	}
	a := Answer{Result: ResultAdmin, Reasons: []string{"group:wheel"}}
	if got := withStuckCodes(a, codes); got.Result != ResultAdmin || len(got.NotChecked) != 0 {
		t.Errorf("admin: %+v", got)
	}
}

// A request that comes during the wait ends it, so that the next pass,
// started at once, serves it.
func TestPassWaitEndsWhenAnotherRequestComes(t *testing.T) {
	e, hc, _ := waitEnv(t)
	e.request()
	failing(t, unix.EROFS, unix.EROFS)
	hc.onSleep = func(n int) {
		if n == 2 {
			id := strings.Repeat("9", 32)
			if err := os.WriteFile(filepath.Join(e.dir("req"), id), RequestBody(id), 0o600); err != nil {
				t.Error(err)
			}
		}
	}
	Run(e.cfg)
	if hc.n != 2 {
		t.Errorf("waited %d steps", hc.n)
	}
}

// When the stuck entry is removed during the wait, req/ is empty and nothing
// would start the next pass: the wait writes a request and ends; it also
// looks before its first step.
func TestPassWaitWritesARequestWhenTheEntryIsGone(t *testing.T) {
	for _, c := range []struct {
		name  string
		goneN int // the step after which the entry is removed; 0: before the wait
		steps int
	}{{"during the wait", 2, 2}, {"before the first step", 0, 0}} {
		t.Run(c.name, func(t *testing.T) {
			e, hc, l := waitEnv(t)
			id := e.request()
			failing(t, unix.EROFS, unix.EROFS)
			gone := func() {
				if err := os.Remove(filepath.Join(e.dir("req"), id)); err != nil {
					t.Error(err)
				}
			}
			if c.goneN == 0 {
				// the pass's own log is the last thing before the wait
				logf := e.cfg.Logf
				e.cfg.Logf = func(f string, a ...any) { logf(f, a...); gone() }
			} else {
				hc.onSleep = func(n int) {
					if n == c.goneN {
						gone()
					}
				}
			}
			Run(e.cfg)
			if hc.n != c.steps {
				t.Errorf("waited %d steps, want %d", hc.n, c.steps)
			}
			n := e.names("req")
			if len(n) != 1 || n[0] == id {
				t.Errorf("req/: %v", n)
			}
			if b, err := os.ReadFile(filepath.Join(e.dir("req"), n[0])); err != nil || !RequestOK(n[0], b) {
				t.Errorf("not a request: %q %v", b, err)
			}
			if l.count("could not be written") != 0 {
				t.Errorf("log %q", l.lines)
			}
		})
	}
}

// A req/ that the walk refuses, or that can't be listed, answers nothing, is
// said once and waited for; when the walk is accepted again a request is
// written (a folder made again is empty and starts no pass).
func TestPassWaitsForARefusedRequestFolder(t *testing.T) {
	type fix func(e *env)
	cases := []struct {
		name   string
		break_ func(t *testing.T, e *env) fix
	}{
		{"req/ open to others", func(t *testing.T, e *env) fix {
			mustChmod(t, e.dir("req"), 0o777)
			return func(e *env) { mustChmod(t, e.dir("req"), 0o700) }
		}},
		{"the pairing's folder open to its group", func(t *testing.T, e *env) fix {
			mustChmod(t, e.dir(""), 0o770)
			return func(e *env) { mustChmod(t, e.dir(""), 0o700) }
		}},
		{"req/ a link", func(t *testing.T, e *env) fix {
			real := filepath.Join(e.root, "real")
			if err := os.Mkdir(real, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(e.dir("req")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, e.dir("req")); err != nil {
				t.Fatal(err)
			}
			return func(e *env) {
				if err := os.Remove(e.dir("req")); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(e.dir("req"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"the pairing's folder a link", func(t *testing.T, e *env) fix {
			real := filepath.Join(e.root, "real")
			if err := os.Rename(e.dir(""), real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, e.dir("")); err != nil {
				t.Fatal(err)
			}
			return func(e *env) {
				if err := os.Remove(e.dir("")); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(real, e.dir("")); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"req/ can't be listed", func(t *testing.T, e *env) fix {
			old := listNamesFn
			listNamesFn = func(int) ([]string, error) { return nil, unix.EIO }
			t.Cleanup(func() { listNamesFn = old })
			return func(e *env) { listNamesFn = old }
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, hc, l := waitEnv(t)
			repair := c.break_(t, e)
			// a wait with no repair lasts the minute, and the pass says it once
			Run(e.cfg)
			if hc.n != int(ReqWaitTotal/ReqWaitStep) {
				t.Errorf("waited %d steps", hc.n)
			}
			if l.count("is refused") != 1 || l.count(e.chain.Start) != 1 {
				t.Errorf("log %q", l.lines)
			}
			// repaired during the wait: a request is written, and the wait ends
			hc.n = 0
			l.lines = nil
			hc.onSleep = func(n int) {
				if n == 3 {
					repair(e)
				}
			}
			Run(e.cfg)
			if hc.n != 3 {
				t.Errorf("waited %d steps after the repair at 3", hc.n)
			}
			if n := e.names("req"); len(n) != 1 {
				t.Errorf("req/ after the repair: %v", n)
			}
		})
	}
}

func mustChmod(t *testing.T, p string, m os.FileMode) {
	t.Helper()
	if err := os.Chmod(p, m); err != nil {
		t.Fatal(err)
	}
}

// A req/ that is not there is not refused: nothing starts a pass from it.
func TestPassDoesNotWaitForAMissingRequestFolder(t *testing.T) {
	e, hc, l := waitEnv(t)
	if err := os.Remove(e.dir("req")); err != nil {
		t.Fatal(err)
	}
	Run(e.cfg)
	if hc.n != 0 || len(l.lines) != 0 {
		t.Errorf("waited %d, log %q", hc.n, l.lines)
	}
}

// The refusal names the level the walk stopped at and why.
func TestChainRefusalNamesTheLevelAndTheCause(t *testing.T) {
	e := newEnv(t)
	mk := func(name string) string { return filepath.Join(e.root, name) }
	check := func(what string, ch Chain, path string, kind RefusalKind) {
		t.Helper()
		r := ch.Refused(ReqName)
		if r == nil || r.Path != path || r.Kind != kind {
			t.Errorf("%s: %+v, want %s %v", what, r, path, kind)
		}
		if _, err := ch.Open(ReqName); !errors.Is(err, ErrChain) {
			t.Errorf("%s: Open gave %v", what, err)
		}
	}
	mustChmod(t, e.dir("req"), 0o755)
	mustChmod(t, e.dir("req"), 0o702)
	check("mode", e.chain, e.dir("req"), RefusedMode)
	mustChmod(t, e.dir("req"), 0o700)
	mustChmod(t, e.dir(""), 0o720)
	check("mode of the parent", e.chain, e.dir(""), RefusedMode)
	mustChmod(t, e.dir(""), 0o700)
	wrong := e.chain
	wrong.Owner = e.chain.Owner + 1
	check("owner", wrong, e.root, RefusedOwner)
	if err := os.Remove(e.dir("req")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(mk("polk"), e.dir("req")); err != nil {
		t.Fatal(err)
	}
	check("link", e.chain, e.dir("req"), RefusedLink)
	if err := os.Remove(e.dir("req")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.dir("req"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	check("file", e.chain, e.dir("req"), RefusedNotDir)
	if err := os.Remove(e.dir("req")); err != nil {
		t.Fatal(err)
	}
	r := e.chain.Refused(ReqName)
	if r == nil || r.Kind != RefusedMissing || r.Unopenable() {
		t.Errorf("missing: %+v", r)
	}
	if e.chain.Refused("res") != nil {
		t.Error("an accepted walk is refused")
	}
	// a link above: the level is the link's own, and no slash ends the path
	if err := os.Rename(e.dir(""), mk("real")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(mk("real"), e.dir("")); err != nil {
		t.Fatal(err)
	}
	check("link above", e.chain, e.dir(""), RefusedLink)
	if strings.HasSuffix(e.chain.Refused(ReqName).Path, "/") {
		t.Error("a slash at the end")
	}
}

// ProbeReq says a req/ that can't be listed is refused, with the folder's own
// path, and one that lists is not.
func TestProbeReqListingFailure(t *testing.T) {
	e := newEnv(t)
	if r := ProbeReq(e.chain); r != nil {
		t.Fatalf("a good folder: %+v", r)
	}
	old := listNamesFn
	listNamesFn = func(int) ([]string, error) { return nil, unix.EIO }
	t.Cleanup(func() { listNamesFn = old })
	r := ProbeReq(e.chain)
	if r == nil || r.Kind != RefusedList || r.Path != e.dir("req") || !r.Unopenable() {
		t.Errorf("%+v", r)
	}
}

// A link's fix removes it and then makes the folder again: a folder that is
// gone during the wait is waited for, and the request is written when it is
// back.
func TestPassWaitsThroughARemovedRequestFolder(t *testing.T) {
	e, hc, _ := waitEnv(t)
	real := filepath.Join(e.root, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(e.dir("req")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, e.dir("req")); err != nil {
		t.Fatal(err)
	}
	hc.onSleep = func(n int) {
		switch n {
		case 2:
			if err := os.Remove(e.dir("req")); err != nil {
				t.Error(err)
			}
		case 4:
			if err := os.Mkdir(e.dir("req"), 0o700); err != nil {
				t.Error(err)
			}
		}
	}
	Run(e.cfg)
	if hc.n != 4 {
		t.Errorf("waited %d steps, want 4", hc.n)
	}
	if n := e.names("req"); len(n) != 1 {
		t.Errorf("req/: %v", n)
	}
}
