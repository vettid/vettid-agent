//go:build linux

package checker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	bootA = "11111111-1111-1111-1111-111111111111"
	bootB = "22222222-2222-2222-2222-222222222222"
)

// passT is a pass in a temporary folder: pairings under etc/, the record and
// markers under state/, a clock and a boot id that the test moves, a package
// round and a check that give clear unless the test says otherwise.
type passT struct {
	t     *testing.T
	root  string
	env   *PassEnv
	mu    sync.Mutex
	now   int64
	boot  string
	logs  []string
	order []string // the pairings' own checks, in the order they were first made
	// what the test changes
	round    func(ctx context.Context) *PkgRound
	rounds   int
	waits    []time.Duration
	members  map[string]uint32
	noMember map[string]bool
	noGID    map[string]bool
	onRound  func(nth int) // runs inside the round, as the first thing it does
	failPut  func(name string) error
	failDel  func(name string) error
	failAdm  func() error
	onWait   func() // runs in each wait of the pass
	// onWaitCtx runs in each wait of the pass, with the wait's context
	onWaitCtx func(ctx context.Context)
}

func newPassT(t *testing.T, names ...string) *passT {
	t.Helper()
	root := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Chmod(root, 0o755))
	must(os.MkdirAll(filepath.Join(root, "etc"), 0o755))
	must(os.Chmod(filepath.Join(root, "etc"), 0o755))
	must(os.Mkdir(filepath.Join(root, "state"), 0o700))
	p := &passT{t: t, root: root, now: 1_000_000_000, boot: bootA, members: map[string]uint32{}, noMember: map[string]bool{}, noGID: map[string]bool{}}
	for i, n := range names {
		p.addPairing(n, uint32(1000+i))
	}
	owner := uint32(os.Geteuid())
	p.env = &PassEnv{
		Build:        testBuild,
		State:        &PassState{Chain: Chain{Start: root, Rel: []string{"state"}, Owner: owner}},
		Root:         Chain{Start: root, Rel: []string{"etc"}, Owner: owner},
		PairingChain: func(n string) Chain { return Chain{Start: root, Rel: []string{"etc", n}, Owner: owner} },
		GID: func(n string) (uint32, error) {
			if p.noGID[n] {
				return 0, errors.New("no group")
			}
			return uint32(os.Getegid()), nil
		},
		Member: func(n string) (uint32, error) {
			p.mu.Lock()
			defer p.mu.Unlock()
			if p.noMember[n] {
				return 0, errors.New("service.json unreadable")
			}
			return p.members[n], nil
		},
		Base: func(pr *Pairing) func(context.Context) AdminPolicy {
			return func(context.Context) AdminPolicy {
				p.mu.Lock()
				if !slices.Contains(p.order, pr.Name) {
					p.order = append(p.order, pr.Name)
				}
				p.mu.Unlock()
				return clearPolicy(hexD)
			}
		},
		Round: func(ctx context.Context) *PkgRound {
			p.mu.Lock()
			p.rounds++
			n := p.rounds
			p.mu.Unlock()
			if p.onRound != nil {
				p.onRound(n)
			}
			if p.round != nil {
				return p.round(ctx)
			}
			return &PkgRound{c: &PkgChecker{}}
		},
		Boot:    func() (string, error) { return p.boot, nil },
		BootNow: func() (int64, error) { p.mu.Lock(); defer p.mu.Unlock(); return p.now, nil },
		Wall:    func() time.Time { return time.Unix(5000, 0) },
		Wait: func(ctx context.Context, d time.Duration) error {
			p.mu.Lock()
			p.waits = append(p.waits, d)
			p.now += int64(d)
			hook, hookCtx := p.onWait, p.onWaitCtx
			p.mu.Unlock()
			if hook != nil {
				hook()
			}
			if hookCtx != nil {
				hookCtx(ctx)
			}
			time.Sleep(time.Millisecond)
			return ctx.Err()
		},
		Logf: func(f string, a ...any) {
			p.mu.Lock()
			p.logs = append(p.logs, strings.TrimSpace(sprintf(f, a...)))
			p.mu.Unlock()
		},
		Put: func(tf int, tn string, df int, dn string, d []byte, m uint32, g int) error {
			if p.failAdm != nil {
				if err := p.failAdm(); err != nil {
					return err
				}
			}
			return WriteOwnedFileAt(tf, tn, df, dn, d, m, g, true)
		},
		LateTime: 300 * time.Millisecond,
	}
	p.env.State.Put = func(dirfd int, name string, data []byte) error {
		if p.failPut != nil {
			if err := p.failPut(name); err != nil {
				return err
			}
		}
		return WriteOwnedFileAt(dirfd, stateTmpName, dirfd, name, data, 0o600, -1, true)
	}
	p.env.State.Del = func(dirfd int, name string) error {
		if p.failDel != nil {
			if err := p.failDel(name); err != nil {
				return err
			}
		}
		if err := unix.Unlinkat(dirfd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
		return unix.Fsync(dirfd)
	}
	return p
}

func sprintf(f string, a ...any) string { return fmt.Sprintf(f, a...) }

func (p *passT) addPairing(n string, uid uint32) {
	p.t.Helper()
	d := filepath.Join(p.root, "etc", n)
	if err := os.Mkdir(d, 0o755); err != nil {
		p.t.Fatal(err)
	}
	_ = os.Chmod(d, 0o755)
	if err := os.WriteFile(filepath.Join(d, "lock"), nil, 0o600); err != nil {
		p.t.Fatal(err)
	}
	p.members[n] = uid
}

func (p *passT) dir(n string) string { return filepath.Join(p.root, "etc", n) }

// seed writes n's admin.json with a clear policy part from boot, written at w
// with order o.
func (p *passT) seed(n, boot string, w, o int64) {
	p.t.Helper()
	pol := clearPolicy(hexD)
	pol.BootID, pol.Written, pol.Order = boot, w, o
	f := AdminFile{V: 1, Made: 1, Policy: pol}
	for _, np := range f.Parts.Named() {
		*np.Part = UnbuiltPart(np.Name, 1)
	}
	f.Result = f.Canon().Merge()
	b, err := f.Marshal()
	if err != nil {
		p.t.Fatal(err)
	}
	path := filepath.Join(p.dir(n), AdminName)
	if err := os.WriteFile(path, b, 0o640); err != nil {
		p.t.Fatal(err)
	}
	_ = os.Chmod(path, AdminMode)
}

func (p *passT) admin(n string) (AdminPolicy, bool) {
	p.t.Helper()
	b, err := os.ReadFile(filepath.Join(p.dir(n), AdminName))
	if errors.Is(err, os.ErrNotExist) {
		return AdminPolicy{}, false
	}
	if err != nil {
		p.t.Fatal(err)
	}
	f, err := ParseAdmin(b)
	if err != nil {
		p.t.Fatalf("%s: %v", n, err)
	}
	return f.Policy, true
}

func (p *passT) markers() []string {
	p.t.Helper()
	m, err := p.env.State.Markers()
	if err != nil {
		p.t.Fatal(err)
	}
	sort.Strings(m)
	return m
}

func (p *passT) record() (PassRecord, error) { return p.env.State.ReadRecord() }

func (p *passT) run() PassSummary {
	p.t.Helper()
	p.mu.Lock()
	p.order, p.rounds = nil, 0
	p.mu.Unlock()
	return p.env.Run(context.Background())
}

// hold takes pairing n's lock from the test, until the returned release.
func (p *passT) hold(n string) func() {
	p.t.Helper()
	fd, err := unix.Open(filepath.Join(p.dir(n), "lock"), unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		p.t.Fatal(err)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		p.t.Fatal(err)
	}
	var once sync.Once
	rel := func() { once.Do(func() { unix.Close(fd) }) }
	p.t.Cleanup(rel)
	return rel
}

func (p *passT) logged(sub string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, l := range p.logs {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

func eq(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: %v, want %v", what, got, want)
	}
}

// A healthy pass: every pairing written in the order of its order_boottime
// (oldest first, ties by name), the package round made twice (the two checks)
// with one wait between, the markers gone, and the record with its end.
func TestPassWritesEveryPairingOldestFirst(t *testing.T) {
	p := newPassT(t, "alpha", "bravo", "charlie")
	p.seed("alpha", bootA, 300, 300)
	p.seed("bravo", bootA, 100, 100)
	// charlie has no admin.json: oldest
	sum := p.run()
	eq(t, "order of the checks", p.order, []string{"charlie", "bravo", "alpha"})
	eq(t, "written", sum.Written, []string{"charlie", "bravo", "alpha"})
	if p.rounds != 2 || !slices.Contains(p.waits, AgreeGap) {
		t.Errorf("rounds %d, waits %v", p.rounds, p.waits)
	}
	for _, n := range []string{"alpha", "bravo", "charlie"} {
		got, ok := p.admin(n)
		if !ok || got.Result != ResultClear || got.BootID != bootA || got.Written != p.now || got.Order != got.Written {
			t.Errorf("%s: %v %+v", n, ok, got)
		}
	}
	eq(t, "markers", p.markers(), nil)
	rec, err := p.record()
	if err != nil || !rec.Ended() || rec.BootID != bootA || !sum.Ended {
		t.Errorf("record %+v %v", rec, err)
	}
}

// A package check that ends "not checked" as a whole is recorded at once for
// every pairing, with no second round (a stale lock reads pkg_locked once).
func TestPassWholeRoundHasNoSecondRound(t *testing.T) {
	p := newPassT(t, "alpha", "bravo")
	base := p.env.Base
	p.env.Base = func(pr *Pairing) func(context.Context) AdminPolicy { // as production's: never clear
		return func(ctx context.Context) AdminPolicy {
			q := base(pr)(ctx)
			q.Result, q.NotChecked = ResultNotChecked, []string{CodePolicyReadChanged}
			return q
		}
	}
	p.round = func(context.Context) *PkgRound {
		return &PkgRound{c: &PkgChecker{}, err: fmt.Errorf("%w: /var/lib/dpkg/lock is held", ErrPkgLocked)}
	}
	sum := p.run()
	if p.rounds != 1 || slices.Contains(p.waits, AgreeGap) {
		t.Errorf("rounds %d, waits %v", p.rounds, p.waits)
	}
	eq(t, "written", sum.Written, []string{"alpha", "bravo"})
	for _, n := range []string{"alpha", "bravo"} {
		got, _ := p.admin(n)
		if got.Result != ResultNotChecked || !slices.Contains(got.NotChecked, CodePkgLocked) {
			t.Errorf("%s: %+v", n, got)
		}
	}
}

// Three pairings, two with a held lock, over two passes. In the first the free
// one is written and the others are not (their markers stay and the record
// has no end). The second, in the same boot, finds the record with no end and
// sets a marker for the two that the first pass's part does not lift, before
// it writes its own start; the two never written are the oldest and go first.
func TestPassTwoHeldLocksOverTwoPasses(t *testing.T) {
	p := newPassT(t, "alpha", "bravo", "charlie")
	p.env.LockWait = 40 * time.Millisecond // 200 ms steps of the fake wait: one try, one wait
	relB, relC := p.hold("bravo"), p.hold("charlie")
	sum := p.run()
	eq(t, "written", sum.Written, []string{"alpha"})
	eq(t, "failed", sum.Failed, []string{"bravo", "charlie"})
	eq(t, "markers", p.markers(), []string{"bravo", "charlie"})
	rec, _ := p.record()
	if rec.Ended() || sum.Ended {
		t.Errorf("the record of a pass with a failed write has an end: %+v", rec)
	}
	if _, ok := p.admin("bravo"); ok {
		t.Error("bravo was written without its lock")
	}
	firstStart := rec.Start

	// the second pass, in the same boot
	p.now += int64(time.Minute)
	var atRound1 struct {
		markers []string
		rec     PassRecord
	}
	p.onRound = func(n int) {
		if n == 1 {
			atRound1.markers = p.markers()
			atRound1.rec, _ = p.record()
		}
	}
	// bravo's lock stays held, charlie's is released
	relC()
	sum = p.run()
	// before its first round: markers for bravo and charlie (alpha's part,
	// written after the unfinished record's start, lifts it), then the new start
	eq(t, "markers when the pass began", atRound1.markers, []string{"bravo", "charlie"})
	if atRound1.rec.Start <= firstStart || atRound1.rec.Ended() {
		t.Errorf("the start of the second pass: %+v", atRound1.rec)
	}
	eq(t, "order of the second pass", p.order, []string{"bravo", "charlie", "alpha"}) // never written: oldest, by name
	eq(t, "written", sum.Written, []string{"charlie", "alpha"})
	eq(t, "failed", sum.Failed, []string{"bravo"})
	eq(t, "markers after", p.markers(), []string{"bravo"})
	relB()
	p.now += int64(time.Minute)
	sum = p.run()
	eq(t, "third pass", sum.Written, []string{"bravo", "alpha", "charlie"})
	eq(t, "no markers", p.markers(), nil)
	if rec, _ := p.record(); !rec.Ended() {
		t.Errorf("%+v", rec)
	}
}

// The pass's deadline: the package check runs past it, so every pairing gets
// policycheck:deadline in the late round, with one end of LateTime for all of
// them: the pairings whose lock is free first, the others tried again until
// that end. The part carries order_boottime forward, so the order of the next
// pass is the same.
func TestPassDeadlineLateWritesOneEndAndKeepsTheOrder(t *testing.T) {
	p := newPassT(t, "alpha", "bravo", "charlie")
	p.seed("alpha", bootA, 100, 100)
	p.seed("bravo", bootA, 200, 200)
	p.seed("charlie", bootA, 300, 300)
	p.env.PassTime = 50 * time.Millisecond
	// a late time that a stall of the computer does not use up: the late end
	// is never past the pass's start plus its time and the late time
	p.env.LateTime = 10 * time.Second
	p.round = func(ctx context.Context) *PkgRound {
		<-ctx.Done() // the package check runs out of the pass's time
		return &PkgRound{c: &PkgChecker{}, err: ctx.Err(), ended: true}
	}
	rel := p.hold("alpha") // the oldest, whose lock is held until after the first try
	started := time.Now()
	// the lock is let go at the first wait of the late round, which comes after
	// the first try of each pairing: the order does not depend on a time
	p.onWait = func() {
		if rel != nil {
			rel()
			rel = nil
		}
	}
	sum := p.run()
	eq(t, "written (free locks first, then the others)", sum.Written, []string{"bravo", "charlie", "alpha"})
	eq(t, "all as deadline", sum.Deadline, sum.Written)
	if d := time.Since(started); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
	for n, order := range map[string]int64{"alpha": 100, "bravo": 200, "charlie": 300} {
		got, _ := p.admin(n)
		if !slices.Equal(got.NotChecked, []string{CodePolicyDeadline}) || got.Order != order {
			t.Errorf("%s: %+v", n, got)
		}
	}
	eq(t, "markers", p.markers(), nil)
	if rec, _ := p.record(); !rec.Ended() {
		t.Errorf("a pass whose late writes all worked has an end: %+v", rec)
	}
	// the next pass goes in the same order: a deadline did not move a place
	p.env.PassTime = 0
	p.round = nil
	p.run()
	eq(t, "order of the next pass", p.order, []string{"alpha", "bravo", "charlie"})
}

// The marker is set again after the lock is taken: one taken away while the
// pass waited for the lock (as install's good write does) is there when the
// write is made, and gone after it.
func TestPassMarkerSetAgainAfterTheLock(t *testing.T) {
	p := newPassT(t, "alpha")
	p.env.LockWait = time.Second
	rel := p.hold("alpha")
	p.onWait = func() {
		if len(p.markers()) == 1 { // during the wait for the lock: the marker is taken away
			if err := p.env.State.ClearMarker("alpha"); err != nil {
				t.Error(err)
			}
			rel()
			p.onWait = nil
		}
	}
	var atWrite []string
	p.failAdm = func() error { atWrite = p.markers(); return nil }
	sum := p.run()
	eq(t, "written", sum.Written, []string{"alpha"})
	eq(t, "markers at the write", atWrite, []string{"alpha"})
	eq(t, "markers after", p.markers(), nil)
}

// The pauses of the late-end tests: none, one of 400 ms before the late end's
// first use, and one between that use and the first wait under it.
const (
	pauseNone    = "no pause"
	pauseBefore  = "a pause before the late end's first use"
	pauseBetween = "a pause between that use and the first wait"
)

var latePauses = []string{pauseNone, pauseBefore, pauseBetween}

// The late end is one absolute end: a lock that stays held is given up at it
// (admin.json as it was, the marker stays, the record has no end), however
// many pairings are waiting.
func TestPassLateEndIsAbsolute(t *testing.T) {
	for _, pause := range latePauses {
		t.Run(pause, func(t *testing.T) {
			p := newPassT(t, "alpha", "bravo", "charlie", "delta")
			p.seed("alpha", bootA, 100, 100)
			p.env.PassTime = 20 * time.Millisecond
			p.env.LateTime = 20 * time.Second
			p.round = func(ctx context.Context) *PkgRound {
				<-ctx.Done()
				return &PkgRound{c: &PkgChecker{}, err: ctx.Err(), ended: true}
			}
			// Every late end is cut to the hard end (the start plus the pass's time
			// plus the late time), so an end for each would still end there. The late
			// end's first use is dated back 19 s of the 20: the one end comes 1 s
			// after that use, with 19 s of room before the hard end, so a pause on
			// a slow machine fails neither. The pauses show it.
			p.env.lateStart = func() time.Time {
				if pause == pauseBefore {
					time.Sleep(400 * time.Millisecond)
				}
				at := time.Now().Add(-19 * time.Second)
				if pause == pauseBetween {
					time.Sleep(400 * time.Millisecond)
				}
				return at
			}
			var mu sync.Mutex
			var late []time.Time // the deadline of each wait under the late end
			p.onWaitCtx = func(ctx context.Context) {
				if d, ok := ctx.Deadline(); ok && d.After(p.env.hardEnd.Add(-p.env.LateTime)) {
					mu.Lock()
					late = append(late, d)
					mu.Unlock()
				}
			}
			for _, n := range []string{"alpha", "bravo", "charlie", "delta"} {
				p.hold(n)
			}
			started := time.Now()
			sum := p.run()
			// a hang guard only, far from any real time
			if d := time.Since(started); d > 30*time.Second {
				t.Errorf("took %v", d)
			}
			// one end for all four, not LateTime for each: the end itself is
			// compared, not the time the pass took, so a slow machine can't fail this
			mu.Lock()
			if len(late) == 0 {
				t.Error("no wait under the late end")
			} else if i := slices.IndexFunc(late, func(d time.Time) bool { return !d.Equal(late[0]) }); i >= 0 {
				t.Errorf("a late wait until %v after the first's end: not one end", late[i].Sub(late[0]))
			} else if !late[0].Before(p.env.hardEnd) {
				t.Errorf("the late end is %v past the hard end: it hides an end for each", late[0].Sub(p.env.hardEnd))
			}
			mu.Unlock()
			eq(t, "failed", sum.Failed, []string{"bravo", "charlie", "delta", "alpha"}) // the others have no part: oldest, by name
			eq(t, "markers", p.markers(), []string{"alpha", "bravo", "charlie", "delta"})
			got, _ := p.admin("alpha")
			if got.Result != ResultClear {
				t.Errorf("admin.json changed: %+v", got)
			}
			if rec, _ := p.record(); rec.Ended() {
				t.Errorf("%+v", rec)
			}
		})
	}
}

// order_boottime across a reboot: a part from another boot counts as the
// oldest; a deadline part carries the order forward only within the boot it
// was written in, and after a reboot writes 0.
//
// Every part of the first pass is written under the late end, since the round
// lasts until the pass's deadline: the late time is long, so that slow writes
// (a loaded machine's fsync) still end before it; the late end itself is not
// what this tests. With the harness's 300 ms, writes that took 60 ms each left
// the last pairings unwritten.
func TestPassOrderAcrossAReboot(t *testing.T) {
	for _, slow := range []time.Duration{0, 60 * time.Millisecond} {
		t.Run(fmt.Sprintf("writes taking %v", slow), func(t *testing.T) {
			p := newPassT(t, "alpha", "bravo", "charlie")
			p.seed("alpha", bootA, 100, 100) // from before the reboot
			p.seed("bravo", bootB, 900, 900) // this boot's
			p.seed("charlie", bootB, 800, 800)
			p.boot = bootB
			p.env.PassTime = 20 * time.Millisecond
			p.env.LateTime = 30 * time.Second
			p.failPut = func(string) error { time.Sleep(slow); return nil }
			p.round = func(ctx context.Context) *PkgRound {
				<-ctx.Done()
				return &PkgRound{c: &PkgChecker{}, err: ctx.Err(), ended: true}
			}
			p.run()
			eq(t, "alpha, from another boot, is first, then the oldest by order", p.order, []string{"alpha", "charlie", "bravo"})
			for n, order := range map[string]int64{"alpha": 0, "bravo": 900, "charlie": 800} {
				got, _ := p.admin(n)
				if got.Order != order || got.BootID != bootB || !slices.Equal(got.NotChecked, []string{CodePolicyDeadline}) {
					t.Errorf("%s: order %d boot %s %v, want order %d", n, got.Order, got.BootID, got.NotChecked, order)
				}
			}
			// the next pass: alpha (0, written this boot) is oldest, then charlie, bravo
			p.env.PassTime = 0
			p.round = nil
			p.failPut = nil
			p.run()
			eq(t, "order", p.order, []string{"alpha", "charlie", "bravo"})
		})
	}

	// a part from another boot counts as older than any of this boot's
	q := newPassT(t, "x1", "x2")
	q.seed("x1", bootB, 5, 0)
	q.seed("x2", bootA, 500, 500)
	q.boot = bootB
	q.run()
	eq(t, "a part from another boot is older than this boot's 0", q.order, []string{"x2", "x1"})
}

// A dead pass (a record with no end) followed by a new one: pending-<n> is set
// for every pairing before the new start is written, in the same boot and
// after a reboot; a pairing whose part already lifts the record gets none.
func TestPassDeadPassLeavesAMarkerForEveryPairing(t *testing.T) {
	for _, tc := range []struct {
		name     string
		recBoot  string
		recStart int64
		lifted   string // the pairing whose part lifts it
	}{
		{"same boot", bootA, 50, "bravo"},
		{"after a reboot", bootB, 5_000_000_000, "bravo"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPassT(t, "alpha", "bravo", "charlie")
			p.boot = bootA
			p.seed("bravo", bootA, 70, 70) // written this boot, after the record's start (same boot) or in a later boot
			if err := p.env.State.WriteRecord(PassRecord{BootID: tc.recBoot, Start: tc.recStart, End: NoEnd}); err != nil {
				t.Fatal(err)
			}
			var at struct {
				markers []string
				rec     PassRecord
			}
			p.onRound = func(n int) {
				if n == 1 {
					at.markers = p.markers()
					at.rec, _ = p.record()
				}
			}
			p.run()
			eq(t, "markers when the first check began", at.markers, []string{"alpha", "charlie"})
			if at.rec.BootID != bootA || at.rec.Start != 1_000_000_000 || at.rec.Ended() {
				t.Errorf("the new start was not written before the checks: %+v", at.rec)
			}
			eq(t, "markers after a good pass", p.markers(), nil)
		})
	}
	// a part written before the record's start does not lift it
	p := newPassT(t, "alpha")
	p.seed("alpha", bootA, 10, 10)
	_ = p.env.State.WriteRecord(PassRecord{BootID: bootA, Start: 50, End: NoEnd})
	var got []string
	p.onRound = func(n int) {
		if n == 1 {
			got = p.markers()
		}
	}
	p.run()
	eq(t, "an older part lifts nothing", got, []string{"alpha"})
	// a record that ended, or an unreadable one
	p = newPassT(t, "alpha")
	_ = p.env.State.WriteRecord(PassRecord{BootID: bootA, Start: 1, End: 2})
	got = nil
	p.onRound = func(n int) {
		if n == 1 {
			got = p.markers()
		}
	}
	p.run()
	eq(t, "an ended record leaves no marker", got, nil)
	p = newPassT(t, "alpha")
	if err := os.WriteFile(filepath.Join(p.root, "state", RecordName), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.onRound = func(n int) {
		if n == 1 {
			got = p.markers()
		}
	}
	p.run()
	eq(t, "an unreadable record counts as one with no end", got, []string{"alpha"})
}

// A full disk: the start can't be written, so last-pass is removed (a
// missing record counts as a marker for every pairing, whatever the boot, and
// no part lifts it); the pass goes on.
func TestPassStartCannotBeWritten(t *testing.T) {
	p := newPassT(t, "alpha")
	_ = p.env.State.WriteRecord(PassRecord{BootID: bootA, Start: 1, End: 2})
	p.failPut = func(name string) error {
		if name == RecordName {
			return unix.ENOSPC
		}
		return nil
	}
	sum := p.run()
	if _, err := p.record(); !errors.Is(err, ErrNoRecord) {
		t.Errorf("last-pass was not removed: %v", err)
	}
	if !p.logged("start of the pass can't be written") || sum.Ended {
		t.Errorf("%v", p.logs)
	}
	eq(t, "written", sum.Written, []string{"alpha"})
}

// A marker that can't be set: the write is still tried, it is logged, and
// last-pass is removed (a missing record counts as a marker for every
// pairing), so it has no end.
func TestPassMarkerCannotBeSet(t *testing.T) {
	p := newPassT(t, "alpha")
	_ = p.env.State.WriteRecord(PassRecord{BootID: bootA, Start: 1, End: 2})
	p.failPut = func(name string) error {
		if strings.HasPrefix(name, PendingPrefix) {
			return unix.ENOSPC
		}
		return nil
	}
	sum := p.run()
	eq(t, "written", sum.Written, []string{"alpha"})
	if got, _ := p.admin("alpha"); got.Result != ResultClear {
		t.Errorf("%+v", got)
	}
	if _, err := p.record(); !errors.Is(err, ErrNoRecord) || sum.Ended || !p.logged("marker can't be set") {
		t.Errorf("record %v, logs %v", err, p.logs)
	}
}

// A result that isn't clear that can be neither marked nor written has its
// admin.json removed; a clear one that can't be written leaves the old file
// (nothing can be done), and a result that can be marked keeps the old file.
func TestPassNothingCanBeWritten(t *testing.T) {
	notClear := func(p *passT) {
		p.round = func(context.Context) *PkgRound {
			return &PkgRound{c: &PkgChecker{}, err: ErrPkgLocked}
		}
		base := p.env.Base
		p.env.Base = func(pr *Pairing) func(context.Context) AdminPolicy {
			return func(ctx context.Context) AdminPolicy {
				q := base(pr)(ctx)
				q.Result, q.NotChecked = ResultNotChecked, []string{CodePolicyReadChanged}
				return q
			}
		}
	}
	full := func(name string) error { return unix.ENOSPC }
	{ // not clear, no marker, no write: admin.json removed
		p := newPassT(t, "alpha")
		notClear(p)
		p.seed("alpha", bootA, 10, 10)
		p.failPut = func(name string) error {
			if strings.HasPrefix(name, PendingPrefix) {
				return full(name)
			}
			return nil
		}
		p.failAdm = func() error { return unix.ENOSPC }
		sum := p.run()
		if _, ok := p.admin("alpha"); ok {
			t.Error("admin.json was not removed")
		}
		eq(t, "failed", sum.Failed, []string{"alpha"})
		if !p.logged("removed") {
			t.Errorf("%v", p.logs)
		}
	}
	{ // not clear, marker set, no write: the old file stays
		p := newPassT(t, "alpha")
		notClear(p)
		p.seed("alpha", bootA, 10, 10)
		p.failAdm = func() error { return unix.ENOSPC }
		p.run()
		if got, ok := p.admin("alpha"); !ok || got.Result != ResultClear {
			t.Errorf("%v %+v", ok, got)
		}
		eq(t, "marker stays", p.markers(), []string{"alpha"})
	}
	{ // clear, no marker, no write: the old file stays
		p := newPassT(t, "alpha")
		p.seed("alpha", bootA, 10, 10)
		p.failPut = func(name string) error {
			if strings.HasPrefix(name, PendingPrefix) {
				return full(name)
			}
			return nil
		}
		p.failAdm = func() error { return unix.ENOSPC }
		p.run()
		if _, ok := p.admin("alpha"); !ok {
			t.Error("a clear result's old file was removed")
		}
	}
	{ // a read-only disk: even removing fails, so the old clear stands
		// for what the run-start comparison doesn't cover (§11.6)
		p := newPassT(t, "alpha")
		notClear(p)
		p.seed("alpha", bootA, 10, 10)
		p.failPut = func(name string) error { return unix.EROFS }
		p.failDel = func(name string) error { return unix.EROFS }
		p.env.Put = func(int, string, int, string, []byte, uint32, int) error { return unix.EROFS }
		p.env.Unlink = func(int, string) error { return unix.EROFS }
		sum := p.run()
		if got, ok := p.admin("alpha"); !ok || got.Result != ResultClear {
			t.Errorf("%v %+v", ok, got)
		}
		eq(t, "failed", sum.Failed, []string{"alpha"})
		if !p.logged("admin.json could not be removed (the unlink failed") || sum.Ended {
			t.Errorf("%v", p.logs)
		}
	}
}

// A pairing removed during the pass, or removed and installed again (also for
// the same member), gets no write and no new lock; its marker goes.
func TestPassRemovedAndReplacedPairings(t *testing.T) {
	p := newPassT(t, "alpha", "bravo", "charlie")
	p.seed("alpha", bootA, 1, 1)
	p.seed("bravo", bootA, 2, 2)
	p.seed("charlie", bootA, 3, 3)
	p.onRound = func(n int) {
		if n != 2 {
			return
		}
		// alpha: renamed away after the pass listed it (uninstall's rename)
		if err := os.Rename(p.dir("alpha"), filepath.Join(p.root, "etc", ".removed-1-abc")); err != nil {
			t.Fatal(err)
		}
		// bravo: removed and installed again, for the same member
		if err := os.RemoveAll(p.dir("bravo")); err != nil {
			t.Fatal(err)
		}
		p.addPairing("bravo", p.members["bravo"])
	}
	sum := p.run()
	eq(t, "written", sum.Written, []string{"charlie"})
	eq(t, "gone", sum.Gone, []string{"alpha", "bravo"})
	if _, err := os.Lstat(filepath.Join(p.root, "etc", ".removed-1-abc", AdminName)); err != nil {
		t.Errorf("the removed folder's admin.json changed: %v", err)
	}
	if got, _ := p.admin("alpha"); got.Written != 0 {
		t.Log("alpha path has no file") // the path is gone
	}
	if _, ok := p.admin("bravo"); ok {
		t.Error("the new pairing got an admin.json from the pass")
	}
	eq(t, "no markers", p.markers(), nil)
	// the removed folder's own lock was held by the pass's open descriptor, not
	// re-created: no new lock file at alpha's path
	if _, err := os.Lstat(p.dir("alpha")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("alpha's path came back: %v", err)
	}
}

// A pairing renamed away (uninstall's rename) and installed again under its
// name, while the pass holds the old folder open: the old folder is still
// there with its lock, and the path now names another folder, so by the device
// and inode the pass writes into neither (also for the same member).
func TestPassRenamedAwayAndInstalledAgain(t *testing.T) {
	p := newPassT(t, "alpha", "delta")
	p.seed("alpha", bootA, 1, 1)
	p.seed("delta", bootA, 2, 2)
	p.onRound = func(n int) {
		if n != 2 {
			return
		}
		if err := os.Rename(p.dir("delta"), filepath.Join(p.root, "etc", ".removed-2-def")); err != nil {
			t.Fatal(err)
		}
		p.addPairing("delta", p.members["delta"])
	}
	sum := p.run()
	eq(t, "written", sum.Written, []string{"alpha"})
	eq(t, "gone", sum.Gone, []string{"delta"})
	b, err := os.ReadFile(filepath.Join(p.root, "etc", ".removed-2-def", AdminName))
	if err != nil {
		t.Fatal(err)
	}
	if f, err := ParseAdmin(b); err != nil || f.Policy.Written != 2 {
		t.Errorf("the renamed folder's admin.json was written: %v %+v", err, f.Policy)
	}
	if _, ok := p.admin("delta"); ok {
		t.Error("the new pairing got an admin.json from the pass")
	}
}

// The path of lock is looked at after the flock: a lock file replaced between
// the two (so that the lock is on a file that is no longer the pairing's) gives
// no write. In the same folder this is not "gone": the old clear stays, the
// marker stays, and the pairing counts as failed.
func TestPassLockFileReplacedUnderTheFlock(t *testing.T) {
	p := newPassT(t, "alpha")
	p.seed("alpha", bootA, 10, 10)
	lockRaceHook = func() {
		lockRaceHook = nil
		l := filepath.Join(p.dir("alpha"), "lock")
		if err := os.Remove(l); err != nil {
			t.Error(err)
		}
		if err := os.WriteFile(l, nil, 0o600); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { lockRaceHook = nil })
	sum := p.run()
	eq(t, "failed", sum.Failed, []string{"alpha"})
	eq(t, "gone", sum.Gone, nil)
	eq(t, "marker stays", p.markers(), []string{"alpha"})
	if got, ok := p.admin("alpha"); !ok || got.Written != 10 {
		t.Errorf("written under a lock that was not the pairing's, or removed: %v %+v", ok, got)
	}
	if rec, _ := p.record(); rec.Ended() || sum.Ended {
		t.Errorf("a pass with a failed write has an end: %+v", rec)
	}
}

// A folder that has no lock file gives no new lock: the lock file is opened,
// never made. In the same folder, the missing file is not "gone": the old
// clear and the marker stay, and the pairing counts as failed.
func TestPassNeverCreatesLock(t *testing.T) {
	p := newPassT(t, "alpha")
	p.seed("alpha", bootA, 10, 10)
	p.onRound = func(n int) {
		if n == 2 {
			if err := os.Remove(filepath.Join(p.dir("alpha"), "lock")); err != nil {
				t.Fatal(err)
			}
		}
	}
	sum := p.run()
	eq(t, "failed", sum.Failed, []string{"alpha"})
	eq(t, "gone", sum.Gone, nil)
	eq(t, "marker stays", p.markers(), []string{"alpha"})
	if _, err := os.Lstat(filepath.Join(p.dir("alpha"), "lock")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a lock was made: %v", err)
	}
	if got, ok := p.admin("alpha"); !ok || got.Written != 10 {
		t.Errorf("written or removed: %v %+v", ok, got)
	}
}

// "Gone" is shown only by the path (not there, or another device and inode):
// a folder that can't be opened again for another reason is a failure, and
// its marker and its old clear stay.
func TestPassFolderThatCannotBeOpenedAgainIsNotGone(t *testing.T) {
	p := newPassT(t, "alpha", "bravo")
	p.seed("alpha", bootA, 10, 10)
	p.seed("bravo", bootA, 20, 20)
	p.onRound = func(n int) {
		if n == 2 { // after the listing: group and others can write it now
			if err := os.Chmod(p.dir("alpha"), 0o777); err != nil {
				t.Fatal(err)
			}
		}
	}
	sum := p.run()
	eq(t, "gone", sum.Gone, nil)
	eq(t, "failed", sum.Failed, []string{"alpha"})
	eq(t, "written", sum.Written, []string{"bravo"})
	eq(t, "marker stays", p.markers(), []string{"alpha"})
	if got, ok := p.admin("alpha"); !ok || got.Written != 10 {
		t.Errorf("%v %+v", ok, got)
	}
	if rec, _ := p.record(); rec.Ended() {
		t.Errorf("the record has an end: %+v", rec)
	}
}

// The pairings' folder that can't be opened (or listed) is not "no
// pairings": no marker is removed, no record is written, and the trace of an
// earlier pass that did not end stays.
func TestPassPairingsFolderCannotBeOpenedOrListed(t *testing.T) {
	setup := func() *passT {
		p := newPassT(t, "alpha")
		p.seed("alpha", bootA, 10, 10)
		if err := p.env.State.WriteRecord(PassRecord{BootID: bootA, Start: 500, End: NoEnd}); err != nil {
			t.Fatal(err)
		}
		for _, n := range []string{"alpha", "ghost"} {
			if err := p.env.State.SetMarker(n); err != nil {
				t.Fatal(err)
			}
		}
		return p
	}
	check := func(t *testing.T, p *passT, sum PassSummary) {
		t.Helper()
		if !sum.ListFailed || len(sum.Written) != 0 || sum.Ended {
			t.Errorf("%+v", sum)
		}
		eq(t, "markers", p.markers(), []string{"alpha", "ghost"})
		// the record is removed: a missing one counts as a marker for every
		// pairing and no part lifts it
		if rec, err := p.record(); !errors.Is(err, ErrNoRecord) {
			t.Errorf("the record stays: %+v %v", rec, err)
		}
		if got, ok := p.admin("alpha"); !ok || got.Written != 10 {
			t.Errorf("%v %+v", ok, got)
		}
		if !p.logged("no marker is removed and nothing is written") {
			t.Errorf("not logged: %v", p.logs)
		}
	}
	t.Run("open", func(t *testing.T) {
		p := setup()
		if err := os.Chmod(filepath.Join(p.root, "etc"), 0o777); err != nil { // not safe: the chain refuses it
			t.Fatal(err)
		}
		check(t, p, p.run())
	})
	t.Run("list", func(t *testing.T) {
		p := setup()
		p.env.ListDir = func(int) ([]os.DirEntry, error) { return nil, unix.EIO }
		check(t, p, p.run())
	})
	// Only the folder's not being there means that there are no pairings: the
	// markers go and the record ends.
	t.Run("absent", func(t *testing.T) {
		p := setup()
		if err := os.RemoveAll(filepath.Join(p.root, "etc")); err != nil {
			t.Fatal(err)
		}
		sum := p.run()
		if sum.ListFailed || !sum.Ended {
			t.Errorf("%+v", sum)
		}
		eq(t, "markers", p.markers(), nil)
	})
}

// A pass that can't list the pairings removes the record, whatever it was (a
// missing record counts as a marker for every pairing, and no part lifts it),
// so nothing that was checked before is taken for checked after a pass that
// could not look. The markers stay, and no result is written.
func TestPassListFailedRemovesTheRecord(t *testing.T) {
	cases := []struct {
		name    string
		before  *PassRecord // nil: no record
		garbled bool        // the record is there but can't be read
		full    bool        // no record can be written
	}{
		{name: "ended", before: &PassRecord{BootID: bootA, Start: 1, End: 2}},
		{name: "none"},
		{name: "unfinished", before: &PassRecord{BootID: bootA, Start: 500, End: NoEnd}},
		{name: "unreadable", garbled: true},
		{name: "full disk", before: &PassRecord{BootID: bootA, Start: 1, End: 2}, full: true},
	}
	for _, how := range []string{"open", "list"} {
		for _, c := range cases {
			t.Run(how+"/"+c.name, func(t *testing.T) {
				p := newPassT(t, "alpha")
				p.seed("alpha", bootA, 10, 10)
				if c.before != nil {
					if err := p.env.State.WriteRecord(*c.before); err != nil {
						t.Fatal(err)
					}
				}
				if c.garbled {
					if err := os.WriteFile(filepath.Join(p.root, "state", RecordName), []byte("garbled"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if err := p.env.State.SetMarker("ghost"); err != nil {
					t.Fatal(err)
				}
				if c.full {
					p.failPut = func(name string) error {
						if name == RecordName {
							return unix.ENOSPC
						}
						return nil
					}
				}
				if how == "open" {
					if err := os.Chmod(filepath.Join(p.root, "etc"), 0o777); err != nil {
						t.Fatal(err)
					}
				} else {
					p.env.ListDir = func(int) ([]os.DirEntry, error) { return nil, unix.EIO }
				}
				sum := p.run()
				if !sum.ListFailed || len(sum.Written) != 0 || sum.Ended {
					t.Errorf("%+v", sum)
				}
				if rec, err := p.record(); !errors.Is(err, ErrNoRecord) {
					t.Errorf("the record stays: %+v %v", rec, err)
				}
				if _, err := os.Lstat(filepath.Join(p.root, "state", RecordName)); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("last-pass is there: %v", err)
				}
				eq(t, "markers", p.markers(), []string{"ghost"})
				if got, ok := p.admin("alpha"); !ok || got.Written != 10 {
					t.Errorf("%v %+v", ok, got)
				}
			})
		}
	}
}

// The lock is held to the end and the marker can't be set (the disk is
// full): the old clear is neither marked nor removed by anything else, so the
// late round removes it when it gives up (§11.4). With a marker on disk it
// stays.
func TestPassLateRoundGivesUpWithNoMarkerRemovesTheOldClear(t *testing.T) {
	run := func(markerOK bool) (*passT, PassSummary) {
		p := newPassT(t, "alpha")
		p.seed("alpha", bootA, 10, 10)
		p.env.PassTime = 30 * time.Millisecond
		p.round = func(ctx context.Context) *PkgRound {
			<-ctx.Done()
			return &PkgRound{c: &PkgChecker{}, err: ctx.Err(), ended: true}
		}
		if !markerOK {
			p.failPut = func(name string) error {
				if strings.HasPrefix(name, PendingPrefix) {
					return unix.ENOSPC
				}
				return nil
			}
		}
		p.hold("alpha") // to the end of the late round
		return p, p.run()
	}
	p, sum := run(false)
	eq(t, "failed", sum.Failed, []string{"alpha"})
	if _, ok := p.admin("alpha"); ok {
		t.Error("the old clear stands, with no marker and no write")
	}
	if !p.logged("admin.json removed") {
		t.Errorf("%v", p.logs)
	}
	p, sum = run(true)
	eq(t, "failed", sum.Failed, []string{"alpha"})
	if got, ok := p.admin("alpha"); !ok || got.Written != 10 {
		t.Errorf("the old clear was removed although its marker is on disk: %v %+v", ok, got)
	}
	eq(t, "marker", p.markers(), []string{"alpha"})
}

// The member read again under the lock: a different uid is no write for what
// was checked, and a service.json repaired since the listing is none either.
func TestPassMemberReadAgainUnderTheLock(t *testing.T) {
	p := newPassT(t, "alpha", "bravo")
	p.noMember["bravo"] = true
	p.onRound = func(n int) {
		if n == 2 {
			p.mu.Lock()
			p.members["alpha"] = 4242
			delete(p.noMember, "bravo")
			p.mu.Unlock()
		}
	}
	sum := p.run()
	// a member changed in place is the same folder: not gone, and its marker stays
	eq(t, "gone", sum.Gone, nil)
	eq(t, "failed (member changed, repaired)", sum.Failed, []string{"alpha", "bravo"})
	eq(t, "both keep their marker", p.markers(), []string{"alpha", "bravo"})
	if _, ok := p.admin("alpha"); ok {
		t.Error("written for another member")
	}
	if rec, _ := p.record(); rec.Ended() {
		t.Errorf("%+v", rec)
	}
}

// After a dead pass, service.json rewritten between the listing and the write
// keeps the trace: the marker stays and the record has no end. Only a folder
// or lock really gone or replaced clears it.
func TestPassMemberChangedInPlaceKeepsTheTrace(t *testing.T) {
	p := newPassT(t, "alpha", "bravo")
	_ = p.env.State.WriteRecord(PassRecord{BootID: bootA, Start: 50, End: NoEnd})
	p.onRound = func(n int) {
		if n == 2 {
			p.mu.Lock()
			p.members["alpha"] = 4242
			p.mu.Unlock()
		}
	}
	sum := p.run()
	eq(t, "written", sum.Written, []string{"bravo"})
	eq(t, "failed", sum.Failed, []string{"alpha"})
	eq(t, "markers", p.markers(), []string{"alpha"})
	if rec, _ := p.record(); rec.Ended() || sum.Ended {
		t.Errorf("ended: %+v", rec)
	}
}

// The trace of a dead pass is set for every folder with a valid name, before
// anything is resolved: one whose group can't be resolved has its marker, and
// the pass has no end.
func TestPassDeadRecordMarksASkippedPairing(t *testing.T) {
	p := newPassT(t, "alpha", "bravo")
	p.noGID["alpha"] = true
	_ = p.env.State.WriteRecord(PassRecord{BootID: bootA, Start: 50, End: NoEnd})
	var at []string
	p.onRound = func(n int) {
		if n == 1 {
			at = p.markers()
		}
	}
	sum := p.run()
	eq(t, "skipped", sum.Skipped, []string{"alpha"})
	eq(t, "markers when the first check began", at, []string{"alpha", "bravo"})
	eq(t, "markers at the end", p.markers(), []string{"alpha"})
	// the skipped pairing's marker is there, and the record ends
	if rec, _ := p.record(); !rec.Ended() || !sum.Ended {
		t.Errorf("a skipped pairing stopped the end: %+v", rec)
	}
}

// With no dead record, a skipped pairing keeps its own marker, the pairing
// that was written has none, and the record ends: one bad pairing doesn't stop
// the others.
func TestPassSkippedPairingKeepsItsMarkerAndTheRecordEnds(t *testing.T) {
	p := newPassT(t, "alpha", "bravo")
	p.noGID["alpha"] = true
	sum := p.run()
	eq(t, "written", sum.Written, []string{"bravo"})
	eq(t, "markers", p.markers(), []string{"alpha"})
	if rec, _ := p.record(); !rec.Ended() || !sum.Ended {
		t.Errorf("the record has no end: %+v", rec)
	}
	// its marker can't be set: no end
	q := newPassT(t, "alpha", "bravo")
	q.noGID["alpha"] = true
	q.failPut = func(name string) error {
		if name == PendingPrefix+"alpha" {
			return errors.New("disk")
		}
		return nil
	}
	if qs := q.run(); qs.Ended {
		t.Error("an end with a skipped pairing that has no marker")
	}
}

// Round A fine and round B finding the package manager's lock held is the
// result pkg_locked, not a change between two checks.
func TestPassSecondRoundWholeIsItsOwnResult(t *testing.T) {
	p := newPassT(t, "alpha")
	base := p.env.Base
	p.env.Base = func(pr *Pairing) func(context.Context) AdminPolicy {
		return func(ctx context.Context) AdminPolicy {
			q := base(pr)(ctx)
			q.Result, q.NotChecked = ResultNotChecked, []string{CodePolicyReadChanged}
			return q
		}
	}
	p.round = func(context.Context) *PkgRound {
		if p.rounds == 1 {
			return &PkgRound{c: &PkgChecker{}}
		}
		return &PkgRound{c: &PkgChecker{}, err: fmt.Errorf("%w: /var/lib/dpkg/lock is held", ErrPkgLocked)}
	}
	sum := p.run()
	eq(t, "written", sum.Written, []string{"alpha"})
	got, _ := p.admin("alpha")
	if got.Result != ResultNotChecked || !slices.Contains(got.NotChecked, CodePkgLocked) || slices.Contains(got.NotChecked, CodePolicyChanged) {
		t.Errorf("%+v", got)
	}
}

// A lock that is a file with another link (or of another owner) is no lock of
// the pairing's: the pass writes nothing for it, and its marker stays.
func TestPassLockWithAnotherLinkIsRefused(t *testing.T) {
	p := newPassT(t, "alpha")
	l := filepath.Join(p.dir("alpha"), "lock")
	if err := os.Link(l, filepath.Join(p.dir("alpha"), "lock2")); err != nil {
		t.Fatal(err)
	}
	sum := p.run()
	eq(t, "written", sum.Written, nil)
	eq(t, "failed", sum.Failed, []string{"alpha"})
	if _, ok := p.admin("alpha"); ok {
		t.Error("written under a lock with two links")
	}
}

// A pairing whose group can't be resolved is skipped and logged; one whose
// service.json can't be read gets policycheck:config; neither stops the
// others.
func TestPassSkippedAndConfigPairings(t *testing.T) {
	p := newPassT(t, "alpha", "bravo", "charlie")
	p.noGID["alpha"] = true
	p.noMember["bravo"] = true
	sum := p.run()
	eq(t, "skipped", sum.Skipped, []string{"alpha"})
	eq(t, "written", sum.Written, []string{"bravo", "charlie"})
	if !p.logged("pairing alpha: the connector's group can't be resolved, skipped") {
		t.Errorf("%v", p.logs)
	}
	if _, ok := p.admin("alpha"); ok {
		t.Error("a skipped pairing was written")
	}
	b, _ := p.admin("bravo")
	if b.Result != ResultNotChecked || !slices.Equal(b.NotChecked, []string{CodePolicyConfig}) {
		t.Errorf("%+v", b)
	}
	if c, _ := p.admin("charlie"); c.Result != ResultClear {
		t.Errorf("%+v", c)
	}
	for _, n := range []string{"alpha", "bravo", "charlie"} {
		if slices.Contains(p.order, n) && n == "bravo" {
			t.Error("a check was made for a pairing with no configuration")
		}
	}
}

// The markers of pairings that are gone are removed (also one named like no
// pairing), a folder named .removed-... is not a pairing, and the pass's own
// marker is gone after a good write.
func TestPassRemovesMarkersOfGonePairings(t *testing.T) {
	p := newPassT(t, "alpha")
	for _, n := range []string{"zulu", "ghost", "BAD name"} {
		if err := p.env.State.put(mustOpen(t, p), PendingPrefix+n, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(p.root, "etc", ".removed-3-xyz"), 0o755); err != nil {
		t.Fatal(err)
	}
	sum := p.run()
	eq(t, "written", sum.Written, []string{"alpha"})
	eq(t, "markers", p.markers(), nil)
}

func mustOpen(t *testing.T, p *passT) int {
	t.Helper()
	fd, err := p.env.State.Chain.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	return fd
}

// At the pass: the package lock is held all through, and the whole wait of
// the pass (PkgLockWait, with a poll that does not divide it) is spent to the
// limit and no further, though the package check asks for the lock in both
// rounds.
func TestPassLockAllowanceIsNeverSleptPast(t *testing.T) {
	p := newPassT(t, "alpha")
	f := newFakeSys(t)
	d := f.dpkg()
	var clock int64
	d.LockWait, d.Poll = time.Hour, time.Second
	d.Now = func() (int64, error) { return clock, nil }
	d.Sleep = func(_ context.Context, dur time.Duration) error { clock += int64(dur); return nil }
	holdLock(t, f)
	f.install("polkitd", polkitdPath, "polkitd")
	c := &PkgChecker{Root: f.root, Backends: []PkgBackend{d}, Polkitd: []string{polkitdPath}}
	p.env.Round = func(ctx context.Context) *PkgRound { return c.PackageRound(ctx, InputsUnder(""), nil) }
	p.env.PkgLockWait = 2500 * time.Millisecond
	sum := p.run()
	if time.Duration(clock) != 2500*time.Millisecond {
		t.Errorf("the pass waited %v for the lock, not 2.5s", time.Duration(clock))
	}
	eq(t, "written", sum.Written, []string{"alpha"})
	if got, ok := p.admin("alpha"); !ok || got.Result != ResultNotChecked {
		t.Errorf("%v %+v", ok, got)
	}
}

// A pairing's path that names a file now (not a folder) is "gone", as a path
// that is not there: ENOTDIR counts like ENOENT, and nothing is written.
func TestPassFolderReplacedByAFileIsGone(t *testing.T) {
	p := newPassT(t, "alpha", "bravo")
	p.seed("alpha", bootA, 10, 10)
	p.seed("bravo", bootA, 20, 20)
	p.onRound = func(n int) {
		if n != 2 {
			return
		}
		if err := os.Rename(p.dir("alpha"), filepath.Join(p.root, "etc", ".removed-2-xyz")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p.dir("alpha"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sum := p.run()
	eq(t, "gone", sum.Gone, []string{"alpha"})
	eq(t, "failed", sum.Failed, nil)
	eq(t, "written", sum.Written, []string{"bravo"})
	eq(t, "no markers", p.markers(), nil)
}

// partCountsNow is what the helper's reading (PartCounts) says of the part
// part for pairing n, from what is on disk now (the record, and the marker),
// once a pass that may be under way would have been ended (PassRecordFresh
// later): a doubt that only a pass's being under way hides shows here.
func (p *passT) partCountsNow(n string, part AdminPolicy) bool {
	p.t.Helper()
	rec, err := p.record()
	names, merr := p.env.State.Markers()
	marker := merr != nil || slices.Contains(names, n)
	return PartCounts(rec, err, marker, part, p.boot, p.now+int64(PassRecordFresh))
}

// The matrix of §11.4's order at the start of a pass: whatever the record was
// ({ended, unfinished, unreadable, missing}) and whatever goes wrong
// ({the listing fails, the pass is killed during it, a full disk, a skipped
// pairing whose marker can't be set}), an old clear from this boot is in
// doubt afterwards by the rule the helper reads with (PartCounts); and once
// the fault is gone, one healthy pass makes everything count again.
func TestPassOldClearIsInDoubtWhateverTheRecordAndTheFault(t *testing.T) {
	records := []string{"ended", "unfinished", "unfinished, older than the part", "unreadable", "missing"}
	faults := []string{"listing fails", "killed during the listing", "full disk", "skipped marker fails"}
	for _, rk := range records {
		for _, fk := range faults {
			t.Run(rk+"/"+fk, func(t *testing.T) {
				names := []string{"alpha"}
				if fk == "skipped marker fails" {
					names = append(names, "skipme")
				}
				p := newPassT(t, names...)
				p.seed("alpha", bootA, 10, 10) // an old clear of this boot
				old, _ := p.admin("alpha")
				switch rk {
				case "ended": // the pass ended after the part was written
					_ = p.env.State.WriteRecord(PassRecord{BootID: bootA, Start: 1, End: 2})
				case "unfinished": // a pass that began after it and did not end
					_ = p.env.State.WriteRecord(PassRecord{BootID: bootA, Start: 50, End: NoEnd})
				case "unfinished, older than the part": // the part lifts it
					_ = p.env.State.WriteRecord(PassRecord{BootID: bootA, Start: 5, End: NoEnd})
				case "unreadable":
					if err := os.WriteFile(filepath.Join(p.root, "state", RecordName), []byte("junk"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				// before the pass: an ended record, or one the part lifts, lets
				// the old part count
				if got, want := p.partCountsNow("alpha", old), rk == "ended" || rk == "unfinished, older than the part"; got != want {
					t.Fatalf("before the pass the part counts: %v, want %v", got, want)
				}
				switch fk {
				case "listing fails":
					p.env.ListDir = func(int) ([]os.DirEntry, error) { return nil, unix.EIO }
				case "killed during the listing":
					p.env.ListDir = func(int) ([]os.DirEntry, error) { panic("killed") }
				case "full disk":
					p.failPut = func(string) error { return unix.ENOSPC }
				case "skipped marker fails":
					p.noGID["skipme"] = true
					p.failPut = func(name string) error {
						if name == PendingPrefix+"skipme" {
							return unix.ENOSPC
						}
						return nil
					}
				}
				func() {
					defer func() {
						if r := recover(); r != nil && fk != "killed during the listing" {
							panic(r)
						}
					}()
					p.run()
				}()
				if p.partCountsNow("alpha", old) {
					rec, err := p.record()
					t.Errorf("an old clear counts after the fault: record %+v %v", rec, err)
				}
				// what the record is after the fault: removed, unless the pass
				// wrote its own start and nothing took it away (§11.4's order:
				// an ended record gets the new start, every other is removed)
				rec, err := p.record()
				switch {
				case fk == "killed during the listing" && rk == "ended", fk == "skipped marker fails" && rk == "ended":
					// this pass's start, with no end, written at once
					if err != nil || rec.Ended() || rec.Start != 1_000_000_000 {
						t.Errorf("want this pass's start with no end: %+v %v", rec, err)
					}
				default:
					if !errors.Is(err, ErrNoRecord) {
						t.Errorf("want the record removed: %+v %v", rec, err)
					}
					if _, serr := os.Lstat(filepath.Join(p.root, "state", RecordName)); !errors.Is(serr, os.ErrNotExist) {
						t.Errorf("last-pass is there: %v", serr)
					}
				}
				// the fault is gone: one healthy pass makes everything count
				p.env.ListDir, p.failPut = nil, nil
				p.noGID["skipme"] = false
				p.mu.Lock()
				p.now += 1000
				p.mu.Unlock()
				sum := p.run()
				if !sum.Ended || sum.ListFailed {
					t.Fatalf("the healthy pass: %+v", sum)
				}
				for _, n := range names {
					part, ok := p.admin(n)
					if !ok || part.Result != ResultClear {
						t.Errorf("%s: %v %+v", n, ok, part)
						continue
					}
					if !p.partCountsNow(n, part) {
						t.Errorf("%s does not count after a healthy pass", n)
					}
				}
				eq(t, "markers", p.markers(), nil)
			})
		}
	}
}

// A pairing whose member changed in place, or a skipped pairing whose folder
// was opened, with no marker that can be set and none on disk: its old clear
// must not stand, so its admin.json is removed; with a marker it stays.
func TestPassNoMarkerRemovesTheOldClearOfAChangedOrSkippedPairing(t *testing.T) {
	for _, tc := range []struct {
		name     string
		prepare  func(p *passT)
		markerOK bool
	}{
		{"member changed, no marker", func(p *passT) {
			p.onRound = func(n int) {
				if n == 2 {
					p.mu.Lock()
					p.members["alpha"] = 4242
					p.mu.Unlock()
				}
			}
		}, false},
		{"member changed, marker set", func(p *passT) {
			p.onRound = func(n int) {
				if n == 2 {
					p.mu.Lock()
					p.members["alpha"] = 4242
					p.mu.Unlock()
				}
			}
		}, true},
		{"skipped, no marker", func(p *passT) { p.noGID["alpha"] = true }, false},
		{"skipped, marker set", func(p *passT) { p.noGID["alpha"] = true }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPassT(t, "alpha", "bravo")
			p.seed("alpha", bootA, 10, 10)
			_ = p.env.State.WriteRecord(PassRecord{BootID: bootA, Start: 1, End: 2})
			tc.prepare(p)
			if !tc.markerOK {
				p.failPut = func(name string) error {
					if name == PendingPrefix+"alpha" {
						return unix.ENOSPC
					}
					return nil
				}
			}
			p.run()
			_, ok := p.admin("alpha")
			if ok == !tc.markerOK {
				t.Errorf("admin.json there: %v, with the marker set: %v", ok, tc.markerOK)
			}
			if !tc.markerOK && !p.logged("admin.json removed") {
				t.Errorf("not logged: %v", p.logs)
			}
		})
	}
}

// A record with no end, one that can't be read and none at all leave the
// trace for every pairing, set before the start is written and before the
// first check (for a missing one, no part lifts it); one that ended leaves
// none, its place taken by this pass's own start.
func TestPassTraceByRecordKind(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(p *passT)
		markers []string
		start   bool // this pass's start is on disk when the first check begins
	}{
		{"ended", func(p *passT) { _ = p.env.State.WriteRecord(PassRecord{BootID: bootA, Start: 1, End: 2}) }, nil, true},
		{"unfinished", func(p *passT) { _ = p.env.State.WriteRecord(PassRecord{BootID: bootA, Start: 50, End: NoEnd}) }, []string{"alpha", "bravo"}, true},
		{"unreadable", func(p *passT) {
			if err := os.WriteFile(filepath.Join(p.root, "state", RecordName), []byte("junk"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, []string{"alpha", "bravo"}, true},
		{"missing, whatever the boot", func(p *passT) {
			p.seed("bravo", bootA, 70, 70) // written this boot: nothing lifts a missing record
		}, []string{"alpha", "bravo"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPassT(t, "alpha", "bravo")
			tc.prepare(p)
			var markers []string
			var rec PassRecord
			var recErr error
			p.onRound = func(n int) {
				if n == 1 {
					markers = p.markers()
					rec, recErr = p.record()
				}
			}
			p.run()
			eq(t, "markers when the first check began", markers, tc.markers)
			if tc.start && (recErr != nil || rec.Ended() || rec.Start != 1_000_000_000) {
				t.Errorf("this pass's start is not on disk when the first check begins: %+v %v", rec, recErr)
			}
		})
	}
}

// A pass with no build to record (the empty PassEnv.Build) writes a part that
// is not clear, with policycheck:build; with one, a clear part carrying it.
func TestPassRecordsTheBuild(t *testing.T) {
	p := newPassT(t, "alpha")
	p.run()
	if got, ok := p.admin("alpha"); !ok || got.Result != ResultClear || got.Build != testBuild {
		t.Fatalf("%v %+v", ok, got)
	}
	q := newPassT(t, "alpha")
	q.env.Build = ""
	q.run()
	got, ok := q.admin("alpha")
	if !ok || got.Result != ResultNotChecked || !slices.Equal(got.NotChecked, []string{CodePolicyBuild}) || got.Build != "" {
		t.Fatalf("%v %+v", ok, got)
	}
}

// lateEnds gives the late writes of a pass a context that ends when the test
// says so, and records each end the pass asked for: the late time is then not
// a race with the speed of the disk or the computer (AGENT-LINUX-CHECKER §3.3).
type lateEnds struct {
	mu  sync.Mutex
	ctx context.Context
	end context.CancelFunc
	at  []time.Time
	// bound, when set, ends the late writes after that time too, so a test
	// whose late wait never sees its end fails instead of hanging; timedOut
	// says the bound was what ended them.
	bound    time.Duration
	timedOut atomic.Bool
}

func (p *passT) ownLateEnd() *lateEnds {
	le := &lateEnds{}
	p.env.lateDeadline = func(parent context.Context, at time.Time) (context.Context, context.CancelFunc) {
		le.mu.Lock()
		defer le.mu.Unlock()
		le.at = append(le.at, at)
		if le.ctx == nil {
			le.ctx, le.end = context.WithCancel(parent)
			if le.bound > 0 {
				end := le.end
				timer := time.AfterFunc(le.bound, func() { le.timedOut.Store(true); end() })
				le.end = func() { timer.Stop(); end() }
			}
		}
		return le.ctx, func() {}
	}
	return le
}

// reached ends every late write: the late end has come.
func (le *lateEnds) reached() {
	le.mu.Lock()
	defer le.mu.Unlock()
	if le.end != nil {
		le.end()
	}
}

// is says whether ctx is the context of the late writes.
func (le *lateEnds) is(ctx context.Context) bool {
	le.mu.Lock()
	defer le.mu.Unlock()
	return le.ctx != nil && ctx.Done() == le.ctx.Done()
}

func (le *lateEnds) ends() []time.Time {
	le.mu.Lock()
	defer le.mu.Unlock()
	return append([]time.Time(nil), le.at...)
}
