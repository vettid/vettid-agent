//go:build linux

package busask

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type startedUnit struct {
	name  string
	props []Prop
}

// fakeSD is a systemd manager that does what the test says.
type fakeSD struct {
	mu      sync.Mutex
	states  map[string]UnitState
	started []startedUnit
	stopped []string
	closed  bool
	// onStart runs on StartTransient, with the properties; its error is the
	// call's. Without it the unit is running with pid 4242.
	onStart func(f *fakeSD, name string, props []Prop) error
	// stateErr is returned by State for every name but the user manager's.
	stateErr error
}

func newFakeSD() *fakeSD { return &fakeSD{states: map[string]UnitState{}} }

func (f *fakeSD) State(_ context.Context, name string) (UnitState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.states[name]
	if !ok {
		if f.stateErr != nil && !strings.HasPrefix(name, "user@") {
			return UnitState{}, f.stateErr
		}
		return UnitState{}, ErrNoUnit
	}
	if f.stateErr != nil && !strings.HasPrefix(name, "user@") {
		return UnitState{}, f.stateErr
	}
	return st, nil
}

func (f *fakeSD) StartTransient(_ context.Context, name string, props []Prop) error {
	f.mu.Lock()
	f.started = append(f.started, startedUnit{name, props})
	on := f.onStart
	f.mu.Unlock()
	if on != nil {
		if err := on(f, name, props); err != nil {
			return err
		}
		return nil
	}
	f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 4242})
	return nil
}

func (f *fakeSD) set(name string, st UnitState) {
	f.mu.Lock()
	f.states[name] = st
	f.mu.Unlock()
}

func (f *fakeSD) Stop(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopped = append(f.stopped, name)
	if _, ok := f.states[name]; !ok {
		return ErrNoUnit
	}
	delete(f.states, name)
	return nil
}

func (f *fakeSD) Close() {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
}

func propMap(t *testing.T, props []Prop) map[string]any {
	t.Helper()
	m := map[string]any{}
	for _, p := range props {
		if _, dup := m[p.Name]; dup {
			t.Errorf("property %s twice", p.Name)
		}
		m[p.Name] = p.Value.Value()
	}
	return m
}

type userSD struct {
	*fakeSD
	waitStates []UnitState // successive states of the waiting unit
	i          int
}

func (u *userSD) State(ctx context.Context, name string) (UnitState, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.waitStates) == 0 {
		return UnitState{}, ErrNoUnit
	}
	st := u.waitStates[min(u.i, len(u.waitStates)-1)]
	u.i++
	if st.Active == "" {
		return UnitState{}, ErrNoUnit
	}
	return st, nil
}

func hopRun(t *testing.T, sd Systemd, told uint32, own int) (*HopRun, *os.File, *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(); w.Close() })
	return &HopRun{
		Out:        w,
		Open:       func(_ context.Context, uid uint32) (Systemd, error) { return sd, nil },
		Exe:        "/usr/local/bin/vettid-agent",
		UID:        func() int { return own },
		ID:         testWaitID,
		StartBound: 300 * time.Millisecond,
	}, r, w
}

func TestHopRunSaysThePid(t *testing.T) {
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("the hop is the member's, not root's")
	}
	sd := &userSD{fakeSD: newFakeSD(), waitStates: []UnitState{{Active: "activating", Sub: "start"}, {Active: "active", Sub: "running", MainPID: 5151}}}
	h, r, w := hopRun(t, sd, uint32(uid), uid)
	done := make(chan int, 1)
	go func() { done <- h.Run(uint32(uid)) }()
	_ = r.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, err := r.Read(buf)
	if err != nil || string(buf[:n]) != "pid 5151\n" {
		t.Fatalf("%q %v", buf[:n], err)
	}
	// the checker goes: the read end closes; the hop stops the waiting unit and ends
	r.Close()
	select {
	case c := <-done:
		if c != hopOK {
			t.Errorf("exit %d", c)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the hop did not end when the channel closed")
	}
	_ = w
	if !slices.Equal(sd.stopped, []string{waitPrefix + testWaitID + ".service"}) {
		t.Errorf("stopped %v", sd.stopped)
	}
	if len(sd.started) != 1 || sd.started[0].name != waitPrefix+testWaitID+".service" {
		t.Fatalf("%+v", sd.started)
	}
	if !sd.closed {
		t.Error("the connection is open")
	}
}

// The waiting unit's properties, exactly: an ordinary user service, without
// NoNewPrivileges.
func TestWaitUnitProps(t *testing.T) {
	props := waitUnitProps("/usr/local/bin/vettid-agent")
	var names []string
	for _, p := range props {
		names = append(names, p.Name)
	}
	want := []string{"Description", "Type", "CollectMode", "RuntimeMaxUSec", "TimeoutStartUSec", "StandardInput", "StandardOutput", "StandardError", "ExecStart"}
	if !slices.Equal(names, want) {
		t.Fatalf("%v", names)
	}
	m := propMap(t, props)
	ex := m["ExecStart"].([]ExecStart)
	if m["Type"] != "exec" || m["CollectMode"] != "inactive-or-failed" || m["RuntimeMaxUSec"] != uint64(30e6) || m["TimeoutStartUSec"] != uint64(5e6) ||
		m["StandardInput"] != "null" || m["StandardOutput"] != "null" || m["StandardError"] != "null" ||
		ex[0].Path != "/usr/local/bin/vettid-agent" || ex[0].IgnoreFailure ||
		!slices.Equal(ex[0].Argv, []string{"/usr/local/bin/vettid-agent", "checker", "--hop-wait"}) {
		t.Errorf("%v", m)
	}
	for _, bad := range []string{"NoNewPrivileges", "User", "PAMName", "ProtectHome", "PrivateUsers"} {
		if _, ok := m[bad]; ok {
			t.Errorf("the waiting unit has %s", bad)
		}
	}
	if UnitRunMax <= WaitBound || UnitRunMax <= HopBound || WaitStartBound >= HopBound {
		t.Errorf("limits %v %v %v %v", UnitRunMax, WaitBound, HopBound, WaitStartBound)
	}
}

func TestHopRunRefusals(t *testing.T) {
	uid := os.Getuid()
	// told another uid than its own, or root's
	for _, told := range []uint32{uint32(uid) + 1, 0} {
		sd := &userSD{fakeSD: newFakeSD()}
		h, r, _ := hopRun(t, sd, told, uid)
		if c := h.Run(told); c != hopNoUID || len(sd.started) != 0 {
			t.Errorf("told %d: exit %d, started %d", told, c, len(sd.started))
		}
		_ = r.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if n, _ := r.Read(make([]byte, 8)); n != 0 {
			t.Errorf("it said something")
		}
	}
	if uid == 0 {
		return
	}
	// the manager never gets the unit running, or refuses it, or it fails:
	// nothing is said, and the unit is stopped by name
	for name, states := range map[string][]UnitState{
		"never running": {{Active: "activating", Sub: "start"}},
		"failed":        {{Active: "failed", Sub: "failed"}},
		"inactive":      {{Active: "inactive", Sub: "dead"}},
		"gone":          {{}},
		"no pid":        {{Active: "active", Sub: "running"}},
		"pid one":       {{Active: "active", Sub: "running", MainPID: 1}},
		"huge pid":      {{Active: "active", Sub: "running", MainPID: 1 << 31}},
		"not running":   {{Active: "active", Sub: "exited", MainPID: 7}},
	} {
		sd := &userSD{fakeSD: newFakeSD(), waitStates: states}
		h, r, _ := hopRun(t, sd, uint32(uid), uid)
		start := time.Now()
		if c := h.Run(uint32(uid)); c != hopNotReady {
			t.Errorf("%s: exit %d", name, c)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: %v", name, d)
		}
		_ = r.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if n, _ := r.Read(make([]byte, 8)); n != 0 {
			t.Errorf("%s: it said something", name)
		}
		if !slices.Equal(sd.stopped, []string{waitPrefix + testWaitID + ".service"}) {
			t.Errorf("%s: stopped %v", name, sd.stopped)
		}
	}
	// the start refused
	sd := &userSD{fakeSD: newFakeSD()}
	sd.onStart = func(*fakeSD, string, []Prop) error { return errors.New("masked") }
	h, _, _ := hopRun(t, sd, uint32(uid), uid)
	if c := h.Run(uint32(uid)); c != hopNoStart || !slices.Equal(sd.stopped, []string{waitPrefix + testWaitID + ".service"}) {
		t.Errorf("exit %d, stopped %v", c, sd.stopped)
	}
	// no bus
	h, _, _ = hopRun(t, sd, uint32(uid), uid)
	h.Open = func(context.Context, uint32) (Systemd, error) { return nil, errors.New("no bus") }
	if c := h.Run(uint32(uid)); c != hopNoBus {
		t.Errorf("exit %d", c)
	}
}

// A manager that has not taken its name on the member's bus yet is asked
// again, within the start time; one that never does is a failure.
func TestHopRunWaitsForTheManagersName(t *testing.T) {
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("the hop is the member's, not root's")
	}
	calls := 0
	sd := &userSD{fakeSD: newFakeSD(), waitStates: []UnitState{{Active: "active", Sub: "running", MainPID: 77}}}
	sd.onStart = func(f *fakeSD, name string, _ []Prop) error {
		calls++
		if calls < 4 {
			return ErrNoOwner
		}
		return nil
	}
	h, r, _ := hopRun(t, sd, uint32(uid), uid)
	h.StartBound = 2 * time.Second
	done := make(chan int, 1)
	go func() { done <- h.Run(uint32(uid)) }()
	_ = r.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	if n, err := r.Read(buf); err != nil || string(buf[:n]) != "pid 77\n" || calls != 4 {
		t.Fatalf("%q %v after %d calls", buf[:n], err, calls)
	}
	r.Close()
	<-done

	sd = &userSD{fakeSD: newFakeSD()}
	sd.onStart = func(*fakeSD, string, []Prop) error { return ErrNoOwner }
	h, _, _ = hopRun(t, sd, uint32(uid), uid)
	start := time.Now()
	if c := h.Run(uint32(uid)); c != hopNoStart || time.Since(start) > 2*time.Second {
		t.Errorf("exit %d after %v", c, time.Since(start))
	}
}

const testWaitID = "0123456789abcdef0123456789abcdef"

// The hop takes the id of the waiting unit's name from the checker, in its
// exact form, and refuses anything else before it touches the bus.
func TestHopRunRefusesABadID(t *testing.T) {
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("the hop is the member's, not root's")
	}
	for _, id := range []string{"", "x", testWaitID[:31], testWaitID + "0", strings.ToUpper(testWaitID), strings.Repeat("g", 32),
		"../" + testWaitID[:29], testWaitID[:31] + "\n", testWaitID[:31] + "-", testWaitID[:30] + ".s"} {
		sd := &userSD{fakeSD: newFakeSD()}
		opened := false
		h, _, _ := hopRun(t, sd, uint32(uid), uid)
		h.ID = id
		h.Open = func(context.Context, uint32) (Systemd, error) { opened = true; return sd, nil }
		if c := h.Run(uint32(uid)); c != hopNoUID || opened || len(sd.started) != 0 {
			t.Errorf("%q: exit %d, opened %v", id, c, opened)
		}
		if OKWaitID(id) {
			t.Errorf("%q is ok", id)
		}
	}
	if !OKWaitID(testWaitID) || !OKWaitID(strings.Repeat("0", 32)) {
		t.Error("a good id refused")
	}
	if got := HopArgs(1001, testWaitID); !slices.Equal(got, []string{"checker", "--hop-uid", "1001", "--hop-id", testWaitID}) {
		t.Errorf("%v", got)
	}
}

// A checker that is gone before the hop writes: the write fails (EPIPE, with
// SIGPIPE ignored) and the waiting unit is stopped by name all the same.
func TestHopRunStopsTheUnitWhenTheCheckerIsGone(t *testing.T) {
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("the hop is the member's, not root's")
	}
	sd := &userSD{fakeSD: newFakeSD(), waitStates: []UnitState{{Active: "active", Sub: "running", MainPID: 5151}}}
	h, r, _ := hopRun(t, sd, uint32(uid), uid)
	r.Close() // nobody reads
	if c := h.Run(uint32(uid)); c != hopNoReply {
		t.Errorf("exit %d", c)
	}
	if !slices.Equal(sd.stopped, []string{waitPrefix + testWaitID + ".service"}) {
		t.Errorf("stopped %v", sd.stopped)
	}
}

// A process that can't be made not dumpable ends the hop at once, with its
// own code, having opened no bus and said nothing.
func TestHopRunEndsWhenItCannotBeMadeUndumpable(t *testing.T) {
	uid := os.Getuid()
	sd := &userSD{fakeSD: newFakeSD()}
	h, r, _ := hopRun(t, sd, uint32(uid), uid)
	opened := false
	h.Open = func(context.Context, uint32) (Systemd, error) { opened = true; return sd, nil }
	h.Undumpable = func() error { return errors.New("denied") }
	if c := h.Run(uint32(uid)); c != hopNoDump || opened || len(sd.started) != 0 {
		t.Errorf("exit %d, bus opened %v, started %d", c, opened, len(sd.started))
	}
	_ = r.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if n, _ := r.Read(make([]byte, 8)); n != 0 {
		t.Error("it said something")
	}
	// the call is made first, even for a hop that would refuse its uid
	called := false
	h2, _, _ := hopRun(t, sd, 0, uid)
	h2.Undumpable = func() error { called = true; return nil }
	if c := h2.Run(0); c != hopNoUID || !called {
		t.Errorf("exit %d, called %v", c, called)
	}
}
