//go:build linux

package busask

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/checker"
)

// Fakes of the systemd manager (fakeSD) are in hopmode_linux_test.go.

// procsLine is the cgroup.procs of a waiting unit with one process.
func procsLine(pid int) []byte { return []byte(fmt.Sprintf("%d\n", pid)) }

// procFor makes a /proc folder with one process, this test's own (which a
// pidfd can really be opened for), with the given uids and cgroup.
func procFor(t *testing.T, uids, cgroup string) string {
	t.Helper()
	h := fakeProcFS(t, map[int]fakeProc{os.Getpid(): {uids, "", cgroup, 555}})
	return h.Proc
}

const uid1 = 1001

func cg(uid int) string {
	return fmt.Sprintf("0::/user.slice/user-%d.slice/user@%d.service/app.slice/vettid-checker-wait-%s.service\n", uid, uid, testWaitID)
}

func uidsOf(uid int) string { return fmt.Sprintf("%d\t%d\t%d\t%d", uid, uid, uid, uid) }

type rig struct {
	sd *fakeSD
	h  *Hop
	// fs is the folder that stands for /sys/fs/cgroup.
	fs string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{sd: newFakeSD(), fs: t.TempDir()}
	r.sd.states["user@1001.service"] = UnitState{Active: "active", Sub: "running", MainPID: 700}
	r.h = &Hop{
		Open:      func(context.Context) (Systemd, error) { return r.sd, nil },
		Proc:      procFor(t, uidsOf(uid1), cg(uid1)),
		SELinuxFS: filepath.Join(t.TempDir(), "none"),
		Exe:       "/usr/local/bin/vettid-agent",
		Bound:     2 * time.Second,
		CgroupFS:  r.fs,
		Poll:      2 * time.Millisecond,
		PollBound: time.Second,
		Name:      func(p string) (string, error) { return p + "abc.service", nil },
		WaitID:    func() (string, error) { return testWaitID, nil },
	}
	return r
}

func (r *rig) hopName() string { return hopPrefix + "abc.service" }

// checkEnded is what a failed start must not leave: the hop unit stopped by
// its name, the connection closed.
func (r *rig) checkEnded(t *testing.T) {
	t.Helper()
	if !slices.Contains(r.sd.stopped, r.hopName()) {
		t.Errorf("the hop unit was not stopped: %v", r.sd.stopped)
	}
	if _, err := r.sd.State(context.Background(), r.hopName()); err == nil {
		t.Error("the hop unit is left")
	}
	if !r.sd.closed {
		t.Error("the connection is open")
	}
	for _, s := range r.sd.stopped {
		if s != r.hopName() {
			t.Errorf("another unit stopped: %s", s)
		}
	}
}

// procsPath is where the waiting unit's cgroup.procs is, for the rig's uid
// (uid1), under the rig's folder.
func (r *rig) procsPath() string { return r.h.procsPath(uid1, testWaitID) }

// putProcs writes the waiting unit's cgroup.procs.
func (r *rig) putProcs(t *testing.T, b []byte) { r.putProcsFor(t, uid1, b) }

func (r *rig) putProcsFor(t *testing.T, uid uint32, b []byte) {
	t.Helper()
	p := r.h.procsPath(uid, testWaitID)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// procsWith makes the start of the hop unit put b in the waiting unit's
// cgroup.procs, as the manager would, and leave the hop unit running.
func (r *rig) procsWith(t *testing.T, b []byte) {
	r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
		f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 99})
		r.putProcs(t, b)
		return nil
	}
}

func TestHopSuccess(t *testing.T) {
	r := newRig(t)
	r.procsWith(t, procsLine(os.Getpid()))
	res, err := r.h.Start(context.Background(), uid1)
	if err != nil {
		t.Fatalf("%v", err)
	}
	if res.Proc.PID != os.Getpid() || res.Proc.Start != 555 || res.Pidfd == nil {
		t.Fatalf("%+v", res)
	}
	// the pidfd is of that process
	if err := unix.PidfdSendSignal(int(res.Pidfd.Fd()), 0, nil, 0); err != nil {
		t.Error(err)
	}
	if len(r.sd.started) != 1 || r.sd.started[0].name != r.hopName() {
		t.Fatalf("started %+v", r.sd.started)
	}
	if len(r.sd.stopped) != 0 {
		t.Errorf("stopped before Close: %v", r.sd.stopped)
	}
	// Close would end the waiting process by the pidfd if it stayed: not in
	// a test that names its own pid, so the pidfd is taken off first.
	pfd := res.Pidfd
	res.Pidfd = nil
	res.Close()
	res.Close()
	pfd.Close()
	if !slices.Equal(r.sd.stopped, []string{r.hopName()}) {
		t.Errorf("stopped %v", r.sd.stopped)
	}
	if !r.sd.closed {
		t.Error("connection open")
	}
}

// The hop unit's property list, exactly (§11.4).
func TestHopUnitProps(t *testing.T) {
	r := newRig(t)
	r.procsWith(t, procsLine(os.Getpid()))
	res, err := r.h.Start(context.Background(), uid1)
	if err != nil {
		t.Fatal(err)
	}
	res.Pidfd.Close()
	res.Pidfd = nil
	defer res.Close()
	props := r.sd.started[0].props
	var names []string
	for _, p := range props {
		names = append(names, p.Name)
	}
	want := []string{"Description", "Type", "User", "CollectMode", "RuntimeMaxUSec", "TimeoutStartUSec", "TimeoutStopUSec",
		"TasksMax", "MemoryMax", "CapabilityBoundingSet", "NoNewPrivileges", "StandardInput",
		"StandardOutput", "StandardError", "WorkingDirectory", "ExecStart"}
	if !slices.Equal(names, want) {
		t.Fatalf("properties %v", names)
	}
	m := propMap(t, props)
	if m["User"] != "1001" || m["Type"] != "exec" || m["CollectMode"] != "inactive-or-failed" ||
		m["RuntimeMaxUSec"] != uint64(30e6) || m["TimeoutStopUSec"] != uint64(3e6) || m["TimeoutStartUSec"] != uint64(10e6) ||
		m["TasksMax"] != uint64(hopTasksMax) || m["MemoryMax"] != uint64(hopMemoryMax) || m["CapabilityBoundingSet"] != uint64(0) || m["NoNewPrivileges"] != true ||
		m["StandardInput"] != "null" || m["StandardOutput"] != "null" || m["StandardError"] != "null" || m["WorkingDirectory"] != "/" {
		t.Errorf("%v", m)
	}
	ex, ok := m["ExecStart"].([]ExecStart)
	if !ok || len(ex) != 1 || ex[0].Path != "/usr/local/bin/vettid-agent" ||
		!slices.Equal(ex[0].Argv, []string{"/usr/local/bin/vettid-agent", "checker", "--hop-uid", "1001", "--hop-id", testWaitID}) || ex[0].IgnoreFailure {
		t.Errorf("ExecStart %#v", m["ExecStart"])
	}
	// None of what would hide or block the member's bus, no session.
	for _, bad := range []string{"PAMName", "ProtectHome", "TemporaryFileSystem", "InaccessiblePaths", "PrivateUsers",
		"RestrictAddressFamilies", "PrivateTmp", "PrivateNetwork", "ProtectSystem", "RootDirectory", "SELinuxContext", "Slice"} {
		if _, ok := m[bad]; ok {
			t.Errorf("the hop unit has %s", bad)
		}
	}
}

// selinuxRig is a rig whose manager is the test's own process, with a
// selinuxfs and a /proc of its own that carry the manager's context.
func selinuxRig(t *testing.T, ctxText string) (*rig, string) {
	t.Helper()
	r := newRig(t)
	root := t.TempDir()
	fs := filepath.Join(root, "fs")
	if err := os.MkdirAll(fs, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fs, "enforce"), []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.h.SELinuxFS = fs
	r.sd.states["user@1001.service"] = UnitState{Active: "active", Sub: "running", MainPID: uint32(os.Getpid())}
	own := r.h.Proc
	r.h.Proc = filepath.Join(root, "proc")
	pdir := filepath.Join(r.h.Proc, fmt.Sprint(os.Getpid()))
	if err := os.MkdirAll(filepath.Join(pdir, "attr"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"stat", "status", "cgroup"} {
		b, err := os.ReadFile(filepath.Join(own, fmt.Sprint(os.Getpid()), n))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pdir, n), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(pdir, "attr", "current"), []byte(ctxText), 0o644); err != nil {
		t.Fatal(err)
	}
	return r, pdir
}

// Under SELinux the hop takes the context of the member's manager, read
// while the process is held through a pidfd and found to be the member's.
func TestHopSELinuxContext(t *testing.T) {
	ctxText := "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023"
	r, _ := selinuxRig(t, ctxText+"\x00")
	r.procsWith(t, procsLine(os.Getpid()))
	res, err := r.h.Start(context.Background(), uid1)
	if err != nil {
		t.Fatal(err)
	}
	res.Pidfd.Close()
	res.Pidfd = nil
	defer res.Close()
	m := propMap(t, r.sd.started[0].props)
	if m["SELinuxContext"] != ctxText {
		t.Errorf("SELinuxContext %v", m["SELinuxContext"])
	}
	// A context that is not made of what a context is, or that begins with
	// a "-" (which would mean "ignore a failure"): could not check, nothing
	// started.
	for _, bad := range []string{"", "a b:c:d:e", "x;y:a:b:c", strings.Repeat("a:", 200), "nocolons", "-u:r:t:s0", "-a:b:c:d", ":a:b:c", "1u:r:t:s0"} {
		r2, _ := selinuxRig(t, bad)
		if _, err := r2.h.Start(context.Background(), uid1); HopCode(err) != checker.CodeHop || len(r2.sd.started) != 0 {
			t.Errorf("%q: %v, started %d", bad, err, len(r2.sd.started))
		}
	}
	// the manager's process is not the member's: another uid
	r3, pdir := selinuxRig(t, ctxText)
	if err := os.WriteFile(filepath.Join(pdir, "status"), []byte("Uid:\t0\t0\t0\t0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := r3.h.Start(context.Background(), uid1); HopCode(err) != checker.CodeHop || len(r3.sd.started) != 0 {
		t.Errorf("another uid: %v", err)
	}
	// the manager's process is gone (no folder), or has no pidfd to open
	r4, pdir4 := selinuxRig(t, ctxText)
	if err := os.Remove(filepath.Join(pdir4, "attr", "current")); err != nil {
		t.Fatal(err)
	}
	if _, err := r4.h.Start(context.Background(), uid1); HopCode(err) != checker.CodeHop || len(r4.sd.started) != 0 {
		t.Errorf("no attr: %v", err)
	}
	r5, _ := selinuxRig(t, ctxText)
	r5.sd.states["user@1001.service"] = UnitState{Active: "active", Sub: "running", MainPID: 4194303}
	if _, err := r5.h.Start(context.Background(), uid1); HopCode(err) != checker.CodeHop || len(r5.sd.started) != 0 {
		t.Errorf("no such process: %v", err)
	}
}

func TestHopNoManagerIsNotStarted(t *testing.T) {
	// "Not asked": no such unit, inactive (a queued start included) or failed;
	// nothing is started. Any other state of a manager that lives is "could
	// not check" (checker:hop), since the member can hold it there.
	for name, c := range map[string]struct {
		st   *UnitState
		want string // "" for ErrNoManager
	}{
		"not loaded":         {nil, ""},
		"inactive":           {&UnitState{Active: "inactive", Sub: "dead"}, ""},
		"inactive, queued":   {&UnitState{Active: "inactive", Sub: "dead", Job: 5}, ""},
		"failed":             {&UnitState{Active: "failed", Sub: "failed"}, ""},
		"activating":         {&UnitState{Active: "activating", Sub: "start", MainPID: 700}, checker.CodeHop},
		"reloading":          {&UnitState{Active: "reloading", Sub: "reload", MainPID: 700}, checker.CodeHop},
		"deactivating":       {&UnitState{Active: "deactivating", Sub: "stop", MainPID: 700}, checker.CodeHop},
		"maintenance":        {&UnitState{Active: "maintenance", Sub: "x", MainPID: 700}, checker.CodeHop},
		"an unknown state":   {&UnitState{Active: "wat", Sub: "x", MainPID: 700}, checker.CodeHop},
		"active, no pid":     {&UnitState{Active: "active", Sub: "running", MainPID: 0}, checker.CodeHop},
		"active, pid one":    {&UnitState{Active: "active", Sub: "running", MainPID: 1}, checker.CodeHop},
		"active, huge pid":   {&UnitState{Active: "active", Sub: "running", MainPID: 1 << 30}, checker.CodeHop},
		"reloading, no pid":  {&UnitState{Active: "reloading", Sub: "reload"}, checker.CodeHop},
		"deactivating, none": {&UnitState{Active: "deactivating", Sub: "stop-sigterm"}, checker.CodeHop},
	} {
		r := newRig(t)
		delete(r.sd.states, "user@1001.service")
		if c.st != nil {
			r.sd.states["user@1001.service"] = *c.st
		}
		res, err := r.h.Start(context.Background(), uid1)
		if res != nil || HopCode(err) != c.want || (c.want == "" && !errors.Is(err, ErrNoManager)) || (c.want != "" && errors.Is(err, ErrNoManager)) {
			t.Errorf("%s: %v %v", name, res, err)
		}
		if len(r.sd.started) != 0 || len(r.sd.stopped) != 0 {
			t.Errorf("%s: something was started or stopped: %v %v", name, r.sd.started, r.sd.stopped)
		}
		if !r.sd.closed {
			t.Errorf("%s: connection open", name)
		}
	}
	// the manager is read for the caller's uid, not another
	r := newRig(t)
	if _, err := r.h.Start(context.Background(), 1002); !errors.Is(err, ErrNoManager) || len(r.sd.started) != 0 {
		t.Errorf("another uid: %v", err)
	}
	// root is never the member
	if _, err := r.h.Start(context.Background(), 0); HopCode(err) != checker.CodeHop {
		t.Errorf("uid 0: %v", err)
	}
}

// A bus that can't be opened, or can't tell, is "could not check".
func TestHopBusFailures(t *testing.T) {
	r := newRig(t)
	r.h.Open = func(context.Context) (Systemd, error) { return nil, errors.New("no bus") }
	if _, err := r.h.Start(context.Background(), uid1); HopCode(err) != checker.CodeHop {
		t.Errorf("%v", err)
	}
	r = newRig(t)
	r.sd.states["user@1001.service"] = UnitState{}
	r.sd.stateErr = nil
	r.h.Open = func(context.Context) (Systemd, error) { return &errState{r.sd}, nil }
	if _, err := r.h.Start(context.Background(), uid1); HopCode(err) != checker.CodeHop {
		t.Errorf("a manager state that can't be read: %v", err)
	}
	// the start itself refused
	r = newRig(t)
	r.sd.onStart = func(*fakeSD, string, []Prop) error { return errors.New("denied") }
	if _, err := r.h.Start(context.Background(), uid1); HopCode(err) != checker.CodeHop {
		t.Errorf("%v", err)
	}
	r.checkEnded(t)
	// the program's path not usable
	for _, exe := range []string{"relative/agent", "/usr/bin/agent (deleted)", "/a\nb"} {
		r = newRig(t)
		r.h.Exe = exe
		if _, err := r.h.Start(context.Background(), uid1); HopCode(err) != checker.CodeHop || len(r.sd.started) != 0 {
			t.Errorf("%q: %v", exe, err)
		}
	}
}

type errState struct{ *fakeSD }

func (e *errState) State(context.Context, string) (UnitState, error) {
	return UnitState{}, errors.New("bus error")
}

// Every cgroup.procs that is not exactly one line of one pid in the allowed
// form is "could not check" with its own code, and ends the hop unit.
func TestHopMalformedProcs(t *testing.T) {
	self := procsLine(os.Getpid())
	for name, c := range map[string]struct {
		procs []byte
		code  string
	}{
		"no newline":                {[]byte("4"), checker.CodeHopPid},
		"a word":                    {[]byte("hello\n"), checker.CodeHopPid},
		"a pid, then text":          {append(bytes.Clone(self), 'x'), checker.CodeHopPid},
		"the line repeated":         {append(bytes.Clone(self), self...), checker.CodeHopPidCount},
		"two pids":                  {[]byte("4242\n4243\n"), checker.CodeHopPidCount},
		"a second line of text":     {append(bytes.Clone(self), "x\n"...), checker.CodeHopPidCount},
		"too long, one line":        {append(bytes.Repeat([]byte("1"), 80), '\n'), checker.CodeHopPid},
		"too long, many lines":      {bytes.Repeat([]byte("77\n"), 30), checker.CodeHopPidCount},
		"exactly the limit, a line": {append(bytes.Repeat([]byte("1"), 63), '\n'), checker.CodeHopPid},
		"zero pid":                  {[]byte("0\n"), checker.CodeHopPid},
		"negative pid":              {[]byte("-1\n"), checker.CodeHopPid},
		"pid one":                   {[]byte("1\n"), checker.CodeHopPid},
		"huge pid":                  {[]byte("99999999999\n"), checker.CodeHopPid},
		"over pid_max":              {[]byte("4194305\n"), checker.CodeHopPid},
		"leading zero":              {[]byte("0123\n"), checker.CodeHopPid},
		"a sign":                    {[]byte("+123\n"), checker.CodeHopPid},
		"spaces":                    {[]byte(" 123\n"), checker.CodeHopPid},
		"a newline alone":           {[]byte("\n"), checker.CodeHopPid},
		"a pid that is not there":   {[]byte("4194303\n"), checker.CodeHopPid},
	} {
		r := newRig(t)
		r.procsWith(t, c.procs)
		res, err := r.h.Start(context.Background(), uid1)
		if res != nil || HopCode(err) != c.code {
			t.Errorf("%s: %v %v, want %s", name, res, err, c.code)
		}
		r.checkEnded(t)
	}
}

// ParseCgroupProcs: the largest and smallest accepted pid, and the forms.
func TestParseCgroupProcs(t *testing.T) {
	for in, want := range map[string]int{"2\n": 2, "4194304\n": 4194304, "12345\n": 12345} {
		if got, res := ParseCgroupProcs([]byte(in)); res != ProcsOne || got != want {
			t.Errorf("%q: %d %v", in, got, res)
		}
	}
	for in, want := range map[string]ProcsResult{
		"1\n": ProcsBad, "4194305\n": ProcsBad, "07\n": ProcsBad, "7": ProcsBad, "7 \n": ProcsBad, "\n": ProcsBad,
		"7\n7\n": ProcsMany, "7\n8\n": ProcsMany, "7\nx\n": ProcsMany, "\n\n": ProcsMany,
	} {
		if _, res := ParseCgroupProcs([]byte(in)); res != want {
			t.Errorf("%q: %v want %v", in, res, want)
		}
	}
}

// A missing or empty cgroup.procs is "not yet", and the poll goes on; the
// pid that shows later is found. The bound counts from the start call's
// return: past it, none is "could not check" (hop_pid_count).
func TestHopPollsUntilThePidShows(t *testing.T) {
	r := newRig(t)
	r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
		f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 99})
		go func() {
			time.Sleep(60 * time.Millisecond)
			r.putProcs(t, nil) // the folder, empty
			time.Sleep(60 * time.Millisecond)
			r.putProcs(t, procsLine(os.Getpid()))
		}()
		return nil
	}
	res, err := r.h.Start(context.Background(), uid1)
	if err != nil {
		t.Fatalf("%v", err)
	}
	res.Pidfd.Close()
	res.Pidfd = nil
	res.Close()

	// never: the folder stays empty (or absent) past the bound
	for name, empty := range map[string]bool{"absent": false, "empty": true} {
		r = newRig(t)
		r.h.PollBound = 150 * time.Millisecond
		r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
			f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 99})
			if empty {
				r.putProcs(t, nil)
			}
			return nil
		}
		start := time.Now()
		res, err := r.h.Start(context.Background(), uid1)
		if res != nil || HopCode(err) != checker.CodeHopPidCount {
			t.Errorf("%s: %v %v", name, res, err)
		}
		if d := time.Since(start); d < 140*time.Millisecond || d > time.Second {
			t.Errorf("%s: took %v", name, d)
		}
		r.checkEnded(t)
	}
}

// The bound counts from the return of the start call, not from Start's own
// beginning: a start that takes longer than the bound still gets the whole
// bound to look.
func TestHopBoundCountsFromTheStartCall(t *testing.T) {
	r := newRig(t)
	r.h.PollBound = 300 * time.Millisecond
	r.h.Bound = 2 * time.Second
	r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
		f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 99})
		time.Sleep(400 * time.Millisecond) // the start call itself is slow
		go func() {
			time.Sleep(100 * time.Millisecond)
			r.putProcs(t, procsLine(os.Getpid()))
		}()
		return nil
	}
	res, err := r.h.Start(context.Background(), uid1)
	if err != nil {
		t.Fatalf("%v", err)
	}
	res.Pidfd.Close()
	res.Pidfd = nil
	res.Close()
}

// The whole of Start is inside the hop's own bound: a poll bound longer than
// it is cut at it, and that is a time error.
func TestHopDeadlines(t *testing.T) {
	r := newRig(t)
	r.h.Bound = 300 * time.Millisecond
	r.h.PollBound = 5 * time.Second
	r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
		f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 99})
		return nil
	}
	start := time.Now()
	res, err := r.h.Start(context.Background(), uid1)
	if res != nil || HopCode(err) != checker.CodeHopTime {
		t.Errorf("%v %v", res, err)
	}
	if d := time.Since(start); d < 250*time.Millisecond || d > 2*time.Second {
		t.Errorf("took %v", d)
	}
	r.checkEnded(t)

	// the pid comes after the limit
	r = newRig(t)
	r.h.Bound = 300 * time.Millisecond
	r.h.PollBound = 5 * time.Second
	var late sync.WaitGroup
	rl := r // the goroutine's own: r is assigned again below
	r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
		f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 99})
		late.Add(1)
		go func() {
			defer late.Done()
			time.Sleep(700 * time.Millisecond)
			rl.putProcs(t, procsLine(os.Getpid()))
		}()
		return nil
	}
	if res, err := r.h.Start(context.Background(), uid1); res != nil || HopCode(err) != checker.CodeHopTime {
		t.Errorf("late: %v %v", res, err)
	}
	r.checkEnded(t)
	late.Wait()

	// an ended context before the start
	r = newRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.sd.onStart = nil
	if res, err := r.h.Start(ctx, uid1); res != nil || err == nil {
		t.Errorf("an ended context: %v %v", res, err)
	}
}

// A hop unit that ends before the pid shows ends the wait early, not at the
// bound.
func TestHopUnitEndsBeforeThePid(t *testing.T) {
	for name, st := range map[string]UnitState{
		"failed":   {Active: "failed", Sub: "failed"},
		"inactive": {Active: "inactive", Sub: "dead"},
	} {
		r := newRig(t)
		r.h.Bound = 5 * time.Second
		r.h.PollBound = 5 * time.Second
		r.sd.onStart = func(f *fakeSD, n string, props []Prop) error {
			f.set(n, st)
			return nil
		}
		start := time.Now()
		_, err := r.h.Start(context.Background(), uid1)
		if HopCode(err) != checker.CodeHop || time.Since(start) > time.Second {
			t.Errorf("%s: %v after %v", name, err, time.Since(start))
		}
		r.checkEnded(t)
	}
}

// The hop's start passes no descriptor at all (§11.4 "C7h", point 1).
func TestHopStartPassesNoDescriptor(t *testing.T) {
	r := newRig(t)
	r.procsWith(t, procsLine(os.Getpid()))
	res, err := r.h.Start(context.Background(), uid1)
	if err != nil {
		t.Fatal(err)
	}
	res.Pidfd.Close()
	res.Pidfd = nil
	defer res.Close()
	for _, p := range r.sd.started[0].props {
		if _, ok := p.Value.Value().(dbus.UnixFD); ok || strings.Contains(p.Name, "FileDescriptor") {
			t.Errorf("the property %s carries a descriptor", p.Name)
		}
	}
	if m := propMap(t, r.sd.started[0].props); m["StandardOutput"] != "null" {
		t.Errorf("standard output %v", m["StandardOutput"])
	}
}

// The waiting unit's name is the checker's choice and the hop is told it; the
// path read is that unit's own.
func TestHopReadsTheUnitsOwnCgroup(t *testing.T) {
	r := newRig(t)
	var read []string
	r.h.ReadProcs = func(p string) ([]byte, error) {
		read = append(read, p)
		return procsLine(os.Getpid()), nil
	}
	res, err := r.h.Start(context.Background(), uid1)
	if err != nil {
		t.Fatal(err)
	}
	res.Pidfd.Close()
	res.Pidfd = nil
	defer res.Close()
	want := r.fs + "/user.slice/user-1001.slice/user@1001.service/app.slice/vettid-checker-wait-" + testWaitID + ".service/cgroup.procs"
	if len(read) != 1 || read[0] != want {
		t.Errorf("read %v, want %s", read, want)
	}
	ex := propMap(t, r.sd.started[0].props)["ExecStart"].([]ExecStart)
	if !slices.Contains(ex[0].Argv, testWaitID) {
		t.Errorf("the hop was not told the id: %v", ex[0].Argv)
	}
}

// The pid can show before the program is executed: the process is read after
// its command line is the waiting program's, within the bound; one that never
// shows it is not refused for that.
func TestHopWaitsForTheProgram(t *testing.T) {
	r := newRig(t)
	pdir := filepath.Join(r.h.Proc, fmt.Sprint(os.Getpid()))
	if err := os.WriteFile(filepath.Join(pdir, "cmdline"), []byte("/usr/lib/systemd/systemd\x00--user\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	var flipped atomic.Bool
	r.h.ReadFile = func(p string) ([]byte, error) {
		b, err := os.ReadFile(p)
		if filepath.Base(p) == "status" && !flipped.Load() {
			// the status was read before the program was executed
			t.Error("the process was confirmed before the program ran")
		}
		return b, err
	}
	r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
		f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 99})
		r.putProcs(t, procsLine(os.Getpid()))
		go func() {
			time.Sleep(80 * time.Millisecond)
			flipped.Store(true)
			_ = os.WriteFile(filepath.Join(pdir, "cmdline"), []byte(testWaitCmdline), 0o644)
		}()
		return nil
	}
	res, err := r.h.Start(context.Background(), uid1)
	if err != nil {
		t.Fatalf("%v", err)
	}
	res.Pidfd.Close()
	res.Pidfd = nil
	res.Close()

	// a program that never shows it: the wait ends at the bound and the
	// process is confirmed as before
	r = newRig(t)
	r.h.PollBound = 100 * time.Millisecond
	pdir = filepath.Join(r.h.Proc, fmt.Sprint(os.Getpid()))
	if err := os.WriteFile(filepath.Join(pdir, "cmdline"), []byte("something-else\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.procsWith(t, procsLine(os.Getpid()))
	start := time.Now()
	res, err = r.h.Start(context.Background(), uid1)
	if err != nil {
		t.Fatalf("a replaced program: %v", err)
	}
	if d := time.Since(start); d < 90*time.Millisecond || d > time.Second {
		t.Errorf("took %v", d)
	}
	res.Pidfd.Close()
	res.Pidfd = nil
	res.Close()
}

// What the hop names must be this member's process, in the member's own
// manager; another's, root's, a zombie or no process is refused, and the
// hop ended.
func TestHopPidConfirmation(t *testing.T) {
	self := procsLine(os.Getpid())
	for name, c := range map[string]struct{ uids, cgroup string }{
		"another user's process":          {uidsOf(1002), cg(uid1)},
		"root's process":                  {uidsOf(0), cg(uid1)},
		"one of four uids another":        {"1001\t1001\t1002\t1001", cg(uid1)},
		"another user's manager":          {uidsOf(uid1), cg(1002)},
		"the checker's own cgroup":        {uidsOf(uid1), "0::/system.slice/vettid-checker-x.service\n"},
		"a session scope":                 {uidsOf(uid1), "0::/user.slice/user-1001.slice/session-3.scope\n"},
		"the manager's own folder":        {uidsOf(uid1), "0::/user.slice/user-1001.slice/user@1001.service/\n"},
		"no cgroup":                       {uidsOf(uid1), ""},
		"user slice of another, our name": {uidsOf(uid1), "0::/user.slice/user-1002.slice/user@1001.service/x\n"},
		"a prefix of the uid":             {uidsOf(uid1), "0::/user.slice/user-10010.slice/user@10010.service/x\n"},
	} {
		r := newRig(t)
		r.h.Proc = procFor(t, c.uids, c.cgroup)
		r.procsWith(t, self)
		res, err := r.h.Start(context.Background(), uid1)
		if res != nil || HopCode(err) != checker.CodeHopPid {
			t.Errorf("%s: %v %v", name, res, err)
		}
		r.checkEnded(t)
	}
	// a zombie, and a process that has no folder in /proc
	r := newRig(t)
	r.h.Proc = fakeProcFS(t, map[int]fakeProc{os.Getpid(): {uidsOf(uid1), "Z", cg(uid1), 555}}).Proc
	r.procsWith(t, self)
	if _, err := r.h.Start(context.Background(), uid1); HopCode(err) != checker.CodeHopPid {
		t.Errorf("zombie: %v", err)
	}
	r.checkEnded(t)
	r = newRig(t)
	r.h.Proc = t.TempDir()
	r.procsWith(t, self)
	if _, err := r.h.Start(context.Background(), uid1); HopCode(err) != checker.CodeHopPid {
		t.Errorf("no folder: %v", err)
	}
	r.checkEnded(t)
}

// The uid is the caller's alone: what the units are told and asked about is
// derived from it, and the reply can't change it.
func TestHopUidFromTheCaller(t *testing.T) {
	r := newRig(t)
	r.sd.states["user@1002.service"] = UnitState{Active: "active", Sub: "running", MainPID: 800}
	r.h.Proc = procFor(t, uidsOf(1002), cg(1002))
	r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
		f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 99})
		r.putProcsFor(t, 1002, procsLine(os.Getpid()))
		return nil
	}
	res, err := r.h.Start(context.Background(), 1002)
	if err != nil {
		t.Fatal(err)
	}
	res.Pidfd.Close()
	res.Pidfd = nil
	defer res.Close()
	m := propMap(t, r.sd.started[0].props)
	ex := m["ExecStart"].([]ExecStart)
	if m["User"] != "1002" || !slices.Contains(ex[0].Argv, "1002") || slices.Contains(ex[0].Argv, "1001") {
		t.Errorf("%v", m)
	}
	// a reply naming a process of the other member (1001's proc, asked for 1002)
	r2 := newRig(t)
	r2.sd.states["user@1002.service"] = UnitState{Active: "active", Sub: "running", MainPID: 800}
	r2.h.Proc = procFor(t, uidsOf(1001), cg(1001))
	r2.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
		f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 99})
		r2.putProcsFor(t, 1002, procsLine(os.Getpid()))
		return nil
	}
	if _, err := r2.h.Start(context.Background(), 1002); HopCode(err) != checker.CodeHopPid {
		t.Errorf("%v", err)
	}
}

// Two passes at once name their units differently, and neither stops the
// other's.
func TestHopNamesAreRandom(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		var h Hop
		_ = h
		n, err := randHex(16)
		if err != nil || len(n) != 32 || seen[n] {
			t.Fatalf("%q %v", n, err)
		}
		seen[n] = true
	}
	a, b := newRig(t), newRig(t)
	shared := newFakeSD()
	shared.states["user@1001.service"] = UnitState{Active: "active", Sub: "running", MainPID: 700}
	for _, r := range []*rig{a, b} {
		r.sd = shared
		r.h.Open = func(context.Context) (Systemd, error) { return shared, nil }
		r.h.Name = nil // the real names
		r.h.CgroupFS, r.fs = a.fs, a.fs
		r.procsWith(t, procsLine(os.Getpid()))
	}
	ra, err := a.h.Start(context.Background(), uid1)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := b.h.Start(context.Background(), uid1)
	if err != nil {
		t.Fatal(err)
	}
	if len(shared.started) != 2 || shared.started[0].name == shared.started[1].name ||
		!strings.HasPrefix(shared.started[0].name, hopPrefix) || !strings.HasSuffix(shared.started[0].name, ".service") {
		t.Fatalf("%v", shared.started)
	}
	ra.Pidfd.Close()
	ra.Pidfd = nil
	rb.Pidfd.Close()
	rb.Pidfd = nil
	ra.Close()
	if !slices.Equal(shared.stopped, []string{ra.unit}) {
		t.Errorf("a's end stopped %v", shared.stopped)
	}
	if _, err := shared.State(context.Background(), rb.unit); err != nil {
		t.Errorf("b's unit was ended by a: %v", err)
	}
	rb.Close()
}

// What the hop names must be this pass's own waiting unit, exactly: the
// manager's own process, another pass's waiting unit and a non-hex name are
// refused.
func TestHopPidMustBeThisPassesWaitingUnit(t *testing.T) {
	pre := "0::/user.slice/user-1001.slice/user@1001.service/"
	other := strings.Repeat("cd", 16)
	for name, cgroup := range map[string]string{
		"the manager's init.scope":                pre + "init.scope\n",
		"another pass's waiting unit":             pre + "app.slice/vettid-checker-wait-" + other + ".service\n",
		"a non-hex suffix":                        pre + "app.slice/vettid-checker-wait-" + strings.Repeat("zz", 16) + ".service\n",
		"another app":                             pre + "app.slice/gnome-shell.service\n",
		"this pass's unit, outside the app slice": pre + "vettid-checker-wait-" + testWaitID + ".service\n",
	} {
		r := newRig(t)
		r.h.Proc = procFor(t, uidsOf(uid1), cgroup)
		r.procsWith(t, procsLine(os.Getpid()))
		res, err := r.h.Start(context.Background(), uid1)
		if res != nil || HopCode(err) != checker.CodeHopPid {
			t.Errorf("%s: %v %v", name, res, err)
		}
		r.checkEnded(t)
	}
}

// lateCtx is a context whose deadline has passed while its own timer has not
// yet ended it: the order in which a real clock and a context's timer can be
// seen.
type lateCtx struct {
	context.Context
	d time.Time
}

func (c lateCtx) Deadline() (time.Time, bool) { return c.d, true }

// The poll that reaches Start's own deadline is a time error even before the
// context says it ended; only the poll's own bound, ended with time left, is
// "no pid".
func TestHopPollAtTheDeadlineIsATimeError(t *testing.T) {
	r := newRig(t)
	past := time.Now().Add(-time.Millisecond)
	_, err := r.h.findWaiting(lateCtx{context.Background(), past}, r.sd, "u.service", uid1, "0123456789abcdef0123456789abcdef", past)
	if HopCode(err) != checker.CodeHopTime {
		t.Errorf("at the deadline: %v", err)
	}
	_, err = r.h.findWaiting(lateCtx{context.Background(), time.Now().Add(time.Hour)}, r.sd, "u.service", uid1, "0123456789abcdef0123456789abcdef", past)
	if HopCode(err) != checker.CodeHopPidCount {
		t.Errorf("at the poll's own bound: %v", err)
	}
}

// blockedState is a Systemd whose State waits until its context ends.
type blockedState struct {
	*fakeSD
	looked chan struct{}
}

func (b *blockedState) State(ctx context.Context, name string) (UnitState, error) {
	select {
	case b.looked <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return UnitState{}, ctx.Err()
}

// A lookup of the waiting unit's state that is cut off by the poll's own
// bound, with Start's time left, is "no pid"; one cut off by Start's own
// deadline is a time error. The lookup blocks until its context ends, so
// which bound ended it does not depend on the computer's speed.
func TestHopStateLookupCutOffByTheBound(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	for name, c := range map[string]struct {
		startDeadline time.Duration // Start's own deadline, from now
		want          string
	}{
		"the poll's own bound": {time.Hour, checker.CodeHopPidCount},
		"Start's own deadline": {600 * time.Millisecond, checker.CodeHopTime},
	} {
		r := newRig(t)
		r.h.ReadProcs = func(string) ([]byte, error) { return nil, nil }
		sd := &blockedState{fakeSD: r.sd, looked: make(chan struct{}, 1)}
		ctx, cancel := context.WithTimeout(context.Background(), c.startDeadline)
		until := time.Now().Add(600 * time.Millisecond)
		_, err := r.h.findWaiting(ctx, sd, "u.service", uid1, id, until)
		cancel()
		select {
		case <-sd.looked:
		default:
			t.Errorf("%s: the state was not looked at", name)
		}
		if HopCode(err) != c.want {
			t.Errorf("%s: %v, want %s", name, err, c.want)
		}
	}
}

// One bound covers every step of the poll. A read of cgroup.procs that comes
// back after it is a time error even when it found the pid. A lookup of the
// unit's state that does is "no pid" while Start's own deadline is not
// reached (the poll's own bound ended, as for an empty read), and a time
// error once it is.
func TestHopLateReadIsATimeError(t *testing.T) {
	r := newRig(t)
	r.h.PollBound = 80 * time.Millisecond
	r.h.ReadProcs = func(string) ([]byte, error) {
		time.Sleep(200 * time.Millisecond)
		return procsLine(os.Getpid()), nil
	}
	r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
		f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 99})
		return nil
	}
	res, err := r.h.Start(context.Background(), uid1)
	if res != nil || HopCode(err) != checker.CodeHopTime {
		t.Errorf("a late read: %v %v", res, err)
	}
	r.checkEnded(t)

	// a lookup of the state that does not return before the poll's bound,
	// with Start's own time left
	r = newRig(t)
	r.h.PollBound = 150 * time.Millisecond
	r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
		f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 99})
		return nil
	}
	r.sd.onState = func(ctx context.Context) { time.Sleep(400 * time.Millisecond) }
	start := time.Now()
	res, err = r.h.Start(context.Background(), uid1)
	if res != nil || HopCode(err) != checker.CodeHopPidCount {
		t.Errorf("a late lookup: %v %v", res, err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v", d)
	}
	r.checkEnded(t)
}

// A read that comes back after the poll's own bound with nothing in it is
// "no pid" while Start's deadline is not reached (a busy machine's slow read
// doesn't change the code), and a time error once it is; a late read that
// failed is a time error too.
func TestHopLateEmptyReadIsNoPid(t *testing.T) {
	for _, tc := range []struct {
		name        string
		bound, poll time.Duration
		want        string
	}{
		{"the poll's own bound", 2 * time.Second, 80 * time.Millisecond, checker.CodeHopPidCount},
		{"Start's deadline", 150 * time.Millisecond, 5 * time.Second, checker.CodeHopTime},
		{"a late read that failed", 2 * time.Second, 80 * time.Millisecond, checker.CodeHopTime},
	} {
		r := newRig(t)
		r.h.Bound, r.h.PollBound = tc.bound, tc.poll
		failed := strings.Contains(tc.name, "failed")
		r.h.ReadProcs = func(string) ([]byte, error) {
			time.Sleep(300 * time.Millisecond)
			if failed {
				return nil, errors.New("the read failed")
			}
			return nil, nil
		}
		r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
			f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 99})
			return nil
		}
		res, err := r.h.Start(context.Background(), uid1)
		if res != nil || HopCode(err) != tc.want {
			t.Errorf("%s: %v %v", tc.name, res, err)
		}
		r.checkEnded(t)
	}
}

// Start gives no result past its own deadline, even when every step found
// what it looked for: the confirmations that run past it are a time error.
func TestHopNoResultPastTheDeadline(t *testing.T) {
	r := newRig(t)
	r.h.Bound = 400 * time.Millisecond
	r.h.PollBound = 5 * time.Second
	r.putProcs(t, procsLine(os.Getpid()))
	r.h.ReadFile = func(p string) ([]byte, error) {
		if filepath.Base(p) == "status" {
			time.Sleep(600 * time.Millisecond) // the confirmation takes longer than Start's bound
		}
		return os.ReadFile(p)
	}
	r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
		f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 99})
		return nil
	}
	res, err := r.h.Start(context.Background(), uid1)
	if res != nil || HopCode(err) != checker.CodeHopTime {
		if res != nil && res.Pidfd != nil {
			res.Pidfd.Close()
		}
		t.Fatalf("%v %v", res, err)
	}
	r.checkEnded(t)
}

// The command line of the waiting process is read with a bound of one byte
// more than the program's own, and the other files with their own bounds.
func TestHopReadBoundsAsked(t *testing.T) {
	r := newRig(t)
	got := map[string]int{}
	var mu sync.Mutex
	r.h.OnRead = func(path string, max int) {
		mu.Lock()
		got[filepath.Base(path)] = max
		mu.Unlock()
	}
	pdir := filepath.Join(r.h.Proc, fmt.Sprint(os.Getpid()))
	if err := os.WriteFile(filepath.Join(pdir, "cmdline"), []byte(testWaitCmdline), 0o644); err != nil {
		t.Fatal(err)
	}
	r.putProcs(t, procsLine(os.Getpid()))
	r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
		f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 99})
		return nil
	}
	res, err := r.h.Start(context.Background(), uid1)
	if err != nil {
		t.Fatal(err)
	}
	res.Pidfd.Close()
	res.Pidfd = nil
	res.Close()
	mu.Lock()
	defer mu.Unlock()
	want := map[string]int{"cmdline": len(testWaitCmdline) + 1, "stat": MaxProcStat, "status": MaxProcStatus, "cgroup": MaxProcCgroup}
	for name, max := range want {
		if got[name] != max {
			t.Errorf("%s was read with a bound of %d, want %d", name, got[name], max)
		}
	}
}
