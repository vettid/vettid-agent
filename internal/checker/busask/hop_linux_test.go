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
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/checker"
)

// Fakes of the systemd manager (fakeSD) are in hopmode_linux_test.go.

// say writes bytes to the standard output the unit was given, as the hop
// would: the fd of the StandardOutputFileDescriptor property, duplicated.
func say(t *testing.T, props []Prop, b []byte) {
	t.Helper()
	for _, p := range props {
		if fd, ok := p.Value.Value().(dbus.UnixFD); ok && p.Name == "StandardOutputFileDescriptor" {
			n, err := unix.Dup(int(fd))
			if err != nil {
				t.Error(err)
				return
			}
			f := os.NewFile(uintptr(n), "out")
			if len(b) > 0 {
				_, _ = f.Write(b)
			}
			f.Close()
			return
		}
	}
	t.Error("no standard output given")
}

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
	ch *pipeChan
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{sd: newFakeSD()}
	r.sd.states["user@1001.service"] = UnitState{Active: "active", Sub: "running", MainPID: 700}
	r.h = &Hop{
		Open:      func(context.Context) (Systemd, error) { return r.sd, nil },
		Proc:      procFor(t, uidsOf(uid1), cg(uid1)),
		SELinuxFS: filepath.Join(t.TempDir(), "none"),
		Exe:       "/usr/local/bin/vettid-agent",
		Bound:     2 * time.Second,
		NewChan: func() (replyChan, error) {
			c, err := newPipe()
			r.ch = c.(*pipeChan)
			return c, err
		},
		Name:   func(p string) (string, error) { return p + "abc.service", nil },
		WaitID: func() (string, error) { return testWaitID, nil },
	}
	return r
}

func (r *rig) hopName() string { return hopPrefix + "abc.service" }

// leftOver is what a failed start must not leave: the hop unit stopped by
// its name, the channel closed, the connection closed.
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
	if r.ch != nil {
		if _, err := r.ch.r.Read(make([]byte, 1)); err == nil || !errors.Is(err, os.ErrClosed) {
			t.Errorf("the channel is open: %v", err)
		}
	}
	for _, s := range r.sd.stopped {
		if s != r.hopName() {
			t.Errorf("another unit stopped: %s", s)
		}
	}
}

func (r *rig) replyWith(t *testing.T, b []byte) {
	r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
		f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 99})
		say(t, props, b)
		return nil
	}
}

func TestHopSuccess(t *testing.T) {
	r := newRig(t)
	r.replyWith(t, HopReplyLine(os.Getpid()))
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
	r.replyWith(t, HopReplyLine(os.Getpid()))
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
	want := []string{"Description", "Type", "User", "CollectMode", "RuntimeMaxUSec", "TimeoutStopUSec", "StandardInput",
		"StandardOutputFileDescriptor", "StandardError", "WorkingDirectory", "ExecStart"}
	if !slices.Equal(names, want) {
		t.Fatalf("properties %v", names)
	}
	m := propMap(t, props)
	if m["User"] != "1001" || m["Type"] != "exec" || m["CollectMode"] != "inactive-or-failed" ||
		m["RuntimeMaxUSec"] != uint64(30e6) || m["TimeoutStopUSec"] != uint64(3e6) ||
		m["StandardInput"] != "null" || m["StandardError"] != "null" || m["WorkingDirectory"] != "/" {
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
	r.replyWith(t, HopReplyLine(os.Getpid()))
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
	for name, st := range map[string]*UnitState{
		"not loaded":   nil,
		"inactive":     {Active: "inactive", Sub: "dead"},
		"activating":   {Active: "activating", Sub: "start", MainPID: 700},
		"failed":       {Active: "failed", Sub: "failed"},
		"no main pid":  {Active: "active", Sub: "running", MainPID: 0},
		"pid one":      {Active: "active", Sub: "running", MainPID: 1},
		"huge pid":     {Active: "active", Sub: "running", MainPID: 1 << 30},
		"deactivating": {Active: "deactivating", Sub: "stop", MainPID: 700},
	} {
		r := newRig(t)
		delete(r.sd.states, "user@1001.service")
		if st != nil {
			r.sd.states["user@1001.service"] = *st
		}
		res, err := r.h.Start(context.Background(), uid1)
		if res != nil || !errors.Is(err, ErrNoManager) || HopCode(err) != "" {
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

// Every reply that is not exactly the fixed form is "could not check" with
// its own code, and ends the hop unit.
func TestHopMalformedReplies(t *testing.T) {
	self := HopReplyLine(os.Getpid())
	for name, c := range map[string]struct {
		reply []byte
		code  string
	}{
		"empty then EOF":          {nil, checker.CodeHop},
		"no newline then EOF":     {[]byte("pid 4"), checker.CodeHop},
		"wrong form":              {[]byte("hello\n"), checker.CodeHopReply},
		"extra bytes after":       {append(bytes.Clone(self), 'x'), checker.CodeHopReply},
		"a second line":           {append(bytes.Clone(self), self...), checker.CodeHopReply},
		"too long, no newline":    {bytes.Repeat([]byte("a"), 200), checker.CodeHopReply},
		"too long with newline":   {append(bytes.Repeat([]byte("a"), 40), '\n'), checker.CodeHopReply},
		"zero pid":                {[]byte("pid 0\n"), checker.CodeHopReply},
		"negative pid":            {[]byte("pid -1\n"), checker.CodeHopReply},
		"pid one":                 {[]byte("pid 1\n"), checker.CodeHopReply},
		"huge pid":                {[]byte("pid 99999999999\n"), checker.CodeHopReply},
		"over pid_max":            {[]byte("pid 4194305\n"), checker.CodeHopReply},
		"leading zero":            {[]byte("pid 0123\n"), checker.CodeHopReply},
		"a pid that is not there": {[]byte("pid 4194303\n"), checker.CodeHopPid},
	} {
		r := newRig(t)
		r.replyWith(t, c.reply)
		res, err := r.h.Start(context.Background(), uid1)
		if res != nil || HopCode(err) != c.code {
			t.Errorf("%s: %v %v, want %s", name, res, err, c.code)
		}
		r.checkEnded(t)
	}
}

// A hop that says nothing, or says it late, ends at the time limit; one
// that dribbles bytes is cut at the size limit.
func TestHopDeadlines(t *testing.T) {
	r := newRig(t)
	r.h.Bound = 400 * time.Millisecond
	var keep []Prop
	r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
		f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 99})
		keep = props // the channel stays open: no EOF
		n, _ := unix.Dup(int(props[7].Value.Value().(dbus.UnixFD)))
		t.Cleanup(func() { unix.Close(n) })
		return nil
	}
	start := time.Now()
	res, err := r.h.Start(context.Background(), uid1)
	if res != nil || HopCode(err) != checker.CodeHopTime {
		t.Errorf("%v %v", res, err)
	}
	if d := time.Since(start); d < 350*time.Millisecond || d > 2*time.Second {
		t.Errorf("took %v", d)
	}
	_ = keep
	r.checkEnded(t)

	// the line comes after the limit
	r = newRig(t)
	r.h.Bound = 300 * time.Millisecond
	r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
		f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 99})
		n, _ := unix.Dup(int(props[7].Value.Value().(dbus.UnixFD)))
		go func() {
			time.Sleep(700 * time.Millisecond)
			_, _ = unix.Write(n, HopReplyLine(os.Getpid()))
			unix.Close(n)
		}()
		return nil
	}
	if res, err := r.h.Start(context.Background(), uid1); res != nil || HopCode(err) != checker.CodeHopTime {
		t.Errorf("late: %v %v", res, err)
	}
	r.checkEnded(t)

	// an ended context before the start
	r = newRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.sd.onStart = nil
	if res, err := r.h.Start(ctx, uid1); res != nil || err == nil {
		t.Errorf("an ended context: %v %v", res, err)
	}
}

// A hop unit that ends without a reply ends the wait at once, not at the
// time limit.
func TestHopUnitEndsWithoutReply(t *testing.T) {
	r := newRig(t)
	r.h.Bound = 5 * time.Second
	r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
		// The channel's other end stays open (as systemd's copy does until
		// the unit is collected); the unit is failed.
		n, _ := unix.Dup(int(props[7].Value.Value().(dbus.UnixFD)))
		t.Cleanup(func() { unix.Close(n) })
		f.set(name, UnitState{Active: "failed", Sub: "failed"})
		return nil
	}
	start := time.Now()
	_, err := r.h.Start(context.Background(), uid1)
	if HopCode(err) != checker.CodeHop || time.Since(start) > time.Second {
		t.Errorf("%v after %v", err, time.Since(start))
	}
	r.checkEnded(t)
}

// What the hop names must be this member's process, in the member's own
// manager; another's, root's, a zombie or no process is refused, and the
// hop ended.
func TestHopPidConfirmation(t *testing.T) {
	self := HopReplyLine(os.Getpid())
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
		r.replyWith(t, self)
		res, err := r.h.Start(context.Background(), uid1)
		if res != nil || HopCode(err) != checker.CodeHopPid {
			t.Errorf("%s: %v %v", name, res, err)
		}
		r.checkEnded(t)
	}
	// a zombie, and a process that has no folder in /proc
	r := newRig(t)
	r.h.Proc = fakeProcFS(t, map[int]fakeProc{os.Getpid(): {uidsOf(uid1), "Z", cg(uid1), 555}}).Proc
	r.replyWith(t, self)
	if _, err := r.h.Start(context.Background(), uid1); HopCode(err) != checker.CodeHopPid {
		t.Errorf("zombie: %v", err)
	}
	r.checkEnded(t)
	r = newRig(t)
	r.h.Proc = t.TempDir()
	r.replyWith(t, self)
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
	r.replyWith(t, HopReplyLine(os.Getpid()))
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
	r2.replyWith(t, HopReplyLine(os.Getpid()))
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
		r.replyWith(t, HopReplyLine(os.Getpid()))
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

// Only a process in this pass's own waiting unit's cgroup, the member's,
// and still the process named, is killed by the pidfd at the end; not the
// manager's, not another pass's waiting unit.
func TestInWaitingUnit(t *testing.T) {
	id := testWaitID
	other := strings.Repeat("cd", 16)
	pre := "0::/user.slice/user-1001.slice/user@1001.service/"
	for cgroup, want := range map[string]bool{
		pre + "app.slice/vettid-checker-wait-" + id + ".service\n": true,
		pre + "init.scope\n":                                                                                  false,
		pre + "app.slice/other.service\n":                                                                     false,
		pre + "app.slice/vettid-checker-wait-" + other + ".service\n":                                         false, // another pass's
		pre + "app.slice/vettid-checker-wait-" + id[:30] + ".service\n":                                       false,
		pre + "app.slice/vettid-checker-wait-" + id + ".scope\n":                                              false,
		pre + "app.slice/vettid-checker-wait-" + id + ".service/child\n":                                      false,
		pre + "vettid-checker-wait-" + id + ".service\n":                                                      false, // not in app.slice
		pre + "background.slice/vettid-checker-wait-" + id + ".service\n":                                     false,
		"0::/user.slice/user-1002.slice/user@1002.service/app.slice/vettid-checker-wait-" + id + ".service\n": false,
		"0::/system.slice/vettid-checker-wait-" + id + ".service\n":                                           false,
		"": false,
	} {
		h := &Hop{Proc: procFor(t, uidsOf(uid1), cgroup)}
		if got := h.inWaitingUnit(Proc{PID: os.Getpid(), Start: 555}, uid1, id); got != want {
			t.Errorf("%q: %v", cgroup, got)
		}
	}
	good := pre + "app.slice/vettid-checker-wait-" + id + ".service\n"
	h := &Hop{Proc: procFor(t, uidsOf(uid1), good)}
	if h.inWaitingUnit(Proc{PID: os.Getpid(), Start: 556}, uid1, id) {
		t.Error("another start time")
	}
	if h.inWaitingUnit(Proc{PID: os.Getpid(), Start: 555}, uid1, "") || h.inWaitingUnit(Proc{PID: os.Getpid(), Start: 555}, uid1, strings.ToUpper(id)) {
		t.Error("a bad id")
	}
	// the uids are checked again at the end
	h = &Hop{Proc: procFor(t, uidsOf(0), good)}
	if h.inWaitingUnit(Proc{PID: os.Getpid(), Start: 555}, uid1, id) {
		t.Error("another uid")
	}
}

// What the hop names must be this pass's own waiting unit, exactly: the
// manager's own process, another pass's waiting unit and a non-hex name are
// refused, and a Close never kills another pass's waiting process.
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
		r.replyWith(t, HopReplyLine(os.Getpid()))
		res, err := r.h.Start(context.Background(), uid1)
		if res != nil || HopCode(err) != checker.CodeHopPid {
			t.Errorf("%s: %v %v", name, res, err)
		}
		r.checkEnded(t)
	}
	// Close of a pass that was given a process in another pass's unit does
	// not kill it: only a process in its own unit is killed. (The process
	// here is this test's own: it is still there afterwards.)
	r := newRig(t)
	r.replyWith(t, HopReplyLine(os.Getpid()))
	res, err := r.h.Start(context.Background(), uid1)
	if err != nil {
		t.Fatal(err)
	}
	r.h.Proc = procFor(t, uidsOf(uid1), pre+"app.slice/vettid-checker-wait-"+other+".service\n") // it moved to another unit
	res.Close()                                                                                  // would kill this process if it were its own and stayed
}
