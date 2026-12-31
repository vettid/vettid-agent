//go:build linux

package busask

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/checker"
)

// readerChangingStart reads the files as they are, except that the second
// and later reads of a "stat" give another start time: a pid reused between
// the two reads.
func readerChangingStart(after int) func(string) ([]byte, error) {
	var n atomic.Int32
	return func(p string) ([]byte, error) {
		b, err := os.ReadFile(p)
		if err == nil && filepath.Base(p) == "stat" && int(n.Add(1)) > after {
			return []byte(fmt.Sprintf("%d (a) b) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 %d 1 1", os.Getpid(), 556)), nil
		}
		return b, err
	}
}

// endedChild is a process of the test that has ended and not been waited
// for: a zombie, whose pidfd is readable and to which signal 0 succeeds.
func endedChild(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("/bin/true")
	if err := cmd.Start(); err != nil {
		t.Skip("no /bin/true")
	}
	t.Cleanup(func() { _ = cmd.Wait() })
	fd, err := unix.PidfdOpen(cmd.Process.Pid, 0)
	if err != nil {
		t.Skip(err)
	}
	defer unix.Close(fd)
	pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	if n, _ := unix.Poll(pfd, 5000); n != 1 {
		t.Fatal("the child did not end")
	}
	if err := unix.PidfdSendSignal(fd, 0, nil, 0); err != nil {
		t.Fatalf("signal 0 to a zombie: %v", err)
	}
	return cmd.Process.Pid
}

// The pid's start time is read before and after the pidfd is opened: a pid
// that is another process by the second read is refused.
func TestHopConfirmStartTimeReads(t *testing.T) {
	r := newRig(t)
	r.h.ReadFile = readerChangingStart(1)
	r.replyWith(t, HopReplyLine(os.Getpid()))
	if res, err := r.h.Start(context.Background(), uid1); res != nil || HopCode(err) != checker.CodeHopPid {
		t.Errorf("%v %v", res, err)
	}
	r.checkEnded(t)
	// an unreadable or malformed stat at either read
	for _, n := range []int{0, 1} {
		r = newRig(t)
		var k atomic.Int32
		r.h.ReadFile = func(p string) ([]byte, error) {
			if filepath.Base(p) == "stat" && int(k.Add(1)) > n {
				return []byte("garbage"), nil
			}
			return os.ReadFile(p)
		}
		r.replyWith(t, HopReplyLine(os.Getpid()))
		if _, err := r.h.Start(context.Background(), uid1); HopCode(err) != checker.CodeHopPid {
			t.Errorf("garbage stat after %d: %v", n, err)
		}
		r.checkEnded(t)
	}
}

// The last look: a process that has ended but is not yet waited for (a
// zombie, as /proc may still show it running) is refused; signal 0 would
// have succeeded.
func TestHopConfirmEndedProcess(t *testing.T) {
	pid := endedChild(t)
	r := newRig(t)
	r.h.Proc = fakeProcFS(t, map[int]fakeProc{pid: {uidsOf(uid1), "S", cg(uid1), 555}}).Proc
	r.replyWith(t, HopReplyLine(pid))
	if res, err := r.h.Start(context.Background(), uid1); res != nil || HopCode(err) != checker.CodeHopPid {
		t.Errorf("%v %v", res, err)
	}
	r.checkEnded(t)
}

// The same rules for the manager's process whose SELinux context is read:
// the start time twice, the last look, and a selinuxfs that can't be read.
func TestHopSELinuxReads(t *testing.T) {
	ctxText := "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023"
	r, _ := selinuxRig(t, ctxText)
	r.h.ReadFile = readerChangingStart(1)
	r.replyWith(t, HopReplyLine(os.Getpid()))
	if _, err := r.h.Start(context.Background(), uid1); HopCode(err) != checker.CodeHop || len(r.sd.started) != 0 {
		t.Errorf("another start time: %v", err)
	}
	// the manager's process ended (a zombie)
	pid := endedChild(t)
	r2, _ := selinuxRig(t, ctxText)
	r2.sd.states["user@1001.service"] = UnitState{Active: "active", Sub: "running", MainPID: uint32(pid)}
	r2.h.Proc = fakeProcFS(t, map[int]fakeProc{pid: {uidsOf(uid1), "S", cg(uid1), 555}}).Proc
	if err := os.MkdirAll(filepath.Join(r2.h.Proc, fmt.Sprint(pid), "attr"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r2.h.Proc, fmt.Sprint(pid), "attr", "current"), []byte(ctxText), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := r2.h.Start(context.Background(), uid1); HopCode(err) != checker.CodeHop || len(r2.sd.started) != 0 {
		t.Errorf("an ended manager process: %v", err)
	}
	// selinuxfs that can't be read: not "SELinux is off", could not check
	r3, _ := selinuxRig(t, ctxText)
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	r3.h.SELinuxFS = file // "<file>/enforce": ENOTDIR, not ENOENT
	if _, err := r3.h.Start(context.Background(), uid1); HopCode(err) != checker.CodeHop || len(r3.sd.started) != 0 {
		t.Errorf("unreadable selinuxfs: %v", err)
	}
	// and a selinuxfs that is not there at all is "off": the hop starts
	r4 := newRig(t)
	r4.h.SELinuxFS = filepath.Join(t.TempDir(), "absent")
	r4.replyWith(t, HopReplyLine(os.Getpid()))
	res, err := r4.h.Start(context.Background(), uid1)
	if err != nil {
		t.Fatal(err)
	}
	res.Pidfd.Close()
	res.Pidfd = nil
	res.Close()
	if _, ok := propMap(t, r4.sd.started[0].props)["SELinuxContext"]; ok {
		t.Error("a context without SELinux")
	}
}

// A hop unit that is queued (inactive with a job) is not ended: the reply is
// waited for within the bound. Without a job it has ended.
func TestHopQueuedHopUnit(t *testing.T) {
	r := newRig(t)
	r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
		f.set(name, UnitState{Active: "inactive", Sub: "dead", Job: 9})
		n, _ := unix.Dup(int(outFD(props)))
		go func() {
			time.Sleep(400 * time.Millisecond)
			f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 99})
			_, _ = unix.Write(n, HopReplyLine(os.Getpid()))
			unix.Close(n)
		}()
		return nil
	}
	res, err := r.h.Start(context.Background(), uid1)
	if err != nil {
		t.Fatalf("a queued unit: %v", err)
	}
	res.Pidfd.Close()
	res.Pidfd = nil
	res.Close()

	r = newRig(t)
	r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
		n, _ := unix.Dup(int(outFD(props)))
		t.Cleanup(func() { unix.Close(n) })
		f.set(name, UnitState{Active: "inactive", Sub: "dead"})
		return nil
	}
	start := time.Now()
	if _, err := r.h.Start(context.Background(), uid1); HopCode(err) != checker.CodeHop || time.Since(start) > time.Second {
		t.Errorf("inactive without a job: %v after %v", err, time.Since(start))
	}
	r.checkEnded(t)
}

func TestUnitStatePredicates(t *testing.T) {
	for st, want := range map[UnitState][2]bool{ // Pending, Ended
		{Active: "inactive"}:             {false, true},
		{Active: "inactive", Job: 3}:     {true, false},
		{Active: "failed"}:               {false, true},
		{Active: "failed", Job: 3}:       {false, true},
		{Active: "active", Job: 3}:       {false, false},
		{Active: "activating"}:           {false, false},
		{Active: "deactivating", Job: 1}: {false, false},
	} {
		if st.Pending() != want[0] || st.Ended() != want[1] {
			t.Errorf("%+v: %v %v", st, st.Pending(), st.Ended())
		}
	}
}

func TestDecodeUnitProps(t *testing.T) {
	job := func(id uint32, p string) dbus.Variant { return dbus.MakeVariant([]any{id, dbus.ObjectPath(p)}) }
	good := func() map[string]dbus.Variant {
		return map[string]dbus.Variant{
			"ActiveState": dbus.MakeVariant("inactive"), "SubState": dbus.MakeVariant("dead"),
			"Job": job(7, "/org/freedesktop/systemd1/job/7"), "Other": dbus.MakeVariant(uint32(1)),
		}
	}
	st, err := decodeUnitProps([]any{good()})
	if err != nil || st.Active != "inactive" || st.Sub != "dead" || st.Job != 7 || !st.Pending() {
		t.Fatalf("%+v %v", st, err)
	}
	m := good()
	m["Job"] = job(0, "/")
	if st, err = decodeUnitProps([]any{m}); err != nil || st.Job != 0 || st.Pending() {
		t.Errorf("no job: %+v %v", st, err)
	}
	for name, mut := range map[string]func(map[string]dbus.Variant){
		"no ActiveState":    func(m map[string]dbus.Variant) { delete(m, "ActiveState") },
		"no SubState":       func(m map[string]dbus.Variant) { delete(m, "SubState") },
		"no Job":            func(m map[string]dbus.Variant) { delete(m, "Job") },
		"ActiveState type":  func(m map[string]dbus.Variant) { m["ActiveState"] = dbus.MakeVariant(uint32(1)) },
		"Job type":          func(m map[string]dbus.Variant) { m["Job"] = dbus.MakeVariant("x") },
		"Job zero, a path":  func(m map[string]dbus.Variant) { m["Job"] = job(0, "/org/freedesktop/systemd1/job/7") },
		"Job set, no path":  func(m map[string]dbus.Variant) { m["Job"] = job(7, "/") },
		"Job a bad path":    func(m map[string]dbus.Variant) { m["Job"] = job(7, "job") },
		"state a long text": func(m map[string]dbus.Variant) { m["ActiveState"] = dbus.MakeVariant(strings.Repeat("a", MaxString+1)) },
	} {
		m := good()
		mut(m)
		if _, err := decodeUnitProps([]any{m}); !errors.Is(err, ErrBadReply) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, body := range [][]any{nil, {}, {"x"}, {good(), good()}} {
		if _, err := decodeUnitProps(body); !errors.Is(err, ErrBadReply) {
			t.Errorf("%#v: %v", body, err)
		}
	}
}

// The waiting unit queued behind the manager's other jobs is waited for;
// one that is inactive with no job has ended.
func TestHopRunWaitsForAQueuedStart(t *testing.T) {
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("the hop is the member's, not root's")
	}
	sd := &userSD{fakeSD: newFakeSD(), waitStates: []UnitState{
		{Active: "inactive", Sub: "dead", Job: 3}, {Active: "inactive", Sub: "dead", Job: 3},
		{Active: "activating", Sub: "start", Job: 3}, {Active: "active", Sub: "running", MainPID: 88}}}
	h, r, _ := hopRun(t, sd, uint32(uid), uid)
	done := make(chan int, 1)
	go func() { done <- h.Run(uint32(uid)) }()
	_ = r.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	if n, err := r.Read(buf); err != nil || string(buf[:n]) != "pid 88\n" {
		t.Fatalf("%q %v", buf[:n], err)
	}
	r.Close()
	<-done
	// a job that never finishes: the bound ends it, nothing is said
	sd = &userSD{fakeSD: newFakeSD(), waitStates: []UnitState{{Active: "inactive", Sub: "dead", Job: 3}}}
	h, _, _ = hopRun(t, sd, uint32(uid), uid)
	start := time.Now()
	if c := h.Run(uint32(uid)); c != hopNotReady || time.Since(start) > 2*time.Second {
		t.Errorf("exit %d after %v", c, time.Since(start))
	}
	if !slices.Equal(sd.stopped, []string{waitPrefix + testWaitID + ".service"}) {
		t.Errorf("stopped %v", sd.stopped)
	}
}

// The hop that finds its waiting unit gone ends, and a SIGTERM ends it too;
// both stop the unit by name.
func TestHopRunEndsWhenTheUnitIsGoneOrOnSIGTERM(t *testing.T) {
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("the hop is the member's, not root's")
	}
	for name, states := range map[string][]UnitState{
		"gone":     {{Active: "active", Sub: "running", MainPID: 5}, {}},
		"failed":   {{Active: "active", Sub: "running", MainPID: 5}, {Active: "failed", Sub: "failed"}},
		"inactive": {{Active: "active", Sub: "running", MainPID: 5}, {Active: "inactive", Sub: "dead"}},
	} {
		sd := &userSD{fakeSD: newFakeSD(), waitStates: states}
		h, r, _ := hopRun(t, sd, uint32(uid), uid)
		done := make(chan int, 1)
		go func() { done <- h.Run(uint32(uid)) }()
		_ = r.SetReadDeadline(time.Now().Add(2 * time.Second))
		if n, err := r.Read(make([]byte, 64)); err != nil || n == 0 {
			t.Fatalf("%s: %v", name, err)
		}
		select {
		case c := <-done:
			if c != hopOK {
				t.Errorf("%s: exit %d", name, c)
			}
		case <-time.After(4 * time.Second):
			t.Fatalf("%s: the hop did not end", name)
		}
	}
	sd := &userSD{fakeSD: newFakeSD(), waitStates: []UnitState{{Active: "active", Sub: "running", MainPID: 5}}}
	h, r, _ := hopRun(t, sd, uint32(uid), uid)
	done := make(chan int, 1)
	go func() { done <- h.Run(uint32(uid)) }()
	_ = r.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := r.Read(make([]byte, 64)); err != nil || n == 0 {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case c := <-done:
		if c != hopOK {
			t.Errorf("exit %d", c)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SIGTERM did not end the hop")
	}
	if !slices.Equal(sd.stopped, []string{waitPrefix + testWaitID + ".service"}) {
		t.Errorf("stopped %v", sd.stopped)
	}
}

// The opening is bounded, and honors the caller's cancellation; a Start with
// a bad wait id starts nothing.
func TestHopOpeningBoundAndCancel(t *testing.T) {
	r := newRig(t)
	r.h.Bound = 300 * time.Millisecond
	r.h.Open = func(ctx context.Context) (Systemd, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	start := time.Now()
	if _, err := r.h.Start(context.Background(), uid1); HopCode(err) != checker.CodeHopTime || time.Since(start) > time.Second {
		t.Errorf("a hung open: %v after %v", err, time.Since(start))
	}
	// the caller's cancellation ends it at once, well before the bound
	r.h.Bound = 5 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start = time.Now()
	if _, err := r.h.Start(ctx, uid1); err == nil || time.Since(start) > time.Second {
		t.Errorf("a cancelled open: %v after %v", err, time.Since(start))
	}
	// a connection that opened as the time ran out is closed, not returned
	closed := false
	sd := newFakeSD()
	_, drop, err := openBounded(context.Background(), 50*time.Millisecond, func(ctx context.Context) (*closer, error) {
		<-ctx.Done()
		return &closer{&closed}, nil
	})
	if err == nil || drop != nil || !closed {
		t.Errorf("late open: %v %v closed=%v", err, drop != nil, closed)
	}
	_ = sd
	// bad ids
	for _, id := range []string{"", "x", strings.ToUpper(testWaitID), testWaitID + "0"} {
		r := newRig(t)
		r.h.WaitID = func() (string, error) { return id, nil }
		if _, err := r.h.Start(context.Background(), uid1); HopCode(err) != checker.CodeHop || len(r.sd.started) != 0 {
			t.Errorf("%q: %v", id, err)
		}
	}
	r = newRig(t)
	r.h.WaitID = func() (string, error) { return "", errors.New("no randomness") }
	if _, err := r.h.Start(context.Background(), uid1); HopCode(err) != checker.CodeHop || len(r.sd.started) != 0 {
		t.Errorf("no randomness: %v", err)
	}
}

type closer struct{ c *bool }

func (c *closer) Close() { *c.c = true }
