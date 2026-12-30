//go:build linux

package runhelper

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

// A fake cgroup folder and /proc, with real descriptors for the pidfd seam.
func fakeCgroup(t *testing.T, procs map[int]string) (*RunCgroup, *[]int) {
	t.Helper()
	d := t.TempDir()
	cg := filepath.Join(d, "cg")
	os.Mkdir(cg, 0o755)
	proc := filepath.Join(d, "proc")
	var list string
	for pid, in := range procs {
		os.MkdirAll(filepath.Join(proc, strconv.Itoa(pid)), 0o755)
		os.WriteFile(filepath.Join(proc, strconv.Itoa(pid), "cgroup"), []byte("0::"+in+"\n"), 0o644)
		list += strconv.Itoa(pid) + "\n"
	}
	os.WriteFile(filepath.Join(cg, "cgroup.procs"), []byte(list), 0o644)
	os.WriteFile(filepath.Join(cg, "cgroup.freeze"), nil, 0o644)
	os.WriteFile(filepath.Join(cg, "cgroup.kill"), nil, 0o644)
	var signaled []int
	cur := 0
	r := &RunCgroup{path: cg, fd: -1, rel: "/unit/run-1", procRoot: proc}
	r.pidfd = func(pid int) (int, error) {
		cur = pid
		return unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	}
	r.signal = func(fd int, sig unix.Signal) error {
		if sig != unix.SIGTERM {
			t.Errorf("signal %v", sig)
		}
		signaled = append(signaled, cur)
		return nil
	}
	return r, &signaled
}

func TestTerminateSignalsThroughPidfdsOfTheRunsCgroupOnly(t *testing.T) {
	r, signaled := fakeCgroup(t, map[int]string{101: "/unit/run-1", 102: "/unit/run-2"})
	if err := r.Terminate(); err == nil {
		t.Error("a process of another cgroup was not an error")
	}
	for _, p := range *signaled {
		if p == 102 {
			t.Error("a process outside the run's cgroup was signaled")
		}
	}
	// The failure ended the run with cgroup.kill.
	if b, _ := os.ReadFile(filepath.Join(r.path, "cgroup.kill")); string(b) != "1" {
		t.Errorf("cgroup.kill: %q", b)
	}
	r, signaled = fakeCgroup(t, map[int]string{201: "/unit/run-1", 202: "/unit/run-1"})
	if err := r.Terminate(); err != nil || len(*signaled) != 2 {
		t.Errorf("%v %v", err, *signaled)
	}
	if b, _ := os.ReadFile(filepath.Join(r.path, "cgroup.kill")); string(b) != "" {
		t.Errorf("a clean terminate killed: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(r.path, "cgroup.freeze")); string(b) != "0" {
		t.Errorf("not thawed: %q", b)
	}
}

func TestTerminateFreezeFailureKills(t *testing.T) {
	r, signaled := fakeCgroup(t, map[int]string{301: "/unit/run-1"})
	if err := os.Remove(filepath.Join(r.path, "cgroup.freeze")); err != nil {
		t.Fatal(err)
	}
	if err := r.Terminate(); err == nil {
		t.Error("a failed freeze is not an error")
	}
	if len(*signaled) != 0 {
		t.Error("signaled after a failed freeze")
	}
	if b, _ := os.ReadFile(filepath.Join(r.path, "cgroup.kill")); string(b) != "1" {
		t.Errorf("cgroup.kill: %q", b)
	}
}

// A closed cgroup is reached by nothing: a late kill can't touch another
// cgroup made under the same name.
func TestClosedCgroupIsNotReachedByName(t *testing.T) {
	r, _ := fakeCgroup(t, nil)
	r.closed = true
	if err := r.Kill(); err == nil {
		t.Error("a closed cgroup was killed by name")
	}
	if b, _ := os.ReadFile(filepath.Join(r.path, "cgroup.kill")); string(b) != "" {
		t.Errorf("cgroup.kill written: %q", b)
	}
}

// A cgroup with no cgroup.kill is refused at the start, and a run's cgroup
// whose cgroup.kill is missing is not taken as ended.
func TestNoCgroupKillIsRefused(t *testing.T) {
	d := t.TempDir()
	if err := requireKill(d); err == nil {
		t.Error("a cgroup with no cgroup.kill was accepted")
	}
	_ = os.WriteFile(filepath.Join(d, "cgroup.kill"), nil, 0o644)
	if err := requireKill(d); err != nil {
		t.Errorf("a cgroup with cgroup.kill: %v", err)
	}
	r, _ := fakeCgroup(t, nil)
	_ = os.WriteFile(filepath.Join(r.path, "cgroup.events"), []byte("populated 0\nfrozen 0\n"), 0o644)
	_ = os.Remove(filepath.Join(r.path, "cgroup.kill"))
	// The error is the missing cgroup.kill's own, not a later one.
	if err := r.Close(); err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a cgroup with no cgroup.kill was closed as ended: %v", err)
	}
}

// A breach ends the run frozen and then killed; a kill that fails is made by
// signaling the processes, and only when that fails too is it an error.
func TestFreezeKillFreezesThenKillsAndFallsBackToPids(t *testing.T) {
	r, _ := fakeCgroup(t, map[int]string{401: "/unit/run-1"})
	if err := r.FreezeKill(); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"cgroup.freeze", "cgroup.kill"} {
		if b, _ := os.ReadFile(filepath.Join(r.path, f)); string(b) != "1" {
			t.Errorf("%s: %q", f, b)
		}
	}
	// A freeze that can't be written does not stop the kill.
	r, _ = fakeCgroup(t, map[int]string{402: "/unit/run-1"})
	if err := os.Remove(filepath.Join(r.path, "cgroup.freeze")); err != nil {
		t.Fatal(err)
	}
	if err := r.FreezeKill(); err != nil {
		t.Errorf("no freeze: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(r.path, "cgroup.kill")); string(b) != "1" {
		t.Errorf("not killed: %q", b)
	}
	// No cgroup.kill: each process of the cgroup is killed through a pidfd,
	// and the cgroup is empty when they have gone.
	r, _ = fakeCgroup(t, map[int]string{403: "/unit/run-1", 404: "/unit/run-1"})
	if err := os.Remove(filepath.Join(r.path, "cgroup.kill")); err != nil {
		t.Fatal(err)
	}
	var killed []int
	cur := 0
	r.pidfd = func(pid int) (int, error) {
		cur = pid
		return unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	}
	r.signal = func(fd int, sig unix.Signal) error {
		if sig != unix.SIGKILL {
			t.Errorf("signal %v", sig)
		}
		killed = append(killed, cur)
		return os.WriteFile(filepath.Join(r.path, "cgroup.procs"), nil, 0o644)
	}
	if err := r.FreezeKill(); err != nil || len(killed) == 0 {
		t.Errorf("by pidfd: %v %v", err, killed)
	}
	// A pid that is not in the run's cgroup (a pid reused after the list was
	// read) is never signaled, and the cgroup is not empty.
	r, _ = fakeCgroup(t, map[int]string{406: "/unit/run-1", 407: "/unit/run-2"})
	if err := os.Remove(filepath.Join(r.path, "cgroup.kill")); err != nil {
		t.Fatal(err)
	}
	killed = nil
	r.pidfd = func(pid int) (int, error) {
		cur = pid
		return unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	}
	r.signal = func(fd int, sig unix.Signal) error {
		killed = append(killed, cur)
		return nil
	}
	if err := r.FreezeKill(); err == nil {
		t.Error("a process that is not the run's was taken for gone")
	}
	for _, p := range killed {
		if p == 407 {
			t.Error("a pid outside the run's cgroup was signaled")
		}
	}
	if len(killed) == 0 {
		t.Error("the run's own process was not signaled")
	}
	// Neither works: an error, which is what makes the helper exit.
	r, _ = fakeCgroup(t, map[int]string{405: "/unit/run-1"})
	if err := os.Remove(filepath.Join(r.path, "cgroup.kill")); err != nil {
		t.Fatal(err)
	}
	r.signal = func(int, unix.Signal) error { return unix.EPERM }
	if err := r.FreezeKill(); err == nil {
		t.Error("nothing could be killed and there was no error")
	}
}

// A run's cgroup that its end has closed has nothing left: a late watcher
// that finds it closed does not mark the run unkillable.
func TestKillFailedOnAClosedCgroupIsNotUnkillable(t *testing.T) {
	h := testHelper(t)
	r, _ := fakeCgroup(t, map[int]string{10: "/unit/run-1"})
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	if h.killFailed(r) {
		t.Error("a closed cgroup was reported as one that could not be killed")
	}
	if h.unkillable.Load() {
		t.Error("the helper was marked unkillable")
	}
}

// A kill that fails marks the run unkillable unless cgroup.events says the
// held cgroup is gone: Close removes the folder before it marks the cgroup
// closed, and a kill in between finds its files gone. A failed kill alone,
// including an ENOENT from cgroup.kill or cgroup.procs, still marks.
func TestKillFailedLiftsTheMarkOnlyForAGoneHeldCgroup(t *testing.T) {
	for _, tc := range []struct {
		name       string
		held       bool
		set        func(t *testing.T, r *RunCgroup)
		unkillable bool
		result     string
	}{
		{"held, folder removed", true, func(t *testing.T, r *RunCgroup) {
			if err := os.RemoveAll(r.path); err != nil {
				t.Fatal(err)
			}
		}, false, ""},
		{"not held, folder removed", false, func(t *testing.T, r *RunCgroup) {
			if err := os.RemoveAll(r.path); err != nil {
				t.Fatal(err)
			}
		}, true, ResultEventsOpenFailed},
		{"held, kill fails, still populated", true, func(t *testing.T, r *RunCgroup) {
			os.WriteFile(filepath.Join(r.path, "cgroup.events"), []byte("populated 1\nfrozen 1\n"), 0o644)
		}, true, ResultKillFailed},
		{"held, kill fails, not populated", true, func(t *testing.T, r *RunCgroup) {
			os.WriteFile(filepath.Join(r.path, "cgroup.events"), []byte("populated 0\nfrozen 1\n"), 0o644)
		}, true, ResultKillFailed},
		{"held, kill fails, cgroup.events unreadable", true, func(t *testing.T, r *RunCgroup) {
			r.events = func() (io.ReadCloser, error) {
				return &errReader{text: "frozen 1\n", err: &os.PathError{Op: "read", Path: "cgroup.events", Err: unix.EIO}}, nil
			}
		}, true, ResultEventsReadFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := testHelper(t)
			lines := recordLog(h)
			r, _ := fakeCgroup(t, map[int]string{10: "/unit/run-1"})
			if err := os.Remove(filepath.Join(r.path, "cgroup.kill")); err != nil {
				t.Fatal(err)
			}
			r.signal = func(int, unix.Signal) error { return unix.EPERM }
			if tc.held {
				fd, err := unix.Open(r.path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { unix.Close(fd) })
				r.fd = fd
			}
			tc.set(t, r)
			if got := h.killFailed(r); got != tc.unkillable {
				t.Errorf("killFailed %v, want %v", got, tc.unkillable)
			}
			if got := h.unkillable.Load(); got != tc.unkillable {
				t.Errorf("unkillable %v, want %v", got, tc.unkillable)
			}
			lines.want(t, MsgRunNotKilled, tc.result)
		})
	}
}

// A failure that is none of the named ones is "other", never its text.
func TestEndResultOfAnUnknownErrorIsOther(t *testing.T) {
	if got := endResult(errors.New("/sys/fs/cgroup/secret")); got != ResultOther {
		t.Errorf("endResult %q, want %q", got, ResultOther)
	}
}

// logRecord is the message and attributes of one logged line.
type logRecord struct {
	msg   string
	attrs map[string]string
}

// logLines records what a helper logs.
type logLines struct {
	mu    sync.Mutex
	lines []logRecord
}

func (l *logLines) Enabled(context.Context, slog.Level) bool { return true }
func (l *logLines) WithAttrs([]slog.Attr) slog.Handler       { return l }
func (l *logLines) WithGroup(string) slog.Handler            { return l }
func (l *logLines) Handle(_ context.Context, r slog.Record) error {
	rec := logRecord{msg: r.Message, attrs: map[string]string{}}
	r.Attrs(func(a slog.Attr) bool { rec.attrs[a.Key] = a.Value.String(); return true })
	l.mu.Lock()
	l.lines = append(l.lines, rec)
	l.mu.Unlock()
	return nil
}

// recordLog makes h log to a recorder.
func recordLog(h *Helper) *logLines {
	l := &logLines{}
	h.cfg.Log = slog.New(l)
	return l
}

// want checks that the only line is msg with code hidden_path and the
// result word, and no other attribute; with result "", that nothing was
// logged.
func (l *logLines) want(t *testing.T, msg, result string) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if result == "" {
		if len(l.lines) != 0 {
			t.Errorf("logged %v, want nothing", l.lines)
		}
		return
	}
	if len(l.lines) != 1 {
		t.Fatalf("logged %v, want one line", l.lines)
	}
	got := l.lines[0]
	if got.msg != msg || len(got.attrs) != 2 || got.attrs["code"] != CodeHiddenPath || got.attrs["result"] != result {
		t.Errorf("logged %q %v, want %q code=%s result=%s", got.msg, got.attrs, msg, CodeHiddenPath, result)
	}
}

// errReader fails a read after the given text.
type errReader struct {
	text string
	err  error
}

func (e *errReader) Read(p []byte) (int, error) {
	if e.text != "" {
		n := copy(p, e.text)
		e.text = e.text[n:]
		return n, nil
	}
	return 0, e.err
}
func (e *errReader) Close() error { return nil }

// A held cgroup folder that has been removed answers ENODEV at the open or
// at the read of cgroup.events: it is not there, and the run is not marked
// unkillable. Any other read error, a file without a populated line, and
// ENODEV for a cgroup that is not held, are "could not be checked".
func TestVerifyEndedENODEVIsNotThereOtherFailuresAreNot(t *testing.T) {
	pathErr := func(e error) error { return &os.PathError{Op: "read", Path: "cgroup.events", Err: e} }
	for _, tc := range []struct {
		name       string
		held       bool
		open       func() (io.ReadCloser, error)
		unkillable bool
		result     string
	}{
		{"ENODEV at the open", true, func() (io.ReadCloser, error) { return nil, pathErr(unix.ENODEV) }, false, ""},
		{"ENODEV at the read", true, func() (io.ReadCloser, error) {
			return &errReader{text: "frozen 0\n", err: pathErr(unix.ENODEV)}, nil
		}, false, ""},
		{"EIO at the open", true, func() (io.ReadCloser, error) { return nil, pathErr(unix.EIO) }, true, ResultEventsOpenFailed},
		{"EIO at the read", true, func() (io.ReadCloser, error) {
			return &errReader{text: "frozen 0\n", err: pathErr(unix.EIO)}, nil
		}, true, ResultEventsReadFailed},
		{"no populated line", true, func() (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("frozen 0\n")), nil
		}, true, ResultNoPopulatedLine},
		{"ENODEV at the read, not held", false, func() (io.ReadCloser, error) {
			return &errReader{err: pathErr(unix.ENODEV)}, nil
		}, true, ResultEventsReadFailed},
		{"still populated after the wait", true, func() (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("populated 1\n")), nil
		}, true, ResultPopulated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := testHelper(t)
			r, _ := fakeCgroup(t, nil)
			if tc.held {
				fd, err := unix.Open(r.path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { unix.Close(fd) })
				r.fd = fd
			}
			r.events = tc.open
			lines := recordLog(h)
			h.verifyEnded(r)
			if got := h.unkillable.Load(); got != tc.unkillable {
				t.Errorf("unkillable %v, want %v", got, tc.unkillable)
			}
			lines.want(t, MsgRunNotEnded, tc.result)
		})
	}
}
