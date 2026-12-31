//go:build linux

package busask

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/checker"
)

// stopSD is a manager that records what state the connection and the call's
// context were in when the hop unit was stopped.
type stopSD struct {
	*fakeSD
	stopErr    error
	closedAtSt bool
	stops      int
}

func (s *stopSD) Stop(ctx context.Context, name string) error {
	s.mu.Lock()
	s.stops++
	s.closedAtSt = s.closed
	s.stopErr = ctx.Err()
	s.mu.Unlock()
	return s.fakeSD.Stop(ctx, name)
}

// The connection lives past Start's time limit: the units are stopped after
// it, over the same connection, under a context that has not ended.
func TestHopConnectionOutlivesTheTimeLimit(t *testing.T) {
	r := newRig(t)
	sd := &stopSD{fakeSD: r.sd}
	r.h.Open = func(context.Context) (Systemd, error) { return sd, nil }
	r.h.Bound = 300 * time.Millisecond
	r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
		n := outFD(props) // the channel stays open: no reply, no end
		t.Cleanup(func() { closeFD(n) })
		f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 99})
		return nil
	}
	if res, err := r.h.Start(context.Background(), uid1); res != nil || HopCode(err) != checker.CodeHopTime {
		t.Fatalf("%v %v", res, err)
	}
	sd.mu.Lock()
	stops, closedAt, stopErr := sd.stops, sd.closedAtSt, sd.stopErr
	sd.mu.Unlock()
	if stops != 1 || closedAt || stopErr != nil {
		t.Errorf("stops %d, closed when stopped %v, context error %v", stops, closedAt, stopErr)
	}
	r.checkEnded(t)

	// and openBounded itself: the connection's context outlives the parent's
	parent, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	var cctx context.Context
	_, drop, err := openBounded(parent, time.Second, func(c context.Context) (*closer, error) {
		cctx = c
		return &closer{new(bool)}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if cctx.Err() != nil {
		t.Error("the connection's context ended with the parent's")
	}
	drop()
	if cctx.Err() == nil {
		t.Error("the connection's context is not ended by drop")
	}
}

// One deadline covers the reply too: a line that has begun and does not end
// is cut at the time limit, not given a time of its own.
func TestHopOneDeadlineAcrossTheReply(t *testing.T) {
	r := newRig(t)
	r.h.Bound = 500 * time.Millisecond
	r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
		f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 99})
		n := outFD(props)
		go func() {
			for i := 0; i < 40; i++ { // a byte every 100 ms: "pid 1234" never ends in time
				time.Sleep(100 * time.Millisecond)
				_, _ = writeFD(n, []byte("pid 1234"[i%8:i%8+1]))
			}
			closeFD(n)
		}()
		return nil
	}
	start := time.Now()
	res, err := r.h.Start(context.Background(), uid1)
	d := time.Since(start)
	if res != nil || HopCode(err) != checker.CodeHopTime {
		t.Fatalf("%v %v", res, err)
	}
	if d < 450*time.Millisecond || d > 500*time.Millisecond+stopBound+goneBound+300*time.Millisecond {
		t.Errorf("took %v", d)
	}
	r.checkEnded(t)
}

// A waiting unit queued at the manager (inactive with a job) while the hop
// holds is still there: the hop does not end, and ends when it is gone.
func TestHopRunHoldsWhileTheWaitingUnitIsQueued(t *testing.T) {
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("the hop is the member's, not root's")
	}
	states := []UnitState{{Active: "active", Sub: "running", MainPID: 5}}
	for i := 0; i < 3; i++ {
		states = append(states, UnitState{Active: "inactive", Sub: "dead", Job: 7})
	}
	states = append(states, UnitState{Active: "inactive", Sub: "dead"})
	sd := &userSD{fakeSD: newFakeSD(), waitStates: states}
	h, r, _ := hopRun(t, sd, uint32(uid), uid)
	done := make(chan int, 1)
	go func() { done <- h.Run(uint32(uid)) }()
	_ = r.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := r.Read(make([]byte, 64)); err != nil || n == 0 {
		t.Fatal(err)
	}
	// the hop looks once a second: three queued looks keep it for 3 s or so
	select {
	case c := <-done:
		t.Fatalf("the hop ended (exit %d) while the unit was queued", c)
	case <-time.After(2200 * time.Millisecond):
	}
	select {
	case c := <-done:
		if c != hopOK {
			t.Errorf("exit %d", c)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("the hop did not end when the unit was gone")
	}
}

// With nobody reading the hop's standard output the write fails with EPIPE
// and the hop goes on to stop its unit: SIGPIPE must not end it. This runs
// the hop in a process of its own, whose standard output is a pipe whose
// read end is closed.
func TestHopSigpipeDoesNotEndTheHop(t *testing.T) {
	if os.Getenv("VETTID_TEST_HOP_SIGPIPE") == "1" {
		sd := &userSD{fakeSD: newFakeSD(), waitStates: []UnitState{{Active: "active", Sub: "running", MainPID: 5}}}
		h := &HopRun{Out: os.Stdout, ID: testWaitID, Exe: "/x", UID: os.Getuid,
			Open: func(context.Context, uint32) (Systemd, error) { return sd, nil }, StartBound: time.Second}
		code := h.Run(uint32(os.Getuid()))
		if !slices.Equal(sd.stopped, []string{waitPrefix + testWaitID + ".service"}) {
			code = 99
		}
		os.Exit(code)
	}
	if os.Getuid() == 0 {
		t.Skip("the hop is the member's, not root's")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHopSigpipeDoesNotEndTheHop$")
	cmd.Env = append(os.Environ(), "VETTID_TEST_HOP_SIGPIPE=1")
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	pr.Close() // no reader
	cmd.Stdout = pw
	err = cmd.Run()
	pw.Close()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != hopNoReply {
		t.Errorf("the hop's end: %v (want exit %d, not a signal)", err, hopNoReply)
	}
}

func closeFD(fd int)                        { _ = unix.Close(fd) }
func writeFD(fd int, b []byte) (int, error) { return unix.Write(fd, b) }

// The reply FIFO lives in a folder only the owner can enter, is a FIFO of
// mode 0600, is gone after Close, and a reader sees what is written to it.
func TestFifoChannel(t *testing.T) {
	base := filepath.Join(t.TempDir(), "base")
	c, err := newFifo(base)
	if err != nil {
		t.Fatal(err)
	}
	fc := c.(*fifoChan)
	dir, err := os.Stat(fc.dir)
	if err != nil || dir.Mode().Perm() != 0o700 {
		t.Errorf("folder %v %v", dir, err)
	}
	if bi, err := os.Stat(base); err != nil || bi.Mode().Perm() != 0o700 {
		t.Errorf("base %v %v", bi, err)
	}
	fi, err := os.Stat(c.Path())
	if err != nil || fi.Mode()&os.ModeNamedPipe == 0 || fi.Mode().Perm() != 0o600 {
		t.Errorf("fifo %v %v", fi, err)
	}
	fd, err := unix.Open(c.Path(), unix.O_WRONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	writeFD(fd, HopReplyLine(1234))
	closeFD(fd)
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 64)
	if n, err := c.Read(buf); err != nil || string(buf[:n]) != "pid 1234\n" {
		t.Errorf("%q %v", buf[:n], err)
	}
	// with the keeper, no end of file; once released, one
	_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := c.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("before release: %v", err)
	}
	c.Release()
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c.Read(buf); err != io.EOF {
		t.Errorf("after release: %v", err)
	}
	c.Close()
	if _, err := os.Lstat(fc.dir); err == nil {
		t.Error("the folder is left")
	}
}
