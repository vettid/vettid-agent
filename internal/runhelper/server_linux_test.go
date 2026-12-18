//go:build linux

package runhelper

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// serve starts the helper's side of one connection on a socket pair and
// returns the connector's end with the two slot messages read.
func serve(t *testing.T, h *Helper) *Conn {
	t.Helper()
	a, b := connPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.serveConn(ctx, NewConn(a)); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	c := NewConn(b)
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	for i := 0; i < 2; i++ {
		if m, _, err := c.Read(); err != nil || m.Type != TypeSlot {
			t.Fatalf("slot message %d: %+v %v", i, m, err)
		}
	}
	return c
}

// readUntil reads messages until one of the type, or fails.
func readUntil(t *testing.T, c *Conn, typ string) []Message {
	t.Helper()
	var seen []Message
	for {
		m, fs, err := c.Read()
		closeAll(fs)
		if err != nil {
			t.Fatalf("waiting for %s after %+v: %v", typ, seen, err)
		}
		seen = append(seen, m)
		if m.Type == typ {
			return seen
		}
	}
}

func testHelper(t *testing.T) *Helper {
	c1 := testCleaner(t, uint32(os.Getuid()))
	c2 := testCleaner(t, uint32(os.Getuid()))
	h := New(Config{Cleaners: [2]*Cleaner{c1, c2}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	return h
}

// A start refused before admission (wrong descriptors, a busy slot, a slot
// out of use) is answered with its error and then with `ended`, clean, so
// the connector's wait for the run's end finishes and it can return the
// reason.
func TestRefusedStartsEndTheRun(t *testing.T) {
	old := kernelRelease
	t.Cleanup(func() { kernelRelease = old })
	kernelRelease = func() string { return "6.1.0" } // before F_SEAL_EXEC
	h := testHelper(t)
	h.slots[0].busy = true // slot 1 busy
	h.slots[1].reasons = []string{ReasonKeys}
	h.cfg.Cleaners[1].Keys = func() bool { return false } // and slot 2 stays out of use
	c := serve(t, h)
	for _, tc := range []struct {
		name string
		slot int
		code string
	}{{"no descriptors", 0, CodeBadDescriptors}, {"busy slot", 1, CodeBadSlot}, {"slot out of use", 2, CodeSlotOutOfUse}} {
		id, _ := NewRunID()
		m := goodStart()
		m.Run = id
		cwd := "/var/lib/vettid-agent-run/work/" + "1-" + id + "/work"
		m.Cwd = &cwd
		m.SecretFile = false
		files := append([]*os.File{memfd(t, elf, fourSeals)}, pipeFiles(t, 3)...)
		if tc.slot == 0 {
			m.Slot = 2
			files = files[:1] // the streams are missing
		} else {
			m.Slot = tc.slot
		}
		if err := c.Send(m, files...); err != nil {
			t.Fatal(err)
		}
		seen := readUntil(t, c, TypeEnded)
		if len(seen) != 2 || seen[0].Type != TypeError || seen[0].ErrorCode() != tc.code || seen[0].Run != id ||
			seen[1].Run != id || seen[1].Clean == nil || !*seen[1].Clean {
			t.Errorf("%s: %+v", tc.name, seen)
		}
	}
}

// A message for a run that has ended or never was is answered bad_run and
// the connection stays open.
func TestLateMessageForAnEndedRunIsBadRun(t *testing.T) {
	h := testHelper(t)
	c := serve(t, h)
	for _, typ := range []string{TypeGo, TypeRefuse, TypeTerminate, TypeCollected} {
		id, _ := NewRunID()
		m := Message{Type: typ, Run: id}
		if typ == TypeGo {
			m.Final = "/x"
		}
		if err := c.Send(m); err != nil {
			t.Fatal(err)
		}
		got, _, err := c.Read()
		if err != nil || got.Type != TypeError || got.ErrorCode() != CodeBadRun {
			t.Errorf("%s: %+v %v", typ, got, err)
		}
	}
}

// The wait for the connector's decision is counted from its start: other
// messages arriving meanwhile do not start it again.
func TestAwaitGoIsNotResetByOtherMessages(t *testing.T) {
	in := make(chan Message, 1)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case in <- Message{Type: TypeCollected}:
				time.Sleep(20 * time.Millisecond)
			case <-stop:
				return
			}
		}
	}()
	start := time.Now()
	type result struct{ approved, gone bool }
	res := make(chan result, 1)
	go func() {
		a, g := awaitGo(context.Background(), in, make(chan struct{}), "/x", 200*time.Millisecond)
		res <- result{a, g}
	}()
	var r result
	select {
	case r = <-res:
	case <-time.After(5 * time.Second):
		t.Fatal("the wait was started again by each message and never ended")
	}
	approved, gone := r.approved, r.gone
	if approved || gone {
		t.Errorf("approved %v gone %v", approved, gone)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("the wait took %v", d)
	}
	// The decisions.
	for _, tc := range []struct {
		m        Message
		approved bool
	}{{Message{Type: TypeGo, Final: "/x"}, true}, {Message{Type: TypeGo, Final: "/y"}, false}, {Message{Type: TypeRefuse}, false}, {Message{Type: TypeTerminate}, false}} {
		ch := make(chan Message, 1)
		ch <- tc.m
		if a, g := awaitGo(context.Background(), ch, make(chan struct{}), "/x", time.Minute); a != tc.approved || g {
			t.Errorf("%+v: %v %v", tc.m, a, g)
		}
	}
	done := make(chan struct{})
	close(done)
	if _, g := awaitGo(context.Background(), make(chan Message), done, "/x", time.Minute); !g {
		t.Error("an ended launcher was not noticed")
	}
}

// Administrator checks asked for and not yet answered, and the run ids
// used on a connection, are bounded.
func TestChecksAndUsedIDsAreBounded(t *testing.T) {
	h := testHelper(t)
	release := make(chan struct{})
	var once sync.Once
	releaseAll := func() { once.Do(func() { close(release) }) }
	h.cfg.Admin = func(uint32) AdminResult { <-release; return AdminResult{Result: AdminClear, Gen: 1} }
	c := serve(t, h)
	// After serve, so it runs before serve's cleanup, which waits for the
	// connection's checks: a failed test must not leave them blocked and
	// hang.
	t.Cleanup(releaseAll)
	send := func() string {
		id, _ := NewRunID()
		if err := c.Send(Message{Type: TypeCheck, Run: id}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	for i := 0; i < maxOutstandingChecks; i++ {
		send()
	}
	over := send()
	m, _, err := c.Read()
	m2, _, err2 := c.Read()
	if err != nil || m.Type != TypeError || m.ErrorCode() != CodeBadRequest || err2 != nil || m2.Type != TypeEnded || m2.Run != over {
		t.Fatalf("the check over the bound: %+v %v / %+v %v", m, err, m2, err2)
	}
	releaseAll()
	for i := 0; i < maxOutstandingChecks; i++ {
		if m, _, err := c.Read(); err != nil || m.Type != TypeAdmin {
			t.Fatalf("answer %d: %+v %v", i, m, err)
		}
	}
	// Far past the window of remembered ids, checks and starts are still
	// taken: the ids of finished runs do not run out.
	// The permit of a check is let go after its answer is sent, so right
	// after the answers a check may meet the bound for a moment: it is
	// refused with `ended`, and asked again.
	asked := func() string {
		for try := 0; try < 200; try++ {
			id := send()
			m, _, err := c.Read()
			if err != nil {
				t.Fatal(err)
			}
			if m.Type == TypeAdmin {
				return id
			}
			if m.Type != TypeError || m.ErrorCode() != CodeBadRequest {
				t.Fatalf("a check: %+v", m)
			}
			if e, _, err := c.Read(); err != nil || e.Type != TypeEnded {
				t.Fatalf("the refusal's end: %+v %v", e, err)
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("a check was refused again and again")
		return ""
	}
	var first string
	for i := 0; i < 3*maxRecentRunIDs; i++ {
		id := asked()
		if i == 0 {
			first = id
		}
	}
	// A finished id still in the window is refused with the error and then
	// `ended`.
	last := asked()
	if err := c.Send(Message{Type: TypeCheck, Run: last}); err != nil {
		t.Fatal(err)
	}
	m1, _, e1 := c.Read()
	m2, _, e2 := c.Read()
	if e1 != nil || e2 != nil || m1.Type != TypeError || m1.ErrorCode() != CodeBadRun || m2.Type != TypeEnded || m2.Run != last {
		t.Fatalf("a finished id used again: %+v %v / %+v %v", m1, e1, m2, e2)
	}
	// One that left the window is not remembered (and the memory is
	// bounded).
	if err := c.Send(Message{Type: TypeCheck, Run: first}); err != nil {
		t.Fatal(err)
	}
	if m, _, err := c.Read(); err != nil || m.Type != TypeAdmin {
		t.Fatalf("an id out of the window: %+v %v", m, err)
	}
	// A start is not refused for the number of ids used: it reaches the
	// descriptor check.
	id, _ := NewRunID()
	st := goodStart()
	st.Run = id
	cwd := "/var/lib/vettid-agent-run/work/1-" + id + "/work"
	st.Cwd = &cwd
	if err := c.Send(st); err != nil {
		t.Fatal(err)
	}
	if m, _, err := c.Read(); err != nil || m.Type != TypeError || m.ErrorCode() != CodeBadDescriptors {
		t.Fatalf("a start after many ids: %+v %v", m, err)
	}
}

func TestIDSetIsBounded(t *testing.T) {
	s := newIDSet(4)
	for i := 0; i < 100; i++ {
		id := string(rune('a'+i%26)) + string(rune('A'+i/26))
		if !s.begin(id) {
			t.Fatalf("%d: refused", i)
		}
		s.finish(id)
	}
	if len(s.m) > 4 || len(s.recent) > 4 {
		t.Errorf("%d ids kept", len(s.m))
	}
	// A going id is never dropped.
	s.begin("going")
	for i := 0; i < 50; i++ {
		id := "x" + string(rune('a'+i%26)) + string(rune('A'+i/26))
		s.begin(id)
		s.finish(id)
	}
	if _, g := s.state("going"); !g || s.begin("going") {
		t.Error("a going id was dropped")
	}
	s.finish("going")
	if k, g := s.state("going"); g || !k {
		t.Error("a finished id is not in the window")
	}
}

// A second connection is refused while one is open, and the helper exits
// once the last one has closed and both slots are clean.
func TestServeRefusesASecondConnectionAndExitsAfterTheLast(t *testing.T) {
	h := testHelper(t)
	h.cfg.Svc.ConnectorUID = uint32(os.Getuid())
	l := listenUnix(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() { done <- h.Serve(ctx, l) }()
	dial := func() *Conn {
		uc, err := net.DialUnix("unix", nil, l.Addr().(*net.UnixAddr))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { uc.Close() })
		return NewConn(uc)
	}
	c1 := dial()
	_ = c1.SetDeadline(time.Now().Add(10 * time.Second))
	for i := 0; i < 2; i++ {
		if _, _, err := c1.Read(); err != nil {
			t.Fatal(err)
		}
	}
	// The second connection is refused while the first is open.
	c2 := dial()
	_ = c2.SetDeadline(time.Now().Add(10 * time.Second))
	if _, _, err := c2.Read(); err == nil {
		t.Fatal("a second connection was served")
	}
	c1.Close()
	// A new one after the first ended is served by this helper or by the
	// socket's next start; if the helper has exited, Serve returned nil.
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the helper did not exit after the last connection")
	}
}

func listenUnix(t *testing.T) *net.UnixListener {
	t.Helper()
	// A short folder: a socket's path has about a hundred bytes, which a
	// long TMPDIR would exceed.
	dir, err := os.MkdirTemp("/tmp", "vt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// A connection that came in while the last one's end was on its way to
// Serve keeps the helper: it does not exit under it.
func TestServeStaysForAConnectionAcceptedBeforeTheEnd(t *testing.T) {
	h := testHelper(t)
	h.cfg.Svc.ConnectorUID = uint32(os.Getuid())
	l := listenUnix(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	hold := make(chan struct{})
	entered := make(chan struct{})
	old := beforeEnded
	t.Cleanup(func() { beforeEnded = old })
	var first sync.Once
	beforeEnded = func() {
		first.Do(func() { close(entered); <-hold })
	}
	done := make(chan error, 1)
	go func() { done <- h.Serve(ctx, l) }()
	dial := func() *Conn {
		uc, err := net.DialUnix("unix", nil, l.Addr().(*net.UnixAddr))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { uc.Close() })
		c := NewConn(uc)
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		return c
	}
	c1 := dial()
	for i := 0; i < 2; i++ {
		if _, _, err := c1.Read(); err != nil {
			t.Fatal(err)
		}
	}
	c1.Close()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the first connection did not end")
	}
	// The second is accepted and served while the end is held back.
	c2 := dial()
	for i := 0; i < 2; i++ {
		if _, _, err := c2.Read(); err != nil {
			t.Fatalf("the second connection was not served: %v", err)
		}
	}
	close(hold)
	select {
	case err := <-done:
		t.Fatalf("Serve returned under an open connection: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	c2.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return after the last connection")
	}
}

// A slot whose cgroup could not be emptied is not tried again at connect:
// the slot messages come at once.
func TestConnectSkipsTheRetryOfAStuckCgroup(t *testing.T) {
	h := testHelper(t)
	h.slots[0].reasons = []string{ReasonCgroup}
	// A cgroup that stays populated: closing it would wait emptyWait.
	cg, _ := fakeCgroup(t, nil)
	_ = os.WriteFile(filepath.Join(cg.path, "cgroup.events"), []byte("populated 1\nfrozen 0\n"), 0o644)
	h.slots[0].cg = cg
	start := time.Now()
	a, b := connPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.serveConn(ctx, NewConn(a)); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	c := NewConn(b)
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	m, _, err := c.Read()
	if err != nil || m.Type != TypeSlot || m.Slot != 1 || m.Reason != ReasonCgroup {
		t.Fatalf("%+v %v", m, err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("the slot message took %v", d)
	}
}

func TestEndRunDirOrderAndKeepingTheSlotOut(t *testing.T) {
	c := testCleaner(t, uint32(os.Getuid()))
	var events []string
	c.Proc = fakeProc(t, map[int]string{10: fmt.Sprintf("%d\t%d\t%d\t%d", c.UID, c.UID, c.UID, c.UID)})
	c.Kill = func(pid int, uid uint32) error {
		events = append(events, "kill")
		_ = os.RemoveAll(filepath.Join(c.Proc, "10"))
		return nil
	}
	old := unlinkat
	t.Cleanup(func() { unlinkat = old })
	unlinkat = func(int, string, int) error { events = append(events, "remove"); return unix.EIO }
	rd := &RunDir{root: &RunRoot{fd: -1}, name: "x", fd: -1}
	reasons, left := endRunDir(c, rd, true, func() { events = append(events, "between") })
	if fmt.Sprint(events) != "[kill between remove]" {
		t.Errorf("order %v", events)
	}
	if left != rd || len(reasons) != 1 || reasons[0] != ReasonRunDir {
		t.Errorf("a folder that could not be removed: %v %v", reasons, left)
	}
	// Nothing made: no process scan.
	events = nil
	_, _ = endRunDir(c, nil, false, func() {})
	if len(events) != 0 {
		t.Errorf("%v", events)
	}
}

// beforeSealExec sets the kernel release to one before F_SEAL_EXEC, so the
// descriptors startFor sends need no exec seal. Call it before serve.
func beforeSealExec(t *testing.T) {
	t.Helper()
	old := kernelRelease
	t.Cleanup(func() { kernelRelease = old })
	kernelRelease = func() string { return "6.1.0" }
}

// startFor sends a good start for a run id on slot 1 (its descriptors are
// the helper's to close).
func startFor(t *testing.T, c *Conn, id string) {
	t.Helper()
	m := goodStart()
	m.Run = id
	cwd := "/var/lib/vettid-agent-run/work/1-" + id + "/work"
	m.Cwd = &cwd
	m.SecretFile = false
	files := append([]*os.File{memfd(t, elf, fourSeals)}, pipeFiles(t, 3)...)
	if err := c.Send(m, files...); err != nil {
		t.Fatal(err)
	}
}

// An id that is going (a check not yet answered) is refused with the
// error and no `ended`, which would be taken for the going one's end; once
// it has finished, a check or a start with it is refused with the error and
// `ended`.
func TestRefusedIDsEndOnlyWhenNotGoing(t *testing.T) {
	beforeSealExec(t)
	h := testHelper(t)
	release := make(chan struct{})
	var once sync.Once
	h.cfg.Admin = func(uint32) AdminResult { <-release; return AdminResult{Result: AdminClear, Gen: 1} }
	c := serve(t, h)
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	id, _ := NewRunID()
	if err := c.Send(Message{Type: TypeCheck, Run: id}); err != nil {
		t.Fatal(err)
	}
	// The same id again, as a check and as a start, while it is going.
	if err := c.Send(Message{Type: TypeCheck, Run: id}); err != nil {
		t.Fatal(err)
	}
	startFor(t, c, id)
	for i := 0; i < 2; i++ {
		if m, _, err := c.Read(); err != nil || m.Type != TypeError || m.ErrorCode() != CodeBadRun || m.Run != id {
			t.Fatalf("a going id %d: %+v %v", i, m, err)
		}
	}
	once.Do(func() { close(release) })
	// The next message is the going check's own answer: nothing like an
	// `ended` came before it.
	if m, _, err := c.Read(); err != nil || m.Type != TypeAdmin || m.Run != id {
		t.Fatalf("the going check's answer: %+v %v", m, err)
	}
	// Finished: a check, then a start, with its id.
	if err := c.Send(Message{Type: TypeCheck, Run: id}); err != nil {
		t.Fatal(err)
	}
	startFor(t, c, id)
	for _, what := range []string{"check", "start"} {
		m1, _, e1 := c.Read()
		m2, _, e2 := c.Read()
		if e1 != nil || e2 != nil || m1.Type != TypeError || m1.ErrorCode() != CodeBadRun ||
			m2.Type != TypeEnded || m2.Run != id || m2.Clean == nil || !*m2.Clean {
			t.Fatalf("a finished id used by a %s: %+v %v / %+v %v", what, m1, e1, m2, e2)
		}
	}
}

// A run that has ended has its id spent and its entry gone before `ended`
// is sent: what the client sends next for it is refused at once.
func TestEndedRunIDIsSpentBeforeEnded(t *testing.T) {
	beforeSealExec(t)
	// The run's goroutine is held after `ended`, so what the client finds
	// is what the end itself did, not what the goroutine does afterwards.
	oldAfter := afterEndedSent
	t.Cleanup(func() { afterEndedSent = oldAfter })
	afterEndedSent = func() { time.Sleep(100 * time.Millisecond) }
	h := testHelper(t)
	h.cfg.Admin = func(uint32) AdminResult {
		return AdminResult{Result: AdminAdmin, Reasons: []string{"group:docker"}, Gen: 1}
	}
	c := serve(t, h)
	for i := 0; i < 5; i++ {
		id, _ := NewRunID()
		startFor(t, c, id)
		seen := readUntil(t, c, TypeEnded)
		if len(seen) != 3 || seen[2].Run != id {
			t.Fatalf("the run: %+v", seen)
		}
		// Straight after `ended`: a late message and the same id again.
		if err := c.Send(Message{Type: TypeTerminate, Run: id}); err != nil {
			t.Fatal(err)
		}
		if m, _, err := c.Read(); err != nil || m.Type != TypeError || m.ErrorCode() != CodeBadRun {
			t.Fatalf("a late message for the ended run: %+v %v", m, err)
		}
		startFor(t, c, id)
		m1, _, e1 := c.Read()
		m2, _, e2 := c.Read()
		if e1 != nil || e2 != nil || m1.Type != TypeError || m1.ErrorCode() != CodeBadRun || m2.Type != TypeEnded {
			t.Fatalf("the id used again: %+v %v / %+v %v", m1, e1, m2, e2)
		}
	}
}

// A slot out of use for its keyrings is not tried again at connect either:
// the try waits for the kernel's key cleanup.
func TestConnectSkipsTheRetryOfStuckKeys(t *testing.T) {
	h := testHelper(t)
	h.slots[0].reasons = []string{ReasonKeys}
	tries := 0
	h.cfg.Cleaners[0].Keys = func() bool { tries++; return true }
	c := serve(t, h)
	_ = c
	h.mu.Lock()
	defer h.mu.Unlock()
	if tries != 0 || len(h.slots[0].reasons) != 1 {
		t.Errorf("the keys were tried again at connect: %d tries, %v", tries, h.slots[0].reasons)
	}
}

// A check's permit is held until its answer is sent: with every answer
// waiting to be sent, one more check is refused, and is taken once they
// are sent.
func TestCheckPermitIsHeldUntilTheAnswerIsSent(t *testing.T) {
	old := beforeCheckAnswer
	t.Cleanup(func() { beforeCheckAnswer = old })
	hold := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(hold) }) }
	reached := make(chan struct{}, maxOutstandingChecks+1)
	beforeCheckAnswer = func() { reached <- struct{}{}; <-hold }
	h := testHelper(t)
	h.cfg.Admin = func(uint32) AdminResult { return AdminResult{Result: AdminClear, Gen: 1} }
	c := serve(t, h)
	t.Cleanup(release)
	for i := 0; i < maxOutstandingChecks; i++ {
		id, _ := NewRunID()
		if err := c.Send(Message{Type: TypeCheck, Run: id}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < maxOutstandingChecks; i++ {
		select {
		case <-reached:
		case <-time.After(10 * time.Second):
			t.Fatal("the checks did not finish")
		}
	}
	over, _ := NewRunID()
	if err := c.Send(Message{Type: TypeCheck, Run: over}); err != nil {
		t.Fatal(err)
	}
	m, _, err := c.Read()
	if err != nil || m.Type != TypeError || m.ErrorCode() != CodeBadRequest {
		t.Fatalf("a check while every answer waits to be sent: %+v %v", m, err)
	}
	release()
}

// Whether a refused id is going is read once, with whether it is known: a
// run that finishes just after that read (before a second read, or before
// the error is sent) gets no second `ended`.
func TestRefusedIDDecidedBeforeTheErrorIsSent(t *testing.T) {
	beforeSealExec(t)
	// The hook is set once, for both runs: the first run's server is still
	// serving while the second runs, and reads it. It is put back after
	// every server has stopped (cleanups run last first). Just after the
	// lookup of an id that is going, it lets that id finish and waits until
	// it has.
	var release atomic.Pointer[func()]
	old := afterIDState
	t.Cleanup(func() { afterIDState = old })
	afterIDState = func(used *idSet, id string) {
		if _, going := used.state(id); !going {
			return
		}
		if f := release.Load(); f != nil {
			(*f)()
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			if _, going := used.state(id); !going {
				return
			}
			if time.Now().After(deadline) {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}
	for _, second := range []string{TypeCheck, TypeStart} {
		refusedWhileItEnds(t, second, &release)
	}
}

// refusedWhileItEnds sends a check, then a second message of the given
// type with the same id, which is refused while the check is going; the
// check ends between the refusal's decision and its error.
func refusedWhileItEnds(t *testing.T, second string, hook *atomic.Pointer[func()]) {
	h := testHelper(t)
	release := make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	defer free()
	hook.Store(&free)
	h.cfg.Admin = func(uint32) AdminResult { <-release; return AdminResult{Result: AdminClear, Gen: 1} }
	c := serve(t, h)
	id, _ := NewRunID()
	if err := c.Send(Message{Type: TypeCheck, Run: id}); err != nil {
		t.Fatal(err)
	}
	if second == TypeCheck {
		if err := c.Send(Message{Type: TypeCheck, Run: id}); err != nil {
			t.Fatal(err)
		}
	} else {
		startFor(t, c, id)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	var types []string
	for i := 0; i < 2; i++ {
		m, _, err := c.Read()
		if err != nil {
			t.Fatalf("%s: %v", second, err)
		}
		types = append(types, m.Type)
	}
	if !(types[0] == TypeAdmin && types[1] == TypeError) && !(types[0] == TypeError && types[1] == TypeAdmin) {
		t.Fatalf("%s: messages %v", second, types)
	}
	_ = c.SetDeadline(time.Now().Add(300 * time.Millisecond))
	if m, _, err := c.Read(); err == nil {
		t.Errorf("%s: a second ended for the going one: %+v", second, m)
	}
}

// A start that reuses a going id and is refused for another reason first
// (here a slot that does not exist) gets its error and no `ended`.
// A start that reuses the id of a going check (one whose answer is still
// unanswered) is refused with `error` and never given an `ended`, whatever
// the reason for the refusal.
func TestAStartRefusedForItsSlotDoesNotEndAGoingID(t *testing.T) {
	cases := []struct {
		name  string
		slot  int
		setup func(m *Message, h *Helper)
		files func(t *testing.T) []*os.File
	}{
		{"slot out of range", 3, func(*Message, *Helper) {}, nil},
		{"not supported: inputs", 1, func(m *Message, _ *Helper) { m.Inputs = []string{"a"} }, nil},
		{"descriptors: too few", 1, func(*Message, *Helper) {}, func(t *testing.T) []*os.File {
			return append([]*os.File{memfd(t, elf, fourSeals)}, pipeFiles(t, 2)...)
		}},
		{"slot busy", 1, func(_ *Message, h *Helper) {
			h.mu.Lock()
			h.slots[0].busy = true
			h.mu.Unlock()
		}, nil},
		{"slot out of use", 1, func(_ *Message, h *Helper) {
			h.mu.Lock()
			h.slots[0].reasons = []string{ReasonRunDir}
			h.mu.Unlock()
		}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			beforeSealExec(t)
			h := testHelper(t)
			release := make(chan struct{})
			var once sync.Once
			free := func() { once.Do(func() { close(release) }) }
			defer free()
			h.cfg.Admin = func(uint32) AdminResult { <-release; return AdminResult{Result: AdminClear, Gen: 1} }
			c := serve(t, h)
			id, _ := NewRunID()
			if err := c.Send(Message{Type: TypeCheck, Run: id}); err != nil {
				t.Fatal(err)
			}
			m := goodStart()
			m.Run, m.Slot = id, tc.slot
			cwd := fmt.Sprintf("/var/lib/vettid-agent-run/work/%d-%s/work", tc.slot, id)
			m.Cwd = &cwd
			m.SecretFile = false
			tc.setup(&m, h)
			files := append([]*os.File{memfd(t, elf, fourSeals)}, pipeFiles(t, 3)...)
			if tc.files != nil {
				files = tc.files(t)
			}
			if err := c.Send(m, files...); err != nil {
				t.Fatal(err)
			}
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if e, _, err := c.Read(); err != nil || e.Type != TypeError || e.Run != id {
				t.Fatalf("the refusal: %+v %v", e, err)
			}
			free()
			// Next is the going check's own answer, and nothing more.
			if a, _, err := c.Read(); err != nil || a.Type != TypeAdmin || a.Run != id {
				t.Fatalf("after the refusal: %+v %v", a, err)
			}
			_ = c.SetDeadline(time.Now().Add(300 * time.Millisecond))
			if x, _, err := c.Read(); err == nil {
				t.Errorf("an ended for the going id: %+v", x)
			}
		})
	}
}
