//go:build linux

package runhelper

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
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
	h.cfg.Admin = func(uint32) AdminResult { <-release; return AdminResult{Result: AdminClear} }
	c := serve(t, h)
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
	close(release)
	for i := 0; i < maxOutstandingChecks; i++ {
		if m, _, err := c.Read(); err != nil || m.Type != TypeAdmin {
			t.Fatalf("answer %d: %+v %v", i, m, err)
		}
	}
	// Far past the window of remembered ids, checks and starts are still
	// taken: the ids of finished runs do not run out.
	var first string
	for i := 0; i < 3*maxRecentRunIDs; i++ {
		id := send()
		if i == 0 {
			first = id
		}
		if m, _, err := c.Read(); err != nil || m.Type != TypeAdmin {
			t.Fatalf("check %d: %+v %v", i, m, err)
		}
	}
	// A finished id still in the window is refused with the error and then
	// `ended`.
	last := send()
	if m, _, err := c.Read(); err != nil || m.Type != TypeAdmin {
		t.Fatal(m, err)
	}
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
	if !s.going("going") || s.begin("going") {
		t.Error("a going id was dropped")
	}
	s.finish("going")
	if s.going("going") || !s.known("going") {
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
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}
