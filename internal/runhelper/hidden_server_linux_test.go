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

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

// hiddenHelper is a helper whose administrator check is clear, with a guard
// on a tree of its own; latched makes a path show through before it starts.
func hiddenHelper(t *testing.T, latched bool, ask func(uint32) AdminResult) (*Helper, *hiddenTree) {
	t.Helper()
	tr := newHiddenTree(t)
	if latched {
		sockAt(t, tr.cfg.Private).Close()
	}
	c1 := testCleaner(t, uint32(os.Getuid()))
	c2 := testCleaner(t, uint32(os.Getuid()))
	if ask == nil {
		ask = func(uint32) AdminResult { return AdminResult{Result: AdminClear, Gen: 7} }
	}
	h := New(Config{
		Cleaners: [2]*Cleaner{c1, c2}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Admin: ask, AdminProxy: ask, Hidden: NewHiddenGuard(tr.cfg),
	})
	t.Cleanup(h.Close)
	return h, tr
}

// The administrator check carries the hidden-path check: a path that shows
// through turns a clear into "not checked" with its code, the check's own
// number kept, and an admin stays an admin.
func TestHiddenPathRefusesTheAdministratorCheck(t *testing.T) {
	h, tr := hiddenHelper(t, false, nil)
	if r := h.admin(false); r.Result != AdminClear {
		t.Fatalf("nothing showing: %+v", r)
	}
	sockAt(t, tr.cfg.Dbus).Close()
	waitCode(t, h, HiddenShown)
	for _, proxy := range []bool{false, true} {
		r := h.admin(proxy)
		if r.Result != AdminNotChecked || len(r.Reasons) != 1 || r.Reasons[0] != HiddenShown || r.Gen != 7 {
			t.Errorf("proxy=%v: %+v", proxy, r)
		}
	}
	h.cfg.Admin = func(uint32) AdminResult {
		return AdminResult{Result: AdminAdmin, Reasons: []string{admincheck.RGroup + ":sudo"}, Gen: 9}
	}
	if r := h.admin(false); r.Result != AdminAdmin || r.Gen != 9 {
		t.Errorf("an admin: %+v", r)
	}
	h.cfg.Admin = func(uint32) AdminResult {
		return AdminResult{Result: AdminNotChecked, Reasons: []string{"timeout"}, Gen: 11}
	}
	if r := h.admin(false); r.Result != AdminNotChecked || len(r.Reasons) != 2 || r.Reasons[1] != HiddenShown {
		t.Errorf("not checked already: %+v", r)
	}
}

func waitCode(t *testing.T, h *Helper, want string) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if h.hiddenCode() == want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("hidden code %q, want %q", h.hiddenCode(), want)
}

// A check that is not clear for want of the watches refuses without
// latching.
func TestHiddenWatchFailureRefusesButDoesNotLatch(t *testing.T) {
	tr := newHiddenTree(t)
	tr.cfg.State = VarlinkBad
	h := New(Config{Cleaners: [2]*Cleaner{testCleaner(t, uint32(os.Getuid())), testCleaner(t, uint32(os.Getuid()))},
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Admin: func(uint32) AdminResult { return AdminResult{Result: AdminClear, Gen: 3} }, Hidden: NewHiddenGuard(tr.cfg)})
	defer h.Close()
	r := h.admin(false)
	if r.Result != AdminNotChecked || r.Reasons[0] != HiddenFile {
		t.Errorf("%+v", r)
	}
	if h.hiddenCode() != "" {
		t.Errorf("latched")
	}
}

func startOn(t *testing.T, c *Conn, slot int) string {
	t.Helper()
	id, _ := NewRunID()
	m := goodStart()
	m.Run, m.Slot, m.SecretFile = id, slot, false
	cwd := "/var/lib/vettid-agent-run/work/" + "1-" + id + "/work"
	m.Cwd = &cwd
	files := append([]*os.File{memfd(t, elf, fourSeals)}, pipeFiles(t, 3)...)
	if err := c.Send(m, files...); err != nil {
		t.Fatal(err)
	}
	return id
}

// A run start after a path showed through is refused as not checked, with
// the code in the `admin` result, and the connection that was opened after
// it showed through is closed once that is answered.
func TestHiddenStartIsRefusedAndTheConnectionClosed(t *testing.T) {
	old := kernelRelease
	t.Cleanup(func() { kernelRelease = old })
	kernelRelease = func() string { return "6.1.0" }
	h, _ := hiddenHelper(t, true, nil)
	c := serve(t, h)
	id := startOn(t, c, 1)
	seen := readUntil(t, c, TypeEnded)
	if len(seen) != 3 || seen[0].Type != TypeAdmin || seen[0].Result != AdminNotChecked || len(seen[0].Reasons) != 1 || seen[0].Reasons[0] != HiddenShown ||
		seen[1].Type != TypeError || seen[1].ErrorCode() != CodeMemberIsAdmin || seen[2].Run != id || seen[2].Clean == nil || !*seen[2].Clean {
		t.Fatalf("%+v", seen)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if m, _, err := c.Read(); err == nil {
		t.Errorf("the helper kept the connection: %+v", m)
	}
}

// A proxy opening (a `check`) is refused the same way.
func TestHiddenProxyOpeningIsRefused(t *testing.T) {
	h, _ := hiddenHelper(t, true, nil)
	c := serve(t, h)
	id, _ := NewRunID()
	if err := c.Send(Message{Type: TypeCheck, Run: id}); err != nil {
		t.Fatal(err)
	}
	m, _, err := c.Read()
	if err != nil || m.Type != TypeAdmin || m.Result != AdminNotChecked || m.Reasons[0] != HiddenShown {
		t.Fatalf("%+v %v", m, err)
	}
}

// A connection that is open when a path shows through, with no run going,
// is closed at once, and the helper exits (§8), the slots clean or not.
func TestHiddenIdleConnectionIsClosedAndTheHelperExits(t *testing.T) {
	h, tr := hiddenHelper(t, false, nil)
	h.cfg.Svc.ConnectorUID = uint32(os.Getuid())
	h.slots[1].reasons = []string{ReasonKeys} // a slot out of use: a helper that is not clean stays otherwise
	l := listenUnix(t)
	done := make(chan error, 1)
	go func() { done <- h.Serve(context.Background(), l) }()
	uc, err := net.DialUnix("unix", nil, l.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	c := NewConn(uc)
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	for i := 0; i < 2; i++ {
		if _, _, err := c.Read(); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-done:
		t.Fatal("the helper exited with nothing wrong")
	case <-time.After(200 * time.Millisecond):
	}
	sockAt(t, tr.cfg.Private).Close()
	if m, _, err := c.Read(); err == nil {
		t.Fatalf("the connection stayed open: %+v", m)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the helper did not exit with a slot out of use")
	}
}

// Without a connection, once one has been served, the helper exits at
// once; before the first, it waits for the connection that started it.
func TestHiddenExitWaitsForTheFirstConnection(t *testing.T) {
	h, _ := hiddenHelper(t, true, nil) // wrong at start
	h.cfg.Svc.ConnectorUID = uint32(os.Getuid())
	l := listenUnix(t)
	done := make(chan error, 1)
	go func() { done <- h.Serve(context.Background(), l) }()
	select {
	case <-done:
		t.Fatal("the helper exited before the connection that started it")
	case <-time.After(500 * time.Millisecond):
	}
	uc, err := net.DialUnix("unix", nil, l.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	c := NewConn(uc)
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	for i := 0; i < 2; i++ {
		if _, _, err := c.Read(); err != nil {
			t.Fatal(err)
		}
	}
	// Not closed until a request is answered.
	_ = c.SetDeadline(time.Now().Add(300 * time.Millisecond))
	if _, _, err := c.Read(); err == nil || !isTimeout(err) {
		t.Fatalf("expected a timeout, got %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	id, _ := NewRunID()
	if err := c.Send(Message{Type: TypeCheck, Run: id}); err != nil {
		t.Fatal(err)
	}
	if m, _, err := c.Read(); err != nil || m.Type != TypeAdmin {
		t.Fatalf("%+v %v", m, err)
	}
	if _, _, err := c.Read(); err == nil {
		t.Fatal("not closed after the answer")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the helper did not exit")
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// A check still in its administrator check when something shows through is
// answered before the connection is closed.
func TestHiddenConnectionWaitsForACheckInProgress(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	h, tr := hiddenHelper(t, false, func(uint32) AdminResult {
		entered <- struct{}{}
		<-release
		return AdminResult{Result: AdminClear, Gen: 5}
	})
	c := serve(t, h)
	id, _ := NewRunID()
	if err := c.Send(Message{Type: TypeCheck, Run: id}); err != nil {
		t.Fatal(err)
	}
	<-entered
	sockAt(t, tr.cfg.Private).Close()
	waitCode(t, h, HiddenShown)
	_ = c.SetDeadline(time.Now().Add(400 * time.Millisecond))
	if _, _, err := c.Read(); err == nil || !isTimeout(err) {
		t.Fatalf("the connection was closed with a check in progress: %v", err)
	}
	close(release)
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	m, _, err := c.Read()
	if err != nil || m.Type != TypeAdmin || m.Result != AdminNotChecked {
		t.Fatalf("%+v %v", m, err)
	}
	if _, _, err := c.Read(); err == nil {
		t.Error("not closed after the answer")
	}
}

// The answer a connection waits for is its own: another's, or a stray one,
// does not close it before its first.
func TestHiddenSettleIsPerConnection(t *testing.T) {
	h, _ := hiddenHelper(t, true, nil)
	c1 := serve(t, h)
	id, _ := NewRunID()
	_ = c1.Send(Message{Type: TypeCheck, Run: id})
	if m, _, err := c1.Read(); err != nil || m.Type != TypeAdmin {
		t.Fatalf("%+v %v", m, err)
	}
	if _, _, err := c1.Read(); err == nil {
		t.Fatal("the first was not closed")
	}
	h.answered() // a late answer of the first, after it
	h.answered()
	c2 := serve(t, h)
	_ = c2.SetDeadline(time.Now().Add(400 * time.Millisecond))
	if _, _, err := c2.Read(); err == nil || !isTimeout(err) {
		t.Fatalf("the second was closed before its first answer: %v", err)
	}
	_ = c2.SetDeadline(time.Now().Add(10 * time.Second))
	id2, _ := NewRunID()
	_ = c2.Send(Message{Type: TypeCheck, Run: id2})
	if m, _, err := c2.Read(); err != nil || m.Type != TypeAdmin {
		t.Fatalf("%+v %v", m, err)
	}
}

// The refusal of a run for its administrator check's answer, at the first
// check and at the last: the service accounts' own admin is told apart from
// the member's, and a check that could not be completed is the member's.
func TestRefusalCodeTellsServiceAdminApart(t *testing.T) {
	svc := AdminResult{Result: AdminAdmin, Reasons: []string{admincheck.RSvcGroup}}
	if svc.MemberAdmin() {
		t.Fatal("the fixture is the member's")
	}
	if got := refusalCode(svc); got != CodeServiceAdmin {
		t.Errorf("service admin: %q", got)
	}
	for name, r := range map[string]AdminResult{
		"not checked": {Result: AdminNotChecked, Reasons: []string{HiddenBudget}},
		"member":      {Result: AdminAdmin, Reasons: []string{admincheck.RGroup + ":sudo"}},
	} {
		if got := refusalCode(r); got != CodeMemberIsAdmin {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// The guard says it has latched as soon as it has, before onHidden is
// called, and lastCheck carries that, not the helper's own flag; a latch is
// refused at once, the administrator check not asked.
func TestLastCheckTellsTheLatchFromTheGuard(t *testing.T) {
	tr := newHiddenTree(t)
	g := NewHiddenGuard(tr.cfg)
	// Started before the helper is made, so that the helper's own callback is
	// never installed: only the guard knows.
	g.Start(func(string) {})
	asked := 0
	h := New(Config{
		Cleaners: [2]*Cleaner{testCleaner(t, uint32(os.Getuid())), testCleaner(t, uint32(os.Getuid()))},
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Admin:    func(uint32) AdminResult { asked++; return AdminResult{Result: AdminClear, Gen: 7} },
		Hidden:   g,
	})
	t.Cleanup(h.Close)
	if _, refuse, latched := h.lastCheck(); refuse || latched {
		t.Fatalf("nothing showing: %v %v", refuse, latched)
	}
	if asked != 0 {
		t.Fatalf("the administrator check was asked %d times with nothing wrong", asked)
	}
	sockAt(t, tr.cfg.Dbus).Close()
	res, refuse, latched := h.lastCheck()
	if !refuse || !latched || h.hiddenCode() != "" || g.Latched() != HiddenShown {
		t.Errorf("%+v %v %v %q %q", res, refuse, latched, h.hiddenCode(), g.Latched())
	}
	if res.Result != AdminNotChecked || len(res.Reasons) != 1 || res.Reasons[0] != HiddenShown {
		t.Errorf("the answer: %+v", res)
	}
	if asked != 0 {
		t.Errorf("the administrator check was asked %d times for a latch", asked)
	}
}

// A proxy opening asks the guard itself: a refusal that does not latch (the
// watches not whole, varlink.json unusable, the nodes unreadable) is answered
// as "not checked" with its code, though the proxy's own administrator check
// is clear.
func TestProxyOpeningAsksTheGuard(t *testing.T) {
	for name, tc := range map[string]struct {
		want  string
		setup func(tr *hiddenTree) *HiddenGuard
	}{
		"watches not whole": {HiddenWatch, func(tr *hiddenTree) *HiddenGuard {
			g := NewHiddenGuard(tr.cfg)
			g.addWatch = func(int, string, uint32) (int, error) { return -1, unix.EACCES }
			return g
		}},
		"varlink.json unusable": {HiddenFile, func(tr *hiddenTree) *HiddenGuard {
			tr.cfg.State = VarlinkBad
			return NewHiddenGuard(tr.cfg)
		}},
		"nodes unreadable": {HiddenNodes, func(tr *hiddenTree) *HiddenGuard {
			tr.cfg.SockNode = filepath.Join(tr.root, "no-such-node")
			sockAt(t, tr.cfg.Dbus).Close()
			return NewHiddenGuard(tr.cfg)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			tr := newHiddenTree(t)
			g := tc.setup(tr)
			clear := func(uint32) AdminResult { return AdminResult{Result: AdminClear, Gen: 7} }
			h := New(Config{
				Cleaners: [2]*Cleaner{testCleaner(t, uint32(os.Getuid())), testCleaner(t, uint32(os.Getuid()))},
				Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
				Admin:    clear, AdminProxy: clear, Hidden: g,
			})
			t.Cleanup(h.Close)
			c := serve(t, h)
			id, _ := NewRunID()
			if err := c.Send(Message{Type: TypeCheck, Run: id}); err != nil {
				t.Fatal(err)
			}
			seen := readUntil(t, c, TypeAdmin)
			m := seen[len(seen)-1]
			if m.Result != AdminNotChecked || len(m.Reasons) != 1 || m.Reasons[0] != tc.want {
				t.Errorf("the answer: %+v", m)
			}
			if h.hiddenCode() != "" || g.Latched() != "" {
				t.Errorf("latched %q %q", h.hiddenCode(), g.Latched())
			}
		})
	}
}
