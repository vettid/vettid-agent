//go:build linux

package runhelper

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// hiddenTree is a /run of its own in a temporary folder: the empty nodes,
// /run/dbus's and /run/systemd/private's places, and /run/systemd.
type hiddenTree struct {
	t    *testing.T
	root string
	cfg  HiddenConfig
}

// sockAt binds a Unix socket at p and keeps the file when it is closed.
func sockAt(t *testing.T, p string) *net.UnixListener {
	t.Helper()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: p, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	t.Cleanup(func() { l.Close() })
	return l
}

func newHiddenTree(t *testing.T) *hiddenTree {
	t.Helper()
	// A short path: a socket's name is limited to about a hundred bytes.
	root, err := os.MkdirTemp("", "hid")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	h := &hiddenTree{t: t, root: root}
	sys := filepath.Join(root, "run/systemd")
	for _, d := range []string{filepath.Join(sys, "inaccessible/dir"), filepath.Join(sys, "journal"), filepath.Join(sys, "resolve")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	sockAt(t, filepath.Join(sys, "inaccessible/sock")).Close()
	h.cfg = HiddenConfig{
		Dbus: filepath.Join(root, "run/dbus"), Systemd: sys, Private: filepath.Join(sys, "private"),
		SockNode: filepath.Join(sys, "inaccessible/sock"), DirNode: filepath.Join(sys, "inaccessible/dir"),
		Exempt:   []string{filepath.Join(sys, "journal/dev-log"), filepath.Join(sys, "notify")},
		InfoWait: 150 * time.Millisecond,
	}
	return h
}

func (h *hiddenTree) sys(p string) string { return filepath.Join(h.cfg.Systemd, p) }

// start makes the guard and starts it; fired receives each onHidden code.
func (h *hiddenTree) start() (*HiddenGuard, chan string) {
	h.t.Helper()
	g := NewHiddenGuard(h.cfg)
	fired := make(chan string, 8)
	g.Start(func(c string) { fired <- c })
	h.t.Cleanup(g.Close)
	return g, fired
}

func expectFired(t *testing.T, fired chan string, want string) {
	t.Helper()
	select {
	case c := <-fired:
		if c != want {
			t.Fatalf("fired %q, want %q", c, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("nothing fired, want %q", want)
	}
}

func expectQuiet(t *testing.T, fired chan string) {
	t.Helper()
	select {
	case c := <-fired:
		t.Fatalf("fired %q", c)
	case <-time.After(300 * time.Millisecond):
	}
}

// fakeVarlink serves GetInfo on a socket at p with the interfaces, or
// stays silent when reply is empty; asked counts the connections.
func fakeVarlink(t *testing.T, p, reply string) *atomic.Int32 {
	t.Helper()
	l := sockAt(t, p)
	var asked atomic.Int32
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			asked.Add(1)
			go func() {
				defer c.Close()
				buf := make([]byte, 256)
				_, _ = c.Read(buf)
				if reply == "" {
					time.Sleep(time.Second)
					return
				}
				_, _ = c.Write([]byte(reply + "\x00"))
			}()
		}
	}()
	return &asked
}

const (
	infoGood = `{"parameters":{"interfaces":["io.systemd","io.systemd.Resolve","io.systemd.service","org.varlink.service"]}}`
	infoBad  = `{"parameters":{"interfaces":["io.systemd.Manager","org.varlink.service"]}}`
)

func TestHiddenPathsAbsentOrEmptyNodesAreFine(t *testing.T) {
	h := newHiddenTree(t)
	g, fired := h.start()
	if c := g.Check(); c != "" {
		t.Fatalf("absent paths: %q", c)
	}
	// A hidden path that is an empty node (the same device and inode: here
	// a second name for the socket node, and the folder node itself).
	if err := os.Link(h.cfg.SockNode, h.cfg.Private); err != nil {
		t.Fatal(err)
	}
	h.cfg.Dbus = h.cfg.DirNode
	g2 := NewHiddenGuard(h.cfg)
	g2.Start(func(c string) { t.Errorf("fired %q", c) })
	defer g2.Close()
	if c := g2.Check(); c != "" {
		t.Fatalf("empty nodes: %q", c)
	}
	expectQuiet(t, fired)
}

func TestHiddenPathWrongAtStartCountsAsChanged(t *testing.T) {
	h := newHiddenTree(t)
	sockAt(t, h.cfg.Private).Close()
	g, fired := h.start()
	expectFired(t, fired, HiddenShown)
	if c := g.Check(); c != HiddenShown {
		t.Errorf("a later check: %q", c)
	}
	expectQuiet(t, fired) // once
}

func TestHiddenFolderThatIsNotTheEmptyNodeIsChanged(t *testing.T) {
	h := newHiddenTree(t)
	if err := os.Mkdir(h.cfg.Dbus, 0o755); err != nil {
		t.Fatal(err)
	}
	_, fired := h.start()
	expectFired(t, fired, HiddenShown)
}

func TestHiddenPathMadeAgainIsSeenByTheWatch(t *testing.T) {
	h := newHiddenTree(t)
	if err := os.Link(h.cfg.SockNode, h.cfg.Private); err != nil {
		t.Fatal(err)
	}
	g, fired := h.start()
	if c := g.Check(); c != "" {
		t.Fatal(c)
	}
	// The daemon unlinks its socket and binds a new one: what the node hid
	// goes, and the new file shows (§8).
	if err := os.Remove(h.cfg.Private); err != nil {
		t.Fatal(err)
	}
	expectQuiet(t, fired) // absent is no refusal
	sockAt(t, h.cfg.Private).Close()
	expectFired(t, fired, HiddenShown)
	if c := g.Check(); c != HiddenShown {
		t.Errorf("after: %q", c)
	}
}

func TestHiddenTransientPathOnTheList(t *testing.T) {
	h := newHiddenTree(t)
	p := h.sys("resolve/io.systemd.Sysext")
	h.cfg.File = VarlinkFile{V: 1, Hidden: []VarlinkHidden{{Path: p, Reason: VarlinkReasonInterface}}}
	h.cfg.State = VarlinkValid
	g, fired := h.start()
	for i := 0; i < 3; i++ {
		if c := g.Check(); c != "" {
			t.Fatalf("absent: %q", c)
		}
	}
	expectQuiet(t, fired)
	sockAt(t, p).Close() // made while the helper runs
	expectFired(t, fired, HiddenShown)
}

// A holding folder that does not exist is watched through its nearest
// ancestor; one removed and made again too.
func TestHiddenMissingHoldingFolderIsWatchedThroughItsAncestor(t *testing.T) {
	h := newHiddenTree(t)
	holder := filepath.Join(h.root, "run/gone/deeper")
	h.cfg.Dbus = filepath.Join(holder, "dbus")
	g, fired := h.start()
	if c := g.Check(); c != "" {
		t.Fatal(c)
	}
	if err := os.MkdirAll(holder, 0o755); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // the watches follow the folders
	expectQuiet(t, fired)
	sockAt(t, h.cfg.Dbus).Close()
	expectFired(t, fired, HiddenShown)
	_ = g
}

func TestHiddenHoldingFolderRemovedAndMadeAgain(t *testing.T) {
	h := newHiddenTree(t)
	holder := filepath.Join(h.root, "run/held")
	if err := os.Mkdir(holder, 0o755); err != nil {
		t.Fatal(err)
	}
	// A folder can't be linked: its path is the folder node's own.
	h.cfg.Dbus = h.cfg.DirNode
	h.cfg.Private = filepath.Join(holder, "private")
	if err := os.Link(h.cfg.SockNode, h.cfg.Private); err != nil {
		t.Fatal(err)
	}
	g, fired := h.start()
	if c := g.Check(); c != "" {
		t.Fatal(c)
	}
	if err := os.RemoveAll(holder); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	expectQuiet(t, fired)
	if err := os.Mkdir(holder, 0o755); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	sockAt(t, h.cfg.Private).Close()
	expectFired(t, fired, HiddenShown)
	_ = g
}

func TestHiddenWatchThatCantBeAddedRefusesUntilWhole(t *testing.T) {
	h := newHiddenTree(t)
	g := NewHiddenGuard(h.cfg)
	g.addWatch = func(int, string, uint32) (int, error) { return -1, unix.ENOSPC }
	g.Start(func(c string) { t.Errorf("fired %q", c) })
	defer g.Close()
	if c := g.Check(); c != HiddenWatch {
		t.Fatalf("no watch: %q", c)
	}
	if c := g.Check(); c != HiddenWatch {
		t.Fatalf("still: %q", c)
	}
	g.mu.Lock()
	g.addWatch = unix.InotifyAddWatch
	g.mu.Unlock()
	if c := g.Check(); c != "" {
		t.Fatalf("whole again: %q", c)
	}
}

// A lost queue is recovered by checking everything: a socket made after
// the queue was full is found all the same.
func TestHiddenQueueOverflowIsRecoveredByAFullCheck(t *testing.T) {
	if testing.Short() {
		t.Skip("makes the kernel's queue overflow")
	}
	h := newHiddenTree(t)
	g, fired := h.start()
	if c := g.Check(); c != "" {
		t.Fatal(c)
	}
	// The loop is held where it would read the events.
	g.mu.Lock()
	dir := h.sys("resolve")
	for i := 0; i < 17000; i++ {
		f, err := os.Create(filepath.Join(dir, "f"+strings.Repeat("x", 3)+string(rune('a'+i%26))+itoa(i)))
		if err != nil {
			g.mu.Unlock()
			t.Fatal(err)
		}
		f.Close()
	}
	sockAt(t, h.cfg.Private).Close() // its event is lost
	g.mu.Unlock()
	expectFired(t, fired, HiddenShown)
	if g.overflows.Load() == 0 {
		t.Errorf("the queue did not overflow: the test proved nothing")
	}
}

func itoa(i int) string {
	const d = "0123456789"
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{d[i%10]}, b...)
	}
	return string(b)
}

// Sockets on neither list are judged by what they serve.
func TestHiddenSocketsOnNeitherListAreJudged(t *testing.T) {
	h := newHiddenTree(t)
	listed := h.sys("resolve/io.systemd.Resolve")
	exempt := h.sys("notify")
	h.cfg.File = VarlinkFile{V: 1, Kept: []VarlinkKept{{Path: listed, Interfaces: []string{"io.systemd"}}}}
	h.cfg.State = VarlinkValid
	listedAsked := fakeVarlink(t, listed, infoBad) // listed: never asked
	exemptAsked := fakeVarlink(t, exempt, infoBad) // exempt: never asked
	good := h.sys("resolve/new-good")
	goodAsked := fakeVarlink(t, good, infoGood)
	g, fired := h.start()
	for i := 0; i < 3; i++ {
		if c := g.Check(); c != "" {
			t.Fatalf("check %d: %q", i, c)
		}
	}
	if listedAsked.Load() != 0 || exemptAsked.Load() != 0 {
		t.Errorf("a listed or exempt socket was asked: %d %d", listedAsked.Load(), exemptAsked.Load())
	}
	if goodAsked.Load() != 1 {
		t.Errorf("a kept socket is asked once, not again: %d", goodAsked.Load())
	}
	expectQuiet(t, fired)
	// One that serves an interface outside the five, made while it runs, is
	// judged on the event.
	fakeVarlink(t, h.sys("resolve/new-bad"), infoBad)
	expectFired(t, fired, HiddenNewSock)
	if c := g.Check(); c != HiddenNewSock {
		t.Errorf("after: %q", c)
	}
}

func TestHiddenSocketThatCantAnswerInTimeIsHidden(t *testing.T) {
	h := newHiddenTree(t)
	h.cfg.State = VarlinkValid
	h.cfg.File = VarlinkFile{V: 1}
	fakeVarlink(t, h.sys("quiet"), "") // answers after a second
	g := NewHiddenGuard(h.cfg)
	fired := make(chan string, 4)
	g.Start(func(c string) { fired <- c })
	defer g.Close()
	expectFired(t, fired, HiddenNewSock)
}

func TestHiddenSocketAtARunStartIsJudgedAndRefused(t *testing.T) {
	h := newHiddenTree(t)
	h.cfg.State = VarlinkValid
	h.cfg.File = VarlinkFile{V: 1}
	g, fired := h.start()
	if c := g.Check(); c != "" {
		t.Fatal(c)
	}
	// Made after the check and before the event is read (the watch is held
	// back by the guard's lock): the next check judges it.
	g.mu.Lock()
	fakeVarlink(t, h.sys("later"), infoBad)
	g.mu.Unlock()
	if c := g.Check(); c != HiddenNewSock {
		t.Errorf("the run start's check: %q", c)
	}
	expectFired(t, fired, HiddenNewSock)
}

// With no varlink.json the judging of sockets on neither list is off; the
// two fixed paths are checked all the same.
func TestHiddenNoFileMeansNoJudging(t *testing.T) {
	h := newHiddenTree(t)
	asked := fakeVarlink(t, h.sys("resolve/whatever"), infoBad)
	g, fired := h.start()
	if c := g.Check(); c != "" {
		t.Fatalf("no file: %q", c)
	}
	if asked.Load() != 0 {
		t.Errorf("a socket was asked with judging off")
	}
	expectQuiet(t, fired)
	sockAt(t, h.cfg.Dbus).Close()
	expectFired(t, fired, HiddenShown)
}

// A file that is there and not usable refuses every check, but is not a
// socket showing through.
func TestHiddenBadFileRefuses(t *testing.T) {
	h := newHiddenTree(t)
	h.cfg.State = VarlinkBad
	g, fired := h.start()
	if c := g.Check(); c != HiddenFile {
		t.Fatalf("%q", c)
	}
	expectQuiet(t, fired)
}

func TestHiddenJudgingBudgetEndsAsNotChecked(t *testing.T) {
	h := newHiddenTree(t)
	h.cfg.State = VarlinkValid
	h.cfg.File = VarlinkFile{V: 1}
	h.cfg.InfoWait = 2 * time.Second
	h.cfg.Budget = 100 * time.Millisecond
	fakeVarlink(t, h.sys("quiet"), "")
	g, fired := h.start()
	if c := g.Check(); c != HiddenBudget {
		t.Fatalf("%q", c)
	}
	expectQuiet(t, fired) // not hidden: it was not judged
}

// Nothing is opened on a hidden path, and a link at one is no empty node.
func TestHiddenLinkAtAHiddenPathIsChanged(t *testing.T) {
	h := newHiddenTree(t)
	if err := os.Symlink(h.cfg.SockNode, h.cfg.Private); err != nil {
		t.Fatal(err)
	}
	_, fired := h.start()
	expectFired(t, fired, HiddenShown)
}

var _ = io.Discard
