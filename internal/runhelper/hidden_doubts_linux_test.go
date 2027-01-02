//go:build linux

package runhelper

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// failLstat makes lstat fail for the paths in fail, with the error given, and
// puts the real one back at the end. A path in passes is let through that
// many times first.
type failLstat struct {
	mu     sync.Mutex
	fail   map[string]error
	passes map[string]int
}

func newFailLstat(t *testing.T) *failLstat {
	t.Helper()
	f := &failLstat{fail: map[string]error{}, passes: map[string]int{}}
	old := lstat
	t.Cleanup(func() { lstat = old })
	lstat = func(p string, st *unix.Stat_t) error {
		f.mu.Lock()
		err, bad := f.fail[p]
		if bad && f.passes[p] > 0 {
			f.passes[p]--
			bad = false
		}
		f.mu.Unlock()
		if bad {
			return err
		}
		return old(p, st)
	}
	return f
}

func (f *failLstat) set(p string, err error, passes int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil {
		delete(f.fail, p)
		return
	}
	f.fail[p], f.passes[p] = err, passes
}

// The empty nodes that can't be read, or a hidden path that can't be looked
// at, are not checked: "hidden:nodes", no latch. Absent is fine.
func TestHiddenNodesAndPathsThatCantBeReadAreNotChecked(t *testing.T) {
	t.Run("a node that is not there, a hidden path that is", func(t *testing.T) {
		h := newHiddenTree(t)
		h.cfg.SockNode = filepath.Join(h.root, "no-such-node")
		sockAt(t, h.cfg.Dbus).Close()
		g, fired := h.start()
		if c := g.Check(time.Time{}); c != HiddenNodes {
			t.Fatalf("%q", c)
		}
		expectQuiet(t, fired)
		if g.Latched() != "" {
			t.Errorf("latched %q", g.Latched())
		}
		// With nothing at the hidden path there is nothing to compare.
		if err := os.Remove(h.cfg.Dbus); err != nil {
			t.Fatal(err)
		}
		if c := g.Check(time.Time{}); c != "" {
			t.Errorf("absent path: %q", c)
		}
	})
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"permission denied": {unix.EACCES, HiddenNodes},
		"i/o error":         {unix.EIO, HiddenNodes},
		"not there":         {unix.ENOENT, ""},
		"a part is a file":  {unix.ENOTDIR, ""},
	} {
		t.Run("a hidden path that "+name, func(t *testing.T) {
			h := newHiddenTree(t)
			g, fired := h.start()
			fl := newFailLstat(t)
			fl.set(h.cfg.Private, tc.err, 0)
			if c := g.Check(time.Time{}); c != tc.want {
				t.Fatalf("%q, want %q", c, tc.want)
			}
			expectQuiet(t, fired)
			if g.Latched() != "" {
				t.Errorf("latched %q", g.Latched())
			}
		})
	}
}

// A socket that can't be looked at is a doubt, not a socket that is gone:
// only ENOENT (and ENOTDIR) is absent.
func TestHiddenLstatErrorIsADoubtNotAbsent(t *testing.T) {
	judged := func(t *testing.T) (*hiddenTree, *HiddenGuard) {
		h := newHiddenTree(t)
		h.cfg.State, h.cfg.File = VarlinkValid, VarlinkFile{V: 1}
		g, _ := h.start()
		return h, g
	}
	t.Run("before it is asked", func(t *testing.T) {
		h, g := judged(t)
		p := h.sys("new")
		fakeVarlink(t, p, infoBad)
		fl := newFailLstat(t)
		fl.set(p, unix.EACCES, 0)
		if c := g.Check(time.Time{}); c != HiddenWatch {
			t.Fatalf("%q", c)
		}
		fl.set(p, unix.ENOENT, 0)
		// Gone for the check; the event of its making may have latched it
		// meanwhile, which is the other right answer.
		if c := g.Check(time.Time{}); c != "" && c != HiddenNewSock {
			t.Fatalf("gone: %q", c)
		}
	})
	t.Run("after it did not answer", func(t *testing.T) {
		h := newHiddenTree(t)
		h.cfg.State, h.cfg.File = VarlinkValid, VarlinkFile{V: 1}
		g := NewHiddenGuard(h.cfg) // not started: no event judges it first
		p := h.sys("mute")
		fakeVarlink(t, p, "")
		fl := newFailLstat(t)
		fl.set(p, unix.EACCES, 1) // seen once, then doubted
		c := g.Check(time.Time{})
		if c != HiddenWatch || g.Latched() != "" {
			t.Fatalf("%q latched %q", c, g.Latched())
		}
		fl.set(p, unix.ENOENT, 1) // seen once, then gone
		if c := g.Check(time.Time{}); c != "" {
			t.Fatalf("gone after the question: %q", c)
		}
	})
	t.Run("the folder itself", func(t *testing.T) {
		h := newHiddenTree(t)
		fl := newFailLstat(t)
		fl.set(h.cfg.Systemd, unix.EACCES, 0)
		if _, _, ok := walkSocketTree(h.cfg.Systemd); ok {
			t.Error("a folder that can't be looked at counts as seen")
		}
		fl.set(h.cfg.Systemd, unix.ENOENT, 0)
		if dirs, _, ok := walkSocketTree(h.cfg.Systemd); !ok || len(dirs) != 0 {
			t.Errorf("a folder that is not there: %v %v", dirs, ok)
		}
		fl.set(h.cfg.Systemd, nil, 0)
		if _, _, ok := walkSocketTree(h.cfg.Systemd); !ok {
			t.Error("the real folder")
		}
	})
}

// Watches that fail for good after a good start are not "whole": the guard
// latches, so that runs are refused and ended and the next helper is fresh.
func TestHiddenWatcherLostForGoodLatches(t *testing.T) {
	for name, mk := range map[string]func(g *HiddenGuard, broken *atomic.Bool){
		"poll fails": func(g *HiddenGuard, broken *atomic.Bool) {
			g.pollFn = func(fds []unix.PollFd, ms int) (int, error) {
				if broken.Load() {
					return -1, unix.EBADF
				}
				return unix.Poll(fds, ms)
			}
		},
		"poll reports an error on the watches": func(g *HiddenGuard, broken *atomic.Bool) {
			g.pollFn = func(fds []unix.PollFd, ms int) (int, error) {
				n, err := unix.Poll(fds, ms)
				if broken.Load() && len(fds) > 1 {
					fds[1].Revents |= unix.POLLERR
					return 1, nil
				}
				return n, err
			}
		},
		"read fails": func(g *HiddenGuard, broken *atomic.Bool) {
			g.readFn = func(fd int, b []byte) (int, error) {
				if broken.Load() {
					return -1, unix.EIO
				}
				return unix.Read(fd, b)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHiddenTree(t)
			g := NewHiddenGuard(h.cfg)
			var broken atomic.Bool
			mk(g, &broken)
			fired := make(chan string, 4)
			g.Start(func(c string) { fired <- c })
			t.Cleanup(g.Close)
			if c := g.Check(time.Time{}); c != "" {
				t.Fatalf("a good start: %q", c)
			}
			broken.Store(true)
			// An event wakes the watcher, which then meets the failure.
			if err := os.Mkdir(h.sys("poke"), 0o755); err != nil {
				t.Fatal(err)
			}
			expectFired(t, fired, HiddenWatch)
			if c := g.Check(time.Time{}); c != HiddenWatch {
				t.Errorf("after: %q", c)
			}
			if g.Latched() != HiddenWatch {
				t.Errorf("latched %q", g.Latched())
			}
			expectQuiet(t, fired) // once
		})
	}
}

// A kept socket is remembered by its identity, not its path: made again at
// the same path, it is asked again.
func TestHiddenKeptSocketMadeAgainIsJudgedAgain(t *testing.T) {
	h := newHiddenTree(t)
	h.cfg.State, h.cfg.File = VarlinkValid, VarlinkFile{V: 1}
	g := NewHiddenGuard(h.cfg) // not started: only the checks below look
	p := h.sys("kept")
	asked := fakeVarlink(t, p, infoGood)
	for i := 0; i < 3; i++ {
		if c := g.Check(time.Time{}); c != "" {
			t.Fatalf("check %d: %q", i, c)
		}
	}
	if n := asked.Load(); n != 1 {
		t.Fatalf("a kept socket was asked %d times", n)
	}
	// Unlinked and bound again at the same path; the old one stays open, so
	// the new file has another inode.
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	fakeVarlink(t, p, infoBad)
	if c := g.Check(time.Time{}); c != HiddenNewSock {
		t.Fatalf("made again: %q", c)
	}
	if g.Latched() != HiddenNewSock {
		t.Errorf("latched %q", g.Latched())
	}
}

// The walk's bounds: a tree one level too deep, or one entry too many, is not
// seen whole; at the bound it is.
func TestHiddenWalkBounds(t *testing.T) {
	t.Run("depth", func(t *testing.T) {
		for _, tc := range []struct {
			levels int
			ok     bool
		}{{maxWalkDepth - 1, true}, {maxWalkDepth, false}} {
			root := t.TempDir()
			d := root
			for i := 0; i < tc.levels; i++ {
				d = filepath.Join(d, "x")
			}
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
			if _, _, ok := walkSocketTree(root); ok != tc.ok {
				t.Errorf("%d folders below the root: ok %v", tc.levels, ok)
			}
		}
	})
	t.Run("entries", func(t *testing.T) {
		old := maxWalkEntries
		t.Cleanup(func() { maxWalkEntries = old })
		maxWalkEntries = 10
		for _, tc := range []struct {
			n  int
			ok bool
		}{{10, true}, {11, false}} {
			root := t.TempDir()
			for i := 0; i < tc.n; i++ {
				if err := os.WriteFile(filepath.Join(root, "f"+itoa(i)), nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if _, _, ok := walkSocketTree(root); ok != tc.ok {
				t.Errorf("%d entries: ok %v", tc.n, ok)
			}
		}
	})
}

// A GetInfo reply is read to 64 KiB: one a byte over, and one that never
// ends, are no answer; one at the bound is read.
func TestVarlinkInfoReplyBound(t *testing.T) {
	dir := t.TempDir()
	serve := func(name string, reply []byte) string {
		p := filepath.Join(dir, name)
		l := sockAt(t, p)
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					buf := make([]byte, 256)
					_, _ = c.Read(buf)
					_, _ = c.Write(reply)
				}()
			}
		}()
		return p
	}
	// A valid reply padded with an unknown field to exactly n bytes before
	// the terminating NUL.
	reply := func(n int) []byte {
		head := `{"parameters":{"interfaces":["org.varlink.service"]},"pad":"`
		tail := `"}`
		pad := n - len(head) - len(tail)
		return []byte(head + strings.Repeat("a", pad) + tail + "\x00")
	}
	// reply(n) is a frame of n bytes and its terminator. At the bound it is
	// read; one byte over is no answer, though it ends and arrives whole.
	if ifs, _, err := varlinkInterfaces(serve("atbound", reply(maxInfoReply)), time.Second); err != nil || len(ifs) != 1 {
		t.Errorf("a frame at the bound: %v %v", ifs, err)
	}
	if _, _, err := varlinkInterfaces(serve("onebyteover", reply(maxInfoReply+1)), time.Second); err == nil {
		t.Error("a frame one byte over the bound was read")
	}
	if _, _, err := varlinkInterfaces(serve("over", reply(maxInfoReply+8192)), time.Second); err == nil {
		t.Error("a reply far over the bound was read")
	}
	endless := []byte(strings.Repeat("a", maxInfoReply+8192)) // no NUL
	if _, _, err := varlinkInterfaces(serve("endless", endless), time.Second); err == nil || !errors.Is(err, errNoAnswer) {
		t.Errorf("a reply with no end: %v", err)
	}
}

// A reply that goes on past 64 KiB with no terminator, from a socket that
// keeps the connection open, is cut at the bound: no answer long before the
// deadline, not when the deadline comes.
func TestVarlinkInfoReplyCutAtTheBound(t *testing.T) {
	p := filepath.Join(t.TempDir(), "streaming")
	l := sockAt(t, p)
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 256)
				_, _ = c.Read(buf)
				chunk := []byte(strings.Repeat("a", 4096))
				for sent := 0; sent <= maxInfoReply+4*len(chunk); sent += len(chunk) {
					if _, err := c.Write(chunk); err != nil {
						return
					}
				}
				<-stop // the connection stays open: only the bound ends the read
			}()
		}
	}()
	t0 := time.Now()
	_, _, err := varlinkInterfaces(p, 5*time.Second)
	if !errors.Is(err, errNoAnswer) {
		t.Errorf("a reply streaming past the bound: %v", err)
	}
	if d := time.Since(t0); d > time.Second {
		t.Errorf("cut after %v, at the deadline rather than the bound", d)
	}
}

// The connection is made through the descriptor opened at the path, so a
// socket put in the path's place after the opening is not the one asked.
func TestVarlinkInterfacesAsksTheSocketItOpened(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "s")
	fakeVarlink(t, p, infoGood)
	old := afterOpenPath
	t.Cleanup(func() { afterOpenPath = old })
	afterOpenPath = func() {
		// The daemon's old socket stays open (its file's inode too), the path
		// is another socket now.
		if err := os.Remove(p); err != nil {
			t.Error(err)
			return
		}
		fakeVarlink(t, p, infoBad)
	}
	ifs, id, err := varlinkInterfaces(p, time.Second)
	if err != nil || allAllowed(ifs) == false {
		t.Fatalf("asked the other socket: %v %v", ifs, err)
	}
	var st unix.Stat_t
	if unix.Lstat(p, &st) != nil || id == identOf(&st) {
		t.Errorf("the identity is the new file's")
	}
}

// The second a socket has is for the connection and the reply together: a
// reply that comes a byte at a time is cut at the one deadline.
func TestVarlinkInfoHasOneDeadline(t *testing.T) {
	p := filepath.Join(t.TempDir(), "slow")
	l := sockAt(t, p)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 256)
				_, _ = c.Read(buf)
				for i := 0; i < 30; i++ {
					if _, err := c.Write([]byte(" ")); err != nil {
						return
					}
					time.Sleep(50 * time.Millisecond)
				}
			}()
		}
	}()
	t0 := time.Now()
	if _, _, err := varlinkInterfaces(p, 300*time.Millisecond); err == nil {
		t.Error("a reply that never ends was read")
	}
	if d := time.Since(t0); d > 700*time.Millisecond {
		t.Errorf("took %v for a wait of 300ms", d)
	}
}

// A folder that could not be listed whole gives no list: one made from part of
// it would be taken for complete.
func TestJudgeVarlinkRefusesAPartialWalk(t *testing.T) {
	dir := t.TempDir()
	fakeVarlink(t, filepath.Join(dir, "good"), infoGood)
	if f, err := JudgeVarlink(dir, nil, time.Second); err != nil {
		t.Fatalf("a whole folder: %+v %v", f, err)
	}
	old := maxWalkEntries
	t.Cleanup(func() { maxWalkEntries = old })
	maxWalkEntries = 0
	if f, err := JudgeVarlink(dir, nil, time.Second); err == nil {
		t.Errorf("a partial walk gave a list: %+v", f)
	}
	maxWalkEntries = old
	deep := dir
	for i := 0; i < maxWalkDepth+1; i++ {
		deep = filepath.Join(deep, "d")
	}
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := JudgeVarlink(dir, nil, time.Second); err == nil {
		t.Error("a tree too deep gave a list")
	}
}

// A socket whose name is not UTF-8 can't be written into varlink.json as it
// is (JSON would put U+FFFD in its place), so the judging gives an error that
// names it and no list; a name that is, with other non-ASCII letters, is
// judged and kept.
func TestJudgeVarlinkRefusesANameThatIsNotUTF8(t *testing.T) {
	dir := t.TempDir()
	rd := filepath.Join(dir, "resolve")
	if err := os.Mkdir(rd, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeVarlink(t, filepath.Join(rd, "café"), infoGood)
	f, err := JudgeVarlink(dir, nil, time.Second)
	if err != nil {
		t.Fatalf("a UTF-8 name: %+v %v", f, err)
	}
	if len(f.Kept) != 1 || f.Kept[0].Path != filepath.Join(rd, "café") || len(f.Hidden) != 0 {
		t.Fatalf("a UTF-8 name was not judged and kept: %+v", f)
	}
	fakeVarlink(t, filepath.Join(rd, "bad\xff"), infoGood)
	f, err = JudgeVarlink(dir, nil, time.Second)
	if err == nil {
		t.Fatalf("a name that is not UTF-8 gave a list: %+v", f)
	}
	if !errors.Is(err, errBadSocketName) || !strings.Contains(err.Error(), "bad") {
		t.Errorf("the error does not name the socket: %v", err)
	}
}

// A socket whose GetInfo answer has no org.varlink.service, or no interfaces
// at all, is hidden with a reason, not kept: no Varlink service lacks that
// interface, and a kept socket without it would make the file one the helper
// refuses (chosen; not in the spec, which judges only by the five allowed
// interfaces).
func TestJudgeVarlinkHidesAnswerWithoutTheServiceInterface(t *testing.T) {
	dir := t.TempDir()
	rd := filepath.Join(dir, "resolve")
	if err := os.Mkdir(rd, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeVarlink(t, filepath.Join(rd, "a-none"), `{"parameters":{"interfaces":[]}}`)
	fakeVarlink(t, filepath.Join(rd, "b-allowed-only"), `{"parameters":{"interfaces":["io.systemd","io.systemd.Resolve"]}}`)
	fakeVarlink(t, filepath.Join(rd, "c-null"), `{"parameters":{"interfaces":null}}`)
	fakeVarlink(t, filepath.Join(rd, "d-good"), infoGood)
	f, err := JudgeVarlink(dir, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Kept) != 1 || f.Kept[0].Path != filepath.Join(rd, "d-good") || len(f.Hidden) != 3 {
		t.Fatalf("%+v", f)
	}
	for _, h := range f.Hidden {
		if h.Reason != VarlinkReasonNoAnswer && h.Reason != VarlinkReasonInterface {
			t.Errorf("%+v has no reason", h)
		}
	}
	// Every kept socket has the interface the file requires.
	for _, k := range f.Kept {
		if !slices.Contains(k.Interfaces, "org.varlink.service") {
			t.Errorf("kept without it: %+v", k)
		}
	}
}

// What the unit's tmpfs over /run/systemd covers is not there for the helper,
// so a socket outside the folders the unit shows is on no list, whatever it
// serves (the journal's own Varlink socket among them: only its three plain
// sockets are bound back); one under the resolver's folder is judged as before.
func TestJudgeVarlinkLeavesWhatTheTmpfsCovers(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"userdb", "resolve", "journal", "other"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fakeVarlink(t, filepath.Join(dir, "io.systemd.Manager"), infoBad)
	fakeVarlink(t, filepath.Join(dir, "userdb", "io.systemd.DynamicUser"), infoBad)
	fakeVarlink(t, filepath.Join(dir, "other", "x"), infoBad)
	fakeVarlink(t, filepath.Join(dir, "userdb", "io.systemd.Multiplexer"), infoGood)
	fakeVarlink(t, filepath.Join(dir, "resolve", "io.systemd.Resolve"), infoGood)
	fakeVarlink(t, filepath.Join(dir, "resolve", "io.systemd.Resolve.Monitor"), infoBad)
	fakeVarlink(t, filepath.Join(dir, "journal", "io.systemd.journal"), infoBad)
	f, err := JudgeVarlink(dir, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Kept) != 1 || f.Kept[0].Path != filepath.Join(dir, "resolve", "io.systemd.Resolve") ||
		len(f.Hidden) != 1 || f.Hidden[0].Path != filepath.Join(dir, "resolve", "io.systemd.Resolve.Monitor") {
		t.Errorf("%+v", f)
	}
}
