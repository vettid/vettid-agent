//go:build linux

package runhelper

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// resolverFx is a resolver check over files of the test's own, owned by the
// test's account, which stands for the resolver's.
type resolverFx struct {
	r     *ResolverCheck
	dir   string
	owner uint32
	logs  int
	nlink map[string]int // a link count to say for a path (the bound file replaced)
}

// setNlink sets the link count whatever the type of the field is on this
// architecture.
func setNlink(st *unix.Stat_t, n int) {
	st.Nlink -= st.Nlink
	for i := 0; i < n; i++ {
		st.Nlink++
	}
}

func newResolverFx(t *testing.T) *resolverFx {
	t.Helper()
	d := t.TempDir()
	f := &resolverFx{dir: d, owner: uint32(os.Getuid()), nlink: map[string]int{}}
	f.r = &ResolverCheck{
		Files:  []string{filepath.Join(d, "stub-resolv.conf"), filepath.Join(d, "resolv.conf")},
		Marker: filepath.Join(d, "marker"),
		Owner:  func() (uint32, bool) { return f.owner, true },
		Log:    func(string, ...any) { f.logs++ },
		lstat: func(p string, st *unix.Stat_t) error {
			if err := unix.Lstat(p, st); err != nil {
				return err
			}
			if n, ok := f.nlink[p]; ok {
				setNlink(st, n)
			}
			return nil
		},
	}
	for _, p := range f.r.Files {
		if err := os.WriteFile(p, []byte("nameserver 127.0.0.53\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func TestResolverCheckGoesAheadWhenTheFilesAreThere(t *testing.T) {
	f := newResolverFx(t)
	if got := f.r.Judge(); got != ResolverOK {
		t.Errorf("%q", got)
	}
}

// Each file with a link count of 0 (replaced by a rename since the unit bound
// it) restarts the helper, whichever it is; the count of 1 or more does not.
func TestResolverCheckLinkCountZeroRestarts(t *testing.T) {
	for i := range []int{0, 1} {
		f := newResolverFx(t)
		f.nlink[f.r.Files[i]] = 0
		if got := f.r.Judge(); got != ResolverRestart || f.logs == 0 {
			t.Errorf("file %d: %q (logged %d)", i, got, f.logs)
		}
		f.nlink[f.r.Files[i]] = 1
		if got := f.r.Judge(); got != ResolverOK {
			t.Errorf("file %d with a name: %q", i, got)
		}
	}
}

// What is bound is judged for its type and owner too: a link, a folder or
// another account's file is not given to runs.
func TestResolverCheckTypeOwnerAndMode(t *testing.T) {
	for name, prep := range map[string]func(f *resolverFx, p string){
		"a link":            func(f *resolverFx, p string) { os.Remove(p); os.Symlink("/etc/passwd", p) },
		"a folder":          func(f *resolverFx, p string) { os.Remove(p); os.Mkdir(p, 0o755) },
		"another owner":     func(f *resolverFx, p string) { f.owner++ },
		"group writable":    func(f *resolverFx, p string) { os.Chmod(p, 0o664) },
		"others writable":   func(f *resolverFx, p string) { os.Chmod(p, 0o646) },
		"a fifo":            func(f *resolverFx, p string) { os.Remove(p); unix.Mkfifo(p, 0o644) },
		"a socket":          func(f *resolverFx, p string) { os.Remove(p); unix.Mknod(p, unix.S_IFSOCK|0o644, 0) },
		"the second is bad": nil,
	} {
		for i := range []int{0, 1} {
			if prep == nil {
				continue
			}
			f := newResolverFx(t)
			prep(f, f.r.Files[i])
			if got := f.r.Judge(); got != ResolverUnsafe {
				t.Errorf("%s, file %d: %q", name, i, got)
			}
		}
	}
	// No resolver account: root's is the owner, which a test's own account is
	// not (unless it is root, which then passes: nothing to say).
	f := newResolverFx(t)
	f.r.Owner = func() (uint32, bool) { return 0, false }
	if os.Getuid() != 0 {
		if got := f.r.Judge(); got != ResolverUnsafe {
			t.Errorf("no account, not root's: %q", got)
		}
	}
}

// A file that is not there restarts the helper once: the marker says it did,
// and the helper then goes ahead as it would without the check, however often
// it is asked; the marker goes once both files are there.
func TestResolverCheckMissingRestartsOnceAndNeverInALoop(t *testing.T) {
	f := newResolverFx(t)
	os.Remove(f.r.Files[1])
	if got := f.r.Judge(); got != ResolverRestart {
		t.Fatalf("the first: %q", got)
	}
	if _, err := os.Lstat(f.r.Marker); err != nil {
		t.Fatalf("no marker: %v", err)
	}
	for i := 0; i < 5; i++ { // the new helpers, and the new requests
		if got := f.r.Judge(); got != ResolverOK {
			t.Fatalf("the %dth after: %q", i+2, got)
		}
	}
	// The file comes: the marker goes, and a later absence is a new case.
	os.WriteFile(f.r.Files[1], []byte("x\n"), 0o644)
	if got := f.r.Judge(); got != ResolverOK {
		t.Errorf("both there: %q", got)
	}
	if _, err := os.Lstat(f.r.Marker); err == nil {
		t.Error("the marker stayed with both files there")
	}
	os.Remove(f.r.Files[0])
	if got := f.r.Judge(); got != ResolverRestart {
		t.Errorf("missing again: %q", got)
	}
}

// With no marker to make, the helper cannot tell it has tried: it does not
// restart (so it can never loop).
func TestResolverCheckMissingWithNoMarkerFolderGoesAhead(t *testing.T) {
	f := newResolverFx(t)
	os.Remove(f.r.Files[0])
	f.r.Marker = filepath.Join(f.dir, "nofolder", "marker")
	if got := f.r.Judge(); got != ResolverOK {
		t.Errorf("%q", got)
	}
	// A marker that is a link is not written through.
	f.r.Marker = filepath.Join(f.dir, "m2")
	os.Symlink(filepath.Join(f.dir, "target"), f.r.Marker)
	if got := f.r.Judge(); got != ResolverOK {
		t.Errorf("a marker that is a link: %q", got)
	}
	if _, err := os.Lstat(filepath.Join(f.dir, "target")); err == nil {
		t.Error("the marker was written through a link")
	}
}

// resolverHelper is a helper with a resolver check that says what the test
// sets.
func resolverHelper(t *testing.T, say *string) *Helper {
	t.Helper()
	f := newResolverFx(t)
	h := testHelper(t)
	h.cfg.Resolver = f.r
	f.r.Files = []string{filepath.Join(f.dir, "x")}
	f.r.Owner = func() (uint32, bool) { return 0, false }
	f.r.lstat = func(p string, st *unix.Stat_t) error {
		switch *say {
		case ResolverRestart:
			*st = unix.Stat_t{Mode: unix.S_IFREG | 0o644}
		case ResolverUnsafe:
			*st = unix.Stat_t{Mode: unix.S_IFLNK | 0o777}
			setNlink(st, 1)
		default:
			*st = unix.Stat_t{Mode: unix.S_IFREG | 0o644}
			setNlink(st, 1)
		}
		return nil
	}
	return h
}

// A start that finds a file replaced is answered with helper_restart and
// `ended` and the connection is closed; nothing of it is admitted, and the
// helper exits whether its slots are clean or not.
func TestStartFindingAReplacedResolverFileEndsTheHelper(t *testing.T) {
	beforeSealExec(t)
	say := ResolverRestart
	h := resolverHelper(t, &say)
	c := serve(t, h)
	id, _ := NewRunID()
	startFor(t, c, id)
	seen := readUntil(t, c, TypeEnded)
	if len(seen) != 2 || seen[0].Type != TypeError || seen[0].ErrorCode() != CodeHelperRestart || seen[0].Run != id || seen[1].Clean == nil || !*seen[1].Clean {
		t.Fatalf("%+v", seen)
	}
	if _, _, err := c.Read(); err == nil {
		t.Error("the connection stayed open")
	}
	if !h.restart.Load() {
		t.Error("the helper does not exit")
	}
	if h.slots[0].busy || h.slots[1].busy {
		t.Error("a slot was taken")
	}
}

// Over a Serve loop: the helper exits after the connection, with a slot out
// of use as well (the restart is not a clean-slots exit).
func TestServeExitsAfterARestartAnswer(t *testing.T) {
	beforeSealExec(t)
	say := ResolverRestart
	h := resolverHelper(t, &say)
	h.slots[1].reasons = []string{ReasonKeys}
	h.cfg.Cleaners[1].Keys = func() bool { return false }
	h.cfg.Svc.ConnectorUID = uint32(os.Getuid())
	l := listenUnix(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() { done <- h.Serve(ctx, l) }()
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
	id, _ := NewRunID()
	startFor(t, c, id)
	readUntil(t, c, TypeEnded)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the helper did not exit")
	}
}

// A file that is not what resolved makes refuses the run only: the helper
// stays, and the connection with it.
func TestStartFindingAnUnsafeResolverFileRefusesOnly(t *testing.T) {
	beforeSealExec(t)
	say := ResolverUnsafe
	h := resolverHelper(t, &say)
	c := serve(t, h)
	id, _ := NewRunID()
	startFor(t, c, id)
	seen := readUntil(t, c, TypeEnded)
	if len(seen) != 2 || seen[0].ErrorCode() != CodeResolverFiles {
		t.Fatalf("%+v", seen)
	}
	if h.restart.Load() {
		t.Error("the helper exits for an unsafe file")
	}
	// And the connection still takes a request.
	say = ResolverOK
	id2, _ := NewRunID()
	startFor(t, c, id2)
	m, _, err := c.Read()
	if err != nil || m.Type == TypeError && m.ErrorCode() == CodeResolverFiles {
		t.Errorf("after the file is fine: %+v %v", m, err)
	}
}
