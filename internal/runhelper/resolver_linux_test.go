//go:build linux

package runhelper

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type copyFx struct {
	r         *ResolverCopy
	view, dir string
	logs      []string
	mu        sync.Mutex
}

// newCopyFx is a copier over folders of the test's own, owned by the test's
// user: the files' owner and the folder's are this uid.
func newCopyFx(t *testing.T) *copyFx {
	t.Helper()
	root := t.TempDir()
	f := &copyFx{view: filepath.Join(root, "view"), dir: filepath.Join(root, "copy")}
	for _, d := range []string{f.view, f.dir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	uid := uint32(os.Getuid())
	f.r = &ResolverCopy{View: f.view, Dir: f.dir, Owner: func() (uint32, bool) { return uid, true }, DirUID: uid, dirfd: -1,
		Log: func(msg string, a ...any) { f.mu.Lock(); f.logs = append(f.logs, msg); f.mu.Unlock() }}
	t.Cleanup(f.r.Close)
	return f
}

func (f *copyFx) put(t *testing.T, name, content string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(f.view, name)
	os.Remove(p)
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func (f *copyFx) got(name string) (string, bool) {
	b, err := os.ReadFile(filepath.Join(f.dir, name))
	return string(b), err == nil
}

func (f *copyFx) nlogs() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.logs) }

// The copy folder is the helper's to make readable: systemd makes it 0700 and
// the helper makes it 0755 when it starts, before any run exists (the helper
// starts them, and none before it serves). Until then nothing is copied.
func TestResolverCopyFolderIs0700UntilPrepareAndNothingIsCopiedBefore(t *testing.T) {
	f := newCopyFx(t)
	f.put(t, "resolv.conf", "nameserver 1.1.1.1\n", 0o644)
	if st, _ := os.Stat(f.dir); st.Mode().Perm() != 0o700 {
		t.Fatalf("the folder is %v before the helper starts", st.Mode().Perm())
	}
	if code := f.r.Refresh(); code != "" {
		t.Fatal(code)
	}
	if _, ok := f.got("resolv.conf"); ok {
		t.Error("a copy was made before Prepare")
	}
	if st, _ := os.Stat(f.dir); st.Mode().Perm() != 0o700 {
		t.Errorf("Refresh changed the mode to %v", st.Mode().Perm())
	}
	f.r.Prepare()
	if st, _ := os.Stat(f.dir); st.Mode().Perm() != 0o755 {
		t.Errorf("the folder is %v after Prepare", st.Mode().Perm())
	}
	f.r.Refresh()
	if c, ok := f.got("resolv.conf"); !ok || c != "nameserver 1.1.1.1\n" {
		t.Errorf("%q %v", c, ok)
	}
}

// A folder that is not a directory of the owner it must have, or is a link, or
// can't be opened: the copies are left out, the mode stays, it is logged.
func TestResolverCopyPrepareRefusalsLeaveTheCopiesOut(t *testing.T) {
	f := newCopyFx(t)
	f.put(t, "resolv.conf", "x\n", 0o644)
	f.r.DirUID++
	f.r.Prepare()
	f.r.Refresh()
	if _, ok := f.got("resolv.conf"); ok || f.nlogs() == 0 {
		t.Errorf("a folder of another owner: copied %v, logs %d", ok, f.nlogs())
	}
	if st, _ := os.Stat(f.dir); st.Mode().Perm() != 0o700 {
		t.Errorf("the mode was changed to %v", st.Mode().Perm())
	}
	f.r.DirUID--
	link := filepath.Join(t.TempDir(), "l")
	os.Symlink(f.dir, link)
	f.r.Dir = link
	n := f.nlogs()
	f.r.Prepare()
	f.r.Refresh()
	if _, ok := f.got("resolv.conf"); ok || f.nlogs() == n {
		t.Errorf("a link as the folder: copied %v", ok)
	}
	f.r.Dir = filepath.Join(f.dir, "nothing")
	n = f.nlogs()
	f.r.Prepare()
	if f.nlogs() == n {
		t.Error("a folder that is not there was not logged")
	}
}

// Both files are copied as they are, 0644 whatever the umask, by a rename of a
// temporary file of its own; no temporary file stays.
func TestResolverCopyCopiesBothAsTheyAre(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	f := newCopyFx(t)
	stub, res := "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch ~.\n", "nameserver 192.168.5.2\n# a comment \x01 and odd bytes \xff\n"
	f.put(t, "stub-resolv.conf", stub, 0o644)
	f.put(t, "resolv.conf", res, 0o644)
	f.r.Prepare()
	if code := f.r.Refresh(); code != "" {
		t.Fatal(code)
	}
	for name, want := range map[string]string{"stub-resolv.conf": stub, "resolv.conf": res} {
		if c, ok := f.got(name); !ok || c != want {
			t.Errorf("%s: %q", name, c)
		}
		if st, _ := os.Stat(filepath.Join(f.dir, name)); st.Mode().Perm() != 0o644 {
			t.Errorf("%s is %v", name, st.Mode().Perm())
		}
	}
	des, _ := os.ReadDir(f.dir)
	if len(des) != 2 {
		t.Errorf("%d entries in the copy folder", len(des))
	}
	// A new content is copied at the next start; a file that is gone has its
	// copy removed, and one that appears later is copied.
	f.put(t, "resolv.conf", "nameserver 9.9.9.9\n", 0o644)
	os.Remove(filepath.Join(f.view, "stub-resolv.conf"))
	f.r.Refresh()
	if c, _ := f.got("resolv.conf"); c != "nameserver 9.9.9.9\n" {
		t.Errorf("%q", c)
	}
	if _, ok := f.got("stub-resolv.conf"); ok {
		t.Error("the copy of a file that is gone stayed")
	}
	f.put(t, "stub-resolv.conf", "nameserver 127.0.0.53\n", 0o644)
	f.r.Refresh()
	if c, ok := f.got("stub-resolv.conf"); !ok || c != "nameserver 127.0.0.53\n" {
		t.Errorf("%q %v", c, ok)
	}
}

// The one link: stub-resolv.conf -> resolv.conf, by the exact text of the link;
// it is copied from resolv.conf. Anything else is not copied.
func TestResolverCopyTheOneLink(t *testing.T) {
	f := newCopyFx(t)
	f.put(t, "resolv.conf", "nameserver 8.8.8.8\n", 0o644)
	f.r.Prepare()
	stub := filepath.Join(f.view, "stub-resolv.conf")
	for target, want := range map[string]bool{
		"resolv.conf":                            true,
		"./resolv.conf":                          false,
		"/run/systemd/resolve/resolv.conf":       false,
		"../view/resolv.conf":                    false,
		"other":                                  false,
		"resolv.conf/":                           false,
		"resolv.conf ":                           false,
		"/etc/shadow":                            false,
		strings.Repeat("a", 100) + "resolv.conf": false,
	} {
		os.Remove(stub)
		if err := os.Symlink(target, stub); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(f.dir, "stub-resolv.conf"), []byte("old"), 0o644)
		f.r.Refresh()
		c, ok := f.got("stub-resolv.conf")
		if want && (!ok || c != "nameserver 8.8.8.8\n") || !want && ok {
			t.Errorf("link to %q: copied %v %q", target, ok, c)
		}
	}
	// resolv.conf itself as a link is not followed.
	os.Remove(stub)
	os.Remove(filepath.Join(f.view, "resolv.conf"))
	os.WriteFile(filepath.Join(f.view, "real"), []byte("nameserver 6.6.6.6\n"), 0o644)
	os.Symlink("real", filepath.Join(f.view, "resolv.conf"))
	f.r.Refresh()
	if _, ok := f.got("resolv.conf"); ok {
		t.Error("resolv.conf as a link was copied")
	}
}

// Each file is judged on the descriptor it is read from: a regular file of the
// owner it must have, not writable by group or others, at most 64 KiB. A bad
// one is not copied and its old copy is taken away; the run goes on (Refresh
// refuses nothing), and it is logged once.
func TestResolverCopyJudgesTheDescriptor(t *testing.T) {
	f := newCopyFx(t)
	f.r.Prepare()
	good := "nameserver 1.2.3.4\n"
	try := func(what string, set func(), wantCopy bool) {
		t.Helper()
		f.put(t, "resolv.conf", good, 0o644)
		f.r.Refresh() // an old copy there
		set()
		if code := f.r.Refresh(); code != "" {
			t.Errorf("%s: refused the run: %s", what, code)
		}
		_, ok := f.got("resolv.conf")
		if ok != wantCopy {
			t.Errorf("%s: copy there %v, want %v", what, ok, wantCopy)
		}
	}
	p := filepath.Join(f.view, "resolv.conf")
	try("good", func() {}, true)
	try("group writable", func() { os.Chmod(p, 0o664) }, false)
	try("others writable", func() { os.Chmod(p, 0o646) }, false)
	try("others can't read", func() { os.Chmod(p, 0o640) }, false)
	try("0604 is fine", func() { os.Chmod(p, 0o604) }, true)
	try("two links", func() { os.Link(p, filepath.Join(f.view, "other-name")) }, false)
	os.Remove(filepath.Join(f.view, "other-name"))
	try("another owner", func() { f.r.Owner = func() (uint32, bool) { return uint32(os.Getuid()) + 1, true } }, false)
	f.r.Owner = func() (uint32, bool) { return uint32(os.Getuid()), true }
	if os.Getuid() == 0 {
		try("no account, root's", func() { f.r.Owner = func() (uint32, bool) { return 0, false } }, true)
		f.r.Owner = func() (uint32, bool) { return 0, true }
	}
	try("a folder", func() { os.Remove(p); os.Mkdir(p, 0o755) }, false)
	os.Remove(p)
	try("a fifo", func() { os.Remove(p); unix.Mkfifo(p, 0o644) }, false)
	os.Remove(p)
	try("64 KiB", func() { os.WriteFile(p, bytes.Repeat([]byte("#"), ResolverFileMax), 0o644) }, true)
	try("64 KiB and a byte", func() { os.WriteFile(p, bytes.Repeat([]byte("#"), ResolverFileMax+1), 0o644) }, false)
	try("a link", func() { os.Remove(p); os.Symlink("/etc/hosts", p) }, false)
}

// A copy that fails (a full disk here) takes the old copy away, is logged once
// however often it is asked, and refuses nothing; when it works again the file
// is copied.
func TestResolverCopyFailedCopyRemovesTheOldOne(t *testing.T) {
	f := newCopyFx(t)
	f.put(t, "resolv.conf", "nameserver 1.1.1.1\n", 0o644)
	f.r.Prepare()
	f.r.Refresh()
	f.r.failWrite = unix.ENOSPC
	f.put(t, "resolv.conf", "nameserver 2.2.2.2\n", 0o644)
	n := f.nlogs()
	for i := 0; i < 3; i++ {
		if code := f.r.Refresh(); code != "" {
			t.Fatal(code)
		}
	}
	if _, ok := f.got("resolv.conf"); ok {
		t.Error("the old copy stayed after a failed copy")
	}
	if f.nlogs() != n+1 {
		t.Errorf("%d lines logged for the failed copy, want 1", f.nlogs()-n)
	}
	f.r.failWrite = nil
	f.r.Refresh()
	if c, _ := f.got("resolv.conf"); c != "nameserver 2.2.2.2\n" {
		t.Errorf("%q", c)
	}
}

// Starts at once, in the two slots, and the copiers of two pairings: each
// write is by a temporary name of its own, then a rename, so every copy read
// meanwhile is whole, and none is left half-written or behind.
func TestResolverCopyConcurrentStartsAndTwoPairings(t *testing.T) {
	a, b := newCopyFx(t), newCopyFx(t)
	b.r.View = a.view // two pairings read the one folder of resolved
	a.put(t, "resolv.conf", "nameserver 1.1.1.1\n", 0o644)
	a.r.Prepare()
	b.r.Prepare()
	versions := []string{"nameserver 1.1.1.1\n", "nameserver 2.2.2.2\nsearch example.org\n"}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for _, r := range []*ResolverCopy{a.r, a.r, b.r, b.r} { // the same copier twice: two slots
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				r.Refresh()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			// As resolved does it: a new file, renamed over the old.
			tmp := filepath.Join(a.view, ".new")
			_ = os.WriteFile(tmp, []byte(versions[i%2]), 0o644)
			_ = os.Chmod(tmp, 0o644)
			_ = os.Rename(tmp, filepath.Join(a.view, "resolv.conf"))
		}
	}()
	bad := 0
	for i := 0; i < 2000; i++ {
		for _, f := range []*copyFx{a, b} {
			if c, ok := f.got("resolv.conf"); ok && c != versions[0] && c != versions[1] {
				bad++
			}
		}
	}
	// Let the writers finish, then stop the file's changes.
	close(stop)
	wg.Wait()
	if bad > 0 {
		t.Errorf("%d reads of a copy that was not whole", bad)
	}
	for _, f := range []*copyFx{a, b} {
		if f.nlogs() != 0 {
			t.Errorf("a copy failed while starts were at once: %v", f.logs)
		}
		f.r.Refresh()
		des, _ := os.ReadDir(f.dir)
		for _, d := range des {
			if d.Name() != "resolv.conf" {
				t.Errorf("%s left in the copy folder", d.Name())
			}
		}
	}
}

// The kept sockets must be sockets where they are there: a file, a folder or
// a link of any kind in the place of one refuses the run; a socket or nothing
// does not. (A socket that resolved made again after the unit's start is dead
// and is a limit: nothing here can tell.)
func TestResolverCopyKeptMustBeASocket(t *testing.T) {
	f := newCopyFx(t)
	sock := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	reg := filepath.Join(t.TempDir(), "reg")
	os.WriteFile(reg, nil, 0o600)
	dir := t.TempDir()
	lnk := filepath.Join(t.TempDir(), "lnk")
	os.Symlink(sock, lnk) // a link to a socket is a link, not a socket
	f.r.Prepare()
	f.put(t, "resolv.conf", "x\n", 0o644)
	for _, c := range []struct {
		kept []string
		want string
	}{
		{[]string{sock}, ""},
		{[]string{filepath.Join(t.TempDir(), "absent")}, ""},
		{[]string{reg}, CodeKeptSocket},
		{[]string{dir}, CodeKeptSocket},
		{[]string{lnk}, CodeKeptSocket},
		{[]string{sock, reg}, CodeKeptSocket},
		{[]string{filepath.Join(t.TempDir(), strings.Repeat("x", 300))}, CodeKeptSocket}, // lstat fails with ENAMETOOLONG: a doubt
		{[]string{filepath.Join(reg, "below")}, ""},                                      // ENOTDIR: absent
	} {
		f.r.Kept = c.kept
		if got := f.r.Refresh(); got != c.want {
			t.Errorf("%v: %q, want %q", c.kept, got, c.want)
		}
	}
}

// A start is preceded by the copy: the files are in the copy folder when the
// helper looks at the request, and a kept socket that is not a socket refuses
// the start (the connection stays, and a later start goes on).
func TestStartCopiesTheFilesAndRefusesAKeptThatIsNotASocket(t *testing.T) {
	beforeSealExec(t)
	f := newCopyFx(t)
	f.put(t, "resolv.conf", "nameserver 4.4.4.4\n", 0o644)
	f.r.Prepare()
	reg := filepath.Join(t.TempDir(), "kept")
	os.WriteFile(reg, nil, 0o600)
	f.r.Kept = []string{reg}
	h := testHelper(t)
	h.cfg.Resolver = f.r
	c := serve(t, h)
	id, _ := NewRunID()
	startFor(t, c, id)
	seen := readUntil(t, c, TypeEnded)
	if len(seen) != 2 || seen[0].Type != TypeError || seen[0].ErrorCode() != CodeKeptSocket || seen[0].Run != id || seen[1].Clean == nil || !*seen[1].Clean {
		t.Fatalf("%+v", seen)
	}
	if c, ok := f.got("resolv.conf"); !ok || c != "nameserver 4.4.4.4\n" {
		t.Errorf("the files are copied for a start that is refused too (the programs of an administrator check need them): %q %v", c, ok)
	}
	f.mu.Lock()
	named := len(f.logs) == 1 && strings.Contains(f.logs[0], reg)
	f.mu.Unlock()
	if !named {
		t.Errorf("the journal line does not name the path %s: %q", reg, f.logs)
	}
	h.mu.Lock()
	taken := h.slots[0].busy || h.slots[1].busy
	h.mu.Unlock()
	if taken {
		t.Error("a slot was taken")
	}
	os.Remove(reg)
	id2, _ := NewRunID()
	startFor(t, c, id2)
	if m, _, err := c.Read(); err != nil || m.Type == TypeError && m.ErrorCode() == CodeKeptSocket {
		t.Errorf("after the kept socket is gone: %+v %v", m, err)
	}
	if got, ok := f.got("resolv.conf"); !ok || got != "nameserver 4.4.4.4\n" {
		t.Errorf("the copy at the start: %q %v", got, ok)
	}
}

// The administrator check's own programs (sudo looks up this computer's name)
// read the resolver's files too: they are in the runs' folder when the check
// is asked, for a run start and for a proxy opening, before any run.
func TestResolverCopyIsThereWhenTheAdministratorCheckIsAsked(t *testing.T) {
	f := newCopyFx(t)
	f.put(t, "resolv.conf", "nameserver 5.5.5.5\n", 0o644)
	f.r.Prepare()
	h := testHelper(t)
	h.cfg.Resolver = f.r
	for _, proxy := range []bool{false, true} {
		os.Remove(filepath.Join(f.dir, "resolv.conf"))
		seen := false
		h.cfg.Admin = func(uint32) AdminResult {
			_, seen = f.got("resolv.conf")
			return AdminResult{Result: AdminClear}
		}
		h.cfg.AdminProxy = h.cfg.Admin
		h.admin(proxy)
		if !seen {
			t.Errorf("proxy=%v: no copy when the check was asked", proxy)
		}
		os.Remove(filepath.Join(f.dir, "resolv.conf"))
		seen = false
		h.askMerged(proxy, "")
		if !seen {
			t.Errorf("askMerged proxy=%v: no copy when the check was asked", proxy)
		}
	}
}

// A start refused for a kept socket that is not one goes the way of every
// refusal of `admit`: with the id of a run that is going it is refused with
// `error` only, so the going run's own `ended` is the only one; with a new id
// it is refused with `error` and `ended`.
func TestKeptSocketRefusalDoesNotEndAGoingID(t *testing.T) {
	beforeSealExec(t)
	f := newCopyFx(t)
	f.r.Prepare()
	reg := filepath.Join(t.TempDir(), "kept")
	os.WriteFile(reg, nil, 0o600)
	f.r.Kept = []string{reg}
	h := testHelper(t)
	h.cfg.Resolver = f.r
	release := make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	defer free()
	h.cfg.Admin = func(uint32) AdminResult { <-release; return AdminResult{Result: AdminClear, Gen: 1} }
	c := serve(t, h)
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	going, _ := NewRunID()
	if err := c.Send(Message{Type: TypeCheck, Run: going}); err != nil {
		t.Fatal(err)
	}
	startFor(t, c, going)
	if m, _, err := c.Read(); err != nil || m.Type != TypeError || m.Run != going {
		t.Fatalf("a start with the going id: %+v %v", m, err)
	}
	free()
	// The next message is the going check's own answer: no `ended` came
	// before it for the id that is going.
	if m, _, err := c.Read(); err != nil || m.Type != TypeAdmin || m.Run != going {
		t.Fatalf("the going check's answer: %+v %v", m, err)
	}
	fresh, _ := NewRunID()
	startFor(t, c, fresh)
	m1, _, e1 := c.Read()
	m2, _, e2 := c.Read()
	if e1 != nil || e2 != nil || m1.Type != TypeError || m1.ErrorCode() != CodeKeptSocket || m1.Run != fresh ||
		m2.Type != TypeEnded || m2.Run != fresh || m2.Clean == nil || !*m2.Clean {
		t.Fatalf("a new id: %+v %v / %+v %v", m1, e1, m2, e2)
	}
}

// A refusal for a kept socket does not skip the copy.
func TestResolverCopyKeptRefusalDoesNotSkipTheCopy(t *testing.T) {
	f := newCopyFx(t)
	f.put(t, "resolv.conf", "nameserver 5.5.5.5\n", 0o644)
	f.r.Prepare()
	reg := filepath.Join(t.TempDir(), "kept")
	os.WriteFile(reg, nil, 0o600)
	f.r.Kept = []string{reg}
	if code := f.r.Refresh(); code != CodeKeptSocket {
		t.Fatalf("%q", code)
	}
	if c, ok := f.got("resolv.conf"); !ok || c != "nameserver 5.5.5.5\n" {
		t.Errorf("%q %v", c, ok)
	}
}

// A kept name that is a link to another socket is a link in the view, which
// shows the folder as it is, though the bind in the unit follows it.
func TestResolverCopyKeptLinkInTheViewRefuses(t *testing.T) {
	f := newCopyFx(t)
	f.r.Prepare()
	other := filepath.Join(t.TempDir(), "other")
	l, err := net.Listen("unix", other)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	kept := filepath.Join(t.TempDir(), "io.systemd.Resolve")
	k, err := net.Listen("unix", kept)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	f.r.Kept = []string{kept}
	if code := f.r.Refresh(); code != "" { // no name in the view: absent
		t.Fatalf("absent in the view: %q", code)
	}
	v := filepath.Join(f.view, "io.systemd.Resolve")
	if err := os.Symlink(other, v); err != nil {
		t.Fatal(err)
	}
	if code := f.r.Refresh(); code != CodeKeptSocket {
		t.Errorf("a link in the view: %q", code)
	}
	os.Remove(v)
	if err := unix.Mknod(v, unix.S_IFSOCK|0o644, 0); err != nil {
		t.Fatal(err)
	}
	if code := f.r.Refresh(); code != "" {
		t.Errorf("a socket in the view: %q", code)
	}
}

// The temporary file is 0600 until it is written completely, 0644 after; no
// name of it is left, not after a copy that fails either; and a name left by a
// helper that was killed is removed when the helper starts.
func TestResolverCopyTemporaryFileModeAndNoneLeft(t *testing.T) {
	f := newCopyFx(t)
	f.put(t, "resolv.conf", "nameserver 6.6.6.6\n", 0o644)
	left := filepath.Join(f.dir, ".resolv.conf.00ff00ff00ff00ff.tmp")
	if err := os.WriteFile(left, []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(f.dir, ".keep")
	os.WriteFile(keep, nil, 0o600)
	f.r.Prepare()
	if _, err := os.Lstat(left); err == nil {
		t.Error("a leftover temporary name stayed after the helper's start")
	}
	if _, err := os.Lstat(keep); err != nil {
		t.Errorf("a name that is not a temporary one was removed: %v", err)
	}
	var seen os.FileMode
	var fail error
	f.r.afterWrite = func(tmp string) error {
		st, err := os.Stat(filepath.Join(f.dir, tmp))
		if err != nil {
			t.Error(err)
			return nil
		}
		seen = st.Mode().Perm()
		return fail
	}
	f.r.Refresh()
	if seen != 0o600 {
		t.Errorf("the temporary file is %v while it is written", seen)
	}
	if st, _ := os.Stat(filepath.Join(f.dir, "resolv.conf")); st.Mode().Perm() != 0o644 {
		t.Errorf("the copy is %v", st.Mode().Perm())
	}
	fail = unix.ENOSPC
	f.r.Refresh()
	des, _ := os.ReadDir(f.dir)
	for _, de := range des {
		if strings.HasSuffix(de.Name(), ".tmp") {
			t.Errorf("%s is left after a copy that failed", de.Name())
		}
	}
}

// A file that was bad is logged once; when a good copy is made the key is
// cleared, so the same trouble later is logged again.
func TestResolverCopyLogKeyIsClearedAfterAGoodCopy(t *testing.T) {
	f := newCopyFx(t)
	f.r.Prepare()
	p := filepath.Join(f.view, "resolv.conf")
	f.put(t, "resolv.conf", "nameserver 1.1.1.1\n", 0o644)
	os.Chmod(p, 0o666)
	f.r.Refresh()
	f.r.Refresh()
	if f.nlogs() != 1 {
		t.Fatalf("%d lines for a file that stays bad", f.nlogs())
	}
	os.Chmod(p, 0o644)
	f.r.Refresh()
	if f.nlogs() != 1 {
		t.Fatalf("the good copy logged: %d", f.nlogs())
	}
	os.Chmod(p, 0o666)
	f.r.Refresh()
	if f.nlogs() != 2 {
		t.Errorf("the same trouble again was not logged: %d lines", f.nlogs())
	}
}

// A source file that grows after it was judged: the limit holds on what is
// read, and what is copied is what was read, or nothing.
func TestResolverCopyFileGrowingAfterFstat(t *testing.T) {
	f := newCopyFx(t)
	f.r.Prepare()
	p := filepath.Join(f.view, "resolv.conf")
	for _, c := range []struct {
		to     int
		wantIn bool
	}{{ResolverFileMax + 1, false}, {10 * ResolverFileMax, false}, {ResolverFileMax, true}} {
		f.put(t, "resolv.conf", "nameserver 1.1.1.1\n", 0o644)
		f.r.Refresh() // an old copy there
		body := bytes.Repeat([]byte("#"), c.to)
		f.r.afterFstat = func() {
			if err := os.WriteFile(p, body, 0o644); err != nil {
				t.Error(err)
			}
		}
		f.r.Refresh()
		f.r.afterFstat = nil
		got, ok := f.got("resolv.conf")
		switch {
		case c.wantIn && (!ok || got != string(body)):
			t.Errorf("grown to %d: copy %d bytes there %v", c.to, len(got), ok)
		case !c.wantIn && ok:
			t.Errorf("grown to %d: a copy of %d bytes was made", c.to, len(got))
		}
	}
}

// A source with no folder at all while resolv.conf leads into resolved's: said
// once.
func TestResolverCopyNoFolderWhereResolvConfLeadsThereIsLogged(t *testing.T) {
	f := newCopyFx(t)
	os.RemoveAll(f.view)
	rc := filepath.Join(t.TempDir(), "resolv.conf")
	os.Symlink("../run/systemd/resolve/stub-resolv.conf", rc)
	f.r.ResolvConf = rc
	f.r.Prepare()
	f.r.Refresh()
	f.r.Refresh()
	if f.nlogs() != 1 {
		t.Errorf("%d lines for a folder that is not there", f.nlogs())
	}
	os.Remove(rc)
	os.WriteFile(rc, nil, 0o644)
	f2 := newCopyFx(t)
	os.RemoveAll(f2.view)
	f2.r.ResolvConf = rc
	f2.r.Prepare()
	f2.r.Refresh()
	if f2.nlogs() != 0 {
		t.Errorf("logged where resolv.conf does not lead into resolved: %v", f2.logs)
	}
}
