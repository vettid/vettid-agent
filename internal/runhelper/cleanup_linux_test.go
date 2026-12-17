//go:build linux

package runhelper

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// A fake /proc with the given processes' Uid lines.
func fakeProc(t *testing.T, procs map[int]string) string {
	t.Helper()
	dir := t.TempDir()
	for pid, uids := range procs {
		d := filepath.Join(dir, strconv.Itoa(pid))
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
		body := "Name:\tx\nUid:\t" + uids + "\nGid:\t0\t0\t0\t0\n"
		if err := os.WriteFile(filepath.Join(d, "status"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// A non-process entry.
	_ = os.Mkdir(filepath.Join(dir, "sys"), 0o755)
	return dir
}

// testCleaner has every place pointing at an empty folder of its own, so
// a test changes only the one it is about.
func testCleaner(t *testing.T, uid uint32) *Cleaner {
	t.Helper()
	d := t.TempDir()
	mk := func(n string) string {
		p := filepath.Join(d, n)
		if err := os.Mkdir(p, 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	return &Cleaner{
		UID: uid, Name: "r", Proc: fakeProc(t, nil), TempDirs: []string{mk("tmp"), mk("vtmp"), mk("shm")},
		Mqueue: mk("mq"), SysVIPC: nil, CrashDirs: []string{mk("crash")},
		CronFiles: []string{filepath.Join(d, "cron", "r")}, AtDirs: []string{mk("at")},
		LingerFile: filepath.Join(d, "linger", "r"), UserMgr: filepath.Join(d, "user", "r"),
		Keys: func() bool { return true },
		Kill: func(int, uint32) error { return nil }, Pause: func() {},
	}
}

func TestCleanSlotIsClean(t *testing.T) {
	c := testCleaner(t, uint32(os.Getuid()))
	if r := c.Run(); len(r) != 0 {
		t.Fatalf("reasons %v", r)
	}
}

func TestCleanerEndsProcessesUntilNoneIsLeft(t *testing.T) {
	c := testCleaner(t, 990)
	c.Proc = fakeProc(t, map[int]string{10: "990\t990\t990\t990", 11: "5\t5\t5\t5", 12: "990\t0\t990\t0"})
	var killed []int
	c.Kill = func(pid int, uid uint32) error {
		killed = append(killed, pid)
		// The kill takes effect: the process is gone from the next scan.
		_ = os.RemoveAll(filepath.Join(c.Proc, strconv.Itoa(pid)))
		return nil
	}
	if r := c.Run(); len(r) != 0 {
		t.Fatalf("reasons %v", r)
	}
	if fmt.Sprint(killed) != "[10 12]" && fmt.Sprint(killed) != "[12 10]" {
		t.Errorf("killed %v (never the other user's 11)", killed)
	}
}

func TestCleanerKeepsTheSlotOutWhenAProcessSurvives(t *testing.T) {
	c := testCleaner(t, 990)
	c.Proc = fakeProc(t, map[int]string{10: "990\t990\t990\t990"})
	rounds := 0
	c.Kill = func(int, uint32) error { rounds++; return nil } // never dies
	r := c.Run()
	if len(r) != 1 || r[0] != ReasonProcess || rounds != killRounds { // the sweeper and the second scan are skipped
		t.Errorf("%v after %d rounds", r, rounds)
	}
}

// A process with the uid only as its effective or file-system uid is not
// killed here, and the slot stays out of use.
func TestCleanerEffectiveOnlyProcess(t *testing.T) {
	c := testCleaner(t, 990)
	c.Proc = fakeProc(t, map[int]string{10: "0\t990\t0\t0", 11: "0\t0\t0\t990"})
	c.Kill = func(int, uint32) error { t.Error("killed a process it must not"); return nil }
	if r := c.Run(); len(r) != 1 || r[0] != ReasonProcUID {
		t.Errorf("%v", r)
	}
}

func TestCleanerUnreadableProcIsNotConfirmed(t *testing.T) {
	c := testCleaner(t, 990)
	c.Proc = filepath.Join(t.TempDir(), "absent")
	if r := c.Run(); len(r) != 1 || r[0] != ReasonUnread {
		t.Errorf("%v", r)
	}
	// A status that can't be parsed.
	c = testCleaner(t, 990)
	c.Proc = fakeProc(t, map[int]string{10: "bad"})
	if r := c.Run(); len(r) != 1 || r[0] != ReasonUnread {
		t.Errorf("%v", r)
	}
}

func TestCleanerIPC(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	hdr := "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap\n"
	clean := write("shm-clean", hdr+"         0          0   600 1 2 3 4 1000 1000 1000 1000 0 0 0 0 0\n")
	byOwner := write("shm-owner", hdr+"         0          0   600 1 2 3 4 990 1000 1000 1000 0 0 0 0 0\n")
	byCreator := write("shm-creator", hdr+"         0          0   600 1 2 3 4 1000 1000 990 1000 0 0 0 0 0\n")
	nocols := write("shm-nocols", "key shmid\n1 2\n")
	short := write("shm-short", hdr+"0 0 600\n")
	for name, tc := range map[string]struct {
		p    string
		want bool
	}{"clean": {clean, true}, "owner": {byOwner, false}, "creator": {byCreator, false}, "no columns": {nocols, false}, "short row": {short, false}, "absent": {filepath.Join(dir, "none"), true}} {
		c := testCleaner(t, 990)
		c.SysVIPC = []string{tc.p}
		if got := c.ipcAndQueues(); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestCleanerRemovesItsFilesAndOnlyItsFiles(t *testing.T) {
	uid := uint32(os.Getuid())
	c := testCleaner(t, uid)
	tmp := c.TempDirs[0]
	// Files and folders the runner owns, nested; a FIFO; a link; and one
	// that is another owner's (a root test makes that).
	_ = os.MkdirAll(filepath.Join(tmp, "a", "b"), 0o755)
	_ = os.WriteFile(filepath.Join(tmp, "a", "b", "f"), []byte("x"), 0o644)
	_ = os.WriteFile(filepath.Join(c.TempDirs[1], "g"), []byte("x"), 0o644)
	_ = os.WriteFile(filepath.Join(c.TempDirs[2], "h"), []byte("x"), 0o644)
	if err := unix.Mkfifo(filepath.Join(tmp, "fifo"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("/etc/passwd", filepath.Join(tmp, "link"))
	if !c.temps() {
		t.Fatal("not clean")
	}
	for _, d := range c.TempDirs {
		ents, _ := os.ReadDir(d)
		if len(ents) != 0 {
			t.Errorf("%s still has %d entries", d, len(ents))
		}
	}
	// A file of another owner stays, and does not keep the slot out. As
	// a user other than the runner: use a uid no file here has.
	c2 := testCleaner(t, uid+12345)
	f := filepath.Join(c2.TempDirs[0], "mine")
	_ = os.WriteFile(f, []byte("x"), 0o644)
	if !c2.temps() {
		t.Error("another owner's file kept the slot out")
	}
	if _, err := os.Stat(f); err != nil {
		t.Error("another owner's file was removed")
	}
}

// A link to a folder is not followed: what it leads to is not removed.
func TestCleanerDoesNotFollowLinks(t *testing.T) {
	uid := uint32(os.Getuid())
	c := testCleaner(t, uid)
	outside := t.TempDir()
	_ = os.WriteFile(filepath.Join(outside, "keep"), []byte("x"), 0o644)
	_ = os.Symlink(outside, filepath.Join(c.TempDirs[0], "dirlink"))
	if !c.temps() {
		t.Fatal("not clean")
	}
	if _, err := os.Stat(filepath.Join(outside, "keep")); err != nil {
		t.Error("a file behind a link was removed")
	}
}

func TestCleanerCrashAndJobs(t *testing.T) {
	uid := uint32(os.Getuid())
	// A crash report naming the uid, by owner and by name.
	c := testCleaner(t, uid)
	_ = os.WriteFile(filepath.Join(c.CrashDirs[0], "x.crash"), nil, 0o644)
	if c.crash() {
		t.Error("a file of the runner in the crash folder accepted")
	}
	c = testCleaner(t, uid+54321)
	_ = os.WriteFile(filepath.Join(c.CrashDirs[0], "core.prog."+strconv.Itoa(int(uid)+54321)+".boot.1.zst"), nil, 0o644)
	if c.crash() {
		t.Error("a core naming the uid accepted")
	}
	_ = os.WriteFile(filepath.Join(c.CrashDirs[0], "_usr_bin_prog."+strconv.Itoa(int(uid)+54321)+".crash"), nil, 0o644)
	c = testCleaner(t, uid+54321)
	_ = os.WriteFile(filepath.Join(c.CrashDirs[0], "_usr_bin_prog."+strconv.Itoa(int(uid)+54321)+".crash"), nil, 0o644)
	if c.crash() {
		t.Error("an apport report naming the uid accepted")
	}
	c = testCleaner(t, uid+54321)
	_ = os.WriteFile(filepath.Join(c.CrashDirs[0], "core.prog.1.boot.1.zst"), nil, 0o644)
	if !c.crash() {
		t.Error("another user's core kept the slot out")
	}
	// Jobs.
	for name, mutate := range map[string]func(c *Cleaner){
		"crontab": func(c *Cleaner) {
			_ = os.MkdirAll(filepath.Dir(c.CronFiles[0]), 0o755)
			_ = os.WriteFile(c.CronFiles[0], nil, 0o600)
		},
		"at job": func(c *Cleaner) { _ = os.WriteFile(filepath.Join(c.AtDirs[0], "a0001"), nil, 0o700) },
		"linger": func(c *Cleaner) {
			_ = os.MkdirAll(filepath.Dir(c.LingerFile), 0o755)
			_ = os.WriteFile(c.LingerFile, nil, 0o644)
		},
		"user manager": func(c *Cleaner) { _ = os.MkdirAll(c.UserMgr, 0o755) },
	} {
		c := testCleaner(t, uid)
		mutate(c)
		if c.jobs() {
			t.Errorf("%s accepted", name)
		}
		if r := c.Run(); !containsStr(r, ReasonJobs) {
			t.Errorf("%s: reasons %v", name, r)
		}
	}
	// An unreadable spool is not confirmed.
	c = testCleaner(t, uid)
	c.AtDirs = []string{filepath.Join(c.CronFiles[0], "notadir")}
	_ = os.MkdirAll(filepath.Dir(c.CronFiles[0]), 0o755)
	_ = os.WriteFile(c.CronFiles[0], nil, 0o600)
	_ = os.Remove(c.CronFiles[0])
	if !c.jobs() {
		t.Error("clean spools refused")
	}
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// The mqueue: a queue of the runner is unlinked; one that can't be is
// "not clean" (a test can only make the first kind: a directory entry
// owned by the test's user).
func TestCleanerMqueue(t *testing.T) {
	c := testCleaner(t, uint32(os.Getuid()))
	_ = os.WriteFile(filepath.Join(c.Mqueue, "q"), nil, 0o600)
	if !c.ipcAndQueues() {
		t.Error("a removable queue kept the slot out")
	}
	if _, err := os.Stat(filepath.Join(c.Mqueue, "q")); err == nil {
		t.Error("the queue was not removed")
	}
	_ = syscall.Getpid
	_ = strings.Join
}

func TestCleanerKeysNotConfirmedKeepsTheSlotOut(t *testing.T) {
	c := testCleaner(t, uint32(os.Getuid()))
	c.Keys = func() bool { return false }
	if r := c.Run(); len(r) != 1 || r[0] != ReasonKeys {
		t.Errorf("reasons %v", r)
	}
	c.Keys = nil
	if r := c.Run(); len(r) != 1 || r[0] != ReasonKeys {
		t.Errorf("a cleaner with no sweeper: %v", r)
	}
}

func TestKeyCount(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "ku")
	body := "    0:     5 3/3 3/1000000 54/25000000\n 1234:     9 7/7 7/200 120/20000\n"
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	for uid, want := range map[uint32]int{0: 3, 1234: 7, 77: 0} {
		if n, err := keyCount(p, uid); err != nil || n != want {
			t.Errorf("uid %d: %d %v", uid, n, err)
		}
	}
	if confirmKeys(p, 1234, 0) {
		t.Error("7 keys confirmed")
	}
	if !confirmKeys(p, 77, 0) {
		t.Error("a uid with no line not confirmed")
	}
	if confirmKeys(p, 0, 0) {
		t.Error("three keys are over the baseline of two")
	}
	os.WriteFile(p, []byte("1234: x y\n"), 0o644)
	if _, err := keyCount(p, 1234); err == nil {
		t.Error("a line that does not parse")
	}
	if confirmKeys(filepath.Join(d, "none"), 1, 0) {
		t.Error("an unreadable file confirmed")
	}
}

// A folder the runner owns that is swapped for a link between the look and
// the open (the other slot's run, or the runner's own leftover) does not
// fail the sweep: the pass is made again, the link is removed and what it
// pointed at is not touched.
func TestCleanerSweepSurvivesASwap(t *testing.T) {
	c := testCleaner(t, uint32(os.Getuid()))
	tmp := c.TempDirs[0]
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "keep"), []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tmp, "d", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := afterLook
	t.Cleanup(func() { afterLook = old })
	swapped := false
	afterLook = func(name string) {
		if name != "d" || swapped {
			return
		}
		swapped = true
		os.RemoveAll(filepath.Join(tmp, "d"))
		os.Symlink(other, filepath.Join(tmp, "d"))
	}
	if r := c.Run(); len(r) != 0 {
		t.Errorf("reasons %v", r)
	}
	if !swapped {
		t.Error("the seam did not run")
	}
	if _, err := os.Lstat(filepath.Join(tmp, "d")); !os.IsNotExist(err) {
		t.Errorf("the link is left: %v", err)
	}
	if _, err := os.Stat(filepath.Join(other, "keep")); err != nil {
		t.Error("a file behind the link was removed")
	}
}

// A slow cleanup of one slot (the sweeper, the key GC wait) does not hold
// the helper's lock: the lock is free while it runs, the slot is busy, and
// the state is written back when it ends.
func TestRetrySlotDoesNotHoldTheLock(t *testing.T) {
	c := testCleaner(t, uint32(os.Getuid()))
	entered, release := make(chan struct{}), make(chan struct{})
	c.Keys = func() bool { close(entered); <-release; return true }
	h := &Helper{}
	h.cfg.Cleaners[0] = c
	h.slots[0].reasons = []string{ReasonKeys}
	done := make(chan struct{})
	go func() { h.retrySlot(1); close(done) }()
	<-entered
	if !h.mu.TryLock() {
		t.Fatal("the helper's lock is held during the cleanup")
	}
	if !h.slots[0].busy {
		t.Error("the slot is not busy during its cleanup")
	}
	h.mu.Unlock()
	close(release)
	<-done
	if h.slots[0].busy || len(h.slots[0].reasons) != 0 {
		t.Errorf("after: busy %v reasons %v", h.slots[0].busy, h.slots[0].reasons)
	}
}

// The key sweeper runs only when no process of the runner is left: one
// still there could add keys behind it.
func TestCleanerSweeperWaitsForTheProcessesToEnd(t *testing.T) {
	c := testCleaner(t, uint32(os.Getuid()))
	c.Proc = fakeProc(t, map[int]string{4242: fmt.Sprintf("%d\t%d\t%d\t%d", c.UID, c.UID, c.UID, c.UID)})
	swept := 0
	c.Keys = func() bool { swept++; return true }
	r := c.Run()
	if len(r) != 1 || r[0] != ReasonProcess || swept != 0 {
		t.Errorf("reasons %v, sweeper runs %d", r, swept)
	}
}

// An unexpected error with the message queues is "not confirmed".
func TestCleanerMqueueErrorsAreNotConfirmed(t *testing.T) {
	c := testCleaner(t, uint32(os.Getuid()))
	f := filepath.Join(t.TempDir(), "notadir")
	_ = os.WriteFile(f, nil, 0o600)
	c.Mqueue = f // reading it as a folder fails with ENOTDIR
	if c.ipcAndQueues() {
		t.Error("an unreadable queue folder was taken as clean")
	}
	if os.Getuid() == 0 {
		return
	}
	c = testCleaner(t, uint32(os.Getuid()))
	_ = os.WriteFile(filepath.Join(c.Mqueue, "q"), nil, 0o600)
	_ = os.Chmod(c.Mqueue, 0o500) // the unlink fails
	t.Cleanup(func() { _ = os.Chmod(c.Mqueue, 0o700) })
	if c.ipcAndQueues() {
		t.Error("a queue that could not be removed was taken as clean")
	}
}

func TestIPCIDs(t *testing.T) {
	p := filepath.Join(t.TempDir(), "shm")
	body := "       key      shmid perms size cpid lpid nattch uid gid cuid cgid\n" +
		"         0          5   600 4096 1 1 0 1000 1000 1000 1000\n" +
		"         0          6   600 4096 1 1 0 0 0 1000 1000\n" +
		"         0          7   600 4096 1 1 0 0 0 0 0\n" +
		"         0          8   600 4096 1 1 0 1000 1000 0 0\n" +
		"         0          x   600 4096 1 1 0 1000 1000 0 0\n" +
		"         0\n"
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got := ipcIDs(p, "shmid", 1000)
	if len(got) != 3 || got[0] != 5 || got[1] != 6 || got[2] != 8 {
		t.Errorf("ids %v", got)
	}
	if ipcIDs(p, "msqid", 1000) != nil || ipcIDs(p+"x", "shmid", 1000) != nil {
		t.Error("a wrong column or a missing table gave ids")
	}
}

// A process that has the runner's uid as its real or its saved uid is one
// kill reaches and is killed; as only its effective or file-system uid it
// is not killed and keeps the slot out of use.
func TestCleanerScanBranches(t *testing.T) {
	for _, tc := range []struct {
		uids   string
		killed bool
		reason string
	}{
		{"990\t0\t0\t0", true, ""},
		{"0\t0\t990\t0", true, ""},
		{"0\t990\t0\t0", false, ReasonProcUID},
		{"0\t0\t0\t990", false, ReasonProcUID},
		{"0\t0\t0\t0", false, ""},
		{"991\t991\t991\t991", false, ""},
	} {
		c := testCleaner(t, 990)
		dir := fakeProc(t, map[int]string{10: tc.uids})
		c.Proc = dir
		killed := false
		c.Kill = func(pid int, uid uint32) error {
			killed = true
			// The process is gone after the kill.
			_ = os.RemoveAll(filepath.Join(dir, "10"))
			return nil
		}
		r := c.endProcesses()
		want := []string(nil)
		if tc.reason != "" {
			want = []string{tc.reason}
		}
		if killed != tc.killed || fmt.Sprint(r) != fmt.Sprint(want) {
			t.Errorf("%q: killed %v reasons %v, want %v %v", tc.uids, killed, r, tc.killed, want)
		}
	}
}

// killPID signals a process only when it has the runner's uid, real or
// saved, checked after its pidfd is open.
func TestKillPIDChecksTheUID(t *testing.T) {
	uid := uint32(os.Getuid())
	// Not the runner's: refused, and the process (this one) is untouched.
	if err := killPID(os.Getpid(), uid+1); err == nil {
		t.Fatal("a process of another uid was signaled")
	}
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	if err := killPID(cmd.Process.Pid, uid+1); err == nil {
		t.Error("a process of another uid was signaled")
	}
	if err := cmd.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("the process died: %v", err)
	}
	if err := killPID(cmd.Process.Pid, uid); err != nil {
		t.Fatal(err)
	}
	err := cmd.Wait()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != -1 {
		t.Errorf("the process was not killed: %v", err)
	}
	if err := killPID(1<<22+7, uid); err == nil {
		t.Error("a pid that is not there was signaled")
	}
}
