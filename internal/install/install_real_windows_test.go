//go:build windows

package install

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/share"
)

func requireElevatedInstall(t *testing.T) {
	t.Helper()
	if os.Getenv(otherUserEnv) != "1" {
		t.Skipf("set %s=1 to install for real (CI only)", otherUserEnv)
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatalf("%s=1 needs an elevated (administrator) process", otherUserEnv)
	}
}

// A real install whose last change fails, after the service and its
// account's grant were made: everything it made is undone, and nothing
// is left (the service, its grant, the event source, the configuration,
// the program folder, the agent folder's entry). CI only.
func TestInstallRollbackReal(t *testing.T) {
	anySource(t)
	requireElevatedInstall(t)
	prog, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	n := "roll" + hex.EncodeToString(b)
	old, oldToken := installSteps, checkMemberToken
	t.Cleanup(func() { installSteps, checkMemberToken = old, oldToken })
	// The member is made up, not of this computer: its token check is
	// faked, and must be asked with the installed program.
	var tokenChecked []string
	checkMemberToken = func(m Member, program string) (string, error) {
		tokenChecked = append(tokenChecked, program)
		return "", nil
	}
	installSteps = func(o Options, in *Installed) ([]step, error) {
		steps, err := realSteps(o, in)
		if err != nil {
			return nil, err
		}
		// Fail after the LSA grant, before the service's handle is closed.
		last := len(steps) - 1
		fail := step{what: "a failing step", do: func() error { return errors.New("made to fail") }}
		return append(append(steps[:last:last], fail), steps[last]), nil
	}
	_, err = Install(Options{Name: n, Member: Member{Name: `PC\bob`, SID: "S-1-5-21-1-2-3-1001"}, Program: prog})
	if !errors.Is(err, ErrInstallFailed) || !strings.Contains(err.Error(), "a failing step: made to fail; what it had made was undone") {
		t.Fatalf("Install: %v", err)
	}
	if len(tokenChecked) != 1 || !strings.HasSuffix(tokenChecked[0], `\VettID\`+n+`\`+programName) {
		t.Errorf("the token check asked with %q", tokenChecked)
	}
	name := channel.ServiceName(n)
	if exists, err := realServiceExists(name); err != nil || exists {
		t.Errorf("the service: exists %v, %v", exists, err)
	}
	if exists, err := realEventSourceExists(name); err != nil || exists {
		t.Errorf("the event source: exists %v, %v", exists, err)
	}
	sid, _ := windows.StringToSid(channel.ServiceSID(name))
	if rights, err := runner.Rights(sid); err != nil || len(rights) != 0 {
		t.Errorf("the service account's rights: %v, %v", rights, err)
	}
	cfg, _ := channel.ConfigPath(n)
	pf, _ := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	for _, p := range []string{cfg, filepath.Join(pf, "VettID", n)} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: %v", p, err)
		}
	}
	if sd, err := windows.GetNamedSecurityInfo(filepath.Dir(cfg), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION); err == nil &&
		strings.Contains(sd.String(), channel.ServiceSID(name)) {
		t.Errorf("the agent folder keeps the service's entry: %s", sd)
	}
}

// The install lock: a second taker waits until the first releases it; a
// failed install's release, alone, removes the folder the lock made; and a lock not allowed to make the folder reports it absent.
// CI only (the folder is made owned by Administrators).
func TestInstallLock(t *testing.T) {
	requireElevatedInstall(t)
	dir := filepath.Join(t.TempDir(), "VettID")
	if _, err := realInstallLock(dir, false); !errors.Is(err, errNoSharedFolder) {
		t.Fatalf("no folder, not made: %v", err)
	}
	unlock, err := realInstallLock(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan time.Time, 1)
	go func() {
		u2, err := realInstallLock(dir, true)
		if err != nil {
			t.Errorf("the second taker: %v", err)
			got <- time.Time{}
			return
		}
		got <- time.Now()
		if err := u2(true); err != nil {
			t.Errorf("the second release: %v", err)
		}
	}()
	select {
	case <-got:
		t.Fatal("the second taker got the lock while the first held it")
	case <-time.After(500 * time.Millisecond):
	}
	released := time.Now()
	if err := unlock(true); err != nil {
		t.Fatalf("the first release: %v", err)
	}
	select {
	case at := <-got:
		if at.Before(released) {
			t.Errorf("taken at %v, released at %v", at, released)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the second taker never got the lock")
	}
	// Alone, a failed install's release removes the folder its lock made
	// (with another install holding it, as above, it is left).
	lone := filepath.Join(t.TempDir(), "VettID")
	u3, err := realInstallLock(lone, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := u3(true); err != nil {
		t.Fatalf("the release: %v", err)
	}
	if _, err := os.Lstat(lone); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the folder after a failed install's release: %v", err)
	}
}

// A failure inside the program step undoes only what it made: with
// %ProgramFiles%\VettID found, its files and its folder; with it made by
// the step, that folder too. A file it did not make keeps its folder. CI
// only (the folders are made owned by Administrators).
func TestProgramStepRollback(t *testing.T) {
	anySource(t)
	requireElevatedInstall(t)
	prog, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	old, oldA := adminOnlyFolders, adminOnlyAncestors
	t.Cleanup(func() { adminOnlyFolders, adminOnlyAncestors = old, oldA })
	adminOnlyAncestors = func(string) error { return nil }
	steps := func(t *testing.T, root string) (step, Installed) {
		in := Installed{Service: "vettid-agent-roll", ServiceSID: "S-1-5-80-1-2-3-4-5", ProgramDir: filepath.Join(root, "VettID", "roll"),
			Config: filepath.Join(root, "PD", "VettID", "agent", "roll.json")}
		in.Program = filepath.Join(in.ProgramDir, programName)
		s, err := realSteps(Options{Name: "roll", Member: Member{SID: "S-1-5-21-1-2-3-1001"}, Program: prog}, &in)
		if err != nil {
			t.Fatal(err)
		}
		return s[0], in
	}
	t.Run("the last check fails, VettID found", func(t *testing.T) {
		root := t.TempDir()
		if _, err := makeFolder(filepath.Join(root, "VettID"), sharedFolderSDDL, true); err != nil {
			t.Fatal(err)
		}
		s, in := steps(t, root)
		adminOnlyFolders = func(p string) error {
			if p == in.ProgramDir {
				return errors.New("made to fail")
			}
			return nil
		}
		if err := s.do(); err == nil || !strings.Contains(err.Error(), "made to fail") {
			t.Fatalf("do: %v", err)
		}
		if _, err := os.Lstat(in.ProgramDir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the program folder: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(root, "VettID")); err != nil {
			t.Errorf("VettID, found, was removed: %v", err)
		}
	})
	t.Run("VettID made and refused", func(t *testing.T) {
		// Made in the test's own folder, it inherits that folder's access
		// list, which the hold refuses.
		root := t.TempDir()
		s, _ := steps(t, root)
		adminOnlyFolders = func(string) error { return nil }
		if err := s.do(); !errors.Is(err, ErrSharedFolder) {
			t.Fatalf("do: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(root, "VettID")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("VettID, made, was left: %v", err)
		}
	})
	t.Run("undo leaves a file it did not make", func(t *testing.T) {
		root := t.TempDir()
		if _, err := makeFolder(filepath.Join(root, "VettID"), sharedFolderSDDL, true); err != nil {
			t.Fatal(err)
		}
		s, in := steps(t, root)
		adminOnlyFolders = func(string) error { return nil }
		if err := s.do(); err != nil {
			t.Fatalf("do: %v", err)
		}
		other := filepath.Join(in.ProgramDir, "other.txt")
		if err := os.WriteFile(other, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := s.undo(); err == nil {
			t.Error("undo removed a folder holding a file it did not make")
		}
		if _, err := os.Lstat(other); err != nil {
			t.Errorf("the other file: %v", err)
		}
		if _, err := os.Lstat(in.Program); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the program: %v", err)
		}
	})
}

// A configuration that can't be read back as the service reads it is
// removed. CI only (it is made owned by Administrators).
func TestConfigStepRollback(t *testing.T) {
	anySource(t)
	requireElevatedInstall(t)
	prog, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	n := "conf" + hex.EncodeToString(b)
	in := Installed{Service: channel.ServiceName(n), ServiceSID: "S-1-5-80-1-2-3-4-5", ProgramDir: filepath.Join(root, "VettID", n),
		Config: filepath.Join(root, n+".json")}
	s, err := realSteps(Options{Name: n, Member: Member{SID: "S-1-5-21-1-2-3-1001"}, Program: prog}, &in)
	if err != nil {
		t.Fatal(err)
	}
	// Written to the test's folder, it is not where the service reads it.
	if err := s[stepIndex(t, s, "the configuration file ")].do(); err == nil || !strings.Contains(err.Error(), "reading it back") {
		t.Fatalf("do: %v", err)
	}
	if _, err := os.Lstat(in.Config); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the configuration: %v", err)
	}
}

// A file named install.lock that the lock did not make is waited for,
// never opened or removed: after the wait it is still there, unchanged.
// CI only (the folder is made owned by Administrators).
func TestInstallLockKeepsOtherFile(t *testing.T) {
	requireElevatedInstall(t)
	dir := filepath.Join(t.TempDir(), "VettID")
	if _, err := makeFolder(dir, sharedFolderSDDL, true); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "install.lock")
	if err := os.WriteFile(other, []byte("not the lock"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := lockWait
	t.Cleanup(func() { lockWait = old })
	lockWait = time.Second
	if _, err := realInstallLock(dir, true); err == nil || !strings.Contains(err.Error(), "stayed there") {
		t.Fatalf("the lock: %v", err)
	}
	if b, err := os.ReadFile(other); err != nil || string(b) != "not the lock" {
		t.Errorf("the other file: %q, %v", b, err)
	}
}

// shareLockHoldEnv, set by TestShareLock for a copy of the test program,
// makes that copy take the share lock in the folder it names and wait.
const shareLockHoldEnv = "VETTID_AGENT_TEST_SHARE_LOCK_HOLD"

func init() {
	dir := os.Getenv(shareLockHoldEnv)
	if dir == "" {
		return
	}
	if _, err := shareLockAt(dir); err != nil {
		fmt.Println("not held:", err)
		os.Exit(1)
	}
	fmt.Println("held")
	time.Sleep(time.Minute)
	os.Exit(0)
}

// One share command at a time on the computer: a second taker is refused
// at once; the lock is free once its holder ends, even killed.
func TestShareLock(t *testing.T) {
	requireElevatedInstall(t)
	dir := filepath.Join(t.TempDir(), "VettID")
	if _, err := shareLockAt(dir); err == nil {
		t.Fatal("taken with no shared folder")
	}
	if _, err := makeFolder(dir, sharedFolderSDDL, false); err != nil {
		t.Fatal(err)
	}
	unlock, err := shareLockAt(dir)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := shareLockAt(dir); !errors.Is(err, ErrShareLocked) {
		t.Errorf("the second taker: %v, want ErrShareLocked", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("the second taker waited %v", d)
	}
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	u2, err := shareLockAt(dir)
	if err != nil {
		t.Fatalf("after the release: %v", err)
	}
	u2()

	// A file left (a power loss): named, with what to do.
	left := filepath.Join(dir, "share.lock")
	if err := os.WriteFile(left, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := shareLockAt(dir); !errors.Is(err, ErrShareLocked) || !strings.Contains(err.Error(), left) || !strings.Contains(err.Error(), "may delete it") {
		t.Errorf("a left file: %v", err)
	}
	if err := os.Remove(left); err != nil {
		t.Fatal(err)
	}

	// Held by another process, which is then killed.
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), shareLockHoldEnv+"="+dir)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(out).ReadString('\n')
	if strings.TrimSpace(line) != "held" {
		cmd.Process.Kill()
		t.Fatalf("the other process: %q", line)
	}
	if _, err := shareLockAt(dir); !errors.Is(err, ErrShareLocked) {
		t.Errorf("while another process holds it: %v, want ErrShareLocked", err)
	}
	cmd.Process.Kill()
	cmd.Wait()
	var u3 func() error
	for end := time.Now().Add(5 * time.Second); ; {
		if u3, err = shareLockAt(dir); err == nil || time.Now().After(end) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("after its holder was killed: %v", err)
	}
	u3()
}

// The list of shares left: none when absent; written Administrators and
// SYSTEM only and read back; a file of that name others may change is
// refused; written with no folder, it is removed.
func TestSharesLeftFile(t *testing.T) {
	requireElevatedInstall(t)
	dir := t.TempDir()
	if l, err := readSharesLeft(dir); l != nil || err != nil {
		t.Fatalf("none: %+v %v", l, err)
	}
	want := &sharesLeft{Runners: []string{"S-1-5-21-1-2-3-2001", "S-1-5-21-1-2-3-2002"}, Member: "S-1-5-21-1-2-3-1001", Folders: []string{`C:\a`, `C:\b`}}
	if err := writeSharesLeft(dir, want); err != nil {
		t.Fatal(err)
	}
	want.Folders = want.Folders[1:]
	if err := writeSharesLeft(dir, want); err != nil {
		t.Fatalf("rewritten: %v", err)
	}
	got, err := readSharesLeft(dir)
	if err != nil || got == nil || strings.Join(got.Folders, "|") != `C:\b` || got.Member != want.Member || got.Runners[1] != want.Runners[1] {
		t.Fatalf("read back: %+v %v", got, err)
	}
	if err := writeSharesLeft(dir, &sharesLeft{Runners: want.Runners, Member: want.Member, Folders: []string{}}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, sharesLeftName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("written with no folder: %v, want it removed", err)
	}
	// Made as any file here is, its list inherited from the temporary
	// folder, which lets this test's user change it.
	if err := os.WriteFile(filepath.Join(dir, sharesLeftName), []byte(`{"runners":["S-1-5-21-1-2-3-2001","S-1-5-21-1-2-3-2002"],"member":"S-1-5-21-1-2-3-1001","folders":["C:\\x"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if l, err := readSharesLeft(dir); err == nil {
		t.Errorf("a file others may change was read: %+v", l)
	}
	// One that can't be read is moved aside, untouched, never over
	// another; a new list may then be written.
	aside, err := asideSharesLeft(dir)
	if err != nil || aside != filepath.Join(dir, asideSharesLeftName) {
		t.Fatalf("moved aside: %q %v", aside, err)
	}
	if b, err := os.ReadFile(aside); err != nil || !strings.Contains(string(b), `C:\\x`) {
		t.Errorf("the list moved aside: %q %v", b, err)
	}
	// A second goes to the next free name, never over the first; both
	// are found.
	if err := os.WriteFile(filepath.Join(dir, sharesLeftName), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if second, err := asideSharesLeft(dir); err != nil || second != filepath.Join(dir, asideSharesLeftName+".2") {
		t.Errorf("the second moved aside: %q %v", second, err)
	}
	if b, err := os.ReadFile(aside); err != nil || !strings.Contains(string(b), `C:\\x`) {
		t.Errorf("the first moved aside, after the second: %q %v", b, err)
	}
	if got := asideLeft(dir); len(got) != 2 {
		t.Errorf("found moved aside: %v", got)
	}
	// With every name taken, nothing is moved.
	for _, n := range asideNames() {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, sharesLeftName), []byte("y"), 0o644); err != nil {
		t.Fatal(err)
	}
	if p, err := asideSharesLeft(dir); err == nil {
		t.Errorf("moved aside to %s with every name taken", p)
	}
	if b, err := os.ReadFile(filepath.Join(dir, sharesLeftName)); err != nil || string(b) != "y" {
		t.Errorf("the list not moved: %q %v", b, err)
	}
	if err := os.Remove(filepath.Join(dir, sharesLeftName)); err != nil {
		t.Fatal(err)
	}
	if err := writeSharesLeft(dir, want); err != nil {
		t.Errorf("written after the move aside: %v", err)
	}
	// One larger than may be read is not written.
	big := &sharesLeft{Runners: want.Runners, Member: want.Member, Folders: []string{strings.Repeat("x", maxSharesLeft)}}
	if err := writeSharesLeft(dir, big); err == nil {
		t.Error("a list too large was written")
	}
	// The list from the fullest record a share can make (65 folders of
	// 4,096 bytes, each byte escaped in JSON) is written and read back.
	full := &sharesLeft{Runners: want.Runners, Member: want.Member}
	for n := 0; n <= share.MaxShares; n++ {
		f := fmt.Sprintf(`C:\%02d`, n)
		full.Folders = append(full.Folders, f+strings.Repeat("&", 4096-len(f)))
	}
	if err := os.Remove(filepath.Join(dir, sharesLeftName)); err != nil {
		t.Fatal(err)
	}
	if err := writeSharesLeft(dir, full); err != nil {
		t.Fatalf("the list from a full record: %v", err)
	}
	if got, err := readSharesLeft(dir); err != nil {
		t.Errorf("reading the list from a full record: %v", err)
	} else if len(got.Folders) != share.MaxShares+1 {
		t.Errorf("read back %d folders, want %d", len(got.Folders), share.MaxShares+1)
	}
}
