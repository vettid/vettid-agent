package runslots

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/launcher"
	"github.com/vettid/vettid-agent/internal/runfolders"
	"github.com/vettid/vettid-agent/internal/runner"
)

const otherUserEnv = "VETTID_AGENT_TEST_OTHER_USER"

var procLogonUserW = windows.NewLazySystemDLL("advapi32.dll").NewProc("LogonUserW")

func requireElevated(t *testing.T) {
	t.Helper()
	if os.Getenv(otherUserEnv) != "1" {
		t.Skipf("set %s=1 to make runner accounts (CI only)", otherUserEnv)
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatalf("%s=1 needs an elevated (administrator) process", otherUserEnv)
	}
}

// logonBatch signs a runner in as a batch logon, as the service does.
func logonBatch(t *testing.T, name string, password []byte) windows.Token {
	t.Helper()
	n, _ := windows.UTF16PtrFromString(name)
	dot, _ := windows.UTF16PtrFromString(".")
	p := make([]uint16, 0, len(password)+1)
	for _, c := range password {
		p = append(p, uint16(c))
	}
	p = append(p, 0)
	defer clear(p)
	var tok windows.Token
	if r, _, e := procLogonUserW.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(dot)), uintptr(unsafe.Pointer(&p[0])),
		4 /* LOGON32_LOGON_BATCH */, 0, uintptr(unsafe.Pointer(&tok))); r == 0 {
		t.Fatalf("LogonUser: %v", e)
	}
	return tok
}

// as runs f on a thread impersonating tok.
func as(t *testing.T, tok windows.Token, f func() error) error {
	t.Helper()
	var imp windows.Token
	if err := windows.DuplicateTokenEx(tok, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenImpersonation, &imp); err != nil {
		t.Fatal(err)
	}
	defer imp.Close()
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
		if err := windows.SetThreadToken(nil, imp); err != nil {
			done <- fmt.Errorf("SetThreadToken: %w", err)
			return
		}
		done <- f()
	}()
	return <-done
}

// TestSlotsKeepRunsApart: two runs in the two slots, each as its slot's
// runner on a logon of its own: each reads its own secret and writes its
// own key file; neither reads the other's secret, writes in the other's
// work or key, nor reads, replaces or adds a durable record.
func TestSlotsKeepRunsApart(t *testing.T) {
	requireElevated(t)
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	pairing := "rs-" + hex.EncodeToString(b)
	var toks [Count]windows.Token
	var logons [Count]string
	for i := range toks {
		acct, pw, err := runner.Create(pairing, i+1)
		if err != nil {
			t.Fatalf("runner.Create %d: %v", i+1, err)
		}
		n := i + 1
		t.Cleanup(func() {
			if err := runner.Remove(pairing, n); err != nil {
				t.Errorf("runner.Remove %d: %v", n, err)
			}
		})
		toks[i] = logonBatch(t, acct.Name, pw)
		clear(pw)
		defer toks[i].Close()
		if logons[i], err = launcher.LogonSID(toks[i]); err != nil {
			t.Fatal(err)
		}
	}
	c := config(t)
	s := open(t, c)
	var leases [Count]*Lease
	var secrets [Count]string
	for i := range leases {
		l, err := s.Take(true)
		if err != nil {
			t.Fatal(err)
		}
		if l.Slot() != i+1 {
			t.Fatalf("lease %d is slot %d", i, l.Slot())
		}
		if secrets[i], err = l.Folders.WriteSecret("value", []byte(fmt.Sprintf("not a real secret %d", i+1))); err != nil {
			t.Fatal(err)
		}
		if err := l.Folders.GrantRun(logons[i]); err != nil {
			t.Fatal(err)
		}
		if err := l.Folders.GrantSecret(logons[i]); err != nil {
			t.Fatal(err)
		}
		leases[i] = l
	}
	for i := range leases {
		other := 1 - i
		if err := as(t, toks[i], func() error {
			b, err := os.ReadFile(secrets[i])
			if err != nil || string(b) != fmt.Sprintf("not a real secret %d", i+1) {
				return fmt.Errorf("read %d bytes, %v", len(b), err)
			}
			return nil
		}); err != nil {
			t.Errorf("slot %d reading its own secret: %v", i+1, err)
		}
		if err := as(t, toks[i], func() error { _, err := os.ReadFile(secrets[other]); return err }); !denied(err) {
			t.Errorf("slot %d reading slot %d's secret: %v", i+1, other+1, err)
		}
		if err := as(t, toks[i], func() error {
			return os.WriteFile(leases[other].Folders.Path("work")+`\from-the-other-slot`, nil, 0o600)
		}); !denied(err) {
			t.Errorf("slot %d writing in slot %d's work: %v", i+1, other+1, err)
		}
		if err := as(t, toks[i], func() error {
			return os.WriteFile(leases[other].Folders.KeyPath(), []byte("k"), 0o600)
		}); !denied(err) {
			t.Errorf("slot %d writing slot %d's key file: %v", i+1, other+1, err)
		}
		if err := as(t, toks[i], func() error {
			return os.WriteFile(leases[i].Folders.KeyPath(), []byte("k"), 0o600)
		}); err != nil {
			t.Errorf("slot %d writing its own key file: %v", i+1, err)
		}
	}
	// The durable records: a runner reads none, replaces none, adds none.
	if err := s.Records().Creating(1); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(c.RecordsDir, "slot1.record")
	for i := range toks {
		if err := as(t, toks[i], func() error { _, err := os.ReadFile(record); return err }); !denied(err) {
			t.Errorf("slot %d's runner reading a record: %v", i+1, err)
		}
		if err := as(t, toks[i], func() error { return os.WriteFile(record, []byte(`{"creating":true}`), 0o600) }); !denied(err) {
			t.Errorf("slot %d's runner replacing a record: %v", i+1, err)
		}
		if err := as(t, toks[i], func() error {
			return os.WriteFile(filepath.Join(c.RecordsDir, "slot2.record"), []byte(`{"creating":true}`), 0o600)
		}); !denied(err) {
			t.Errorf("slot %d's runner adding a record: %v", i+1, err)
		}
	}
	if err := s.Records().Clear(1); err != nil {
		t.Fatal(err)
	}
	for i, l := range leases {
		if _, err := l.Done(nil, nil); err != nil {
			t.Errorf("slot %d's Done: %v", i+1, err)
		}
	}
	wantState(t, s, 1, Free)
	wantState(t, s, 2, Free)
}

func denied(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, os.ErrPermission)
}

// gitMkdirAll makes path's folders as git does
// (safe_create_leading_directories): every folder from the drive's root
// is checked (its attributes read), and one that can't be is made; if
// that fails, it is checked again (made meanwhile) and otherwise the
// whole path fails. A folder above the run's that it may not read the
// attributes of so fails the whole path, whether Windows answers the
// make with access denied or with "already exists".
func gitMkdirAll(path string) error {
	vol := filepath.VolumeName(path) + `\`
	cur := vol
	for _, part := range strings.Split(strings.TrimPrefix(path, vol), `\`) {
		cur = filepath.Join(cur, part)
		if _, err := os.Stat(cur); err == nil {
			continue
		}
		if err := os.Mkdir(cur, 0o700); err != nil {
			if _, serr := os.Stat(cur); serr == nil {
				continue
			}
			return fmt.Errorf("making %s: %w", cur, err)
		}
	}
	return nil
}

// lockedState makes a pairing's state folder as an installation has
// it: in a folder under ProgramData that users can list (so they can
// read the state folder's attributes), the state folder itself protected,
// for SYSTEM and the service (this process's account) only, and runs
// made in it as the service makes it. It answers the state folder and a
// Config with runs and records in it.
func lockedState(t *testing.T) (string, Config) {
	t.Helper()
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(pd, "vettid-test-"+hex.EncodeToString(b))
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Errorf("removing %s: %v", root, err)
		}
	})
	svc := selfSID(t)
	state := filepath.Join(root, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;" + svc + ")")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(state, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	c := Config{RunsDir: filepath.Join(state, "runs"), RecordsDir: filepath.Join(state, "records"), ServiceSID: svc}
	if err := runfolders.MakeRunsFolder(c.RunsDir, svc); err != nil {
		t.Fatal(err)
	}
	return state, c
}

// TestGitFoldersAcrossLogons: a git transfer's folders across two
// commands of one lease, each on a logon of its own of the slot's
// runner (two batch logons, two logon SIDs), in a state folder locked as
// an installation's is. Without the runner's stat entries git can't make
// its repository (it can't read runs' attributes); with them, the first
// writes a repository in work\git and a file in work\tmp; once the
// second's grant has walked them, the second reads and appends to the
// first's files and adds its own, and the first's logon reaches none of
// them. The control: a folder the first command made itself in work\
// (not a run folder, so not walked) stays out of the second's reach. And
// the stat entries give the runner nothing else: it lists neither runs,
// its own slot's folder nor the state folder, sees nothing of the other
// slot, and reads or writes nothing in any of them.
func TestGitFoldersAcrossLogons(t *testing.T) {
	requireElevated(t)
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	pairing := "rg-" + hex.EncodeToString(b)
	acct, pw, err := runner.Create(pairing, 1)
	if err != nil {
		t.Fatalf("runner.Create: %v", err)
	}
	t.Cleanup(func() {
		if err := runner.Remove(pairing, 1); err != nil {
			t.Errorf("runner.Remove: %v", err)
		}
	})
	var toks [2]windows.Token
	var logons [2]string
	for i := range toks {
		toks[i] = logonBatch(t, acct.Name, pw)
		defer toks[i].Close()
		if logons[i], err = launcher.LogonSID(toks[i]); err != nil {
			t.Fatal(err)
		}
	}
	clear(pw)
	if logons[0] == logons[1] {
		t.Fatal("the two logons share a logon SID")
	}
	state, c := lockedState(t)

	// Without the stat entries: git can't make its repository.
	s0, err := Open(c)
	if err != nil {
		t.Fatal(err)
	}
	s0open := true
	t.Cleanup(func() {
		if s0open {
			s0.Close()
		}
	})
	l0, err := s0.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	if err := l0.Folders.ForGit(); err != nil {
		t.Fatal(err)
	}
	if err := l0.Folders.GrantRun(logons[0]); err != nil {
		t.Fatal(err)
	}
	err = as(t, toks[0], func() error { return gitMkdirAll(l0.Folders.Path(`work\git\repo.git`)) })
	if err == nil || !strings.Contains(err.Error(), "making "+c.RunsDir+":") {
		t.Fatalf("without the stat entries, making the repository: %v; want it refused at %s", err, c.RunsDir)
	}
	if _, err := l0.Done(nil, nil); err != nil {
		t.Fatal(err)
	}
	s0.Close()
	s0open = false

	// With them.
	sid := acct.SID.String()
	if err := runfolders.SetRunsEntries(c.RunsDir, c.ServiceSID, []string{sid}); err != nil {
		t.Fatal(err)
	}
	c.Runners = [Count]string{sid, ""}
	s := open(t, c)
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	if l.Slot() != 1 {
		t.Fatalf("took slot %d", l.Slot())
	}
	if err := l.Folders.ForGit(); err != nil {
		t.Fatal(err)
	}
	p := l.Folders.Path
	pack := p(`work\git\repo.git\objects\pack\p.pack`)
	tmp := p(`work\tmp\t.tmp`)
	own := p(`work\made-by-the-first`)

	if err := l.Folders.GrantRun(logons[0]); err != nil {
		t.Fatalf("the first grant: %v", err)
	}
	if err := as(t, toks[0], func() error {
		if err := gitMkdirAll(filepath.Dir(pack)); err != nil {
			return err
		}
		if err := os.WriteFile(pack, []byte("first"), 0o600); err != nil {
			return err
		}
		if err := os.WriteFile(tmp, []byte("first"), 0o600); err != nil {
			return err
		}
		if err := os.Mkdir(own, 0o700); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(own, "f"), []byte("first"), 0o600)
	}); err != nil {
		t.Fatalf("the first command's writes: %v", err)
	}

	if err := l.Folders.GrantRun(logons[1]); err != nil {
		t.Fatalf("the second grant: %v", err)
	}
	appendTo := func(path string) error {
		f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.WriteString(" second")
		return err
	}
	for _, path := range []string{pack, tmp} {
		if err := as(t, toks[1], func() error { return appendTo(path) }); err != nil {
			t.Errorf("the second command appending to %s: %v", filepath.Base(path), err)
		}
		if got, _ := os.ReadFile(path); string(got) != "first second" {
			t.Errorf("%s holds %q", filepath.Base(path), got)
		}
		if err := as(t, toks[0], func() error { return appendTo(path) }); !denied(err) {
			t.Errorf("the first logon writing %s after the second grant: %v", filepath.Base(path), err)
		}
	}
	if err := as(t, toks[1], func() error {
		return os.WriteFile(p(`work\git\repo.git\objects\pack\q.pack`), []byte("second"), 0o600)
	}); err != nil {
		t.Errorf("the second command adding a file: %v", err)
	}
	if err := as(t, toks[1], func() error { return appendTo(filepath.Join(own, "f")) }); !denied(err) {
		t.Errorf("the control: the second command wrote in a folder no grant walks: %v", err)
	}
	t.Logf("logons %s then %s: the second wrote the first's files in work\\git and work\\tmp; the first was refused after; the control folder was refused", logons[0], logons[1])

	// The stat entries give the runner nothing else.
	secret := filepath.Join(state, "secret")
	if err := os.WriteFile(secret, []byte("the service's"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(c.RunsDir, "2")
	for what, f := range map[string]func() error{
		"listing runs":                func() error { _, err := os.ReadDir(c.RunsDir); return err },
		"listing its slot's folder":   func() error { _, err := os.ReadDir(filepath.Join(c.RunsDir, "1")); return err },
		"listing the state folder":    func() error { _, err := os.ReadDir(state); return err },
		"seeing the other slot":       func() error { _, err := os.Stat(other); return err },
		"listing the other slot":      func() error { _, err := os.ReadDir(other); return err },
		"reading a file in the state": func() error { _, err := os.ReadFile(secret); return err },
		"writing a file in runs":      func() error { return os.WriteFile(filepath.Join(c.RunsDir, "x"), nil, 0o600) },
		"writing a file in the slot":  func() error { return os.WriteFile(filepath.Join(c.RunsDir, "1", "x"), nil, 0o600) },
		"writing a file in the state": func() error { return os.WriteFile(filepath.Join(state, "x"), nil, 0o600) },
		"making a folder in runs":     func() error { return os.Mkdir(filepath.Join(c.RunsDir, "3"), 0o700) },
		"renaming its slot's folder":  func() error { return os.Rename(filepath.Join(c.RunsDir, "1"), filepath.Join(c.RunsDir, "9")) },
	} {
		for i, tok := range toks {
			if err := as(t, tok, f); !denied(err) {
				t.Errorf("logon %d %s: %v, want it refused", i+1, what, err)
			}
		}
	}
	if _, err := l.Done(nil, nil); err != nil {
		t.Fatalf("Done: %v", err)
	}
	wantState(t, s, 1, Free)
}
