//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	installer "github.com/vettid/vettid-agent/internal/install"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/share"
)

// dialHost makes the client's dial reach th's share op directly (no pipe,
// no hello), and counts the dials.
// lastShareServer is the service's end of the last share dialed.
var lastShareServer net.Conn

func dialHost(t *testing.T, th *testHost) *int {
	t.Helper()
	dials := new(int)
	oldRead, oldDial, oldStart, oldRefusal := stubReadPipe, stubDial, stubStartService, stubServiceRefusal
	stubStartService, stubServiceRefusal = nil, nil
	stubReadPipe = func(string) (string, error) { return `\\.\pipe\test`, nil }
	stubDial = func(_ context.Context, cfg channel.DialConfig) (io.ReadWriteCloser, error) {
		*dials++
		if cfg.Op != channel.OpShare {
			t.Errorf("dialed for %q", cfg.Op)
		}
		server, client := net.Pipe()
		lastShareServer = server
		th.clients <- &hostConn{rw: server, op: channel.OpShare,
			accept: func() error { return nil }, refuse: func(error) error { return server.Close() },
			close: server.Close, setDeadline: server.SetDeadline}
		return client, nil
	}
	t.Cleanup(func() {
		stubReadPipe, stubDial, stubStartService, stubServiceRefusal = oldRead, oldDial, oldStart, oldRefusal
	})
	oldElevated := shareElevated
	shareElevated = func() bool { return true }
	t.Cleanup(func() { shareElevated = oldElevated })
	// The computer's share lock, in memory.
	oldLock := shareLock
	var lockMu sync.Mutex
	shareLock = func() (func() error, error) {
		if !lockMu.TryLock() {
			return nil, installer.ErrShareLocked
		}
		return func() error { lockMu.Unlock(); return nil }, nil
	}
	t.Cleanup(func() { shareLock = oldLock })
	// This computer's run accounts and the pairing's member are the
	// plan's (or, where a test changes the plan's member, that one).
	oldRunner, oldMember := planRunnerSID, planMember
	planRunnerSID = func(_ string, slot int) (*windows.SID, bool, error) {
		s, err := windows.StringToSid(testSharePlan.Runners[slot-1])
		return s, err == nil, err
	}
	planMember = func(string) (string, error) {
		p, err := th.h.ShareAccounts()
		if p.Member == "S-1-5-32-544" { // the forged plan's
			return testSharePlan.Member, err
		}
		return p.Member, err
	}
	t.Cleanup(func() { planRunnerSID, planMember = oldRunner, oldMember })
	return dials
}

// testFolder is a new folder, by its final path.
func testFolder(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := share.Hold(d, nil)
	var pe *share.PathError
	switch {
	case err == nil:
		f.Close()
		return d
	case errors.As(err, &pe):
		return pe.Final
	}
	t.Fatal(err)
	return ""
}

// share --write writes the entries through the folder it holds and the
// service makes the record final; the folder's path sent is its final
// path.
func TestShareWriteEndToEnd(t *testing.T) {
	th := shareHost(t)
	dials := dialHost(t, th)
	dir := testFolder(t)
	var out, errOut bytes.Buffer
	if rc := shareFolder("p", dir, true, false, &out, &errOut); rc != 0 {
		t.Fatalf("share --write: %d %q %q", rc, out.String(), errOut.String())
	}
	if *dials != 1 || !strings.Contains(out.String(), "with write") {
		t.Errorf("dials %d, out %q", *dials, out.String())
	}
	rs := records(t, th)
	if len(rs) != 1 || !strings.EqualFold(rs[0].Folder, dir) || rs[0].State != share.Final || !rs[0].Write {
		t.Errorf("record: %+v", rs)
	}
	f, err := share.Hold(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	a, _ := share.ParseAccounts(testSharePlan.Runners, testSharePlan.Member)
	if got, err := f.Entries(a); err != nil || got != share.Want(true) {
		t.Errorf("entries: %s %v", got, err)
	}
}

// A switch to read-only and a removal finish, and the record follows:
// read-only, then gone. (Not elevated, the walk goes on without the
// backup and restore privileges; this folder needs none.)
func TestShareReadOnlyAndRemoveEndToEnd(t *testing.T) {
	th := shareHost(t)
	dialHost(t, th)
	dir := testFolder(t)
	var out, errOut bytes.Buffer
	if rc := shareFolder("p", dir, true, false, &out, &errOut); rc != 0 {
		t.Fatalf("share --write: %d %q", rc, errOut.String())
	}
	if strings.Contains(out.String(), "moved out of it") {
		t.Errorf("a first share speaks of folders moved out: %q", out.String())
	}
	out.Reset()
	if rc := shareFolder("p", dir, false, false, &out, &errOut); rc != 0 {
		t.Fatalf("read-only: %d %q", rc, errOut.String())
	}
	if !strings.Contains(out.String(), "A folder moved out of it before now keeps the entries it had") {
		t.Errorf("the switch to read-only doesn't name folders moved out: %q", out.String())
	}
	if rs := records(t, th); len(rs) != 1 || rs[0].Write || rs[0].State != share.Final {
		t.Errorf("read-only: %+v", rs)
	}
	if rc := shareFolder("p", dir, false, true, &out, &errOut); rc != 0 {
		t.Fatalf("remove: %d %q", rc, errOut.String())
	}
	if rs := records(t, th); len(rs) != 0 {
		t.Errorf("remove: %+v", rs)
	}
}

// A walk that stops (here a hard-linked file owned by neither the member
// nor a runner) leaves the record unfinished, its mode the wider one, and
// the client says so.
func TestShareStoppedWalkEndToEnd(t *testing.T) {
	th := shareHost(t)
	th.h.ShareAccounts = func() (channel.SharePlan, error) {
		// A member who owns nothing here.
		return channel.SharePlan{Runners: testSharePlan.Runners, Member: "S-1-5-21-1-2-3-1009"}, nil
	}
	dialHost(t, th)
	dir := testFolder(t)
	one := filepath.Join(dir, "one.txt")
	if err := os.WriteFile(one, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(one, filepath.Join(dir, "two.txt")); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if rc := shareFolder("p", dir, true, false, &out, &errOut); rc != 1 || !strings.Contains(out.String()+errOut.String(), "hard link") {
		t.Errorf("a stopped walk: %d %q %q", rc, out.String(), errOut.String())
	}
	if rs := records(t, th); len(rs) != 1 || rs[0].State != share.Pending || !rs[0].Write {
		t.Errorf("record: %+v", rs)
	}
}

// A folder the client refuses never reaches the service: a link, a
// missing folder (with how to clear its record for --remove).
func TestShareRefusedBeforeTheService(t *testing.T) {
	th := shareHost(t)
	dials := dialHost(t, th)
	dir := testFolder(t)
	link := filepath.Join(filepath.Dir(dir), "link")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, dir).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	var out, errOut bytes.Buffer
	if rc := shareFolder("p", link, false, false, &out, &errOut); rc != 1 || !strings.Contains(errOut.String(), "link") {
		t.Errorf("a junction: %d %q", rc, errOut.String())
	}
	errOut.Reset()
	if rc := shareFolder("p", filepath.Join(dir, "missing"), false, true, &out, &errOut); rc != 1 || !strings.Contains(errOut.String(), "make an empty folder") {
		t.Errorf("remove, missing: %d %q", rc, errOut.String())
	}
	if *dials != 0 || len(records(t, th)) != 0 {
		t.Errorf("dials %d, records %+v", *dials, records(t, th))
	}
}

// The command's usage: a name and one folder; --write and --remove not
// together.
func TestShareUsage(t *testing.T) {
	for name, args := range map[string][]string{
		"no name":          {`C:\a`},
		"no folder":        {"--name", "p"},
		"two folders":      {"--name", "p", `C:\a`, `C:\b`},
		"write and remove": {"--name", "p", "--write", "--remove", `C:\a`},
		"a bad name":       {"--name", "P!", `C:\a`},
	} {
		var out, errOut bytes.Buffer
		if rc := runShare(args, &out, &errOut); rc != 2 {
			t.Errorf("%s: %d %q", name, rc, errOut.String())
		}
	}
}

// A plan naming other accounts than this pairing's run accounts, or a
// member that is not a user, is refused before anything is written, and
// the share stays unfinished.
func TestShareForgedPlan(t *testing.T) {
	for name, plan := range map[string]channel.SharePlan{
		"Everyone and Authenticated Users": {Runners: []string{"S-1-1-0", "S-1-5-11"}, Member: testSharePlan.Member},
		"runners swapped":                  {Runners: []string{testSharePlan.Runners[1], testSharePlan.Runners[0]}, Member: testSharePlan.Member},
		"another member":                   {Runners: testSharePlan.Runners, Member: "S-1-5-32-544"},
	} {
		t.Run(name, func(t *testing.T) {
			th := shareHost(t)
			th.h.ShareAccounts = func() (channel.SharePlan, error) { return plan, nil }
			dialHost(t, th)
			dir := testFolder(t)
			before := folderList(t, dir)
			var out, errOut bytes.Buffer
			if rc := shareFolder("p", dir, true, false, &out, &errOut); rc != 1 {
				t.Errorf("rc %d, out %q %q", rc, out.String(), errOut.String())
			}
			if after := folderList(t, dir); after != before {
				t.Errorf("the folder's list changed: %s", after)
			}
			if rs := records(t, th); len(rs) != 1 || rs[0].State != share.Pending {
				t.Errorf("record: %+v", rs)
			}
		})
	}
}

func folderList(t *testing.T, p string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

// Ctrl-C is caught only until the dial is done: in the walk it ends the
// client, and the record stays unfinished.
func TestShareSignalsReleasedBeforeTheWalk(t *testing.T) {
	th := shareHost(t)
	dialHost(t, th)
	dir := testFolder(t)
	savedSig, savedWrite := mcpSignals, shareWriteStep
	t.Cleanup(func() { mcpSignals, shareWriteStep = savedSig, savedWrite })
	released := false
	mcpSignals = func(ctx context.Context) (context.Context, context.CancelFunc) {
		c, cancel := context.WithCancel(ctx)
		return c, func() { released = true; cancel() }
	}
	var inWalk bool
	shareWriteStep = func(f *share.Folder, a share.Accounts, write, remove bool, out io.Writer) error {
		inWalk = released
		return savedWrite(f, a, write, remove, out)
	}
	var out, errOut bytes.Buffer
	if rc := shareFolder("p", dir, false, false, &out, &errOut); rc != 0 {
		t.Fatalf("share: %d %q %q", rc, out.String(), errOut.String())
	}
	if !inWalk {
		t.Error("Ctrl-C was still caught during the walk")
	}
}

// While a share command holds the computer's share lock (paused in its
// walk), another, for the same pairing or another, is refused at once
// with nothing recorded; the lock is free once the first ends.
func TestShareOneAtATime(t *testing.T) {
	th := shareHost(t)
	dialHost(t, th)
	dir, other := testFolder(t), testFolder(t)
	savedWrite := shareWriteStep
	t.Cleanup(func() { shareWriteStep = savedWrite })
	inWalk, goOn := make(chan struct{}), make(chan struct{})
	shareWriteStep = func(f *share.Folder, a share.Accounts, write, remove bool, out io.Writer) error {
		close(inWalk)
		<-goOn
		return savedWrite(f, a, write, remove, out)
	}
	first := make(chan int, 1)
	go func() {
		var out, errOut bytes.Buffer
		first <- shareFolder("p", dir, false, false, &out, &errOut)
	}()
	<-inWalk
	shareWriteStep = savedWrite
	for _, n := range []string{"p", "q"} {
		var out, errOut bytes.Buffer
		start := time.Now()
		if rc := shareFolder(n, other, true, false, &out, &errOut); rc == 0 || !strings.Contains(errOut.String(), "another share command or an uninstall is running") {
			t.Errorf("pairing %s, while another command runs: %d %q", n, rc, errOut.String())
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("pairing %s waited %v", n, d)
		}
	}
	close(goOn)
	if rc := <-first; rc != 0 {
		t.Fatalf("the first command: %d", rc)
	}
	rs := records(t, th)
	if len(rs) != 1 || !strings.EqualFold(rs[0].Folder, dir) {
		t.Errorf("records: %+v, want only the first command's", rs)
	}
	var out, errOut bytes.Buffer
	if rc := shareFolder("p", other, true, false, &out, &errOut); rc != 0 {
		t.Errorf("after the first ended: %d %q", rc, errOut.String())
	}
}

// Not elevated: the administrator text, with no lock taken and no dial.
func TestShareNotElevated(t *testing.T) {
	th := shareHost(t)
	dials := dialHost(t, th)
	shareElevated = func() bool { return false }
	locked := false
	shareLock = func() (func() error, error) { locked = true; return func() error { return nil }, nil }
	var out, errOut bytes.Buffer
	if rc := shareFolder("p", testFolder(t), false, false, &out, &errOut); rc != 1 || !strings.Contains(errOut.String(), TextNeedsAdmin) {
		t.Errorf("not elevated: %d %q", rc, errOut.String())
	}
	if locked || *dials != 0 {
		t.Errorf("locked %v, dials %d", locked, *dials)
	}
}

// pausedShare starts a read-only share of a new folder whose walk pauses;
// exit stands in for the process's end (the client goroutine that calls
// it ends there).
func pausedShare(t *testing.T, th *testHost, errOut io.Writer) (inWalk chan struct{}, goOn chan struct{}, exited chan int, dir string) {
	t.Helper()
	dir = testFolder(t)
	saved, savedExit := shareWriteStep, shareExit
	t.Cleanup(func() { shareWriteStep, shareExit = saved, savedExit })
	inWalk, goOn, exited = make(chan struct{}), make(chan struct{}), make(chan int, 1)
	shareWriteStep = func(f *share.Folder, a share.Accounts, write, remove bool, out io.Writer) error {
		close(inWalk)
		<-goOn
		return saved(f, a, write, remove, out)
	}
	shareExit = func(code int) {
		exited <- code
		runtime.Goexit()
	}
	go func() {
		var out bytes.Buffer
		shareFolder("p", dir, false, false, &out, errOut)
	}()
	// The walk, or an exit before it (a short timer): its code is kept.
	select {
	case <-inWalk:
	case code := <-exited:
		exited <- code
	}
	return
}

// blockedWriter's Write blocks until the test ends, as a console write
// does while text is selected in it.
type blockedWriter struct{ until chan struct{} }

func (b blockedWriter) Write(p []byte) (int, error) {
	<-b.until
	return len(p), nil
}

func newBlockedWriter(t *testing.T) blockedWriter {
	b := blockedWriter{until: make(chan struct{})}
	t.Cleanup(func() { close(b.until) })
	return b
}

// The service's end closes while the client walks: the client exits at
// once, before its next write, and the record stays unfinished.
func TestShareClientEndsWithItsService(t *testing.T) {
	th := shareHost(t)
	dialHost(t, th)
	errOut := &lockedBuffer{}
	_, goOn, exited, dir := pausedShare(t, th, errOut)
	defer close(goOn)
	lastShareServer.Close()
	select {
	case code := <-exited:
		if code != 1 || !strings.Contains(errOut.String(), "stopped while this command was writing") {
			t.Errorf("exit %d: %q", code, errOut.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the client did not exit when its service's end closed")
	}
	waitRecord(t, th, dir, share.Pending)
}

// By its own timer, a minute before the service's wait ends, the client
// exits before its next write.
func TestShareClientTimer(t *testing.T) {
	th := shareHost(t)
	dialHost(t, th)
	saved := shareClientWait
	t.Cleanup(func() { shareClientWait = saved })
	shareClientWait = 100 * time.Millisecond
	errOut := &lockedBuffer{}
	_, goOn, exited, dir := pausedShare(t, th, errOut)
	defer close(goOn)
	select {
	case code := <-exited:
		if code != 1 || !strings.Contains(errOut.String(), "ran too long") {
			t.Errorf("exit %d: %q", code, errOut.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the client's timer did not end it")
	}
	if rs := records(t, th); len(rs) != 1 || rs[0].State != share.Pending || !strings.EqualFold(rs[0].Folder, dir) {
		t.Errorf("records: %+v", rs)
	}
}

// waitRecord waits for dir's record to be in state.
func waitRecord(t *testing.T, th *testHost, dir, state string) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); ; {
		rs := records(t, th)
		if len(rs) == 1 && rs[0].State == state && strings.EqualFold(rs[0].Folder, dir) {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("records: %+v, want %s %s", rs, dir, state)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A blocked stderr (text selected in the console) doesn't hold up the
// exit: closing the service's end, or the client's timer, ends it within
// seconds, the record unfinished.
func TestShareClientExitsWithStderrBlocked(t *testing.T) {
	for _, viaTimer := range []bool{false, true} {
		t.Run(fmt.Sprintf("timer %v", viaTimer), func(t *testing.T) {
			th := shareHost(t)
			dialHost(t, th)
			saved := shareClientWait
			t.Cleanup(func() { shareClientWait = saved })
			if viaTimer {
				shareClientWait = 100 * time.Millisecond
			}
			_, goOn, exited, dir := pausedShare(t, th, newBlockedWriter(t))
			defer close(goOn)
			if !viaTimer {
				lastShareServer.Close()
			}
			select {
			case code := <-exited:
				if code != 1 {
					t.Errorf("exit %d", code)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no exit with stderr blocked")
			}
			waitRecord(t, th, dir, share.Pending)
		})
	}
}

// In a folder that keeps case, proj and PROJ are two folders: share proj
// --write, then PROJ read-only, makes two records, PROJ's read-only and
// proj's still with write; neither replaces the other.
func TestShareCaseSensitiveFolders(t *testing.T) {
	th := shareHost(t)
	dialHost(t, th)
	cs := filepath.Join(filepath.Dir(testFolder(t)), "cs")
	if err := os.Mkdir(cs, 0o700); err != nil {
		t.Fatal(err)
	}
	u, _ := windows.UTF16PtrFromString(cs)
	h, err := windows.CreateFile(u, windows.FILE_WRITE_ATTRIBUTES|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	// FileCaseSensitiveInfo (23), FILE_CS_FLAG_CASE_SENSITIVE_DIR.
	flags := uint32(1)
	err = windows.SetFileInformationByHandle(h, 23, (*byte)(unsafe.Pointer(&flags)), 4)
	windows.CloseHandle(h)
	if err != nil {
		t.Skipf("case sensitivity can't be set here: %v", err)
	}
	lower, upper := filepath.Join(cs, "proj"), filepath.Join(cs, "PROJ")
	for _, d := range []string{lower, upper} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	var out, errOut bytes.Buffer
	if rc := shareFolder("p", lower, true, false, &out, &errOut); rc != 0 {
		t.Fatalf("share proj --write: %d %q", rc, errOut.String())
	}
	if rc := shareFolder("p", upper, false, false, &out, &errOut); rc != 0 {
		t.Fatalf("share PROJ: %d %q", rc, errOut.String())
	}
	rs := records(t, th)
	if len(rs) != 2 || !strings.HasSuffix(rs[0].Folder, `\proj`) || !rs[0].Write || !strings.HasSuffix(rs[1].Folder, `\PROJ`) || rs[1].Write ||
		rs[0].State != share.Final || rs[1].State != share.Final {
		t.Fatalf("records: %+v", rs)
	}
	// Each removal takes only its own record.
	if rc := shareFolder("p", upper, false, true, &out, &errOut); rc != 0 {
		t.Fatalf("remove PROJ: %d %q", rc, errOut.String())
	}
	if rs := records(t, th); len(rs) != 1 || !strings.HasSuffix(rs[0].Folder, `\proj`) || !rs[0].Write {
		t.Errorf("after PROJ's removal: %+v", rs)
	}
}

// A file of the member's with a second name (a hard link) is named in
// every mode, each saying what it changed at the other name, and its
// name, chosen by whoever made it, is shown escaped.
func TestShareLinkedNamedEachMode(t *testing.T) {
	th := shareHost(t)
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := tu.User.Sid.String()
	th.h.ShareAccounts = func() (channel.SharePlan, error) {
		return channel.SharePlan{Runners: testSharePlan.Runners, Member: me}, nil
	}
	dialHost(t, th)
	dir := testFolder(t)
	one := filepath.Join(dir, "a\u202etxt.exe")
	if err := os.WriteFile(one, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The member's, as an elevated process would make it the
	// Administrators group's.
	if err := windows.SetNamedSecurityInfo(one, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, tu.User.Sid, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(one, filepath.Join(t.TempDir(), "elsewhere.txt")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		desc          string
		write, remove bool
		want          string
	}{
		{"read-only", false, false, "runs can read them there too"},
		{"write", true, false, "runs can change them there too"},
		{"remove", false, true, "the run accounts' entries were taken off them there too"},
	} {
		var out, errOut bytes.Buffer
		if rc := shareFolder("p", dir, c.write, c.remove, &out, &errOut); rc != 0 {
			t.Fatalf("%s: %d %q %q", c.desc, rc, out.String(), errOut.String())
		}
		o := out.String()
		if !strings.Contains(o, "Note: 1 files in") || !strings.Contains(o, c.want) || !strings.Contains(o, `a\u{202e}txt.exe`) || strings.Contains(o, "\u202e") {
			t.Errorf("%s: %q", c.desc, o)
		}
	}
}

// What the command prints is escaped wherever it comes from: here a
// refusal naming the folder asked for.
func TestShareOutputEscaped(t *testing.T) {
	th := shareHost(t)
	dialHost(t, th)
	var out, errOut bytes.Buffer
	missing := filepath.Join(t.TempDir(), "gone\u202e\x1b[2J")
	if rc := shareFolder("p", missing, false, false, &out, &errOut); rc != 1 {
		t.Fatalf("rc %d", rc)
	}
	if e := errOut.String(); !strings.Contains(e, `gone\u{202e}\u{1b}[2J`) || strings.ContainsAny(e, "\u202e\x1b") || !strings.HasSuffix(e, "\n") {
		t.Errorf("stderr: %q", e)
	}
}

// A shared folder renamed only in case, then shared again under its new
// name (read-only now), keeps one record: the old one, under the new
// spelling; a removal then leaves no record.
func TestShareRenamedInCase(t *testing.T) {
	th := shareHost(t)
	dialHost(t, th)
	base := filepath.Dir(testFolder(t))
	old, renamed := filepath.Join(base, "Proj"), filepath.Join(base, "proj")
	if err := os.Mkdir(old, 0o700); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if rc := shareFolder("p", old, true, false, &out, &errOut); rc != 0 {
		t.Fatalf("share Proj --write: %d %q", rc, errOut.String())
	}
	if err := os.Rename(old, renamed); err != nil {
		t.Fatal(err)
	}
	if rc := shareFolder("p", renamed, false, false, &out, &errOut); rc != 0 {
		t.Fatalf("share proj: %d %q", rc, errOut.String())
	}
	rs := records(t, th)
	if len(rs) != 1 || !strings.HasSuffix(rs[0].Folder, `\proj`) || rs[0].Write || rs[0].State != share.Final {
		t.Fatalf("records after the rename: %+v", rs)
	}
	if rc := shareFolder("p", renamed, false, true, &out, &errOut); rc != 0 {
		t.Fatalf("remove proj: %d %q", rc, errOut.String())
	}
	if rs := records(t, th); len(rs) != 0 {
		t.Errorf("records after the removal: %+v", rs)
	}
}

// A share of the Windows folder is refused before the service is asked;
// nothing is recorded.
func TestShareSystemFolderRefused(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated process: Hold opens the Windows folder only with the backup and restore privileges")
	}
	th := shareHost(t)
	dialHost(t, th)
	win, err := windows.KnownFolderPath(windows.FOLDERID_Windows, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if rc := shareFolder("p", win, true, false, &out, &errOut); rc != 1 || !strings.Contains(errOut.String(), "system folder") {
		t.Errorf("share --write %s: %d %q", win, rc, errOut.String())
	}
	if rs := records(t, th); len(rs) != 0 {
		t.Errorf("recorded: %+v", rs)
	}
}

// When the service's end goes after the share is recorded but before the
// plan is sent, the client can't read an answer: it says nothing was
// written and that the record may say unfinished, never that nothing was
// changed; the folder's list is untouched and the record is as it says.
func TestShareNoAnswerAfterRecord(t *testing.T) {
	for _, remove := range []bool{false, true} {
		t.Run(fmt.Sprintf("remove=%v", remove), func(t *testing.T) {
			th := shareHost(t)
			dialHost(t, th)
			dir := testFolder(t)
			if remove {
				var out, errOut bytes.Buffer
				if rc := shareFolder("p", dir, false, false, &out, &errOut); rc != 0 {
					t.Fatalf("share first: %d %q", rc, errOut.String())
				}
			}
			before := folderList(t, dir)
			th.h.ShareHoldRuns = func() (func(), error) {
				lastShareServer.Close() // the plan can't go out; the record is still made
				return func() {}, nil
			}
			var out, errOut bytes.Buffer
			if rc := shareFolder("p", dir, false, remove, &out, &errOut); rc != 1 {
				t.Errorf("rc %d, %q %q", rc, out.String(), errOut.String())
			}
			text := errOut.String()
			want, state := "No access list was written, but the share may already be recorded as unfinished", share.Pending
			if remove {
				want, state = "No entry was removed, but the folder may already be recorded as being removed", share.Removing
			}
			if !strings.Contains(text, want) || !strings.Contains(text, "`vettid-agent status` shows it") || strings.Contains(text, "nothing was changed") {
				t.Errorf("text: %q", text)
			}
			if after := folderList(t, dir); after != before {
				t.Errorf("the folder's list changed: %s", after)
			}
			if rs := records(t, th); len(rs) != 1 || rs[0].State != state {
				t.Errorf("record: %+v", rs)
			}
		})
	}
}
