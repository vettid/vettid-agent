//go:build windows

package runstart

// TestLinkHoldInService: a working folder holding only a link
// (AGENT-SEPARATE-ACCOUNT 0.1.8 and 0.1.23 §3 (c), "Still to show"). The
// launcher is the release build, installed as the service installs it;
// the service is a throwaway one, as in TestStartInService, that runs the
// real start code (Start, with check (1)) from the test binary, with the
// test's seams around it. It runs for each class of link (a file symbolic link,
// a folder symbolic link, a junction, a mount point of the system
// volume), linkRuns times. The working folder holds only the link, which
// an administrator made, and grants the run's runner the member-folder
// grant only (read and execute); the member (a throwaway standard user)
// full control, another runner (a second throwaway runner account) write
// and delete just for the test, and administrators full control, so that
// only the hold can refuse what they try.
//
// Each run must pass check (1) with the report's kind `link` and the id
// of the link as made; the service's final path of the entry is recorded.
// The program reports the rights of its copy of the link and opens
// relative to it, with its own token, against the same opens by path.
// Then, after the launcher has exited and while the program runs, each
// actor tries a delete, a rename, #89's attack (the link deleted, then
// the working folder made a junction) and an ordinary file renamed onto
// the link's name with POSIX semantics; the link must be unchanged. An
// administrator then removes the link's reparse point, which must succeed
// and leave an ordinary entry with the same id, and each actor tries the
// delete and the junction again. Every one of those rows asserts the
// exact refusal, and has a control: the same operation by the same actor
// on a link of the same class in a folder made the same way that no run
// holds, which must succeed.
//
// Then the changes of kind at check (1), made by an administrator between
// the launcher's exit and the check, linkChangeRuns times each: the link
// retargeted, or made a link of another measured class, is accepted;
// its reparse point removed, or replaced by one of an unmeasured class,
// refuses the run as "the resume"; and so does an ordinary entry made a
// junction.
//
// What the test expects is written out on its own (linkWant), not taken
// from the lists that drive the runs: a run or a row missing fails.
//
// It runs only with VETTID_AGENT_TEST_OTHER_USER=1 (the elevated Windows
// CI step). Nothing here removes a tree with a recursive delete before
// its links are gone: a mount point of the system volume sits in it, and
// only safeRemove, which never goes into a reparse point, removes what
// the test made.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/vettid/vettid-agent/internal/launcher"
	"github.com/vettid/vettid-agent/internal/runner"
)

const (
	// linkEnv makes the program look at its copy of the held link
	// (linkProgram): "open", or "wait" to then wait for the outer test.
	linkEnv = "VETTID_RUNSTART_LINK"
	// linkEntryFile, in the run's tmp folder, is the program's copy of the
	// link: its handle's value and the link's id, from the final report.
	linkEntryFile = "entry.txt"
	// linkRuns is N for the runs the actors try to change the link in,
	// and linkChangeRuns for each change of kind at check (1): 30, as
	// "Still to show" says for each class.
	linkRuns       = 30
	linkChangeRuns = 30
	// linkLimit is the time limit of a run the actors act in.
	linkLimit = 4 * time.Minute
	// linkName is the link's name in the working folder.
	linkName = "L"

	tagMountPoint      = 0xa0000003
	tagSymlink         = 0xa000000c
	fsctlSetReparse    = 0x000900a4
	fsctlGetReparse    = 0x000900a8
	fsctlDeleteReparse = 0x000900ac
	fileRenameInfoEx   = 22 // FileRenameInfoEx (Win32 class)
	// unmeasuredTag is a third-party reparse tag: no Microsoft bit, not a
	// name surrogate.
	unmeasuredTag = 0x00001234
)

var linkClasses = []string{"file-symlink", "folder-symlink", "junction", "mount-point"}

// linkChanges are the changes of kind at check (1) for a class.
func linkChanges(class string) []string {
	ch := []string{"retarget", "removed", "unmeasured"}
	if class != "file-symlink" {
		ch = append(ch, "other-class") // a file cannot be a junction
	}
	return ch
}

// linkChangePasses says whether check (1) accepts a change.
func linkChangePasses(change string) bool { return change == "retarget" || change == "other-class" }

// linkScenarios are the test's runs, in the order the service makes them.
func linkScenarios() []scenario {
	var scs []scenario
	for _, class := range linkClasses {
		for i := range linkRuns {
			scs = append(scs, scenario{Name: fmt.Sprintf("link-%s-%02d", class, i), Link: class})
		}
		for _, ch := range linkChanges(class) {
			for i := range linkChangeRuns {
				scs = append(scs, scenario{Name: fmt.Sprintf("link-%s-%s-%d", class, ch, i), Link: class, LinkChange: ch})
			}
		}
	}
	for i := range linkChangeRuns {
		scs = append(scs, scenario{Name: fmt.Sprintf("ordinary-junction-%d", i), Link: "ordinary", LinkChange: "junction"})
	}
	return scs
}

// linkSetUp is runScenario's part for a link scenario (in the service):
// the program's mode and time limit, the final report's entry recorded
// and given to the program, the entry's final path as
// GetFinalPathNameByHandleW gives it, whole, through the service's own
// duplicate of the program's copy (made as check (1) makes its own) just
// after check (1), and, for a change of kind, the wait for the
// outer test's change between the launcher's exit and check (1).
func linkSetUp(spec *Spec, sc scenario, run, tmp string, o *outcome) {
	mode := "open"
	if sc.LinkChange == "" {
		mode = "wait"
		spec.Limit = linkLimit
	}
	spec.Env = append(spec.Env, linkEnv+"="+mode)
	// The run's grant on tmp only: none is carried down to the links.
	spec.Folders = testFolders{run: tmp, calls: &o.Calls}
	var entry uint64
	reportRead = func(r io.Reader) (*launcher.Report, error) {
		rep, err := launcher.ReadFrame(r)
		if err == nil && rep.Kind == launcher.KindFinal {
			o.EntryKind, o.EntryID = rep.CwdEntryKind, rep.CwdEntryID
			entry = rep.CwdEntryHandle
			_ = os.WriteFile(filepath.Join(tmp, linkEntryFile), []byte(fmt.Sprintf("%d %s", rep.CwdEntryHandle, rep.CwdEntryID)), 0o600)
		}
		return rep, err
	}
	heldWrap = func(h heldFolder, proc windows.Handle) heldFolder {
		if c, ok := h.(*launcher.HeldCwd); ok {
			if c.HoldsEntry() {
				o.EntryFinal = entryFinalPath(proc, entry)
			}
		}
		return h
	}
	if sc.LinkChange != "" {
		beforeGoneHook = func(uint32) { o.ChangeErr = awaitChange(run) }
	}
}

// entryFinalPath duplicates the program's copy of the held entry (h in
// proc) as check (1) does (DUPLICATE_SAME_ACCESS) and returns what
// GetFinalPathNameByHandleW gives for it (FILE_NAME_NORMALIZED,
// VOLUME_NAME_DOS), whole, or why not.
func entryFinalPath(proc windows.Handle, h uint64) string {
	var d windows.Handle
	if err := windows.DuplicateHandle(proc, windows.Handle(h), windows.CurrentProcess(), &d, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return "duplicate:" + errName(err)
	}
	defer windows.CloseHandle(d)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(d, &buf[0], uint32(len(buf)), 0)
	if err != nil || int(n) >= len(buf) {
		return "final-path:" + errName(err)
	}
	return windows.UTF16ToString(buf[:n])
}

// awaitChange asks the outer test for the change (change-now in the run's
// folder) and waits up to 20 s for its answer (changed: empty when done,
// else why not).
func awaitChange(run string) string {
	if err := os.WriteFile(filepath.Join(run, "change-now"), nil, 0o600); err != nil {
		return "asking: " + err.Error()
	}
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if b, err := os.ReadFile(filepath.Join(run, "changed")); err == nil {
			return string(b)
		}
	}
	return "no change made in time"
}

// linkOpen is one open relative to the program's copy of the link, and
// the same by path: "opened:<file id>" or the error's name.
type linkOpen struct {
	Name     string `json:"name"`
	Reparse  bool   `json:"reparse"`
	Rights   uint32 `json:"rights"`
	Relative string `json:"relative"`
	ByPath   string `json:"by_path"`
}

// linkProgram is the program's part: the rights its copy of the link has
// (NtQueryObject), and the opens relative to it against the same by path,
// all with the program's own token. With mode "wait" it then says it is
// ready (in its tmp folder) and waits for the outer test's done, at most
// linkLimit less a minute.
func linkProgram(f *programFacts, mode string) {
	tmp := os.Getenv("TEMP")
	defer func() {
		if mode != "wait" {
			return
		}
		_ = os.WriteFile(filepath.Join(tmp, "ready"), nil, 0o600)
		for end := time.Now().Add(linkLimit - time.Minute); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if _, err := os.Stat(filepath.Join(tmp, "done")); err == nil {
				return
			}
		}
	}()
	b, err := os.ReadFile(filepath.Join(tmp, linkEntryFile))
	if err != nil {
		f.LinkErr = "the entry's file: " + err.Error()
		return
	}
	hs, _, _ := strings.Cut(string(b), " ")
	v, err := strconv.ParseUint(hs, 10, 32)
	if err != nil {
		f.LinkErr = "the entry's handle: " + err.Error()
		return
	}
	h := windows.Handle(v)
	if f.LinkAccess, err = grantedAccess(h); err != nil {
		f.LinkErr = "the copy's rights: " + err.Error()
		return
	}
	path := filepath.Join(f.Cwd, linkName)
	for _, name := range []string{"", "x", "Windows"} {
		for _, rp := range []bool{true, false} {
			for _, rights := range []uint32{windows.FILE_GENERIC_READ, windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE} {
				f.LinkOpens = append(f.LinkOpens, linkOpen{Name: name, Reparse: rp, Rights: rights,
					Relative: relOpen(h, name, rp, rights), ByPath: pathOpen(filepath.Join(path, name), rp, rights)})
			}
		}
	}
}

var procNtQueryObject = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQueryObject")

// grantedAccess is the access h was granted (ObjectBasicInformation).
func grantedAccess(h windows.Handle) (uint32, error) {
	var info [14]uint32 // PUBLIC_OBJECT_BASIC_INFORMATION: Attributes, GrantedAccess, ...
	if st, _, _ := procNtQueryObject.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&info[0])), unsafe.Sizeof(info), 0); st != 0 {
		return 0, windows.NTStatus(st)
	}
	return info[1], nil
}

// relOpen opens name relative to root, with or without
// FILE_OPEN_REPARSE_POINT.
func relOpen(root windows.Handle, name string, rp bool, rights uint32) string {
	n, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return errName(err)
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: root, ObjectName: n}
	oa.Length = uint32(unsafe.Sizeof(oa))
	opts := uint32(windows.FILE_OPEN_FOR_BACKUP_INTENT | windows.FILE_SYNCHRONOUS_IO_NONALERT)
	if rp {
		opts |= windows.FILE_OPEN_REPARSE_POINT
	}
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	if err := windows.NtCreateFile(&h, rights, &oa, &iosb, nil, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, opts, 0, 0); err != nil {
		return errName(err)
	}
	defer windows.CloseHandle(h)
	return opened(h)
}

func pathOpen(path string, rp bool, rights uint32) string {
	p, _ := windows.UTF16PtrFromString(path)
	flags := uint32(windows.FILE_FLAG_BACKUP_SEMANTICS)
	if rp {
		flags |= windows.FILE_FLAG_OPEN_REPARSE_POINT
	}
	h, err := windows.CreateFile(p, rights, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return errName(err)
	}
	defer windows.CloseHandle(h)
	return opened(h)
}

func opened(h windows.Handle) string {
	id, err := handleID(h)
	if err != nil {
		return "id-unreadable:" + errName(err) // fails every check
	}
	return "opened:" + id
}

// handleID is the file id of h as the launcher writes it.
func handleID(h windows.Handle) (string, error) {
	var info struct {
		VolumeSerialNumber uint64
		FileID             [16]byte
	}
	if err := windows.GetFileInformationByHandleEx(h, windows.FileIdInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return "", err
	}
	var id [16]byte
	for i := range id {
		id[i] = info.FileID[15-i]
	}
	return fmt.Sprintf("%016x:%x", info.VolumeSerialNumber, id), nil
}

// linkRun is one run's folders and what the outer test saw in it.
type linkRun struct {
	sc                  scenario
	run, cwd, link      string
	target, target2, jt string
	id                  string // the link's file id as made
	data                []byte // its reparse data as made
	// held and control are the rows' results, held by the run and not;
	// err says why the rows were not tried.
	held, control map[string]string
	err           string
}

// linkActor is one actor: the member, the other runner, or (u nil) this
// elevated process, the administrator.
type linkActor struct {
	name string
	u    *probeUser
}

func (a linkActor) do(f func() string) string {
	if a.u == nil {
		return f()
	}
	r := "impersonation-failed"
	a.u.as(func() { r = f() })
	return r
}

// The rows the actors try while the program runs, and after the reparse
// point's removal, with the exact refusal each must meet.
var (
	linkRows      = []string{"delete", "rename", "folder-junction", "rename-onto-file-posix"}
	linkRowsAfter = []string{"delete-after", "folder-junction-after"}
	linkRefusal   = map[string]string{
		"delete":                 "sharing-violation",
		"rename":                 "sharing-violation",
		"folder-junction":        "delete:sharing-violation,junction:not-empty",
		"rename-onto-file-posix": "sharing-violation",
		"delete-after":           "sharing-violation",
		"folder-junction-after":  "delete:sharing-violation,junction:not-empty",
	}
)

type linkWatcher struct {
	t      *testing.T
	vol    string // the system volume, for mount points
	sddl   string // the working folders' descriptor
	dir    string // the service's folder
	out    string // the service's record: written once every run is over
	actors []linkActor
	runs   []*linkRun
	done   chan struct{}
	// stop ends the watcher early (a failed start or a timeout): it acts
	// in no further run.
	stop, started atomic.Bool
	// unconfirmed says the watcher or the service was not confirmed
	// stopped: removeAll then leaves the links and folders in place.
	unconfirmed atomic.Bool
	// mounts are the mount points made, recorded as each is made, for
	// removeAll to remove and check before any folder goes.
	mu     sync.Mutex
	mounts []string
}

// TestLinkHoldInService: see the file's comment.
func TestLinkHoldInService(t *testing.T) {
	requireElevated(t)
	vol, err := systemVolume()
	if err != nil {
		t.Fatal(err)
	}
	member := newProbeUser(t)
	other := newOtherRunner(t)
	scs := linkScenarios()
	w := &linkWatcher{t: t, vol: vol, done: make(chan struct{}),
		actors: []linkActor{{"member", member}, {"other-runner", other}, {"admin", nil}}}
	c, out := inService(t, "vettid-lh-", scs, 45*time.Minute, func(c serviceConfig) {
		w.dir, w.out = c.Dir, c.Out
		w.sddl = fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;%s)(A;OICI;FA;;;%s)(A;OICI;0x1301bf;;;%s)(A;OICI;0x1200a9;;;%s)",
			c.ServiceSID, member.sid, other.sid, c.RunnerSID)
		// Cleanups run last registered first, and all after the service's
		// own (registered before this): the watcher stopped, then the
		// service, and only then the links and folders removed, so that on
		// a failed start or a timeout nothing still acts in or holds them.
		// What cannot be confirmed stopped leaves everything in place.
		t.Cleanup(w.removeAll)
		t.Cleanup(func() {
			if !stopService(t, filepath.Base(c.Dir)) {
				w.unconfirmed.Store(true)
			}
		})
		t.Cleanup(func() {
			if !w.halt() {
				w.unconfirmed.Store(true)
			}
		})
		for _, sc := range scs {
			r, err := w.make(filepath.Join(c.Dir, "runs", sc.Name), sc.Link)
			if err != nil {
				t.Fatalf("%s: %v", sc.Name, err)
			}
			r.sc = sc
			w.runs = append(w.runs, r)
		}
		w.started.Store(true)
		go w.watch()
	})
	select {
	case <-w.done:
	case <-time.After(5 * time.Minute):
		t.Fatal("the outer test's part did not end")
	}
	got := map[string]outcome{}
	// passed counts, by scenario group, the distinct runs whose checks
	// passed.
	passed := map[string]int{}
	for _, o := range out {
		got[o.Name] = o
	}
	// The rows by class, actor and row: each result and how many times.
	tally := map[string]map[string]int{}
	count := func(key, res string) {
		if tally[key] == nil {
			tally[key] = map[string]int{}
		}
		tally[key][res]++
	}
	for _, r := range w.runs {
		o, ok := got[r.sc.Name]
		group := r.sc.Link
		if r.sc.LinkChange != "" {
			group += " change " + r.sc.LinkChange
		}
		ran := t.Run(r.sc.Name, func(t *testing.T) {
			if !ok {
				t.Fatal("no outcome")
			}
			if r.sc.LinkChange != "" {
				checkLinkChange(t, r, o)
				count(r.sc.Link+" change "+r.sc.LinkChange, outcomeStep(o))
				return
			}
			checkLinkRun(t, r, o)
			for row, res := range r.held {
				count(r.sc.Link+" held "+row, res)
			}
			for row, res := range r.control {
				count(r.sc.Link+" control "+row, res)
			}
			count(r.sc.Link+" check (1)", outcomeStep(o)+" kind="+o.EntryKind)
		})
		if ran && ok {
			passed[group]++
		}
	}
	checkLinkWant(t, passed, tally)
	keys := make([]string, 0, len(tally))
	for k := range tally {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		var rs []string
		for res, n := range tally[k] {
			rs = append(rs, fmt.Sprintf("%s=%d", res, n))
		}
		sort.Strings(rs)
		fmt.Fprintf(&b, "%s: %s\n", k, strings.Join(rs, " "))
	}
	t.Logf("service %s, runner %s; the rows, by class:\n%s", filepath.Base(c.Dir), c.RunnerSID, b.String())
}

func outcomeStep(o outcome) string {
	if o.Step == "" && o.Err == "" {
		return "passed"
	}
	return "refused:" + o.Step
}

// The expected results, written out here on their own: not from
// linkClasses, linkChanges, linkRows or linkRefusal, which drive the runs,
// nor from linkRuns, so that a run or row left out, or a lowered count,
// fails.
const linkWantRuns = 30

var (
	linkWantGroups = []string{
		"file-symlink", "file-symlink change retarget", "file-symlink change removed", "file-symlink change unmeasured",
		"folder-symlink", "folder-symlink change retarget", "folder-symlink change removed", "folder-symlink change unmeasured", "folder-symlink change other-class",
		"junction", "junction change retarget", "junction change removed", "junction change unmeasured", "junction change other-class",
		"mount-point", "mount-point change retarget", "mount-point change removed", "mount-point change unmeasured", "mount-point change other-class",
		"ordinary change junction",
	}
	linkWantHeld = map[string]string{
		"delete":                 "sharing-violation",
		"rename":                 "sharing-violation",
		"folder-junction":        "delete:sharing-violation,junction:not-empty",
		"rename-onto-file-posix": "sharing-violation",
		"delete-after":           "sharing-violation",
		"folder-junction-after":  "delete:sharing-violation,junction:not-empty",
	}
)

// checkLinkWant checks the counts against the expected results: in each
// scenario group linkWantRuns distinct runs passed, and no other group
// ran; for each class, actor and row, linkWantRuns held results, each
// the row's refusal, and as many controls, each done; the link unchanged
// after the rows, its reparse point removed, and the entry then ordinary
// with its id, each linkWantRuns times; and each change of kind with its
// outcome linkWantRuns times.
func checkLinkWant(t *testing.T, passed map[string]int, tally map[string]map[string]int) {
	t.Helper()
	exactly := func(key, res string) {
		if got := tally[key]; len(got) != 1 || got[res] != linkWantRuns {
			t.Errorf("%s: %v; want %s=%d", key, got, res, linkWantRuns)
		}
	}
	for _, g := range linkWantGroups {
		if passed[g] != linkWantRuns {
			t.Errorf("%s: %d runs passed; want %d", g, passed[g], linkWantRuns)
		}
	}
	if len(passed) > len(linkWantGroups) {
		t.Errorf("runs passed in %d groups; want %d", len(passed), len(linkWantGroups))
	}
	for _, class := range []string{"file-symlink", "folder-symlink", "junction", "mount-point"} {
		for _, actor := range []string{"member", "other-runner", "admin"} {
			for row, refusal := range linkWantHeld {
				exactly(class+" held "+actor+"/"+row, refusal)
				exactly(class+" control "+actor+"/"+row, "done")
			}
		}
		exactly(class+" held after", "unchanged")
		exactly(class+" held admin/delete-reparse", "done")
		exactly(class+" held after-reparse-removed", "ordinary,same-id")
		exactly(class+" check (1)", "passed kind=link")
		exactly(class+" change retarget", "passed")
		exactly(class+" change removed", "refused:"+StepCwdBeforeResume)
		exactly(class+" change unmeasured", "refused:"+StepCwdBeforeResume)
		if class != "file-symlink" {
			exactly(class+" change other-class", "passed")
		}
	}
	exactly("ordinary change junction", "refused:"+StepCwdBeforeResume)
}

// checkLinkRun checks a run the actors acted in.
func checkLinkRun(t *testing.T, r *linkRun, o outcome) {
	t.Helper()
	if o.Step != "" || o.Err != "" {
		t.Fatalf("refused at %q: %s", o.Step, o.Err)
	}
	if o.EntryKind != launcher.EntryLink || o.EntryID != r.id || o.EntryName != linkName {
		t.Errorf("the report's entry: kind %q, id %s, name %q; want %q, %s (the link as made), %q", o.EntryKind, o.EntryID, o.EntryName, launcher.EntryLink, r.id, linkName)
	}
	// GetFinalPathNameByHandleW's string, whole, through the service's
	// duplicate.
	if want := `\\?\` + r.link; o.EntryFinal != want {
		t.Errorf("GetFinalPathNameByHandleW through the service's duplicate: %q; want %q", o.EntryFinal, want)
	}
	t.Logf("GetFinalPathNameByHandleW through the service's duplicate: %q", o.EntryFinal)
	if o.Facts.LinkErr != "" {
		t.Errorf("the program's look at its copy: %s", o.Facts.LinkErr)
	}
	if o.Facts.LinkAccess != launcher.EntryLinkRights {
		t.Errorf("the program's copy of the link has %#x; want %#x only", o.Facts.LinkAccess, launcher.EntryLinkRights)
	}
	// What a relative open reached, with which rights, the same token
	// reached by path, by some open.
	byPath := map[string]bool{}
	for _, op := range o.Facts.LinkOpens {
		if strings.HasPrefix(op.ByPath, "opened:") {
			byPath[fmt.Sprintf("%s|%#x", op.ByPath, op.Rights)] = true
		}
	}
	// Every open, once: three names, with and without the reparse point,
	// with two sets of rights.
	made := map[string]int{}
	for _, op := range o.Facts.LinkOpens {
		made[fmt.Sprintf("%q/%v/%#x", op.Name, op.Reparse, op.Rights)]++
		for _, got := range []string{op.Relative, op.ByPath} {
			if strings.HasPrefix(got, "id-unreadable") {
				t.Errorf("an open of %q (reparse point %v) with %#x: %s", op.Name, op.Reparse, op.Rights, got)
			}
		}
	}
	for _, name := range []string{`""`, `"x"`, `"Windows"`} {
		for _, rp := range []string{"true", "false"} {
			for _, rights := range []string{"0x120089", "0x100080"} {
				if k := name + "/" + rp + "/" + rights; made[k] != 1 {
					t.Errorf("the open %s made %d times; want once", k, made[k])
				}
			}
		}
	}
	if len(o.Facts.LinkOpens) != 12 {
		t.Errorf("the program made %d opens; want 12", len(o.Facts.LinkOpens))
	}
	for _, op := range o.Facts.LinkOpens {
		if strings.HasPrefix(op.Relative, "opened:") && !byPath[fmt.Sprintf("%s|%#x", op.Relative, op.Rights)] {
			t.Errorf("relative to its copy the program opened %s with %#x (name %q, reparse point %v), which it opens by no path", op.Relative, op.Rights, op.Name, op.Reparse)
		}
		// As measured (0.1.23): the empty name, as the reparse point,
		// opens the link itself; a name under it opens nothing.
		switch {
		case op.Name == "" && op.Reparse && op.Relative != "opened:"+r.id:
			t.Errorf("relative to its copy, the empty name as the reparse point with %#x: %s; want the link (%s)", op.Rights, op.Relative, r.id)
		case op.Name != "" && strings.HasPrefix(op.Relative, "opened:"):
			t.Errorf("relative to its copy, %q (reparse point %v) with %#x opened %s; want nothing", op.Name, op.Reparse, op.Rights, op.Relative)
		}
	}
	if r.err != "" {
		t.Fatalf("the rows: %s", r.err)
	}
	for _, a := range []string{"member", "other-runner", "admin"} {
		for _, row := range append(append([]string{}, linkRows...), linkRowsAfter...) {
			k := a + "/" + row
			if got := r.held[k]; got != linkRefusal[row] {
				t.Errorf("%s while held: %q; want %q", k, got, linkRefusal[row])
			}
			if got := r.control[k]; got != "done" {
				t.Errorf("%s, the control (not held): %q; want done", k, got)
			}
		}
	}
	for row, want := range map[string]string{"after": "unchanged", "admin/delete-reparse": "done", "after-reparse-removed": "ordinary,same-id"} {
		if got := r.held[row]; got != want {
			t.Errorf("%s: %q; want %q", row, got, want)
		}
	}
	if o.Exit != 0 || o.Err != "" {
		t.Errorf("the program's exit %d, %s", o.Exit, o.Err)
	}
	if o.Link {
		t.Error("the working folder became a link during the run")
	}
}

// checkLinkChange checks a change of kind at check (1).
func checkLinkChange(t *testing.T, r *linkRun, o outcome) {
	t.Helper()
	if o.ChangeErr != "" {
		t.Fatalf("the change: %s", o.ChangeErr)
	}
	if r.err != "" {
		t.Fatalf("the change: %s", r.err)
	}
	wantKind := launcher.EntryLink
	if r.sc.Link == "ordinary" {
		wantKind = launcher.EntryFolder
	}
	if o.EntryKind != wantKind || o.EntryID != r.id {
		t.Errorf("the report's entry: kind %q, id %s; want %q, %s", o.EntryKind, o.EntryID, wantKind, r.id)
	}
	if r.sc.Link != "ordinary" && linkChangePasses(r.sc.LinkChange) {
		if o.Step != "" || o.Err != "" {
			t.Errorf("refused at %q: %s; want the run passed", o.Step, o.Err)
		}
		// The link scenarios carry no secret: the resume is the record.
		if !o.Resumed || o.Exit != 0 {
			t.Errorf("resumed %v, exit %d; want resumed and 0", o.Resumed, o.Exit)
		}
		return
	}
	if o.SecretWritten || o.Resumed {
		t.Errorf("secret written %v, resumed %v; want neither", o.SecretWritten, o.Resumed)
	}
	// The refusal's cause, not only its step.
	cause := "no longer a link of a measured class"
	if r.sc.Link == "ordinary" {
		cause = "is a reparse point or not of the kind reported"
	}
	if o.Step != StepCwdBeforeResume || !strings.Contains(o.Err, cause) {
		t.Errorf("refused at %q: %s; want %q for %q", o.Step, o.Err, StepCwdBeforeResume, cause)
	}
}

// newOtherRunner makes a second throwaway runner account, the actor
// "another runner", signed in as a batch logon (as runs are).
func newOtherRunner(t *testing.T) *probeUser {
	t.Helper()
	pairing := "lh-" + testHex(t, 4)
	acct, pw, err := runner.Create(pairing, 1)
	if err != nil {
		t.Fatalf("runner.Create: %v", err)
	}
	t.Cleanup(func() {
		if err := runner.Remove(pairing, 1); err != nil {
			t.Errorf("runner.Remove: %v", err)
		}
	})
	u := &probeUser{}
	t.Cleanup(func() {
		if u.token != 0 {
			u.token.Close()
		}
	})
	n, _ := windows.UTF16PtrFromString(acct.Name)
	p, _ := windows.UTF16PtrFromString(string(pw))
	clear(pw)
	dot, _ := windows.UTF16PtrFromString(".")
	if r, _, e := procLogonUser.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(dot)), uintptr(unsafe.Pointer(p)),
		4 /* LOGON32_LOGON_BATCH */, 0, uintptr(unsafe.Pointer(&u.token))); r == 0 {
		t.Fatalf("LogonUser as the other runner: %v", e)
	}
	if u.sid, err = acct.SID.Copy(); err != nil {
		t.Fatal(err)
	}
	return u
}

// make makes a run's folders in run: the working folder (w.sddl) holding
// only the link of class (or, for "ordinary", an empty folder), its
// targets, and an empty folder for #89's junction; and records the link.
func (w *linkWatcher) make(run, class string) (*linkRun, error) {
	r := &linkRun{run: run, cwd: filepath.Join(run, "cwd"), target2: filepath.Join(run, "t2"), jt: filepath.Join(run, "j"),
		held: map[string]string{}, control: map[string]string{}}
	r.link = filepath.Join(r.cwd, linkName)
	for _, d := range []string{run, filepath.Join(run, "t"), r.target2, r.jt} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return nil, err
		}
	}
	if err := mkdirSDDL(r.cwd, w.sddl); err != nil {
		return nil, fmt.Errorf("the working folder: %w", err)
	}
	switch class {
	case "file-symlink":
		r.target = filepath.Join(run, "t", "f.txt")
		for _, f := range []string{r.target, filepath.Join(r.target2, "f.txt")} {
			if err := os.WriteFile(f, []byte("target"), 0o600); err != nil {
				return nil, err
			}
		}
		if err := os.Symlink(r.target, r.link); err != nil {
			return nil, err
		}
	case "folder-symlink", "junction":
		r.target = filepath.Join(run, "t")
		for _, f := range []string{filepath.Join(r.target, "x"), filepath.Join(r.target2, "x")} {
			if err := os.WriteFile(f, []byte("child"), 0o600); err != nil {
				return nil, err
			}
		}
		if class == "folder-symlink" {
			if err := os.Symlink(r.target, r.link); err != nil {
				return nil, err
			}
			break
		}
		if err := os.Mkdir(r.link, 0o700); err != nil {
			return nil, err
		}
		if err := setReparse(r.link, mountPointData(r.target)); err != nil {
			return nil, fmt.Errorf("the junction: %w", err)
		}
	case "mount-point":
		if err := os.Mkdir(r.link, 0o700); err != nil {
			return nil, err
		}
		p, _ := windows.UTF16PtrFromString(r.link + `\`)
		v, _ := windows.UTF16PtrFromString(w.vol)
		if err := windows.SetVolumeMountPoint(p, v); err != nil {
			return nil, fmt.Errorf("SetVolumeMountPoint: %w", err)
		}
		w.mounted(r.link)
	case "ordinary":
		r.target = filepath.Join(run, "t")
		if err := os.Mkdir(r.link, 0o700); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("no class %q", class)
	}
	var err error
	if class != "ordinary" {
		if r.data, err = getReparse(r.link); err != nil {
			return nil, fmt.Errorf("reading the link back: %w", err)
		}
	}
	if r.id, err = linkID(r.link); err != nil {
		return nil, fmt.Errorf("the link's id: %w", err)
	}
	return r, nil
}

// halt stops the watcher and waits for it (up to a minute); it says
// whether the watcher is confirmed stopped.
func (w *linkWatcher) halt() bool {
	w.stop.Store(true)
	if !w.started.Load() {
		return true
	}
	select {
	case <-w.done:
		return true
	case <-time.After(time.Minute):
		w.t.Error("the watcher did not stop")
		return false
	}
}

// stopService stops the service name, if it runs, and waits up to 30 s
// for it to stop; inService's cleanup then deletes it. It says whether
// the service is confirmed stopped: a query that fails confirms nothing.
func stopService(t *testing.T, name string) bool {
	m, err := mgr.Connect()
	if err != nil {
		t.Errorf("stopping %s: %v", name, err)
		return false
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		t.Errorf("stopping %s: %v", name, err)
		return false
	}
	defer s.Close()
	if st, err := s.Query(); err == nil && st.State == svc.Stopped {
		return true
	}
	_, _ = s.Control(svc.Stop)
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if st, err := s.Query(); err == nil && st.State == svc.Stopped {
			return true
		}
	}
	t.Errorf("%s not confirmed stopped in 30 s", name)
	return false
}

// keptServiceDirs holds the service folders that inService's cleanup
// must leave in place, for its own test only: one is marked when what
// acts in it, or a mount point under it, was not confirmed gone.
var keptServiceDirs sync.Map

func keepServiceDir(dir string) { keptServiceDirs.Store(dir, true) }

func serviceDirKept(dir string) bool {
	_, kept := keptServiceDirs.Load(dir)
	return kept
}

// mountsVolume says whether path is a mount point of a volume: the
// mount point tag, with a substitute name `\??\Volume{...}`. Not a
// reparse point is false; any other failure to read it is an error,
// not taken for "not a mount".
func mountsVolume(path string) (bool, error) {
	d, err := getReparse(path)
	if errors.Is(err, windows.ERROR_NOT_A_REPARSE_POINT) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if len(d) < 16 || binary.LittleEndian.Uint32(d) != tagMountPoint {
		return false, nil
	}
	off, n := int(binary.LittleEndian.Uint16(d[8:])), int(binary.LittleEndian.Uint16(d[10:]))
	if 16+off+n > len(d) {
		return false, nil
	}
	u := make([]uint16, n/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(d[16+off+2*i:])
	}
	return strings.HasPrefix(windows.UTF16ToString(u), `\??\Volume{`), nil
}

// mounted records a mount point as soon as it is made.
func (w *linkWatcher) mounted(path string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.mounts = append(w.mounts, path)
}

// removeAll removes every mount point made that still mounts a volume,
// and checks it no longer does, then every run's folders, links as
// themselves. (A change of kind may have made one a junction or given it
// another tag; safeRemove removes those as themselves.)
func (w *linkWatcher) removeAll() {
	if w.unconfirmed.Load() {
		keepServiceDir(w.dir)
		w.t.Errorf("the links and folders under %s are left in place: the watcher or the service was not confirmed stopped", w.dir)
		return
	}
	w.mu.Lock()
	mounts := slices.Clone(w.mounts)
	w.mu.Unlock()
	// Every mount point is tried, even after one that can't be confirmed
	// gone; only then, if any wasn't, nothing else is removed.
	unconfirmed := false
	for _, m := range mounts {
		if !exists(m) {
			continue
		}
		mounts, err := mountsVolume(m)
		if err != nil {
			unconfirmed = true
			w.t.Errorf("whether %s mounts a volume can't be read: %v", m, err)
			continue
		}
		if !mounts {
			continue
		}
		p, _ := windows.UTF16PtrFromString(m + `\`)
		derr := windows.DeleteVolumeMountPoint(p)
		if still, err := mountsVolume(m); still || err != nil {
			unconfirmed = true
			w.t.Errorf("the mount point %s is not confirmed gone (removing it: %v; reading it again: still %v, %v)", m, derr, still, err)
		}
	}
	if unconfirmed {
		keepServiceDir(w.dir)
		w.t.Errorf("the links and folders under %s are left in place: a mount point under it was not confirmed gone", w.dir)
		return
	}
	for _, r := range w.runs {
		if err := safeRemove(r.run); err != nil {
			w.t.Errorf("removing %s: %v", r.run, err)
		}
	}
	if err := safeRemove(filepath.Join(w.dir, "controls")); err != nil {
		w.t.Errorf("removing the controls: %v", err)
	}
}

// watch acts in each run in turn, as the service makes them: a change of
// kind when the service asks for it, or the rows once the program is
// ready. A run that never asks or gets ready is over once the next run's
// tmp folder (or the service's record) is there.
func (w *linkWatcher) watch() {
	defer close(w.done)
	for i, r := range w.runs {
		if w.stop.Load() {
			return
		}
		next := w.out
		if i+1 < len(w.runs) {
			next = filepath.Join(w.runs[i+1].run, "tmp")
		}
		if r.sc.LinkChange != "" {
			if !w.waitFor(filepath.Join(r.run, "change-now"), next, 3*time.Minute) {
				r.err = "the service did not ask for the change"
				continue
			}
			msg := ""
			if err := w.change(r); err != nil {
				msg = err.Error()
				r.err = msg
			}
			part := filepath.Join(r.run, "changed.part")
			if err := os.WriteFile(part, []byte(msg), 0o600); err == nil {
				_ = os.Rename(part, filepath.Join(r.run, "changed"))
			}
			continue
		}
		if !w.waitFor(filepath.Join(r.run, "tmp", "ready"), next, 3*time.Minute) {
			r.err = "the program did not say it was ready"
			continue
		}
		w.rows(r)
		if err := os.WriteFile(filepath.Join(r.run, "tmp", "done"), nil, 0o600); err != nil {
			r.err = "done: " + err.Error()
		}
		w.controls(r)
	}
}

// waitFor waits for path, and gives up once next is there, after limit,
// or when the watcher is stopped.
func (w *linkWatcher) waitFor(path, next string, limit time.Duration) bool {
	for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if w.stop.Load() {
			return false
		}
		if exists(path) {
			return true
		}
		if exists(next) {
			return exists(path)
		}
	}
	return false
}

// change makes r's change of kind, as the administrator.
func (w *linkWatcher) change(r *linkRun) error {
	tag := uint32(tagMountPoint)
	if strings.HasSuffix(r.sc.Link, "symlink") {
		tag = tagSymlink
	}
	// The reparse point removed (for a mount point too: the operation
	// the hold was measured with).
	unmount := func() error { return deleteReparse(r.link, tag) }
	switch r.sc.LinkChange {
	case "junction": // an ordinary entry
		return setReparse(r.link, mountPointData(r.target))
	case "retarget":
		switch r.sc.Link {
		case "file-symlink":
			return setReparse(r.link, symlinkData(filepath.Join(r.target2, "f.txt")))
		case "folder-symlink":
			return setReparse(r.link, symlinkData(r.target2))
		case "junction":
			return setReparse(r.link, mountPointData(r.target2))
		}
		// A mount point retargeted to a folder: the same tag.
		if err := unmount(); err != nil {
			return err
		}
		return setReparse(r.link, mountPointData(r.target2))
	case "other-class":
		if err := unmount(); err != nil {
			return err
		}
		if r.sc.Link == "folder-symlink" {
			return setReparse(r.link, mountPointData(r.target2))
		}
		return setReparse(r.link, symlinkData(r.target2))
	case "removed":
		return deleteReparse(r.link, tag)
	case "unmeasured":
		if err := unmount(); err != nil {
			return err
		}
		return guidReparse(r.link, unmeasuredTag)
	}
	return fmt.Errorf("no change %q", r.sc.LinkChange)
}

// rows are the actors' tries while the program holds the link (r.held).
func (w *linkWatcher) rows(r *linkRun) {
	for _, a := range w.actors {
		for _, row := range linkRows {
			r.held[a.name+"/"+row] = a.do(func() string { return linkOp(row, r.sc.Link, r.cwd, r.jt) })
			// The source of a refused rename onto the name.
			_ = os.Remove(filepath.Join(r.cwd, "X"))
		}
	}
	r.held["after"] = r.state()
	tag := uint32(tagMountPoint)
	if strings.HasSuffix(r.sc.Link, "symlink") {
		tag = tagSymlink
	}
	r.held["admin/delete-reparse"] = res(deleteReparse(r.link, tag))
	r.held["after-reparse-removed"] = r.ordinary()
	for _, a := range w.actors {
		for _, row := range linkRowsAfter {
			r.held[a.name+"/"+row] = a.do(func() string { return linkOp(row, r.sc.Link, r.cwd, r.jt) })
		}
	}
}

// controls are the same tries on a link no run holds (r.control): each in
// a fresh folder made as the run's, removed after.
func (w *linkWatcher) controls(r *linkRun) {
	for _, a := range w.actors {
		for _, row := range append(append([]string{}, linkRows...), linkRowsAfter...) {
			k := a.name + "/" + row
			dir := filepath.Join(w.dir, "controls", r.sc.Name, a.name+"-"+row)
			if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
				r.control[k] = "setup:" + errName(err)
				continue
			}
			c, err := w.make(dir, r.sc.Link)
			if err != nil {
				r.control[k] = "setup:" + errName(err)
				continue
			}
			if strings.HasSuffix(row, "-after") {
				tag := uint32(tagMountPoint)
				if strings.HasSuffix(r.sc.Link, "symlink") {
					tag = tagSymlink
				}
				if err := deleteReparse(c.link, tag); err != nil {
					r.control[k] = "setup-delete-reparse:" + errName(err)
					_ = safeRemove(dir)
					continue
				}
			}
			r.control[k] = a.do(func() string { return linkOp(row, r.sc.Link, c.cwd, c.jt) })
			if err := safeRemove(dir); err != nil {
				r.control[k] += ",cleanup:" + errName(err)
			}
		}
	}
}

// state says whether the link is as made: its reparse data and file id.
func (r *linkRun) state() string {
	d, err := getReparse(r.link)
	switch {
	case errors.Is(err, windows.ERROR_NOT_A_REPARSE_POINT):
		return "not-a-link"
	case err != nil:
		return "unreadable:" + errName(err)
	case string(d) != string(r.data):
		return "data-changed"
	}
	id, err := linkID(r.link)
	if err != nil {
		return "id-unreadable:" + errName(err)
	}
	if id != r.id {
		return "id-changed"
	}
	return "unchanged"
}

// ordinary says whether the entry is now ordinary with the link's id.
func (r *linkRun) ordinary() string {
	p, _ := windows.UTF16PtrFromString(r.link)
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return "unreadable:" + errName(err)
	}
	state := "ordinary"
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		state = "still-a-reparse-point"
	}
	id, err := linkID(r.link)
	if err != nil {
		return state + ",id-unreadable:" + errName(err)
	}
	if id != r.id {
		return state + ",id-changed"
	}
	return state + ",same-id"
}

// linkOp is one row, as the calling thread acts, on the link in cwd.
func linkOp(row, class, cwd, jt string) string {
	link := filepath.Join(cwd, linkName)
	isDir := class != "file-symlink"
	switch row {
	case "delete", "delete-after":
		return res(deleteName(link, isDir))
	case "rename":
		p, _ := windows.UTF16PtrFromString(link)
		q, _ := windows.UTF16PtrFromString(filepath.Join(cwd, "L2"))
		return res(windows.MoveFileEx(p, q, 0))
	case "folder-junction", "folder-junction-after":
		// #89's attack: the folder emptied, then made a junction.
		// "done" only when both steps are.
		derr := deleteName(link, isDir)
		jerr := setReparse(cwd, mountPointData(jt))
		if derr == nil && jerr == nil {
			return "done"
		}
		return "delete:" + res(derr) + ",junction:" + res(jerr)
	case "rename-onto-file-posix":
		src := filepath.Join(cwd, "X")
		if err := os.WriteFile(src, []byte("x"), 0o600); err != nil {
			return "source:" + errName(err)
		}
		h, err := openForReparse(src, windows.DELETE)
		if err != nil {
			return "open-source:" + errName(err)
		}
		defer windows.CloseHandle(h)
		buf := renameInfo(0x1|0x2, link) // REPLACE_IF_EXISTS | POSIX_SEMANTICS
		return res(windows.SetFileInformationByHandle(h, fileRenameInfoEx, &buf[0], uint32(len(buf))))
	}
	return "no-row"
}

func res(err error) string {
	if err == nil {
		return "done"
	}
	return errName(err)
}

func deleteName(path string, isDir bool) error {
	p, _ := windows.UTF16PtrFromString(path)
	if isDir {
		return windows.RemoveDirectory(p)
	}
	return windows.DeleteFile(p)
}

// renameInfo is FILE_RENAME_INFO: Flags (4, then 4 of padding),
// RootDirectory (8), FileNameLength (4), FileName.
func renameInfo(flags uint32, name string) []byte {
	n := utf16Bytes(name)
	buf := make([]byte, 20+len(n)+2)
	binary.LittleEndian.PutUint32(buf[0:], flags)
	binary.LittleEndian.PutUint32(buf[16:], uint32(len(n)))
	copy(buf[20:], n)
	return buf
}

// linkID is the file id of the link itself.
func linkID(path string) (string, error) {
	h, err := openForReparse(path, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	return handleID(h)
}

// exists says whether a name is there: only "not found" says it isn't.
func exists(path string) bool {
	p, _ := windows.UTF16PtrFromString(path)
	_, err := windows.GetFileAttributes(p)
	return !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && !errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}

// mkdirSDDL makes a folder with the descriptor sddl.
func mkdirSDDL(path, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	p, _ := windows.UTF16PtrFromString(path)
	return windows.CreateDirectory(p, &sa)
}

// mountPointData is a junction's reparse data to target.
func mountPointData(target string) []byte {
	subst := utf16Bytes(`\??\` + target)
	pr := utf16Bytes(target)
	var buf []byte
	buf = binary.LittleEndian.AppendUint32(buf, tagMountPoint)
	buf = binary.LittleEndian.AppendUint16(buf, uint16(8+len(subst)+2+len(pr)+2))
	buf = binary.LittleEndian.AppendUint16(buf, 0)
	buf = binary.LittleEndian.AppendUint16(buf, 0)                  // substitute offset
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(subst))) // substitute length
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(subst)+2))
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(pr)))
	buf = append(buf, subst...)
	buf = append(buf, 0, 0)
	buf = append(buf, pr...)
	return append(buf, 0, 0)
}

// symlinkData is a symbolic link's reparse data to an absolute target.
func symlinkData(target string) []byte {
	subst := utf16Bytes(`\??\` + target)
	pr := utf16Bytes(target)
	var buf []byte
	buf = binary.LittleEndian.AppendUint32(buf, tagSymlink)
	buf = binary.LittleEndian.AppendUint16(buf, uint16(12+len(subst)+len(pr)))
	buf = binary.LittleEndian.AppendUint16(buf, 0)
	buf = binary.LittleEndian.AppendUint16(buf, 0)
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(subst)))
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(subst)))
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(pr)))
	buf = binary.LittleEndian.AppendUint32(buf, 0) // flags: absolute
	buf = append(buf, subst...)
	return append(buf, pr...)
}

func utf16Bytes(s string) []byte {
	u := windows.StringToUTF16(s)
	u = u[:len(u)-1]
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

func openForReparse(path string, rights uint32) (windows.Handle, error) {
	p, _ := windows.UTF16PtrFromString(path)
	return windows.CreateFile(p, rights, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
}

func setReparse(path string, data []byte) error {
	h, err := openForReparse(path, windows.FILE_WRITE_DATA|windows.FILE_WRITE_ATTRIBUTES)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer windows.CloseHandle(h)
	var n uint32
	return windows.DeviceIoControl(h, fsctlSetReparse, &data[0], uint32(len(data)), nil, 0, &n, nil)
}

func deleteReparse(path string, tag uint32) error {
	h, err := openForReparse(path, windows.FILE_WRITE_DATA|windows.FILE_WRITE_ATTRIBUTES)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer windows.CloseHandle(h)
	var buf []byte
	buf = binary.LittleEndian.AppendUint32(buf, tag)
	buf = binary.LittleEndian.AppendUint32(buf, 0)
	var n uint32
	return windows.DeviceIoControl(h, fsctlDeleteReparse, &buf[0], uint32(len(buf)), nil, 0, &n, nil)
}

// guidReparse sets a third-party reparse point (REPARSE_GUID_DATA_BUFFER,
// no data) of tag on path.
func guidReparse(path string, tag uint32) error {
	h, err := openForReparse(path, windows.FILE_WRITE_DATA|windows.FILE_WRITE_ATTRIBUTES)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer windows.CloseHandle(h)
	// Tag (4), ReparseDataLength (2), Reserved (2), ReparseGuid (16).
	buf := make([]byte, 24)
	binary.LittleEndian.PutUint32(buf, tag)
	copy(buf[8:], []byte{0x5a, 0x1d, 0x8e, 0x3c, 0x11, 0x22, 0x4f, 0x4b, 0x9b, 0x77, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06})
	var n uint32
	return windows.DeviceIoControl(h, fsctlSetReparse, &buf[0], uint32(len(buf)), nil, 0, &n, nil)
}

func getReparse(path string) ([]byte, error) {
	h, err := openForReparse(path, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	buf := make([]byte, windows.MAXIMUM_REPARSE_DATA_BUFFER_SIZE)
	var n uint32
	if err := windows.DeviceIoControl(h, fsctlGetReparse, nil, 0, &buf[0], uint32(len(buf)), &n, nil); err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func systemVolume() (string, error) {
	root, _ := windows.UTF16PtrFromString(os.Getenv("SystemDrive") + `\`)
	buf := make([]uint16, 64)
	if err := windows.GetVolumeNameForVolumeMountPoint(root, &buf[0], uint32(len(buf))); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf), nil
}

// safeRemove removes path and what is under it, never going into a
// reparse point: a link is removed as itself (a mount point unmounted
// first), a folder emptied first.
func safeRemove(path string) error {
	p, _ := windows.UTF16PtrFromString(path)
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return err
	}
	isDir := attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		if isDir {
			m, _ := windows.UTF16PtrFromString(path + `\`)
			_ = windows.DeleteVolumeMountPoint(m) // only a mount point has one
			return windows.RemoveDirectory(p)
		}
		return windows.DeleteFile(p)
	}
	if !isDir {
		return windows.DeleteFile(p)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := safeRemove(filepath.Join(path, e.Name())); err != nil {
			return err
		}
	}
	return windows.RemoveDirectory(p)
}

func errName(err error) string {
	var e windows.Errno
	var nt windows.NTStatus
	switch {
	case errors.As(err, &e):
		switch e {
		case windows.ERROR_SHARING_VIOLATION:
			return "sharing-violation"
		case windows.ERROR_ACCESS_DENIED:
			return "access-denied"
		case windows.ERROR_DIR_NOT_EMPTY:
			return "not-empty"
		case 303: // ERROR_DELETE_PENDING
			return "delete-pending"
		case windows.ERROR_NOT_A_REPARSE_POINT:
			return "not-a-reparse-point"
		case windows.ERROR_DIRECTORY:
			return "not-a-directory"
		case windows.ERROR_NOT_SUPPORTED:
			return "not-supported"
		case windows.ERROR_FILE_NOT_FOUND, windows.ERROR_PATH_NOT_FOUND:
			return "not-found"
		}
		return fmt.Sprintf("error-%d", uint32(e))
	case errors.As(err, &nt):
		switch nt {
		case windows.STATUS_SHARING_VIOLATION:
			return "sharing-violation"
		case windows.STATUS_ACCESS_DENIED:
			return "access-denied"
		case windows.STATUS_DELETE_PENDING:
			return "delete-pending"
		case windows.STATUS_OBJECT_NAME_NOT_FOUND:
			return "not-found"
		case windows.STATUS_NOT_A_DIRECTORY:
			return "not-a-directory"
		case windows.STATUS_NOT_SUPPORTED:
			return "not-supported"
		}
		return fmt.Sprintf("status-%#x", uint32(nt))
	case err == nil:
		return "none"
	}
	return "error:" + err.Error()
}

// TestLinkRowsHere (any user): the rows and their controls on a junction,
// this account acting, held as the program holds it (a copy with
// FILE_READ_ATTRIBUTES|SYNCHRONIZE of an open with LinkHoldRights,
// sharing read and write, the open closed): the exact refusals held, done
// not held. The installed run and the other actors are
// TestLinkHoldInService's.
func TestLinkRowsHere(t *testing.T) {
	tok := windows.GetCurrentProcessToken()
	u, err := tok.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	w := &linkWatcher{t: t, dir: dir, actors: []linkActor{{"admin", nil}},
		sddl: fmt.Sprintf("D:P(A;OICI;FA;;;%s)", u.User.Sid.String())}
	r, err := w.make(filepath.Join(dir, "run"), "junction")
	if err != nil {
		t.Fatal(err)
	}
	r.sc = scenario{Name: "here", Link: "junction"}
	w.runs = []*linkRun{r}
	t.Cleanup(w.removeAll)
	p, _ := windows.UTF16PtrFromString(r.link)
	h, err := windows.CreateFile(p, launcher.LinkHoldRights, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	var cp windows.Handle
	if err := windows.DuplicateHandle(windows.CurrentProcess(), h, windows.CurrentProcess(), &cp, launcher.EntryLinkRights, false, 0); err != nil {
		t.Fatal(err)
	}
	windows.CloseHandle(h)
	if got, err := grantedAccess(cp); err != nil || got != launcher.EntryLinkRights {
		t.Errorf("the copy: %#x, %v", got, err)
	}
	w.rows(r)
	windows.CloseHandle(cp)
	w.controls(r)
	for _, row := range append(append([]string{}, linkRows...), linkRowsAfter...) {
		if got := r.held["admin/"+row]; got != linkRefusal[row] {
			t.Errorf("%s held: %q; want %q", row, got, linkRefusal[row])
		}
		if got := r.control["admin/"+row]; got != "done" {
			t.Errorf("%s not held: %q; want done", row, got)
		}
	}
	for row, want := range map[string]string{"after": "unchanged", "admin/delete-reparse": "done", "after-reparse-removed": "ordinary,same-id"} {
		if got := r.held[row]; got != want {
			t.Errorf("%s: %q; want %q", row, got, want)
		}
	}
}

// mountsVolume tells a mount point of a volume only: a plain folder and a
// junction are not, without an error; a path it can't read is an error,
// not "not a mount". A kept service folder is kept for itself only.
func TestMountsVolumeAndKeptDirs(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain")
	if err := os.Mkdir(plain, 0o755); err != nil {
		t.Fatal(err)
	}
	junction := filepath.Join(dir, "junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, plain).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = os.Remove(junction) })
	for _, p := range []string{plain, junction} {
		if m, err := mountsVolume(p); m || err != nil {
			t.Errorf("%s: mounts %v, %v; want false, nil", filepath.Base(p), m, err)
		}
	}
	if m, err := mountsVolume(filepath.Join(dir, "missing")); m || err == nil {
		t.Errorf("a missing path: mounts %v, %v; want an error", m, err)
	}

	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	t.Cleanup(func() { keptServiceDirs.Delete(a) })
	keepServiceDir(a)
	if !serviceDirKept(a) || serviceDirKept(b) {
		t.Errorf("kept: a %v, b %v; want a only", serviceDirKept(a), serviceDirKept(b))
	}
}
