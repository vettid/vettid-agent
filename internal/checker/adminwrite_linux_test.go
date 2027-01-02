//go:build linux

package checker

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/polkitscan"
)

// A pairing's configuration folder like §2's, in a temporary folder owned by
// the test's own uid (0755), and a writer for it that logs its events.
type adminEnv struct {
	t      *testing.T
	dir    string
	w      *AdminWriter
	mu     sync.Mutex
	events []string
	now    int64
}

func (e *adminEnv) log(s string) {
	e.mu.Lock()
	e.events = append(e.events, s)
	e.mu.Unlock()
}

func newAdminEnv(t *testing.T) *adminEnv {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "cfg")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	e := &adminEnv{t: t, dir: dir, now: 1000}
	var lockMu sync.Mutex
	e.w = &AdminWriter{
		Chain: Chain{Start: root, Rel: []string{"cfg"}, Owner: uint32(os.Geteuid())},
		GID:   func() (uint32, error) { return uint32(os.Getegid()), nil },
		Lock: func(context.Context) (func(), error) {
			lockMu.Lock()
			e.log("lock")
			return func() { e.log("unlock"); lockMu.Unlock() }, nil
		},
		Now:  func() time.Time { return time.Unix(e.now, 0) },
		Gap:  3 * time.Second,
		Wait: func(_ context.Context, d time.Duration) error { e.log("wait " + d.String()); return nil },
		// the stamps of §11.4, which a clear part needs
		Boot:    func() (string, error) { return testBootID, nil },
		BootNow: func() (int64, error) { return 5_000_000_000, nil },
	}
	return e
}

func (e *adminEnv) path() string { return filepath.Join(e.dir, AdminName) }

func (e *adminEnv) read() AdminFile {
	e.t.Helper()
	b, err := os.ReadFile(e.path())
	if err != nil {
		e.t.Fatal(err)
	}
	f, err := ParseAdmin(b)
	if err != nil {
		e.t.Fatalf("what was written does not parse: %v\n%s", err, b)
	}
	return f
}

// put writes f as the file already there.
func (e *adminEnv) put(f AdminFile) {
	e.t.Helper()
	b, err := f.Marshal()
	if err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(e.path(), b, 0o640); err != nil {
		e.t.Fatal(err)
	}
	if err := os.Chmod(e.path(), AdminMode); err != nil {
		e.t.Fatal(err)
	}
}

func checks(ps ...AdminPolicy) (func(context.Context) AdminPolicy, *int) {
	n := new(int)
	return func(context.Context) AdminPolicy {
		p := ps[min(*n, len(ps)-1)]
		*n++
		return p
	}, n
}

func clearPolicy(d string) AdminPolicy {
	return AdminPolicy{AdminPart: AdminPart{Result: ResultClear}, D: d, M: hexD, Subgid: hexD, Nsswitch: hexD, GroupSrc: hexD, BootID: testBootID, Written: 1, Build: testBuild, Rules: AdminRules{Verdict: RulesNone}, Scan: AdminScan{Verdict: ScanClean},
		Files: []FileDigest{{Path: "/usr/bin/x", Digest: hexD}}}
}

// With no file there, the other parts are written "not checked" with the
// spec's code, and the whole is not clear. The file is the connector's
// group's, mode 0640, with no temporary file left.
func TestAdminWriteFirstFile(t *testing.T) {
	e := newAdminEnv(t)
	check, n := checks(clearPolicy(hexD))
	got, err := e.w.RecordPolicy(context.Background(), check)
	if err != nil {
		t.Fatal(err)
	}
	if *n != 2 {
		t.Fatalf("%d checks", *n)
	}
	f := e.read()
	if !reflect.DeepEqual(f, got) {
		t.Fatalf("returned and written differ:\n%+v\n%+v", got, f)
	}
	for _, p := range f.Parts.Named() {
		if p.Part.Result != ResultNotChecked || !reflect.DeepEqual(p.Part.NotChecked, []string{"external:" + p.Name}) || p.Part.Made != 1000 {
			t.Errorf("%s: %+v", p.Name, p.Part)
		}
	}
	if f.Policy.Result != ResultClear || f.Policy.D != hexD || f.Policy.Made != 1000 || f.Made != 1000 || f.Result != ResultNotChecked {
		t.Fatalf("%+v", f)
	}
	var st unix.Stat_t
	if err := unix.Stat(e.path(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode&0o7777 != 0o640 || st.Uid != uint32(os.Geteuid()) || st.Gid != uint32(os.Getegid()) || st.Nlink != 1 {
		t.Fatalf("mode %o uid %d gid %d", st.Mode&0o7777, st.Uid, st.Gid)
	}
	if ents, _ := os.ReadDir(e.dir); len(ents) != 1 {
		t.Fatalf("leftovers: %v", ents)
	}
}

// Every finding that is not the policy check's is carried forward from the
// file already there, exactly, and its time is not touched.
func TestAdminWriteCarriesForward(t *testing.T) {
	e := newAdminEnv(t)
	prev := AdminFile{V: 1, Made: 1, Policy: AdminPolicy{AdminPart: UnbuiltPart("policy", 1), D: hexD, Subgid: hexD, Nsswitch: hexD, GroupSrc: hexD}}
	prev.Parts = AdminParts{
		Groups:     AdminPart{Made: 11, Result: ResultClear, Reported: []string{"a"}},
		Kubernetes: AdminPart{Made: 12, Result: ResultNotChecked, NotChecked: []string{"unreadable:kube"}},
		Pam:        AdminPart{Made: 13, Result: ResultClear},
		Snapd:      AdminPart{Made: 14, Result: ResultClear},
		Sudo:       AdminPart{Made: 15, Result: ResultAdmin, Admin: []string{"sudo_nopasswd"}},
	}
	prev.Result = prev.Merge()
	e.put(prev)
	check, _ := checks(clearPolicy("1" + hexD[1:]))
	if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
		t.Fatal(err)
	}
	f := e.read()
	if !reflect.DeepEqual(f.Parts, prev.Canon().Parts) {
		t.Fatalf("others changed:\n%+v\n%+v", f.Parts, prev.Parts)
	}
	if f.Policy.D != "1"+hexD[1:] || f.Policy.Result != ResultClear || f.Result != ResultAdmin {
		t.Fatalf("%+v", f)
	}
}

// A file that can't be carried forward (not in the format, a wrong mode, a
// link) is replaced and the others read "not checked"; the link's target is
// not written through.
func TestAdminWriteUnusableFileIsReplaced(t *testing.T) {
	good := AdminFile{V: 1, Policy: AdminPolicy{AdminPart: UnbuiltPart("policy", 1)}}
	good.Parts = AdminParts{Groups: clearPart(), Kubernetes: clearPart(), Pam: clearPart(), Snapd: clearPart(), Sudo: clearPart()}
	good.Result = good.Merge()
	for _, c := range []struct {
		name  string
		setup func(e *adminEnv)
	}{
		{"garbage", func(e *adminEnv) { os.WriteFile(e.path(), []byte("{"), 0o640) }},
		{"mode 0644", func(e *adminEnv) {
			b, _ := good.Marshal()
			os.WriteFile(e.path(), b, 0o644)
			os.Chmod(e.path(), 0o644)
		}},
		{"a link", func(e *adminEnv) {
			b, _ := good.Marshal()
			os.WriteFile(filepath.Join(e.dir, "target"), b, 0o640)
			os.Symlink("target", e.path())
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newAdminEnv(t)
			c.setup(e)
			check, _ := checks(clearPolicy(hexD))
			if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
				t.Fatal(err)
			}
			f := e.read()
			if f.Parts.Sudo.Result != ResultNotChecked || f.Parts.Sudo.NotChecked[0] != "external:sudo" {
				t.Fatalf("%+v", f.Parts)
			}
			if c.name == "a link" {
				if st, err := os.Lstat(e.path()); err != nil || st.Mode()&os.ModeSymlink != 0 {
					t.Fatalf("the link is still there: %v", err)
				}
				if b, _ := os.ReadFile(filepath.Join(e.dir, "target")); !strings.Contains(string(b), `"made":0`) {
					t.Fatal("the link's target was written through")
				}
			}
		})
	}
}

// A result is recorded only when two checks, Gap apart, agree.
func TestAdminWriteTwoAgreeingChecks(t *testing.T) {
	d1, d2 := hexD, "2"+hexD[1:]
	t.Run("agree", func(t *testing.T) {
		e := newAdminEnv(t)
		check, n := checks(clearPolicy(d1), clearPolicy(d1))
		if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
			t.Fatal(err)
		}
		if f := e.read(); f.Policy.Result != ResultClear || *n != 2 {
			t.Fatalf("%+v %d", f.Policy, *n)
		}
		if !reflect.DeepEqual(e.events, []string{"wait 3s", "lock", "unlock"}) {
			t.Fatalf("%v", e.events)
		}
	})
	for _, c := range []struct {
		name string
		a, b AdminPolicy
	}{
		{"D differs", clearPolicy(d1), clearPolicy(d2)},
		{"a file's digest differs", clearPolicy(d1), func() AdminPolicy { p := clearPolicy(d1); p.Files[0].Digest = d2; return p }()},
		{"a link's target differs", clearPolicy(d1), func() AdminPolicy { p := clearPolicy(d1); p.Files[0].Link = "y"; return p }()},
		{"a file is added", clearPolicy(d1), func() AdminPolicy {
			p := clearPolicy(d1)
			p.Files = append(p.Files, FileDigest{Path: "/usr/bin/y", Digest: hexD})
			return p
		}()},
		{"subgid differs", clearPolicy(d1), func() AdminPolicy { p := clearPolicy(d1); p.Subgid = d2; return p }()},
		{"nsswitch differs", clearPolicy(d1), func() AdminPolicy { p := clearPolicy(d1); p.Nsswitch = d2; return p }()},
		{"the group sources differ", clearPolicy(d1), func() AdminPolicy { p := clearPolicy(d1); p.GroupSrc = d2; return p }()},
		{"the result differs", clearPolicy(d1), AdminPolicy{AdminPart: AdminPart{Result: ResultAdmin, Admin: []string{"polkit_grant:x"}}, D: d1, M: hexD, Subgid: hexD, Nsswitch: hexD, GroupSrc: hexD, Files: clearPolicy(d1).Files}},
		{"the first was not checked", AdminPolicy{AdminPart: AdminPart{Result: ResultNotChecked, NotChecked: []string{"checker:budget"}}, D: d1, Subgid: hexD, Nsswitch: hexD, GroupSrc: hexD, Files: clearPolicy(d1).Files}, clearPolicy(d1)},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newAdminEnv(t)
			check, _ := checks(c.a, c.b)
			if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
				t.Fatal(err)
			}
			f := e.read()
			if f.Policy.Result != ResultNotChecked || !reflect.DeepEqual(f.Policy.NotChecked, []string{CodePolicyChanged}) || len(f.Policy.Admin) != 0 {
				t.Fatalf("%+v", f.Policy)
			}
			if f.Policy.D != c.b.D || f.Policy.GroupSrc != c.b.GroupSrc {
				t.Fatalf("the second check's digests are recorded: %s %s", f.Policy.D, f.Policy.GroupSrc)
			}
			if f.Result != ResultNotChecked {
				t.Fatal(f.Result)
			}
		})
	}
	t.Run("two agreeing not-checked stay not checked with their own codes", func(t *testing.T) {
		e := newAdminEnv(t)
		nc := AdminPolicy{AdminPart: AdminPart{Result: ResultNotChecked, NotChecked: []string{"external:policycheck", "checker:no_digest"}}}
		check, _ := checks(nc, nc)
		if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
			t.Fatal(err)
		}
		if f := e.read(); !reflect.DeepEqual(f.Policy.NotChecked, []string{"checker:no_digest", "external:policycheck"}) {
			t.Fatalf("%+v", f.Policy)
		}
	})
	t.Run("code order is not a difference", func(t *testing.T) {
		e := newAdminEnv(t)
		a := AdminPolicy{AdminPart: AdminPart{Result: ResultNotChecked, NotChecked: []string{"b:x", "a:x"}}}
		b := AdminPolicy{AdminPart: AdminPart{Result: ResultNotChecked, NotChecked: []string{"a:x", "b:x"}}}
		check, _ := checks(a, b)
		if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
			t.Fatal(err)
		}
		if f := e.read(); !reflect.DeepEqual(f.Policy.NotChecked, []string{"a:x", "b:x"}) {
			t.Fatalf("%+v", f.Policy)
		}
	})
}

// The lock is taken before the file is read and written, and given up
// after: what another writer put in the file during the wait between the
// checks is carried forward, because the file is read under the lock.
func TestAdminWriteTakesTheLockBeforeReading(t *testing.T) {
	e := newAdminEnv(t)
	prev := AdminFile{V: 1, Policy: AdminPolicy{AdminPart: UnbuiltPart("policy", 1)}}
	prev.Parts = AdminParts{Groups: clearPart(), Kubernetes: clearPart(), Pam: clearPart(), Snapd: clearPart(), Sudo: clearPart()}
	prev.Result = prev.Merge()
	e.put(prev)
	// While the oneshot waits between its checks, the elevated status
	// writes a finding.
	e.w.Wait = func(context.Context, time.Duration) error {
		e.log("wait")
		next := prev
		next.Parts.Sudo = AdminPart{Made: 77, Result: ResultAdmin, Admin: []string{"sudo_nopasswd"}}
		next.Result = next.Merge()
		e.put(next)
		return nil
	}
	check, _ := checks(clearPolicy(hexD))
	if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
		t.Fatal(err)
	}
	if f := e.read(); f.Parts.Sudo.Made != 77 || f.Result != ResultAdmin {
		t.Fatalf("a finding made during the wait was lost: %+v", f.Parts.Sudo)
	}
	if !reflect.DeepEqual(e.events, []string{"wait", "lock", "unlock"}) {
		t.Fatalf("the lock is held across the wait, or not taken: %v", e.events)
	}
}

// With the lock out of reach nothing is written, and the file there stays.
func TestAdminWriteWithoutTheLockWritesNothing(t *testing.T) {
	e := newAdminEnv(t)
	e.w.Lock = func(context.Context) (func(), error) { return nil, ErrLockWait }
	check, _ := checks(clearPolicy(hexD))
	if _, err := e.w.RecordPolicy(context.Background(), check); !errors.Is(err, ErrLockWait) {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(e.path()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("written without the lock")
	}
}

// A canceled run writes nothing, even with the lock taken.
func TestAdminWriteCanceled(t *testing.T) {
	e := newAdminEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	e.w.Lock = func(context.Context) (func(), error) { cancel(); return func() {}, nil }
	check, _ := checks(clearPolicy(hexD))
	if _, err := e.w.RecordPolicy(ctx, check); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(e.path()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("written after cancel")
	}
}

// A folder of the chain that is wrong stops the write.
func TestAdminWriteRefusesAWrongFolder(t *testing.T) {
	e := newAdminEnv(t)
	if err := os.Chmod(e.dir, 0o775); err != nil {
		t.Fatal(err)
	}
	check, _ := checks(clearPolicy(hexD))
	if _, err := e.w.RecordPolicy(context.Background(), check); !errors.Is(err, ErrChain) {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(e.path()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("written")
	}
}

// The replace is atomic: a reader that opens the file all the while sees
// the old content or the new, never part of one, and the file's inode is a
// new one each time (a rename, not a rewrite).
func TestAdminWriteIsAnAtomicReplace(t *testing.T) {
	e := newAdminEnv(t)
	check, _ := checks(clearPolicy(hexD))
	if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
		t.Fatal(err)
	}
	var st1, st2 unix.Stat_t
	unix.Stat(e.path(), &st1)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var bad error
	var reads int
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			b, err := os.ReadFile(e.path())
			if err != nil {
				bad = err
				return
			}
			if _, err := ParseAdmin(b); err != nil {
				bad = err
				return
			}
			reads++
		}
	}()
	for i := 0; i < 200; i++ {
		e.now = int64(2000 + i)
		if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
	if bad != nil {
		t.Fatalf("a reader saw a bad file after %d reads: %v", reads, bad)
	}
	unix.Stat(e.path(), &st2)
	if st1.Ino == st2.Ino && st1.Ctim == st2.Ctim {
		t.Fatal("the file was rewritten in place")
	}
}

// A failed write leaves the file that was there as it was.
func TestAdminWriteFailureKeepsTheOldFile(t *testing.T) {
	e := newAdminEnv(t)
	check, _ := checks(clearPolicy(hexD))
	if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(e.path())
	// A folder where the temporary file goes makes the write fail.
	if err := os.Mkdir(filepath.Join(e.dir, adminTmpName), 0o755); err != nil {
		t.Fatal(err)
	}
	e.now = 5000
	if _, err := e.w.RecordPolicy(context.Background(), check); err == nil {
		t.Fatal("no error")
	}
	if after, _ := os.ReadFile(e.path()); string(after) != string(before) {
		t.Fatal("the old file changed")
	}
}

// A policy the format can't hold is never left as the old file: the part is
// written "not checked" with the code external:policy_unrecordable, with no
// files and no digests, and the other parts are carried forward.
func TestAdminWriteUnrecordablePolicy(t *testing.T) {
	long := "/" + strings.Repeat("a", maxAdminPathLen)
	many := clearPolicy(hexD)
	many.Files = nil
	for i := 0; i <= maxAdminFiles; i++ {
		many.Files = append(many.Files, FileDigest{Path: "/f/" + strings.Repeat("0", 6-len(jsonInt(i))) + jsonInt(i), Digest: hexD})
	}
	bigCodes := clearPolicy(hexD)
	bigCodes.AdminPart = AdminPart{Result: ResultNotChecked}
	for i := 0; i <= maxAdminCodes; i++ {
		bigCodes.NotChecked = append(bigCodes.NotChecked, "c"+jsonInt(i))
	}
	withFile := func(f FileDigest) AdminPolicy { p := clearPolicy(hexD); p.Files = []FileDigest{f}; return p }
	for _, c := range []struct {
		name string
		p    AdminPolicy
	}{
		{"an empty digest on a clear result", clearPolicy("")},
		{"a path with a control character", withFile(FileDigest{Path: "/usr/bin/a\x01", Digest: hexD})},
		{"a path that is not UTF-8", withFile(FileDigest{Path: "/usr/bin/\xff", Digest: hexD})},
		{"a path that is too long", withFile(FileDigest{Path: long, Digest: hexD})},
		{"too many files", many},
		{"too many codes", bigCodes},
		{"a result that is unknown", AdminPolicy{AdminPart: AdminPart{Result: "maybe"}, D: hexD, Subgid: hexD, Nsswitch: hexD, GroupSrc: hexD}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newAdminEnv(t)
			// An earlier file that says clear, with a finding of another part.
			old := AdminFile{V: 1, Made: 1, Policy: clearPolicy(hexD)}
			old.Parts = AdminParts{Groups: clearPart(), Kubernetes: clearPart(), Pam: clearPart(), Snapd: clearPart(),
				Sudo: AdminPart{Made: 8, Result: ResultNotChecked, NotChecked: []string{"unreadable:sudoers"}}}
			old.Result = old.Canon().Merge()
			if old.Policy.Result != ResultClear {
				t.Fatal("setup")
			}
			e.put(old)
			check, _ := checks(c.p)
			got, err := e.w.RecordPolicy(context.Background(), check)
			if err != nil {
				t.Fatal(err)
			}
			f := e.read()
			if !reflect.DeepEqual(got, f) {
				t.Fatalf("returned and written differ")
			}
			if f.Policy.Result != ResultNotChecked || !reflect.DeepEqual(f.Policy.NotChecked, []string{CodePolicyUnrecordable}) ||
				len(f.Policy.Files) != 0 || f.Policy.D != "" || f.Policy.Subgid != "" || f.Policy.Nsswitch != "" || len(f.Policy.Admin) != 0 {
				t.Fatalf("%+v", f.Policy)
			}
			if f.Policy.Rules != UndecidedRules(RulesReasonUnrecordable) {
				t.Fatalf("rules: %+v", f.Policy.Rules)
			}
			// The scan's reason is the same fixed code, and a valid one.
			if f.Policy.Scan != UndecidedScan(RulesReasonUnrecordable) || RulesReasonUnrecordable != CodePolicyUnrecordable {
				t.Fatalf("scan: %+v", f.Policy.Scan)
			}
			if !reflect.DeepEqual(f.Parts, old.Canon().Parts) || f.Result != ResultNotChecked {
				t.Fatalf("%+v", f)
			}
		})
	}
}

// Writer B changes a carried part while writer A sits between its second
// check and its lock: A keeps B's change, because it reads the file under
// the lock and never before it.
func TestAdminWriteKeepsAChangeMadeBeforeItsLock(t *testing.T) {
	e := newAdminEnv(t)
	prev := AdminFile{V: 1, Policy: AdminPolicy{AdminPart: UnbuiltPart("policy", 1)}}
	prev.Parts = AdminParts{Groups: clearPart(), Kubernetes: clearPart(), Pam: clearPart(), Snapd: clearPart(), Sudo: clearPart()}
	prev.Result = prev.Canon().Merge()
	e.put(prev)
	inner := e.w.Lock
	var asked int
	e.w.Lock = func(ctx context.Context) (func(), error) {
		asked++
		// B takes the lock, changes the sudo part, and lets go; then A gets it.
		relB, err := inner(ctx)
		if err != nil {
			return nil, err
		}
		b := prev
		b.Parts.Sudo = AdminPart{Made: 91, Result: ResultAdmin, Admin: []string{"sudo_nopasswd"}}
		b.Result = b.Canon().Merge()
		e.put(b)
		relB()
		return inner(ctx)
	}
	check, _ := checks(clearPolicy(hexD))
	if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
		t.Fatal(err)
	}
	if f := e.read(); asked != 1 || f.Parts.Sudo.Made != 91 || f.Result != ResultAdmin {
		t.Fatalf("B's change was lost: %+v", f.Parts.Sudo)
	}
}

// A file that is replaced is told to Logf by a fixed code, and an absent
// one is not told at all.
func TestAdminWriteLogsAReplacedFile(t *testing.T) {
	for _, c := range []struct {
		name, want string
		setup      func(e *adminEnv)
	}{
		{"absent", "", func(e *adminEnv) {}},
		{"format", LogFileFormat, func(e *adminEnv) { os.WriteFile(e.path(), []byte("secret-looking text"), 0o640) }},
		{"link", LogFileRefused, func(e *adminEnv) { os.Symlink("elsewhere", e.path()) }},
		{"mode", LogFileRefused, func(e *adminEnv) { os.WriteFile(e.path(), []byte("{}"), 0o644); os.Chmod(e.path(), 0o644) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newAdminEnv(t)
			var got []string
			e.w.Logf = func(code string) { got = append(got, code) }
			c.setup(e)
			check, _ := checks(clearPolicy(hexD))
			if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
				t.Fatal(err)
			}
			if c.want == "" && len(got) != 0 || c.want != "" && !reflect.DeepEqual(got, []string{c.want}) {
				t.Fatalf("%v", got)
			}
		})
	}
}

// The checks' own times are not a difference.
func TestAdminAgreeIgnoresTheTimes(t *testing.T) {
	a, b := clearPolicy(hexD), clearPolicy(hexD)
	a.Made, b.Made = 1, 2
	if !agree(a, b) {
		t.Fatal("two checks that differ only in their times disagree")
	}
}

func TestNewAdminWriterRefusesABadName(t *testing.T) {
	for _, n := range []string{"", "Bad", "a b", "../x", "x/y", strings.Repeat("a", 33)} {
		if w, err := NewAdminWriter(n, func(string) {}); err == nil || w != nil {
			t.Errorf("%q accepted", n)
		}
	}
	if w, err := NewAdminWriter("work", func(string) {}); err != nil || w == nil {
		t.Errorf("%v", err)
	}
}

// The unbuilt policy check records D and the two digests from real files and
// says "not checked" with the spec's code; a digest it can't make says so.
func TestPolicyBase(t *testing.T) {
	root := t.TempDir()
	polk := filepath.Join(root, "polk")
	os.MkdirAll(filepath.Join(polk, "etc/polkit-1/rules.d"), 0o755)
	os.WriteFile(filepath.Join(root, "subgid"), []byte("a:1:2\n"), 0o644)
	gsPut(t, polk, "/etc/nsswitch.conf", "passwd: files\ngroup: files\n") // sources that pass: a refusal records no digest
	in := InputsUnder(polk)
	p := PolicyBase(in, filepath.Join(root, "subgid"), filepath.Join(root, "nsswitch.conf"))(context.Background())
	if p.Result != ResultNotChecked || len(p.NotChecked) != 0 { // open: Apply decides
		t.Fatalf("%+v", p)
	}
	if !digestRE.MatchString(p.D) || !digestRE.MatchString(p.Subgid) || p.Nsswitch != absentDigest || p.Subgid == p.Nsswitch {
		t.Fatalf("%+v", p)
	}
	// The group sources' digest is read under the inputs' root (§11.4).
	if p.GroupSrc != ReadGroupSources(polk, "").Digest || !digestRE.MatchString(p.GroupSrc) {
		t.Fatalf("group sources: %+v", p)
	}
	q := PolicyBase(in, filepath.Join(root, "subgid"), filepath.Join(root, "nsswitch.conf"))(context.Background())
	if !agree(p, q) {
		t.Fatal("two reads of an unchanged tree differ")
	}
	gsPut(t, polk, "/run/nscd/socket", "")
	if r := PolicyBase(in, filepath.Join(root, "subgid"), filepath.Join(root, "nsswitch.conf"))(context.Background()); agree(p, r) || r.GroupSrc == p.GroupSrc {
		t.Fatal("a change in the group sources is not seen")
	}
	os.Remove(filepath.Join(polk, "run/nscd/socket"))
	// A file whose content is the word "absent" is not an absent file.
	os.WriteFile(filepath.Join(root, "word"), []byte("absent"), 0o644)
	w := PolicyBase(in, filepath.Join(root, "subgid"), filepath.Join(root, "word"))(context.Background())
	if w.Nsswitch == absentDigest || !digestRE.MatchString(w.Nsswitch) {
		t.Fatalf("%+v", w)
	}
	// A folder where the file should be is a doubt.
	os.Mkdir(filepath.Join(root, "nsswitch.conf"), 0o755)
	p = PolicyBase(in, filepath.Join(root, "subgid"), filepath.Join(root, "nsswitch.conf"))(context.Background())
	if p.Nsswitch != "" || !slicesHas(p.NotChecked, CodeNoNsswitch) || slicesHas(p.NotChecked, CodeNoSubgid) {
		t.Fatalf("%+v", p)
	}
	if _, err := (AdminFile{V: 1, Policy: p}).Canon().Policy.D, error(nil); err != nil {
		t.Fatal(err)
	}
}

func slicesHas(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// The connector's group is looked up once for a write, and the file's
// group is that one.
func TestAdminWriteLooksUpTheGroupOnce(t *testing.T) {
	e := newAdminEnv(t)
	var n int
	inner := e.w.GID
	e.w.GID = func() (uint32, error) { n++; return inner() }
	check, _ := checks(clearPolicy(hexD))
	if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("%d lookups", n)
	}
}

// withVerdict is p with the rules verdict r. A part whose rules are not "none"
// is not clear (decideClear), so it is not checked with that one code.
func withVerdict(p AdminPolicy, r AdminRules) AdminPolicy {
	p.Rules = r
	if r.Verdict != RulesNone && p.Result == ResultClear {
		p.Result, p.NotChecked = ResultNotChecked, []string{CodePolicyRules}
	}
	return p
}

var (
	rulesNone  = AdminRules{Verdict: RulesNone}
	rulesFound = AdminRules{Verdict: RulesFound, Reason: "polkitscan:absence_grant"}
)

// A verdict is recorded only when both checks gave the same D and the same
// verdict, so it is written with the digest it was read under; when they
// did not, the verdict is undecided, never none.
func TestAdminWriteVerdictOnlyWithTheDigestItWasReadUnder(t *testing.T) {
	d2 := "2" + hexD[1:]
	for _, c := range []struct {
		name string
		a, b AdminPolicy
		want AdminRules
	}{
		{"none, twice", withVerdict(clearPolicy(hexD), rulesNone), withVerdict(clearPolicy(hexD), rulesNone), rulesNone},
		{"found, twice", withVerdict(clearPolicy(hexD), rulesFound), withVerdict(clearPolicy(hexD), rulesFound), rulesFound},
		{"none, then found", withVerdict(clearPolicy(hexD), rulesNone), withVerdict(clearPolicy(hexD), rulesFound), UndecidedRules(RulesReasonChanged)},
		{"found, then none", withVerdict(clearPolicy(hexD), rulesFound), withVerdict(clearPolicy(hexD), rulesNone), UndecidedRules(RulesReasonChanged)},
		{"none, then undecided", withVerdict(clearPolicy(hexD), rulesNone), withVerdict(clearPolicy(hexD), UndecidedRules("polkitscan:parse")), UndecidedRules(RulesReasonChanged)},
		{"none, then none under another D", withVerdict(clearPolicy(hexD), rulesNone), withVerdict(clearPolicy(d2), rulesNone), UndecidedRules(RulesReasonChanged)},
		{"a verdict with no D", withVerdict(clearPolicy(hexD), rulesNone), withVerdict(AdminPolicy{AdminPart: AdminPart{Result: ResultNotChecked, NotChecked: []string{"checker:no_digest"}}}, rulesNone), UndecidedRules(RulesReasonChanged)},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newAdminEnv(t)
			check, _ := checks(c.a, c.b)
			if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
				t.Fatal(err)
			}
			f := e.read()
			if f.Policy.Rules != c.want {
				t.Fatalf("%+v", f.Policy.Rules)
			}
			if f.Policy.Rules.Verdict != RulesUndecided && f.Policy.D != c.b.D {
				t.Fatalf("the verdict is not with its digest: %s", f.Policy.D)
			}
		})
	}
	t.Run("the same verdict with no D, twice", func(t *testing.T) {
		e := newAdminEnv(t)
		nd := withVerdict(AdminPolicy{AdminPart: AdminPart{Result: ResultNotChecked, NotChecked: []string{"checker:no_digest"}}}, rulesNone)
		check, _ := checks(nd, nd)
		if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
			t.Fatal(err)
		}
		if f := e.read(); f.Policy.Rules != UndecidedRules(RulesReasonNoDigest) {
			t.Fatalf("%+v", f.Policy.Rules)
		}
	})
	t.Run("a policy that was never given a verdict", func(t *testing.T) {
		e := newAdminEnv(t)
		check, _ := checks(withVerdict(clearPolicy(hexD), AdminRules{}))
		if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
			t.Fatal(err)
		}
		if f := e.read(); f.Policy.Rules.Verdict != RulesUndecided {
			t.Fatalf("%+v", f.Policy.Rules)
		}
	})
}

// PolicyBase over a test root: none with a plain rule, found with an
// absence rule, with D beside it; the verdict is undecided when the rules
// change while it is read, when the folders are not the four, and when D
// can't be read.
func TestPolicyBaseRulesVerdict(t *testing.T) {
	setup := func(t *testing.T, rule string) (root string, in Inputs) {
		root = t.TempDir()
		dir := filepath.Join(root, "etc/polkit-1/rules.d")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "50-a.rules"), []byte(rule), 0o644); err != nil {
			t.Fatal(err)
		}
		return root, InputsUnder(root)
	}
	run := func(in Inputs, root string, src polkitscan.Source) AdminPolicy {
		return PolicyBaseWith(in, filepath.Join(root, "subgid"), filepath.Join(root, "nsswitch.conf"), src)(context.Background())
	}
	t.Run("none", func(t *testing.T) {
		root, in := setup(t, plainRule)
		p := run(in, root, &fileSource{})
		if p.Rules != rulesNone || !digestRE.MatchString(p.D) || p.Result != ResultNotChecked {
			t.Fatalf("%+v", p)
		}
	})
	t.Run("found", func(t *testing.T) {
		root, in := setup(t, absenceRule)
		p := run(in, root, &fileSource{})
		if p.Rules != rulesFound || !digestRE.MatchString(p.D) {
			t.Fatalf("%+v", p)
		}
	})
	t.Run("a rule the scan can't read", func(t *testing.T) {
		root, in := setup(t, "var x = 1;")
		if p := run(in, root, &fileSource{}); p.Rules.Verdict != RulesUndecided || !strings.HasPrefix(p.Rules.Reason, "polkitscan:") {
			t.Fatalf("%+v", p.Rules)
		}
	})
	t.Run("the rules change while they are scanned", func(t *testing.T) {
		root, in := setup(t, plainRule)
		src := &fileSource{}
		src.afterRead = func() {
			os.WriteFile(filepath.Join(root, "etc/polkit-1/rules.d/60-b.rules"), []byte(absenceRule), 0o644)
		}
		p := run(in, root, src)
		if p.Rules != UndecidedRules(RulesReasonChanged) {
			t.Fatalf("%+v", p.Rules)
		}
	})
	t.Run("a rules file written and put back while scanned", func(t *testing.T) {
		root, in := setup(t, plainRule)
		src := &fileSource{}
		done := false
		src.afterRead = func() {
			if done {
				return
			}
			done = true
			p := filepath.Join(root, "etc/polkit-1/rules.d/50-a.rules")
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			os.WriteFile(p, []byte(absenceRule), 0o644)
			time.Sleep(10 * time.Millisecond)
			os.WriteFile(p, b, 0o644)
		}
		if p := run(in, root, src); p.Rules != UndecidedRules(RulesReasonChanged) {
			t.Fatalf("%+v", p.Rules)
		}
	})
	t.Run("not the four folders", func(t *testing.T) {
		root, in := setup(t, plainRule)
		var kept []Input
		for _, i := range in.Inputs {
			if i.Label != "usr.rules.d" {
				kept = append(kept, i)
			}
		}
		in.Inputs = kept
		if len(in.RulesDirs()) != 3 {
			t.Fatal("setup")
		}
		if p := run(in, root, &fileSource{}); p.Rules != UndecidedRules(RulesReasonUnset) {
			t.Fatalf("%+v", p.Rules)
		}
	})
	t.Run("four folders of two roots", func(t *testing.T) {
		root, in := setup(t, plainRule)
		for i := range in.Inputs {
			if in.Inputs[i].Label == "usr.rules.d" {
				in.Inputs[i].Path = "/elsewhere/rules.d"
			}
		}
		if p := run(in, root, &fileSource{}); p.Rules != UndecidedRules(RulesReasonUnset) {
			t.Fatalf("%+v", p.Rules)
		}
	})
	t.Run("D can't be read", func(t *testing.T) {
		root, in := setup(t, plainRule)
		os.Chmod(filepath.Join(root, "etc/polkit-1/rules.d/50-a.rules"), 0)
		if os.Geteuid() == 0 {
			t.Skip("root reads it")
		}
		if p := run(in, root, &fileSource{}); p.D != "" || p.Rules != UndecidedRules(RulesReasonNoDigest) {
			t.Fatalf("%+v", p)
		}
	})
}

// The M the verdict was read under is recorded beside D, and a verdict
// recorded under another M is not recorded.
func TestAdminWriteVerdictNeedsTheSameM(t *testing.T) {
	m2 := "3" + hexD[1:]
	other := withVerdict(clearPolicy(hexD), rulesNone)
	other.M = m2
	for name, c := range map[string]struct {
		a, b AdminPolicy
		want AdminRules
	}{
		"the same M":        {withVerdict(clearPolicy(hexD), rulesNone), withVerdict(clearPolicy(hexD), rulesNone), rulesNone},
		"another M":         {withVerdict(clearPolicy(hexD), rulesNone), other, UndecidedRules(RulesReasonChanged)},
		"another M, a link": {withVerdict(clearPolicy(hexD), rulesFound), func() AdminPolicy { p := withVerdict(clearPolicy(hexD), rulesFound); p.M = m2; return p }(), UndecidedRules(RulesReasonChanged)},
	} {
		t.Run(name, func(t *testing.T) {
			e := newAdminEnv(t)
			check, _ := checks(c.a, c.b)
			if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
				t.Fatal(err)
			}
			f := e.read()
			if f.Policy.Rules != c.want || f.Policy.M != c.b.M {
				t.Fatalf("%+v %s", f.Policy.Rules, f.Policy.M)
			}
		})
	}
	t.Run("a verdict with no M", func(t *testing.T) {
		e := newAdminEnv(t)
		p := withVerdict(AdminPolicy{AdminPart: AdminPart{Result: ResultNotChecked, NotChecked: []string{"checker:no_digest"}}, D: hexD}, rulesNone)
		check, _ := checks(p, p)
		if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
			t.Fatal(err)
		}
		if f := e.read(); f.Policy.Rules != UndecidedRules(RulesReasonNoDigest) {
			t.Fatalf("%+v", f.Policy.Rules)
		}
	})
}

// FileSum follows a link the way D's digester does: a changed target, or a
// link moved to another file, changes the digest (nsswitch.conf is a link
// under authselect).
func TestFileSumFollowsLinks(t *testing.T) {
	dir := t.TempDir()
	now := func() int64 { return 0 }
	sum := func(p string) string {
		t.Helper()
		s, err := FileSum(p, now, int64(time.Second))
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		return s
	}
	write := func(name, text string) { os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644) }
	link := filepath.Join(dir, "nsswitch.conf")
	write("a", "passwd: files\n")
	write("b", "passwd: files sss\n")
	if err := os.Symlink("a", link); err != nil {
		t.Fatal(err)
	}
	before := sum(link)
	if !digestRE.MatchString(before) {
		t.Fatal(before)
	}
	write("a", "passwd: files ldap\n") // the target's content changes
	afterContent := sum(link)
	if afterContent == before {
		t.Fatal("a changed target's content did not change the digest")
	}
	os.Remove(link)
	os.Symlink("b", link) // the link moves to another file
	if afterLink := sum(link); afterLink == afterContent {
		t.Fatal("a retargeted link did not change the digest")
	}
	// The same bytes behind a link and a file are not the same entry.
	write("c", "passwd: files sss\n")
	if sum(filepath.Join(dir, "c")) == sum(link) {
		t.Fatal("a link and a file with the same content have one digest")
	}
	// A link to nothing, a loop, a link to a folder.
	os.Remove(link)
	os.Symlink("nowhere", link)
	sum(link)
	os.Remove(link)
	os.Symlink("nsswitch.conf", link)
	if _, err := FileSum(link, now, int64(time.Second)); err == nil {
		t.Fatal("a loop of links has a digest")
	}
	os.Remove(link)
	os.Symlink(".", link)
	if _, err := FileSum(link, now, int64(time.Second)); err == nil {
		t.Fatal("a link to a folder has a digest")
	}
}

func TestPolicyBaseRecordsM(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "etc/polkit-1/rules.d"), 0o755)
	in := InputsUnder(root)
	p := PolicyBaseWith(in, filepath.Join(root, "subgid"), filepath.Join(root, "nsswitch.conf"), &fileSource{})(context.Background())
	_, m, err := Digest(in, func() int64 { return 0 }, int64(time.Second))
	if err != nil || p.M != m || !digestRE.MatchString(p.M) {
		t.Fatalf("%v %s %s", err, p.M, m)
	}
	// Each file's own code when its digest can't be made.
	os.Mkdir(filepath.Join(root, "subgid"), 0o755)
	os.Mkdir(filepath.Join(root, "nsswitch.conf"), 0o755)
	p = PolicyBaseWith(in, filepath.Join(root, "subgid"), filepath.Join(root, "nsswitch.conf"), &fileSource{})(context.Background())
	if !slicesHas(p.NotChecked, CodeNoSubgid) || !slicesHas(p.NotChecked, CodeNoNsswitch) || slicesHas(p.NotChecked, CodeNoRecord) {
		t.Fatalf("%v", p.NotChecked)
	}
}

// The first check is copied before the wait.
func TestAdminWriteFirstCheckIsCopiedBeforeTheWait(t *testing.T) {
	e := newAdminEnv(t)
	shared := clearPolicy(hexD)
	d2 := "2" + hexD[1:]
	e.w.Wait = func(context.Context, time.Duration) error {
		shared.Files[0].Digest = d2 // what the first check returned changes in place
		return nil
	}
	check := func(context.Context) AdminPolicy { return shared }
	if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
		t.Fatal(err)
	}
	if f := e.read(); !reflect.DeepEqual(f.Policy.NotChecked, []string{CodePolicyChanged}) {
		t.Fatalf("%+v", f.Policy)
	}
}

func TestNewAdminWriterNeedsALogger(t *testing.T) {
	if w, err := NewAdminWriter("work", nil); err == nil || w != nil {
		t.Fatal("no logger accepted")
	}
}

// A clock before 1970 still writes the file: made is never negative.
func TestAdminWriteClockBefore1970(t *testing.T) {
	e := newAdminEnv(t)
	e.now = -5
	check, _ := checks(clearPolicy(hexD))
	if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
		t.Fatal(err)
	}
	f := e.read()
	if f.Made != 0 || f.Policy.Made != 0 || f.Parts.Sudo.Made != 0 {
		t.Fatalf("%+v", f)
	}
}

// A folder, a socket, a FIFO or a device at admin.json is moved aside or
// removed, with a log line, and the file is written in its place.
func TestAdminWriteReplacesWhatIsNotAFile(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, path string)
		aside bool
	}{
		{"a folder", func(t *testing.T, p string) {
			os.Mkdir(p, 0o755)
			os.WriteFile(filepath.Join(p, "inside"), []byte("x"), 0o644)
		}, true},
		{"a socket", func(t *testing.T, p string) {
			l, err := net.Listen("unix", p)
			if err != nil {
				t.Skip(err)
			}
			l.(*net.UnixListener).SetUnlinkOnClose(false)
			l.Close()
		}, false},
		{"a FIFO", func(t *testing.T, p string) {
			if err := unix.Mkfifo(p, 0o600); err != nil {
				t.Fatal(err)
			}
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newAdminEnv(t)
			var logs []string
			e.w.Logf = func(code string) { logs = append(logs, code) }
			c.setup(t, e.path())
			check, _ := checks(clearPolicy(hexD))
			if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
				t.Fatal(err)
			}
			e.read()
			if st, err := os.Lstat(e.path()); err != nil || !st.Mode().IsRegular() {
				t.Fatalf("%v %v", st, err)
			}
			if !slicesHas(logs, LogFileMoved) {
				t.Fatalf("%v", logs)
			}
			ents, _ := os.ReadDir(e.dir)
			asides := 0
			for _, en := range ents {
				if strings.HasPrefix(en.Name(), AdminName+".refused-") {
					asides++
				}
			}
			if c.aside != (asides == 1) {
				t.Fatalf("%d moved aside: %v", asides, ents)
			}
		})
	}
}

// A file with a second link is not carried forward, and is told.
func TestAdminReadRefusesASecondLink(t *testing.T) {
	e := newAdminEnv(t)
	check, _ := checks(clearPolicy(hexD))
	if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
		t.Fatal(err)
	}
	if _, found, err := e.w.Read(); err != nil || !found {
		t.Fatalf("%v %v", found, err)
	}
	if err := os.Link(e.path(), filepath.Join(e.dir, "other")); err != nil {
		t.Fatal(err)
	}
	if _, found, err := e.w.Read(); err != nil || found {
		t.Fatalf("a file with two links: %v %v", found, err)
	}
}

// A wait that fails stops the write: no second check, no file.
func TestAdminWriteWaitErrorStops(t *testing.T) {
	e := newAdminEnv(t)
	boom := errors.New("boom")
	e.w.Wait = func(context.Context, time.Duration) error { return boom }
	check, n := checks(clearPolicy(hexD))
	if _, err := e.w.RecordPolicy(context.Background(), check); !errors.Is(err, boom) {
		t.Fatalf("%v", err)
	}
	if *n != 1 {
		t.Fatalf("%d checks", *n)
	}
	if _, err := os.Stat(e.path()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("written")
	}
}

// Two checks that differ only in their codes disagree.
func TestAdminWriteChecksDifferingOnlyInCodes(t *testing.T) {
	nc := func(codes ...string) AdminPolicy {
		return AdminPolicy{AdminPart: AdminPart{Result: ResultNotChecked, NotChecked: codes}, D: hexD, M: hexD, Subgid: hexD, Nsswitch: hexD, GroupSrc: hexD}
	}
	rep := func(codes ...string) AdminPolicy {
		p := clearPolicy(hexD)
		p.Reported = codes
		return p
	}
	adm := func(codes ...string) AdminPolicy {
		p := clearPolicy(hexD)
		p.AdminPart = AdminPart{Result: ResultAdmin, Admin: codes}
		return p
	}
	for name, c := range map[string][2]AdminPolicy{
		"not-checked codes": {nc("checker:budget"), nc("checker:late")},
		"one more code":     {nc("checker:budget"), nc("checker:budget", "checker:late")},
		"reported codes":    {rep("a"), rep("b")},
		"admin reasons":     {adm("polkit_grant:a"), adm("polkit_grant:b")},
	} {
		t.Run(name, func(t *testing.T) {
			if agree(c[0], c[1]) {
				t.Fatal("agree")
			}
			e := newAdminEnv(t)
			check, _ := checks(c[0], c[1])
			if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
				t.Fatal(err)
			}
			if f := e.read(); !reflect.DeepEqual(f.Policy.NotChecked, []string{CodePolicyChanged}) {
				t.Fatalf("%+v", f.Policy)
			}
		})
	}
}

// The real /etc/nsswitch.conf, a link under authselect (Fedora, RHEL), has a
// digest, the same twice.
func TestFileSumRealNsswitch(t *testing.T) {
	now := func() int64 { return 0 }
	a, err := FileSum(NsswitchPath, now, int64(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := FileSum(NsswitchPath, now, int64(time.Second))
	if a != b || !digestRE.MatchString(a) {
		t.Fatalf("%s %s", a, b)
	}
	if st, err := os.Lstat(NsswitchPath); err == nil && st.Mode()&os.ModeSymlink != 0 {
		t.Log("nsswitch.conf is a link here")
	}
}
