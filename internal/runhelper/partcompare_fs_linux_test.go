//go:build linux

package runhelper

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/checker"
)

// partFS is a tree of temporary folders laid out as the comparison reads:
// a pairing's folder with admin.json, the state folder, and the files under
// a root that stand for /etc.
type partFS struct {
	t     *testing.T
	root  string
	pp    partPaths
	env   *partEnv
	build string
}

func putFile(t *testing.T, p, s string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func newPartFS(t *testing.T) *partFS {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil { // the chain refuses a folder others can write
		t.Fatal(err)
	}
	owner := uint32(os.Geteuid())
	for _, d := range []string{"etc/vettid-agent/work", "etc"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"etc", "etc/vettid-agent", "etc/vettid-agent/work"} {
		if err := os.Chmod(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(root, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	putFile(t, filepath.Join(root, "etc/subgid"), "", 0o644)
	putFile(t, filepath.Join(root, "etc/passwd"), "", 0o644)
	putFile(t, filepath.Join(root, "etc/group"), "root:x:0:\nwheel:x:10:\n", 0o644)
	putFile(t, filepath.Join(root, "etc/nsswitch.conf"), "passwd: files\ngroup: files\n", 0o644)
	f := &partFS{t: t, root: root, build: pcBuild}
	f.pp = partPaths{
		Admin: checker.Chain{Start: root, Rel: []string{"etc", "vettid-agent", "work"}, Owner: owner},
		State: checker.Chain{Start: root, Rel: []string{"state"}, Owner: owner},
		GID:   func() (uint32, error) { return uint32(os.Getegid()), nil },
		Root:  root,
	}
	f.env = newPartEnv("work", 1001, f.build, f.pp)
	f.writeRecord(checker.PassRecord{BootID: f.bootID(), Start: 1, End: 2})
	f.writePart(nil)
	return f
}

func (f *partFS) bootID() string {
	b, err := checker.BootID()
	if err != nil {
		f.t.Skip("no boot id:", err)
	}
	return b
}

func (f *partFS) writeRecord(r checker.PassRecord) {
	f.t.Helper()
	b, _ := json.Marshal(r)
	putFile(f.t, filepath.Join(f.root, "state", checker.RecordName), string(b), 0o600)
}

// writePart writes a clear part that matches the tree as it is, after mut.
func (f *partFS) writePart(mut func(*checker.AdminPolicy)) {
	f.t.Helper()
	st, err := checker.LoadSubgid(f.root+"/etc/subgid", f.root+"/etc/passwd", 1001)
	if err != nil {
		f.t.Fatal(err)
	}
	clock := func() int64 { n, _ := checker.Boottime(); return n }
	nss, err := checker.FileSum(f.root+"/etc/nsswitch.conf", clock, int64(time.Second))
	if err != nil {
		f.t.Fatal(err)
	}
	p := clearPolicyFor()
	p.Subgid, p.Nsswitch, p.GroupSrc = st.Sum, nss, checker.ReadGroupSources(f.root, "").Digest
	p.BootID, p.Build = f.bootID(), f.build
	if mut != nil {
		mut(&p)
	}
	b := adminBytes(f.t, p)
	tmp := filepath.Join(f.root, "etc/vettid-agent/work/.tmp")
	putFile(f.t, tmp, string(b), 0o640)
	if err := os.Rename(tmp, filepath.Join(f.root, "etc/vettid-agent/work", checker.AdminName)); err != nil {
		f.t.Fatal(err)
	}
}

func (f *partFS) want(want string) {
	f.t.Helper()
	if got, _ := f.env.compare(context.Background()); got != want {
		f.t.Errorf("got %q, want %q", got, want)
	}
}

// The comparison on real files, with the real reads: a matching part passes,
// and each thing that differs gives its code.
func TestPartCompareOnFiles(t *testing.T) {
	f := newPartFS(t)
	f.want("")
	adminPath := filepath.Join(f.root, "etc/vettid-agent/work", checker.AdminName)

	// A file that is not there.
	if err := os.Rename(adminPath, adminPath+".x"); err != nil {
		t.Fatal(err)
	}
	f.want(CodePartMissing)
	if err := os.Rename(adminPath+".x", adminPath); err != nil {
		t.Fatal(err)
	}
	f.want("")
	// A file of the wrong mode, a link, and bytes that are not canonical.
	if err := os.Chmod(adminPath, 0o644); err != nil {
		t.Fatal(err)
	}
	f.want(CodePartUnread)
	if err := os.Chmod(adminPath, 0o640); err != nil {
		t.Fatal(err)
	}
	f.want("")
	b, _ := os.ReadFile(adminPath)
	putFile(t, adminPath, string(b)+" ", 0o640)
	f.want(CodePartUnread)
	f.writePart(nil)
	if err := os.Remove(adminPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("elsewhere", adminPath); err != nil {
		t.Fatal(err)
	}
	f.want(CodePartUnread)
	f.writePart(nil)
	// A folder of the chain open to others.
	dir := filepath.Join(f.root, "etc/vettid-agent/work")
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	f.want(CodePartUnread)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f.want("")
	// The files it is compared with.
	putFile(t, filepath.Join(f.root, "etc/subgid"), "# x\n", 0o644)
	f.want(CodePartSubgidNotChecked)
	putFile(t, filepath.Join(f.root, "etc/subgid"), "", 0o644)
	f.want("")
	putFile(t, filepath.Join(f.root, "etc/nsswitch.conf"), "passwd: files\ngroup: files\n# x\n", 0o644)
	f.want(CodePartSubgidNotChecked)
	f.writePart(nil)
	f.want("")
	putFile(t, filepath.Join(f.root, "etc/nsswitch.conf"), "passwd: files\ngroup: files\n", 0o644)
	f.writePart(nil)
	f.want("")
	if err := os.Remove(filepath.Join(f.root, "etc/group")); err != nil {
		t.Fatal(err)
	}
	f.want(CodePartSubgidUndecided)
	putFile(t, filepath.Join(f.root, "etc/group"), "root:x:0:\n", 0o644)
	// The group sources: a nscd socket's folder present.
	if err := os.MkdirAll(filepath.Join(f.root, "run/nscd"), 0o755); err != nil {
		t.Fatal(err)
	}
	putFile(t, filepath.Join(f.root, "run/nscd/socket"), "", 0o644)
	f.want(CodePartGroupSources)
	if err := os.RemoveAll(filepath.Join(f.root, "run")); err != nil {
		t.Fatal(err)
	}
	f.want("")
	// The build.
	f.env = newPartEnv("work", 1001, "another", f.pp)
	f.want(CodePartBuild)
	f.env = newPartEnv("work", 1001, "", f.pp)
	f.want(CodePartBuild)
}

// The marker and the record on real files: a marker file, a missing state
// folder, a missing record, a record that can't be read, and a record with no
// end from another boot that the part does not lift.
func TestPartCompareMarkerOnFiles(t *testing.T) {
	f := newPartFS(t)
	state := filepath.Join(f.root, "state")
	f.want("")
	putFile(t, filepath.Join(state, "pending-work"), "", 0o600)
	f.want(CodePartPending)
	// Another pairing's marker is not this one's.
	if err := os.Remove(filepath.Join(state, "pending-work")); err != nil {
		t.Fatal(err)
	}
	putFile(t, filepath.Join(state, "pending-other"), "", 0o600)
	f.want("")
	if err := os.Remove(filepath.Join(state, "pending-other")); err != nil {
		t.Fatal(err)
	}
	// A record that is not there, and one that is not what the pass writes.
	if err := os.Remove(filepath.Join(state, checker.RecordName)); err != nil {
		t.Fatal(err)
	}
	f.want(CodePartPending)
	putFile(t, filepath.Join(state, checker.RecordName), "{", 0o600)
	f.want(CodePartPending)
	// No end, from another boot, and the part is of that boot: not lifted.
	f.writeRecord(checker.PassRecord{BootID: pcOtherBoot, Start: 5, End: checker.NoEnd})
	f.writePart(func(p *checker.AdminPolicy) { p.BootID = pcOtherBoot })
	f.want(CodePartPending)
	// The part of this boot lifts it.
	f.writePart(nil)
	f.want("")
	// A missing state folder is a marker.
	if err := os.RemoveAll(state); err != nil {
		t.Fatal(err)
	}
	f.want(CodePartPending)
}

// A part replaced by rename between the read and the look at its path is
// seen by the real path check (the descriptor keeps the old inode).
func TestPartCompareSeesARenameOnFiles(t *testing.T) {
	f := newPartFS(t)
	h, err := f.env.openPart()
	if err != nil {
		t.Fatalf("%v (euid %d egid %d)", err, os.Geteuid(), os.Getegid())
	}
	defer h.close()
	if !h.still() {
		t.Fatal("the file read is not still there")
	}
	f.writePart(nil)
	if h.still() {
		t.Error("a part replaced by rename is the one that was read")
	}
}

// The stage's cost on the real files, measured; not part of the normal run
// (VETTID_TEST_PARTCOST=1). The admin.json and the state folder are temporary;
// /etc/subgid, /etc/passwd, /etc/nsswitch.conf, /etc/group and the group
// sources are the system's own.
func TestPartCompareCost(t *testing.T) {
	if os.Getenv("VETTID_TEST_PARTCOST") == "" {
		t.Skip("set VETTID_TEST_PARTCOST=1 to measure")
	}
	f := newPartFS(t)
	f.pp.Root = ""
	uid := uint32(os.Geteuid())
	f.env = newPartEnv("work", uid, f.build, f.pp)
	st, err := checker.LoadSubgid("/etc/subgid", "/etc/passwd", uid)
	if err != nil {
		t.Logf("the system's /etc/subgid: %v", err)
	}
	clock := func() int64 { n, _ := checker.Boottime(); return n }
	nss, _ := checker.FileSum("/etc/nsswitch.conf", clock, int64(time.Second))
	f.writePart(func(p *checker.AdminPolicy) {
		p.Subgid, p.Nsswitch, p.GroupSrc = st.Sum, nss, checker.ReadGroupSources("", "").Digest
		p.Scan.Ranges = checker.FormatRanges(st.Ranges)
	})
	const n = 200
	var worst, total time.Duration
	code := ""
	for i := 0; i < n; i++ {
		start := time.Now()
		code, _ = f.env.compare(context.Background())
		d := time.Since(start)
		total += d
		worst = max(worst, d)
	}
	t.Logf("%d comparisons: mean %v, worst %v, last code %q, uid %s", n, total/n, worst, code, strconv.Itoa(int(uid)))
}
