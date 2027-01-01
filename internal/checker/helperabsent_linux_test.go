//go:build linux

package checker

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// presentRecords are the records of files that are there.
func presentRecords(files []FileDigest) []FileDigest {
	var out []FileDigest
	for _, r := range files {
		if r.Digest != FileAbsent {
			out = append(out, r)
		}
	}
	return out
}

// absentPaths are the paths recorded absent, in order.
func absentPaths(files []FileDigest) []string {
	var out []string
	for _, r := range files {
		if r.Digest == FileAbsent {
			out = append(out, r.Path)
		}
	}
	return out
}

// missingHelpers are, for each allowed helper program that is not under f's
// root, the first component of its path that is not there, once each, in
// order (no link leads to one of them there).
func missingHelpers(t *testing.T, f *fakeSys) []string {
	t.Helper()
	var out []string
	for _, h := range HelperPrograms() {
		for p, rest := "", strings.Split(strings.TrimPrefix(h, "/"), "/"); len(rest) > 0; rest = rest[1:] {
			p += "/" + rest[0]
			if _, err := os.Lstat(filepath.Join(f.root, p)); errors.Is(err, fs.ErrNotExist) {
				out = append(out, p)
				break
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// An allowed helper that is not there is recorded as absent at the component
// that is not there (§11.4 "A helper that isn't there"), so that "absent when
// judged" is told from "never recorded".
func TestPkgAbsentHelperIsRecordedAbsent(t *testing.T) {
	f := newFakeSys(t)
	f.withSums("p")
	f.mkdir("usr/libexec")
	got := one(f, "/usr/libexec/missing")
	if got.Status != PkgAbsent || !slices.Equal(got.Records, []FileDigest{{Path: "/usr/libexec/missing", Digest: FileAbsent}}) {
		t.Fatalf("%+v", got)
	}
	// a folder on the way that is not there: the folder is what is recorded
	got = one(f, "/usr/libexec/nothing/below")
	if got.Status != PkgAbsent || !slices.Equal(got.Records, []FileDigest{{Path: "/usr/libexec/nothing", Digest: FileAbsent}}) {
		t.Fatalf("%+v", got)
	}
	// a listed link to nothing: the link as it is, then its target absent
	f.link("/usr/libexec/dangling", "nowhere")
	f.own("p", "/usr/libexec/dangling", "", false)
	got = one(f, "/usr/libexec/dangling")
	want := []FileDigest{{Path: "/usr/libexec/dangling", Digest: targetSum("nowhere"), Link: "nowhere"}, {Path: "/usr/libexec/nowhere", Digest: FileAbsent}}
	if got.Status != PkgAbsent || !slices.Equal(got.Records, want) {
		t.Fatalf("%+v", got)
	}
}

// A helper whose missing component admin.json can't hold is not recorded
// absent: it can't be checked.
func TestPkgAbsentHelperWithAnUnwritableNameIsUnreadable(t *testing.T) {
	f := newFakeSys(t)
	f.mkdir("usr/libexec")
	if got := one(f, "/usr/libexec/ctl\x01missing"); got.Status != PkgUnreadable || got.Records != nil {
		t.Fatalf("%+v", got)
	}
}

// What is not an absent helper gets no absent record: a link to nothing that
// no package lists is a finding, and a `.policy` file that is gone gets no
// record at all.
func TestPkgAbsentRecordOnlyForAHelperWithEveryLinkOK(t *testing.T) {
	f := newFakeSys(t)
	f.link("/usr/libexec/dangling", "nowhere") // nobody lists the link
	if got := one(f, "/usr/libexec/dangling"); got.Status != PkgUnowned || got.Records != nil {
		t.Fatalf("%+v", got)
	}
	got := f.check(PkgInput{Path: actionsDir + "/gone.policy", Kind: PkgPolicy, Keep: true})[0]
	if got.Status != PkgAbsent || got.Records != nil {
		t.Fatalf("%+v", got)
	}
}

// The policy part records a helper that is there with its digest, one that
// is not as absent; a helper absent in one round and there in the other is a
// change between the rounds, not a clear.
func TestPackagePolicyRecordsAnAbsentHelperThenAPresentOne(t *testing.T) {
	f := newFakeSys(t)
	f.install("gnome", "/usr/libexec/there", "AAAA")
	c := f.checker()
	helpers := []string{"/usr/libexec/h", "/usr/libexec/there"}
	absent := c.PackagePolicy(stubBase, InputsUnder(""), helpers)(context.Background())
	wantAbsent := []FileDigest{{Path: "/usr/libexec/h", Digest: FileAbsent}, {Path: "/usr/libexec/there", Digest: sha("AAAA")}}
	if !slices.Equal(absent.Files, wantAbsent) || len(absent.Reported) != 0 || len(absent.NotChecked) != 0 || len(absent.Admin) != 0 {
		t.Fatalf("%+v", absent)
	}
	f.install("gnome", "/usr/libexec/h", "BBBB")
	f.flush()
	present := c.PackagePolicy(stubBase, InputsUnder(""), helpers)(context.Background())
	wantPresent := []FileDigest{{Path: "/usr/libexec/h", Digest: sha("BBBB")}, {Path: "/usr/libexec/there", Digest: sha("AAAA")}}
	if !slices.Equal(present.Files, wantPresent) || len(present.Reported) != 0 || len(present.NotChecked) != 0 {
		t.Fatalf("%+v", present)
	}
	if agree(absent, present) {
		t.Fatal("absent and present agreed")
	}
	g, ok := AgreePolicy(ran(absent), ran(present))
	if ok || g.Policy().Result != ResultNotChecked || !slices.Equal(g.Policy().NotChecked, []string{CodePolicyChanged}) {
		t.Fatalf("%v %+v", ok, g.Policy())
	}
	if again := c.PackagePolicy(stubBase, InputsUnder(""), helpers)(context.Background()); !agree(present, again) {
		t.Fatalf("the same helpers did not agree: %+v %+v", present, again)
	}
}

// A clear part may hold an absent record, and it is written and read back as
// it was.
func TestClearPartHoldsAnAbsentHelper(t *testing.T) {
	f := AdminFile{V: 1, Made: 1, Parts: clearParts(), Policy: clearPolicy(hexD)}
	f.Policy.Files = []FileDigest{{Path: "/usr/libexec/h", Digest: FileAbsent}}
	f.Result = f.Canon().Merge()
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseAdmin(b)
	if err != nil || back.Policy.Result != ResultClear || !slices.Equal(back.Policy.Files, f.Policy.Files) {
		t.Fatalf("%v %+v", err, back.Policy)
	}
}
