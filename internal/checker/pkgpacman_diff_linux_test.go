//go:build linux && pacmandiff

package checker

// The differential of the pacman backend's reader against the real pacman
// (AGENT-LINUX-RUNTIME §11.4, "How the package records are read"). It runs
// only with VETTID_TEST_PACMAN_DIFF=1, as root, in a throwaway Arch Linux
// container (scripts/pacman-diff runs it; the pacman-differential job of the
// CI workflow). Local entries (desc and files) are written into a scratch
// database (`pacman --dbpath`), and the reader's view of who lists each path
// is compared with what the real `pacman -Ql` and `pacman -Qqo` say, for
// hand-made cases (the long-line form and its boundaries, a NUL, a CR, a DEL,
// UTF-8 and raw high bytes in a path and in a desc, decoy entries, an unknown section, data after the empty
// line that ends a section) and seeded fuzzed ones.
//
// The rule asserted: whenever the reader accepts the local database (it does
// not refuse a files list), then for every probed path
//   - each owner it counts under a name is an owner pacman sees, with the
//     same folder flag, and
//   - every owner pacman sees is counted (under a name, or as an owner whose
//     desc is refused, which has no name),
// so a plain read never differs from pacman's view without a refusal; and
// each hand-made case marked as one the reader must refuse is refused. With
// VETTID_TEST_PACMAN_DIFF_NOALLOWLIST=1 the allowlist is switched off (the
// test-only variable pacmanAllowlist) and the test must then fail: the CI job
// runs it so, to show the allowlist matters. With
// VETTID_TEST_PACMAN_DIFF_FIRSTOWNER=1 the reader counts only the owner
// `pacman -Qqo` prints (libalpm's first owner, the only one it names for a
// path that is not a folder), and the test must fail, which the CI job also
// requires.

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const diffBase = "/opt/pacdiff"

type diffEntry struct {
	dir   string // the entry's folder
	desc  string
	files []byte
}

type pacDiffCase struct {
	name    string
	entries []diffEntry
	extra   []string // paths to probe besides what pacman lists
	refuse  bool     // the reader must refuse this case
	// twoOwners: a path listed by two entries (not a folder) is in the case, and
	// the whole lookup must count both and pass it as a clean read (not as a
	// database it can't read)
	twoOwners bool
	wantNamed bool // the reader must read the entry's desc (it names the package foo)
}

type pacDiffStats struct {
	cases, probes, accepted, refused, qqo, twoOwner int
}

// descOf is a desc as pacman writes one.
func descOf(name, ver string) string {
	return "%NAME%\n" + name + "\n\n%VERSION%\n" + ver + "\n\n%BASE%\n" + name + "\n\n%DESC%\nx\n\n%ARCH%\nany\n\n"
}

func filesOf(lines ...string) []byte {
	return []byte("%FILES%\n" + strings.Join(lines, "\n") + "\n\n")
}

// pathOfLen is a relative path of exactly n bytes under prefix, in components
// short enough for a file system.
func pathOfLen(prefix string, n int) string {
	p := prefix
	for len(p) < n {
		room := n - len(p)
		if room <= 1 {
			p += strings.Repeat("a", room)
			break
		}
		c := min(room-1, 100)
		if room-1-c == 0 { // the last component ends the path
			p += strings.Repeat("a", room)
			break
		}
		p += strings.Repeat("a", c) + "/"
	}
	return p
}

func handCases(id func() int) []pacDiffCase {
	var cs []pacDiffCase
	add := func(name string, refuse bool, extra []string, build func(pre string) []diffEntry) {
		pre := fmt.Sprintf("opt/pacdiff/c%d/", id())
		ex := make([]string, len(extra))
		for i, e := range extra {
			ex[i] = "/" + pre + e
		}
		cs = append(cs, pacDiffCase{name: name, entries: build(pre), extra: ex, refuse: refuse, twoOwners: name == "decoy: a second entry claims the same path", wantNamed: strings.HasPrefix(name, "a desc with")})
	}
	one := func(files ...string) func(pre string) []diffEntry {
		return func(pre string) []diffEntry {
			return []diffEntry{{"foo-1.0-1", descOf("foo", "1.0-1"), filesOf(prefixAll(pre, files)...)}}
		}
	}
	raw := func(b func(pre string) []byte) func(pre string) []diffEntry {
		return func(pre string) []diffEntry {
			return []diffEntry{{"foo-1.0-1", descOf("foo", "1.0-1"), b(pre)}}
		}
	}
	add("plain", false, []string{"usr/bin/x", "usr/hidden"}, raw(func(pre string) []byte {
		return []byte("%FILES%\n" + pre + "usr/\n" + pre + "usr/bin/\n" + pre + "usr/bin/x\n\n%BACKUP%\n" + pre + "etc/a\tabcdef\n\n")
	}))
	add("spaces and dots", false, []string{"a b/c d", "usr/x.so.1"}, one("a b/", "a b/c d", "usr/x.so.1"))
	add("decoy: a second entry claims the same path", false, []string{"usr/bin/x"}, func(pre string) []diffEntry {
		return []diffEntry{
			{"aaa-1-1", descOf("aaa", "1-1"), filesOf(pre + "usr/bin/x")},
			{"foo-1.0-1", descOf("foo", "1.0-1"), filesOf(pre + "usr/bin/x")},
		}
	})
	add("decoy: a desc name that disagrees with the folder", false, []string{"usr/bin/x"}, func(pre string) []diffEntry {
		return []diffEntry{
			{"foo-1.0-1", descOf("bar", "1.0-1"), filesOf(pre + "usr/bin/x")},
			{"baz-2-1", descOf("baz", "2-1"), filesOf(pre + "usr/bin/x")},
		}
	})
	add("decoy: a desc version that disagrees with the folder", false, []string{"usr/bin/x"}, func(pre string) []diffEntry {
		return []diffEntry{{"foo-1.0-1", descOf("foo", "9.9-1"), filesOf(pre + "usr/bin/x")}}
	})
	// the long-line form: 1,023 bytes of "a", then a path; pacman's 1,024-byte
	// buffer splits the line, and the path after the split is listed
	add("long line: 1,023 a then a path", true, []string{"usr/hidden"}, raw(func(pre string) []byte {
		return []byte("%FILES%\n" + strings.Repeat("a", 1023) + pre + "usr/hidden\n\n")
	}))
	for _, n := range []int{1021, 1022, 1023, 1024, 1025} {
		refuse := n > 1022
		add(fmt.Sprintf("line of %d bytes", n), refuse, []string{"usr/x"}, func(pre string) []diffEntry {
			long := pathOfLen(pre, n)
			return []diffEntry{{"foo-1.0-1", descOf("foo", "1.0-1"), filesOf(pre+"usr/x", long)}}
		})
	}
	add("long line in the middle of a list", true, []string{"usr/hidden", "usr/x"}, raw(func(pre string) []byte {
		return []byte("%FILES%\n" + pre + "usr/x\n" + strings.Repeat("b", 1100) + "\n" + pre + "usr/hidden\n\n")
	}))
	add("NUL inside a line", true, []string{"usr/a", "usr/hidden"}, raw(func(pre string) []byte {
		return []byte("%FILES%\n" + pre + "usr/a\x00" + pre + "usr/hidden\n\n")
	}))
	add("NUL after a path", true, []string{"usr/a"}, raw(func(pre string) []byte {
		return []byte("%FILES%\n" + pre + "usr/a\x00\n\n")
	}))
	add("CR at the end of a line", true, []string{"usr/a"}, raw(func(pre string) []byte {
		return []byte("%FILES%\r\n" + pre + "usr/a\r\n\r\n")
	}))
	add("CR inside a line", true, []string{"usr/a", "usr/b"}, raw(func(pre string) []byte {
		return []byte("%FILES%\n" + pre + "usr/a\r" + pre + "usr/b\n\n")
	}))
	// bytes 0x80 to 0xFF are read as they are, in a path and in a desc
	add("UTF-8 in a path", false, []string{"usr/a"}, raw(func(pre string) []byte {
		return []byte("%FILES%\n" + pre + "usr/\xc3\xa9\n" + pre + "usr/a\n\n")
	}))
	add("raw high bytes in a path", false, []string{"usr/a"}, raw(func(pre string) []byte {
		return []byte("%FILES%\n" + pre + "usr/a\xff\n" + pre + "usr/\x80\xfe\n" + pre + "usr/a\n\n")
	}))
	add("a desc with a UTF-8 packager", false, []string{"usr/a"}, func(pre string) []diffEntry {
		return []diffEntry{{"foo-1.0-1", descOf("foo", "1.0-1") + "%PACKAGER%\nJos\xc3\xa9 Garc\xc3\xada <j@example.org>\n\n%DESC%\nCaf\xc3\xa9\n\n", filesOf(pre + "usr/a")}}
	})
	add("a desc with raw high bytes", false, []string{"usr/a"}, func(pre string) []diffEntry {
		return []diffEntry{{"foo-1.0-1", descOf("foo", "1.0-1") + "%PACKAGER%\n\x80\xff\xa0\n\n", filesOf(pre + "usr/a")}}
	})
	add("a DEL in a path", true, []string{"usr/a"}, raw(func(pre string) []byte {
		return []byte("%FILES%\n" + pre + "usr/a\x7f\n\n")
	}))
	add("an escape in a path", true, []string{"usr/a"}, raw(func(pre string) []byte {
		return []byte("%FILES%\n" + pre + "usr/a\x1b[0m\n\n")
	}))
	add("an unknown section", true, []string{"usr/a", "usr/hidden"}, raw(func(pre string) []byte {
		return []byte("%FILES%\n" + pre + "usr/a\n\n%DOC%\n" + pre + "usr/hidden\n\n")
	}))
	add("an unknown section first", true, []string{"usr/hidden"}, raw(func(pre string) []byte {
		return []byte("%DOC%\n" + pre + "usr/hidden\n\n%FILES%\n" + pre + "usr/a\n\n")
	}))
	add("a section name inside the list", true, []string{"usr/a", "usr/hidden"}, raw(func(pre string) []byte {
		return []byte("%FILES%\n" + pre + "usr/a\n%DOC%\n" + pre + "usr/hidden\n\n")
	}))
	add("data after the empty line", true, []string{"usr/a", "usr/hidden"}, raw(func(pre string) []byte {
		return []byte("%FILES%\n" + pre + "usr/a\n\n" + pre + "usr/hidden\n")
	}))
	add("data after the backup section", true, []string{"usr/hidden"}, raw(func(pre string) []byte {
		return []byte("%FILES%\n" + pre + "usr/a\n\n%BACKUP%\n" + pre + "etc/a\tabc\n\n" + pre + "usr/hidden\n")
	}))
	add("no final newline", true, []string{"usr/a"}, raw(func(pre string) []byte {
		return []byte("%FILES%\n" + pre + "usr/a\n\n%BACKUP%")
	}))
	add("a leading slash", true, []string{"usr/a"}, raw(func(pre string) []byte {
		return []byte("%FILES%\n/" + pre + "usr/a\n\n")
	}))
	add("a tab in a path", true, []string{"usr/a"}, raw(func(pre string) []byte {
		return []byte("%FILES%\n" + pre + "usr/a\tb\n\n")
	}))
	add("a section twice", true, []string{"usr/a", "usr/b"}, raw(func(pre string) []byte {
		return []byte("%FILES%\n" + pre + "usr/a\n\n%FILES%\n" + pre + "usr/b\n\n")
	}))
	// a package with no files has a zero-byte list; the sections-only form is
	// one pacman never writes, and the differential says how it reads it
	add("a zero-byte list", false, []string{"usr/a"}, raw(func(pre string) []byte { return nil }))
	add("an empty list with its section", false, []string{"usr/a"}, raw(func(pre string) []byte { return []byte("%FILES%\n\n") }))
	return cs
}

func prefixAll(pre string, l []string) []string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = pre + s
	}
	return out
}

// fuzzCase makes a case from the seed: a few entries, lists over a pool of
// paths (some shared), then noise.
func fuzzCase(r *rand.Rand, id int) pacDiffCase {
	pre := fmt.Sprintf("opt/pacdiff/c%d/", id)
	pool := []string{"usr/", "usr/bin/", "usr/bin/a", "usr/bin/b", "usr/lib/", "usr/lib/x.so", "etc/conf", "share/doc/", "share/doc/r", "a b/", "a b/c d", "usr/hidden"}
	c := pacDiffCase{name: fmt.Sprintf("fuzz-%d", id)}
	for _, p := range pool {
		c.extra = append(c.extra, "/"+strings.TrimSuffix(pre+p, "/"))
	}
	n := 1 + r.Intn(4)
	for i := 0; i < n; i++ {
		name := string(rune('a'+i)) + "pkg"
		ver := "1." + strconv.Itoa(r.Intn(3)) + "-1"
		var lines []string
		for _, p := range pool {
			if r.Intn(3) == 0 {
				lines = append(lines, pre+p)
			}
		}
		var b strings.Builder
		b.WriteString("%FILES%\n")
		for _, l := range lines {
			b.WriteString(l + "\n")
		}
		b.WriteString("\n")
		if r.Intn(3) == 0 {
			b.WriteString("%BACKUP%\n" + pre + "etc/conf\tabcdef\n\n")
		}
		files := []byte(b.String())
		desc := descOf(name, ver)
		dir := name + "-" + ver
		if r.Intn(8) == 0 {
			dir = name + "-0.1-1" // a folder that disagrees with the desc
		}
		if r.Intn(5) == 0 {
			files = noise(r, files, pre)
		}
		if r.Intn(20) == 0 {
			desc = string(noise(r, []byte(desc), pre))
		}
		c.entries = append(c.entries, diffEntry{dir, desc, files})
	}
	return c
}

// noise damages a file in a few of the ways the cases above name, at random.
func noise(r *rand.Rand, b []byte, pre string) []byte {
	for k := r.Intn(4); k > 0; k-- {
		lines := bytes.Split(b, []byte("\n"))
		i := r.Intn(len(lines))
		switch r.Intn(14) {
		case 0:
			lines = append(lines[:i], append([][]byte{[]byte("%DOC%")}, lines[i:]...)...)
		case 1:
			lines = append(lines[:i], append([][]byte{nil}, lines[i:]...)...)
		case 2:
			lines = append(lines, []byte(pre+"usr/hidden"))
		case 3:
			lines[i] = append(lines[i], '\r')
		case 4:
			lines[i] = append(lines[i], 0)
			lines[i] = append(lines[i], []byte(pre+"usr/hidden")...)
		case 5:
			lines[i] = append([]byte{byte(0x80 + r.Intn(0x80))}, lines[i]...)
		case 6:
			lines[i] = append(bytes.Repeat([]byte("a"), 1000+r.Intn(60)), lines[i]...)
		case 7:
			lines[i] = append(lines[i], bytes.Repeat([]byte("z"), r.Intn(2000))...)
		case 8:
			lines = append(lines[:i], append([][]byte{lines[i]}, lines[i:]...)...)
		case 9:
			lines[i] = append([]byte("/"), lines[i]...)
		case 10:
			lines[i] = append(lines[i], ' ')
		case 11:
			lines[i] = append([]byte("./"), lines[i]...)
		case 12:
			lines[i] = []byte(strings.Replace(string(lines[i]), "/", "//", 1))
		case 13:
			lines[i] = append(lines[i], byte(r.Intn(32)))
		}
		b = bytes.Join(lines, []byte("\n"))
		if r.Intn(10) == 0 {
			b = bytes.TrimRight(b, "\n")
		}
	}
	return b
}

type pacView map[string]map[string]bool // pacman's: path (no trailing slash): package: lists it as a folder

func (d *diffRun) pacmanView() (pacView, error) {
	out, _, code, err := runProgram(context.Background(), "/usr/bin/pacman", "--dbpath", d.db, "-Ql")
	if err != nil {
		return nil, err
	}
	_ = code // pacman may fail on a damaged entry: what it printed is its view
	v := pacView{}
	for _, l := range strings.Split(string(out), "\n") {
		name, p, ok := strings.Cut(l, " ")
		if !ok || !strings.HasPrefix(p, "/") {
			continue
		}
		dir := strings.HasSuffix(p, "/")
		p = strings.TrimSuffix(p, "/")
		if v[p] == nil {
			v[p] = map[string]bool{}
		}
		v[p][name] = v[p][name] || dir
	}
	return v, nil
}

type diffRun struct {
	t     *testing.T
	db    string
	stats *pacDiffStats
}

func (d *diffRun) write(c pacDiffCase) {
	t := d.t
	if err := os.MkdirAll(filepath.Join(d.db, "local"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{d.db, filepath.Join(d.db, "local")} {
		os.Chmod(p, 0o755)
	}
	put(t, filepath.Join(d.db, "local", "ALPM_DB_VERSION"), "9\n")
	for _, e := range c.entries {
		dir := filepath.Join(d.db, "local", e.dir)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		os.Chmod(dir, 0o755)
		put(t, filepath.Join(dir, "desc"), e.desc)
		put(t, filepath.Join(dir, "files"), string(e.files))
		writeMtree(t, filepath.Join(dir, "mtree"), e.files)
	}
}

// writeMtree writes the gzip mtree real pacman keeps next to files: one record
// per plain path of the files list (a folder as dir, anything else an empty
// regular file), so the whole lookup gets as far as counting owners.
func writeMtree(t *testing.T, path string, files []byte) {
	var b strings.Builder
	b.WriteString("#mtree\n/set type=file uid=0 gid=0 mode=644\n")
	for _, l := range strings.Split(string(files), "\n") {
		if !plainText(l) || strings.HasPrefix(l, "%") || l == "" || strings.ContainsAny(l, "\t\\ ") {
			continue
		}
		if strings.HasSuffix(l, "/") {
			fmt.Fprintf(&b, "./%s type=dir mode=755\n", strings.TrimSuffix(l, "/"))
		} else {
			fmt.Fprintf(&b, "./%s type=file size=0 sha256digest=%s\n", l, emptySHA256)
		}
	}
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	zw.Write([]byte(b.String()))
	zw.Close()
	if err := os.WriteFile(path, z.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// folderName is the package name a folder name <name>-<version>-<release>
// stands for.
func folderName(dir string) string {
	for i := 0; i < 2; i++ {
		if j := strings.LastIndex(dir, "-"); j > 0 {
			dir = dir[:j]
		}
	}
	return dir
}

func (d *diffRun) run(c pacDiffCase) {
	t := d.t
	d.write(c)
	view, err := d.pacmanView()
	if err != nil {
		t.Fatalf("%s: pacman: %v", c.name, err)
	}
	// What pacman lists exists on disk, so `pacman -Qqo` can be asked about it.
	var created []string
	for p, owners := range view {
		if !strings.HasPrefix(p, "/opt/pacdiff/") {
			continue
		}
		isDir := false
		for _, dir := range owners {
			isDir = isDir || dir
		}
		var err error
		if isDir {
			err = os.MkdirAll(p, 0o755)
		} else if err = os.MkdirAll(filepath.Dir(p), 0o755); err == nil {
			err = os.WriteFile(p, nil, 0o644)
		}
		if err == nil {
			created = append(created, p)
		}
	}
	sort.Strings(created)
	// Our reader, on the same scratch database.
	pm := &Pacman{Owner: 0, Now: Boottime, Sleep: sleepCtx, Run: func(ctx context.Context, prog string, args ...string) ([]byte, []byte, int, error) {
		if strings.HasSuffix(prog, "pacman-conf") {
			return []byte(d.db + "/\n"), nil, 0, nil
		}
		return runProgram(ctx, prog, append([]string{"--dbpath", d.db}, args...)...)
	}}
	if err := pm.prepare(context.Background()); err != nil {
		t.Fatalf("%s: %v", c.name, err)
	}
	want := map[string]bool{}
	for p := range view {
		if cleanPlain(p) {
			want[p] = true
		}
	}
	for _, p := range c.extra {
		if cleanPlain(p) {
			want[p] = true
		}
	}
	lfd, err := pm.chain(append(append([]string(nil), pm.dbRel...), "local")...).Open()
	if err != nil {
		t.Fatalf("%s: %v", c.name, err)
	}
	defer unix.Close(lfd)
	ix, err := pm.readLocal(context.Background(), lfd, want)
	d.stats.cases++
	refused := err != nil || ix.filesBad != ""
	if refused {
		d.stats.refused++
	} else {
		d.stats.accepted++
	}
	if c.wantNamed && !refused && len(ix.byName["foo"]) != 1 {
		t.Errorf("%s: the reader lost the package's name", c.name)
	}
	if c.refuse && !refused {
		t.Errorf("%s: the reader accepted a database it must refuse", c.name)
	}
	if refused {
		return
	}
	// Every probed path: the owners we count against the owners pacman sees.
	var paths []string
	for p := range want {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		d.stats.probes++
		ours, nameless := map[string]bool{}, 0
		for n, dir := range ix.claims[p] {
			if n[0] == '/' {
				nameless++
				continue
			}
			ours[n] = dir
		}
		theirs := view[p]
		for n, dir := range ours {
			if td, ok := theirs[n]; !ok {
				t.Errorf("%s: %s: we count owner %q, pacman does not see it (pacman: %v)", c.name, p, n, theirs)
			} else if td != dir {
				t.Errorf("%s: %s: owner %q: folder flag %v, pacman's %v", c.name, p, n, dir, td)
			}
		}
		missing := 0
		for n := range theirs {
			if _, ok := ours[n]; !ok {
				missing++
			}
		}
		if missing > nameless {
			t.Errorf("%s: %s: pacman sees %d owner(s) we don't count (ours %v, %d nameless; pacman %v)", c.name, p, missing, ours, nameless, theirs)
		}
	}
	// pacman -Qqo: every owner it prints must be one we count.
	for _, p := range created {
		if !want[p] {
			continue
		}
		out, _, code, err := runProgram(context.Background(), "/usr/bin/pacman", "--dbpath", d.db, "-Qqo", p)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		d.stats.qqo++
		if code != 0 {
			continue
		}
		named, nameless := 0, 0
		for n := range ix.claims[p] {
			if n[0] == '/' {
				nameless++
			} else {
				named++
			}
		}
		unmatched := 0
		for _, n := range strings.Fields(string(out)) {
			if _, ok := ix.claims[p][n]; !ok {
				unmatched++
			}
		}
		if unmatched > nameless {
			t.Errorf("%s: %s: pacman -Qqo prints %q, not among the owners we count", c.name, p, strings.Fields(string(out)))
		}
	}
	// And the whole lookup never counts fewer owners than pacman sees.
	got, lerr := pm.Lookup(context.Background(), created)
	if lerr != nil {
		t.Errorf("%s: the lookup of an accepted database fails: %v", c.name, lerr)
		return
	}
	for _, p := range created {
		e, ok := got[p]
		if !ok {
			continue
		}
		dirs, named := false, 0
		for _, dir := range view[p] {
			dirs = dirs || dir
			named++
		}
		if e.State == "" && len(e.Owners) < named {
			t.Errorf("%s: %s: Lookup counts %v, pacman sees %v", c.name, p, e.Owners, view[p])
		}
		if c.twoOwners && named >= 2 && !dirs {
			// libalpm's -Qqo prints one owner of such a path; we count both
			out, _, _, _ := runProgram(context.Background(), "/usr/bin/pacman", "--dbpath", d.db, "-Qqo", p)
			if n := len(strings.Fields(string(out))); n != 1 {
				t.Errorf("%s: %s: pacman -Qqo prints %d names, want exactly one", c.name, p, n)
			}
			if e.State != "" || len(e.Owners) != named {
				t.Errorf("%s: %s: Lookup gives state %q and owners %v for a path of %d owners", c.name, p, e.State, e.Owners, named)
			}
			d.stats.twoOwner++
		}
	}
}

func cleanPlain(p string) bool {
	return plainText(p) && strings.HasPrefix(p, "/") && !strings.Contains(p, "//")
}

func TestPacmanDifferential(t *testing.T) {
	if os.Getenv("VETTID_TEST_PACMAN_DIFF") != "1" {
		t.Skip("the pacman differential: VETTID_TEST_PACMAN_DIFF=1, as root, in a throwaway Arch Linux container (scripts/pacman-diff)")
	}
	if os.Geteuid() != 0 {
		t.Fatal("the differential runs as root in a throwaway container")
	}
	if _, err := os.Stat("/usr/bin/pacman"); err != nil {
		t.Fatalf("no pacman: %v", err)
	}
	if os.Getenv("VETTID_TEST_PACMAN_DIFF_NOALLOWLIST") == "1" {
		pacmanAllowlist = false
		defer func() { pacmanAllowlist = true }()
		t.Log("the allowlist is OFF (the test must fail)")
	}
	if os.Getenv("VETTID_TEST_PACMAN_DIFF_FIRSTOWNER") == "1" {
		pacmanFirstOwnerOnly = true
		defer func() { pacmanFirstOwnerOnly = false }()
		t.Log("owners are counted from pacman -Qqo only (the test must fail)")
	}
	seed := time.Now().UnixNano()
	if s := os.Getenv("VETTID_TEST_PACMAN_DIFF_SEED"); s != "" {
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		seed = v
	}
	t.Logf("seed %d (VETTID_TEST_PACMAN_DIFF_SEED=%d reruns it)", seed, seed)
	fuzzN := 200
	if s := os.Getenv("VETTID_TEST_PACMAN_DIFF_FUZZ"); s != "" {
		fuzzN, _ = strconv.Atoi(s)
	}
	if err := os.MkdirAll(diffBase, 0o755); err != nil {
		t.Fatal(err)
	}
	os.Chmod(diffBase, 0o755)
	next := 0
	id := func() int { next++; return next }
	stats := &pacDiffStats{}
	failedBefore := t.Failed()
	run := func(c pacDiffCase) {
		d := &diffRun{t: t, db: filepath.Join(diffBase, fmt.Sprintf("db%d", id())), stats: stats}
		before := t.Failed()
		d.run(c)
		if t.Failed() == before {
			fmt.Printf("PASS case %q\n", c.name)
		}
		os.RemoveAll(d.db)
	}
	hand := handCases(id)
	for _, c := range hand {
		run(c)
	}
	handStats := *stats
	r := rand.New(rand.NewSource(seed))
	for i := 0; i < fuzzN; i++ {
		run(fuzzCase(r, id()))
	}
	if stats.accepted == 0 || stats.refused == 0 || stats.probes == 0 || stats.qqo == 0 {
		t.Errorf("a differential that never accepts, or never refuses, or never probes proves nothing: %+v", *stats)
	}
	if stats.twoOwner < 1 {
		t.Errorf("no path of two owners was checked: %+v", *stats)
	}
	if t.Failed() && !failedBefore {
		return
	}
	fmt.Printf("PASS pacman-differential: hand=%d fuzz=%d cases=%d probes=%d qqo-probes=%d accepted=%d refused=%d hand-probes=%d two-owner=%d seed=%d\n",
		len(hand), fuzzN, stats.cases, stats.probes, stats.qqo, stats.accepted, stats.refused, handStats.probes, stats.twoOwner, seed)
}
