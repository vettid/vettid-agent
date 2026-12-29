//go:build linux

// The helper's lists are Linux's: the fake host's paths and modes are a Unix
// file system's.

package install

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/checker"
	"github.com/vettid/vettid-agent/internal/runhelper"
)

func listsFile() runhelper.VarlinkFile {
	return runhelper.VarlinkFile{V: 1,
		Kept: []runhelper.VarlinkKept{{Path: "/run/systemd/resolve/io.systemd.Resolve", Interfaces: []string{"io.systemd", "io.systemd.Resolve", "io.systemd.service", "org.varlink.service"}}},
		Hidden: []runhelper.VarlinkHidden{
			{Path: "/run/systemd/resolve/io.systemd.Resolve.Monitor", Reason: runhelper.VarlinkReasonInterface},
			{Path: "/run/systemd/resolve/io.systemd.Resolve.Test", Reason: runhelper.VarlinkReasonNoAnswer},
		}}
}

func judgeWith(f runhelper.VarlinkFile) JudgeFunc {
	return func() (runhelper.VarlinkFile, error) { return f, nil }
}

type listsHost struct {
	Host
	ran *[][]string
}

func newListsHost(t *testing.T, n string) listsHost {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, channel.ConfigDir(n)), 0o755); err != nil {
		t.Fatal(err)
	}
	var ran [][]string
	return listsHost{Host{Root: root, Run: func(name string, args ...string) error {
		ran = append(ran, append([]string{name}, args...))
		return nil
	}}, &ran}
}

func (h listsHost) files(t *testing.T) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(h.Root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			out = append(out, strings.TrimPrefix(p, h.Root))
		}
		return nil
	})
	return out
}

// The file and the unit's lines are the goldens, written as the helper reads
// and systemd reads them.
func TestWriteHelperListsGoldens(t *testing.T) {
	h := newListsHost(t, "work")
	if _, err := WriteHelperLists(h.Host, "work", HelperOptions{NoSwap: true, MemberHome: "/var/home/alice"}, judgeWith(listsFile())); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(h.VarlinkFilePath("work"))
	if err != nil {
		t.Fatal(err)
	}
	if want := read(t, "varlink-work.json"); string(b) != want {
		t.Errorf("varlink.json:\n%s\nwant:\n%s", b, want)
	}
	// The helper accepts exactly these bytes.
	if _, err := runhelper.ParseVarlinkFile(b); err != nil {
		t.Errorf("the helper refuses the file: %v", err)
	}
	u, err := os.ReadFile(h.path(filepath.Join(UnitDir, RunHelperServiceUnit("work"))))
	if err != nil {
		t.Fatal(err)
	}
	if want := read(t, "vettid-runhelper-work-hidden.service"); string(u) != want {
		t.Errorf("unit:\n%s\nwant:\n%s", u, want)
	}
	for _, p := range []string{h.VarlinkFilePath("work"), h.path(filepath.Join(UnitDir, RunHelperServiceUnit("work")))} {
		if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o644 {
			t.Errorf("%s: %v %v", p, st, err)
		}
	}
	if len(*h.ran) != 1 || strings.Join((*h.ran)[0], " ") != "systemctl daemon-reload" {
		t.Errorf("commands: %v", *h.ran)
	}
	if got := h.files(t); len(got) != 2 {
		t.Errorf("files: %v (a temporary file is left)", got)
	}
}

// With nothing to hide the unit is the one without lists, and the file is the
// empty one.
func TestWriteHelperListsNothingHidden(t *testing.T) {
	h := newListsHost(t, "work")
	if _, err := WriteHelperLists(h.Host, "work", HelperOptions{NoSwap: true}, judgeWith(runhelper.VarlinkFile{V: 1})); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(h.VarlinkFilePath("work"))
	if string(b) != `{"v":1,"kept":[],"hidden":[]}` {
		t.Errorf("%s", b)
	}
	u, _ := os.ReadFile(h.path(filepath.Join(UnitDir, RunHelperServiceUnit("work"))))
	if want := golden(t, "vettid-runhelper-work.service", "work"); string(u) != want {
		t.Errorf("unit:\n%s", u)
	}
}

// A judging that fails, a walk that is not whole among them, writes nothing:
// not the file, not the unit, and an older pair is left as it was.
func TestWriteHelperListsRefusesAPartialJudging(t *testing.T) {
	h := newListsHost(t, "work")
	if _, err := WriteHelperLists(h.Host, "work", HelperOptions{}, judgeWith(listsFile())); err != nil {
		t.Fatal(err)
	}
	before := map[string]string{}
	for _, f := range h.files(t) {
		b, _ := os.ReadFile(h.path(f))
		before[f] = string(b)
	}
	ran := len(*h.ran)

	// The real judging of a folder that is too deep to be seen whole.
	deep := t.TempDir()
	if err := os.MkdirAll(filepath.Join(deep, "a/b/c/d/e/f/g"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, j := range map[string]JudgeFunc{
		"an error":             func() (runhelper.VarlinkFile, error) { return runhelper.VarlinkFile{}, errors.New("not whole") },
		"an error with a list": func() (runhelper.VarlinkFile, error) { return listsFile(), errors.New("not whole") },
		"a deep walk":          func() (runhelper.VarlinkFile, error) { return runhelper.JudgeVarlink(deep, nil, 0) },
	} {
		if _, err := WriteHelperLists(h.Host, "work", HelperOptions{}, j); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	for _, f := range h.files(t) {
		if b, _ := os.ReadFile(h.path(f)); string(b) != before[f] {
			t.Errorf("%s changed", f)
		}
	}
	if len(h.files(t)) != len(before) || len(*h.ran) != ran {
		t.Errorf("files %v, commands %v", h.files(t), *h.ran)
	}

	// And on a first install nothing appears.
	h2 := newListsHost(t, "work")
	_, _ = WriteHelperLists(h2.Host, "work", HelperOptions{}, func() (runhelper.VarlinkFile, error) {
		return runhelper.VarlinkFile{}, errors.New("not whole")
	})
	if got := h2.files(t); len(got) != 0 || len(*h2.ran) != 0 {
		t.Errorf("written: %v %v", got, *h2.ran)
	}
}

// What the helper would refuse, or a unit could not hold, is refused before
// anything is written.
func TestWriteHelperListsRefusesWhatCannotBeWritten(t *testing.T) {
	bad := map[string]runhelper.VarlinkFile{
		"a path with a space": {V: 1, Kept: []runhelper.VarlinkKept{{Path: "/run/systemd/resolve/a b", Interfaces: []string{"io.systemd.Resolve"}}}},
		"a name with a colon": {V: 1, Kept: []runhelper.VarlinkKept{{Path: "/run/systemd/resolve/a:b", Interfaces: []string{"io.systemd.Resolve", "org.varlink.service"}}}},
		"a path with a %":     {V: 1, Kept: []runhelper.VarlinkKept{{Path: "/run/systemd/resolve/a%h", Interfaces: []string{"io.systemd.Resolve"}}}},
		"lists out of order": {V: 1, Hidden: []runhelper.VarlinkHidden{
			{Path: "/run/systemd/resolve/b", Reason: runhelper.VarlinkReasonInterface}, {Path: "/run/systemd/resolve/a", Reason: runhelper.VarlinkReasonInterface}}},
		"a kept interface outside the five": {V: 1, Kept: []runhelper.VarlinkKept{{Path: "/run/systemd/resolve/a", Interfaces: []string{"io.systemd.Manager", "org.varlink.service"}}}},
		"a path outside /run/systemd":       {V: 1, Hidden: []runhelper.VarlinkHidden{{Path: "/run/other/a", Reason: runhelper.VarlinkReasonInterface}}},
		"another version":                   {V: 2},
	}
	for name, f := range bad {
		h := newListsHost(t, "work")
		if _, err := WriteHelperLists(h.Host, "work", HelperOptions{}, judgeWith(f)); err == nil {
			t.Errorf("%s: no error", name)
		}
		if got := h.files(t); len(got) != 0 || len(*h.ran) != 0 {
			t.Errorf("%s: written %v %v", name, got, *h.ran)
		}
	}
	// A member home that can't be written into the unit stops it too, before
	// the file.
	h := newListsHost(t, "work")
	if _, err := WriteHelperLists(h.Host, "work", HelperOptions{MemberHome: "/home/a b"}, judgeWith(listsFile())); err == nil || len(h.files(t)) != 0 {
		t.Errorf("a bad home: %v %v", err, h.files(t))
	}
	// So does a name that is not a pairing's, and a missing configuration
	// folder (the installer makes and checks it).
	if _, err := WriteHelperLists(h.Host, "../x", HelperOptions{}, judgeWith(listsFile())); err == nil {
		t.Error("a bad name")
	}
	h3 := Host{Root: t.TempDir(), Run: func(string, ...string) error { return nil }}
	if _, err := WriteHelperLists(h3, "work", HelperOptions{}, judgeWith(listsFile())); err == nil {
		t.Error("no configuration folder")
	}
	if _, err := os.Lstat(filepath.Join(h3.Root, "etc")); err == nil {
		t.Error("the configuration folder was made")
	}
}

// `install --upgrade` rewrites both lists from a new judging: a socket that
// is no longer hidden leaves the unit and the file, a new one enters both.
func TestWriteHelperListsUpgradeRewrites(t *testing.T) {
	h := newListsHost(t, "work")
	if _, err := WriteHelperLists(h.Host, "work", HelperOptions{NoSwap: true}, judgeWith(listsFile())); err != nil {
		t.Fatal(err)
	}
	second := runhelper.VarlinkFile{V: 1,
		Kept: []runhelper.VarlinkKept{{Path: "/run/systemd/resolve/io.systemd.Resolve", Interfaces: []string{"io.systemd", "org.varlink.service"}}},
		Hidden: []runhelper.VarlinkHidden{
			{Path: "/run/systemd/resolve/io.systemd.Resolve.Monitor", Reason: runhelper.VarlinkReasonInterface},
			{Path: "/run/systemd/resolve/io.systemd.Resolve.Zzz", Reason: runhelper.VarlinkReasonInterface},
		}}
	// The member's home moved too: the list is made again whole.
	if _, err := WriteHelperLists(h.Host, "work", HelperOptions{NoSwap: true, MemberHome: "/srv/alice", KeptSockets: []string{"/run/systemd/resolve/stale"}}, judgeWith(second)); err != nil {
		t.Fatal(err)
	}
	u, _ := os.ReadFile(h.path(filepath.Join(UnitDir, RunHelperServiceUnit("work"))))
	var lines []string
	for _, l := range strings.Split(string(u), "\n") {
		if strings.HasPrefix(l, "InaccessiblePaths=") || strings.HasPrefix(l, "BindReadOnlyPaths=-") {
			lines = append(lines, l)
		}
	}
	// The hidden sockets have no line (they are not bound, so not there for the
	// helper), the kept one is bound back, and the stale one of the old call is
	// replaced.
	want := []string{
		"InaccessiblePaths=-/run/dbus",
		"BindReadOnlyPaths=-/run/systemd/journal/dev-log -/run/systemd/journal/socket -/run/systemd/journal/stdout -/run/systemd/resolve/io.systemd.Resolve",
		"BindReadOnlyPaths=-/run/systemd/resolve:/run/vettid-runhelper-work-view/resolve",
		"InaccessiblePaths=-/srv/alice",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("lines:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	b, _ := os.ReadFile(h.VarlinkFilePath("work"))
	f, err := runhelper.ParseVarlinkFile(b)
	if err != nil || len(f.Hidden) != 2 || f.Hidden[0].Path != second.Hidden[0].Path || len(f.Kept) != 1 || f.Kept[0].Path != "/run/systemd/resolve/io.systemd.Resolve" {
		t.Errorf("file %s: %v", b, err)
	}
	if got := h.files(t); len(got) != 2 {
		t.Errorf("files: %v", got)
	}
}

// A destination that is a link (a masked unit, a link in the place of the
// file) is replaced by the file, never followed, and reported as AddChecker
// reports it.
func TestWriteHelperListsReportsReplacedLinks(t *testing.T) {
	h := newListsHost(t, "work")
	unit := h.path(filepath.Join(UnitDir, RunHelperServiceUnit("work")))
	if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(h.Root, "target")
	if err := os.WriteFile(target, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{unit, h.VarlinkFilePath("work")} {
		if err := os.Symlink(target, l); err != nil {
			t.Fatal(err)
		}
	}
	replaced, err := WriteHelperLists(h.Host, "work", HelperOptions{}, judgeWith(listsFile()))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(channel.ConfigDir("work"), runhelper.VarlinkFileName), filepath.Join(UnitDir, RunHelperServiceUnit("work"))}
	if strings.Join(replaced, " ") != strings.Join(want, " ") {
		t.Errorf("replaced %v, want %v", replaced, want)
	}
	for _, p := range []string{unit, h.VarlinkFilePath("work")} {
		if st, err := os.Lstat(p); err != nil || !st.Mode().IsRegular() {
			t.Errorf("%s is still a link: %v", p, err)
		}
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Error("the link's target was written through")
	}
}

// A judging whose lists JSON would change (a path that is not UTF-8, from a
// judge that doesn't refuse it) is refused with nothing written, so the unit
// and the file can't name different paths; a unit is never made from such a
// path either.
func TestWriteHelperListsRefusesListsJSONChanges(t *testing.T) {
	h := newListsHost(t, "work")
	f := runhelper.VarlinkFile{V: 1, Hidden: []runhelper.VarlinkHidden{{Path: "/run/systemd/resolve/a\xffb", Reason: runhelper.VarlinkReasonInterface}}}
	if _, err := WriteHelperLists(h.Host, "work", HelperOptions{}, judgeWith(f)); err == nil {
		t.Error("no error")
	}
	if got := h.files(t); len(got) != 0 || len(*h.ran) != 0 {
		t.Errorf("written: %v %v", got, *h.ran)
	}
	if _, err := RunHelperServiceText("work", HelperOptions{KeptSockets: []string{"/run/systemd/resolve/a\xffb"}}); err == nil {
		t.Error("a unit was made with a path that is not UTF-8")
	}
}

// The configuration folder is a folder, not a link or a file: a link is not
// followed.
func TestWriteHelperListsConfigFolderIsNotALink(t *testing.T) {
	for name, mk := range map[string]func(p, target string){
		"a link to a folder": func(p, target string) { _ = os.Symlink(target, p) },
		"a file":             func(p, target string) { _ = os.WriteFile(p, nil, 0o644) },
	} {
		h := newListsHost(t, "work")
		p := h.path(channel.ConfigDir("work"))
		target := t.TempDir()
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		mk(p, target)
		if _, err := WriteHelperLists(h.Host, "work", HelperOptions{}, judgeWith(listsFile())); err == nil {
			t.Errorf("%s: no error", name)
		}
		if ents, _ := os.ReadDir(target); len(ents) != 0 || len(*h.ran) != 0 {
			t.Errorf("%s: written through: %v %v", name, ents, *h.ran)
		}
		if _, err := os.Lstat(h.path(filepath.Join(UnitDir, RunHelperServiceUnit("work")))); err == nil {
			t.Errorf("%s: the unit was written", name)
		}
	}
}

// sizedLists is a judging whose varlink.json is exactly size bytes: 4096
// hidden sockets with long names.
func sizedLists(t *testing.T, size int) runhelper.VarlinkFile {
	t.Helper()
	const entries = 4096
	build := func(extra int) (runhelper.VarlinkFile, int) {
		f := runhelper.VarlinkFile{V: 1}
		for i := 0; i < entries; i++ {
			pad := extra / entries
			if i < extra%entries {
				pad++
			}
			f.Hidden = append(f.Hidden, runhelper.VarlinkHidden{Path: fmt.Sprintf("/run/systemd/resolve/x%04d", i) + strings.Repeat("a", pad), Reason: runhelper.VarlinkReasonInterface})
		}
		b, err := f.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return f, len(b)
	}
	_, n0 := build(0)
	f, n := build(size - n0)
	if n != size {
		t.Fatalf("built %d bytes, want %d", n, size)
	}
	return f
}

// The file is no larger than the helper reads (1 MiB): exactly that is
// written, one byte more is refused before anything is written, and the old
// file and unit stay as they were.
func TestWriteHelperListsSizeLimit(t *testing.T) {
	h := newListsHost(t, "work")
	if _, err := WriteHelperLists(h.Host, "work", HelperOptions{}, judgeWith(listsFile())); err != nil {
		t.Fatal(err)
	}
	unitPath := h.path(filepath.Join(UnitDir, RunHelperServiceUnit("work")))
	oldFile, _ := os.ReadFile(h.VarlinkFilePath("work"))
	oldUnit, _ := os.ReadFile(unitPath)
	ran := len(*h.ran)

	_, err := WriteHelperLists(h.Host, "work", HelperOptions{}, judgeWith(sizedLists(t, runhelper.VarlinkFileMax+1)))
	if err == nil {
		t.Fatal("a file one byte over the limit was written")
	}
	gotFile, _ := os.ReadFile(h.VarlinkFilePath("work"))
	gotUnit, _ := os.ReadFile(unitPath)
	if string(gotFile) != string(oldFile) || string(gotUnit) != string(oldUnit) || len(*h.ran) != ran || len(h.files(t)) != 2 {
		t.Errorf("the old pair changed or a file was left: %v %v", h.files(t), *h.ran)
	}

	if _, err := WriteHelperLists(h.Host, "work", HelperOptions{}, judgeWith(sizedLists(t, runhelper.VarlinkFileMax))); err != nil {
		t.Fatalf("a file exactly at the limit: %v", err)
	}
	b, _ := os.ReadFile(h.VarlinkFilePath("work"))
	if len(b) != runhelper.VarlinkFileMax {
		t.Errorf("written %d bytes", len(b))
	}
	if _, err := runhelper.ParseVarlinkFile(b); err != nil {
		t.Errorf("the helper refuses the file: %v", err)
	}
}

// An error names the socket concerned.
func TestWriteHelperListsErrorsNameTheSocket(t *testing.T) {
	for name, c := range map[string]struct {
		f    runhelper.VarlinkFile
		opt  HelperOptions
		want string
	}{
		"not UTF-8":     {runhelper.VarlinkFile{V: 1, Hidden: []runhelper.VarlinkHidden{{Path: "/run/systemd/resolve/a\xffb", Reason: runhelper.VarlinkReasonInterface}}}, HelperOptions{}, `/run/systemd/resolve/a\xffb`},
		"outside":       {runhelper.VarlinkFile{V: 1, Hidden: []runhelper.VarlinkHidden{{Path: "/run/systemd/resolve/a", Reason: runhelper.VarlinkReasonInterface}, {Path: "/run/other/b", Reason: runhelper.VarlinkReasonInterface}}}, HelperOptions{}, "/run/other/b"},
		"no service":    {runhelper.VarlinkFile{V: 1, Kept: []runhelper.VarlinkKept{{Path: "/run/systemd/resolve/k", Interfaces: []string{"io.systemd"}}}}, HelperOptions{}, "/run/systemd/resolve/k"},
		"not in a unit": {runhelper.VarlinkFile{V: 1, Kept: []runhelper.VarlinkKept{{Path: "/run/systemd/resolve/a b", Interfaces: []string{"io.systemd.Resolve"}}}}, HelperOptions{}, "/run/systemd/resolve/a b"},
	} {
		h := newListsHost(t, "work")
		_, err := WriteHelperLists(h.Host, "work", c.opt, judgeWith(c.f))
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		if c.want != "" && !strings.Contains(err.Error(), c.want) && !strings.Contains(err.Error(), fmt.Sprintf("%q", c.want)) {
			t.Errorf("%s: the error does not name the socket %q: %v", name, c.want, err)
		}
	}
	// A write that fails names the path of the file.
	h := newListsHost(t, "work")
	if err := os.MkdirAll(h.VarlinkFilePath("work"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteHelperLists(h.Host, "work", HelperOptions{}, judgeWith(listsFile())); err == nil || !strings.Contains(err.Error(), "writing /etc/vettid-agent/work/varlink.json:") {
		t.Errorf("a failed write: %v", err)
	}
}

// A stop between the two writes (here: the unit's place is a folder, so its
// write fails after the file's) leaves the new file and the old unit, and the
// error names the unit's path; the next call, once the place is clear, makes
// the pair whole.
func TestWriteHelperListsStopBetweenFileAndUnit(t *testing.T) {
	h := newListsHost(t, "work")
	if _, err := WriteHelperLists(h.Host, "work", HelperOptions{}, judgeWith(listsFile())); err != nil {
		t.Fatal(err)
	}
	unitPath := h.path(filepath.Join(UnitDir, RunHelperServiceUnit("work")))
	oldUnit, _ := os.ReadFile(unitPath)
	// The unit's file can't be replaced: a folder is made in its place after
	// the old file is moved aside.
	aside := unitPath + ".aside"
	if err := os.Rename(unitPath, aside); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(unitPath, 0o755); err != nil {
		t.Fatal(err)
	}
	second := runhelper.VarlinkFile{V: 1, Hidden: []runhelper.VarlinkHidden{{Path: "/run/systemd/resolve/other", Reason: runhelper.VarlinkReasonNoAnswer}}}
	_, err := WriteHelperLists(h.Host, "work", HelperOptions{}, judgeWith(second))
	if err == nil || !strings.Contains(err.Error(), RunHelperServiceUnit("work")) {
		t.Fatalf("the error does not name the unit: %v", err)
	}
	b, _ := os.ReadFile(h.VarlinkFilePath("work"))
	if f, perr := runhelper.ParseVarlinkFile(b); perr != nil || len(f.Hidden) != 1 || f.Hidden[0].Path != "/run/systemd/resolve/other" {
		t.Errorf("the file after the stop: %s %v", b, perr)
	}
	if got, _ := os.ReadFile(aside); string(got) != string(oldUnit) {
		t.Error("the old unit changed")
	}
	if len(*h.ran) != 1 {
		t.Errorf("systemd was reloaded after a stop: %v", *h.ran)
	}
	// Cleared, the same call makes both whole.
	if err := os.Remove(unitPath); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteHelperLists(h.Host, "work", HelperOptions{}, judgeWith(second)); err != nil {
		t.Fatal(err)
	}
	u, _ := os.ReadFile(unitPath)
	if strings.Contains(string(u), "resolve/other") {
		t.Errorf("the unit after the retry binds a hidden socket:\n%s", u)
	}
}

// A link replaced is reported even when a later step (the reload) fails.
func TestWriteHelperListsReportsLinksWhenTheReloadFails(t *testing.T) {
	h := newListsHost(t, "work")
	h.Host.Run = func(string, ...string) error { return errors.New("failed") }
	unit := h.path(filepath.Join(UnitDir, RunHelperServiceUnit("work")))
	if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", unit); err != nil {
		t.Fatal(err)
	}
	replaced, err := WriteHelperLists(h.Host, "work", HelperOptions{}, judgeWith(listsFile()))
	if err == nil {
		t.Fatal("no error")
	}
	if want := filepath.Join(UnitDir, RunHelperServiceUnit("work")); len(replaced) != 1 || replaced[0] != want {
		t.Errorf("replaced %v, want [%s]", replaced, want)
	}
}

// A link replaced by the write whose folder then can't be opened is reported
// with the error.
func TestWriteHelperListsReportsTheLinkOfAWriteThatFailsAfterTheRename(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens any folder")
	}
	h := newListsHost(t, "work")
	file := h.VarlinkFilePath("work")
	if err := os.Symlink("/dev/null", file); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(file), 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(file), 0o755) })
	replaced, err := WriteHelperLists(h.Host, "work", HelperOptions{}, judgeWith(listsFile()))
	if err == nil {
		t.Fatal("no error")
	}
	if want := filepath.Join(channel.ConfigDir("work"), runhelper.VarlinkFileName); len(replaced) != 1 || replaced[0] != want {
		t.Errorf("replaced %v, want [%s]", replaced, want)
	}
}

// The checker's scan skips a run helper's probe thread by the helper's unit
// name: it must be the one the installer gives.
func TestRunHelperUnitNameIsWhatTheCheckerSkips(t *testing.T) {
	for _, n := range []string{"lab", "a1", "my-pairing"} {
		if got := checker.RunHelperUnitPrefix + n + ".service"; got != RunHelperServiceUnit(n) {
			t.Errorf("%q: %q", n, got)
		}
		if !checker.RunHelperCgroup("/system.slice/" + RunHelperServiceUnit(n)) {
			t.Errorf("%q: the unit's cgroup is not matched", n)
		}
	}
}
