//go:build linux

// The helper's lists are Linux's: the fake host's paths and modes are a Unix
// file system's.

package install

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runhelper"
)

func listsFile() runhelper.VarlinkFile {
	return runhelper.VarlinkFile{V: 1,
		Kept: []runhelper.VarlinkKept{{Path: "/run/systemd/resolve/io.systemd.Resolve", Interfaces: []string{"io.systemd", "io.systemd.Resolve", "io.systemd.service", "org.varlink.service"}}},
		Hidden: []runhelper.VarlinkHidden{
			{Path: "/run/systemd/io.systemd.Manager", Reason: runhelper.VarlinkReasonInterface},
			{Path: "/run/systemd/userdb/io.systemd.DynamicUser", Reason: runhelper.VarlinkReasonNoAnswer},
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
		"a path with a space": {V: 1, Hidden: []runhelper.VarlinkHidden{{Path: "/run/systemd/a b", Reason: runhelper.VarlinkReasonInterface}}},
		"a path with a %":     {V: 1, Hidden: []runhelper.VarlinkHidden{{Path: "/run/systemd/a%h", Reason: runhelper.VarlinkReasonInterface}}},
		"lists out of order": {V: 1, Hidden: []runhelper.VarlinkHidden{
			{Path: "/run/systemd/b", Reason: runhelper.VarlinkReasonInterface}, {Path: "/run/systemd/a", Reason: runhelper.VarlinkReasonInterface}}},
		"a kept interface outside the five": {V: 1, Kept: []runhelper.VarlinkKept{{Path: "/run/systemd/a", Interfaces: []string{"io.systemd.Manager", "org.varlink.service"}}}},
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
		Kept: []runhelper.VarlinkKept{{Path: "/run/systemd/io.systemd.Manager", Interfaces: []string{"io.systemd", "org.varlink.service"}}},
		Hidden: []runhelper.VarlinkHidden{
			{Path: "/run/systemd/resolve/io.systemd.Resolve.Monitor", Reason: runhelper.VarlinkReasonInterface},
			{Path: "/run/systemd/userdb/io.systemd.DynamicUser", Reason: runhelper.VarlinkReasonInterface},
		}}
	// The member's home moved too: the list is made again whole.
	if _, err := WriteHelperLists(h.Host, "work", HelperOptions{NoSwap: true, MemberHome: "/srv/alice", HiddenSockets: []string{"/run/systemd/stale"}}, judgeWith(second)); err != nil {
		t.Fatal(err)
	}
	u, _ := os.ReadFile(h.path(filepath.Join(UnitDir, RunHelperServiceUnit("work"))))
	var lines []string
	for _, l := range strings.Split(string(u), "\n") {
		if strings.HasPrefix(l, "InaccessiblePaths=") {
			lines = append(lines, l)
		}
	}
	want := []string{
		"InaccessiblePaths=-/run/dbus -/run/systemd/private",
		"InaccessiblePaths=-/srv/alice",
		"InaccessiblePaths=-/run/systemd/resolve/io.systemd.Resolve.Monitor",
		"InaccessiblePaths=-/run/systemd/userdb/io.systemd.DynamicUser",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("lists:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	b, _ := os.ReadFile(h.VarlinkFilePath("work"))
	f, err := runhelper.ParseVarlinkFile(b)
	if err != nil || len(f.Hidden) != 2 || f.Hidden[0].Path != second.Hidden[0].Path || len(f.Kept) != 1 || f.Kept[0].Path != "/run/systemd/io.systemd.Manager" {
		t.Errorf("file %s: %v", b, err)
	}
	if got := h.files(t); len(got) != 2 {
		t.Errorf("files: %v", got)
	}
}

// The helper looks for its unit where this package writes it.
func TestInstalledMarkerIsWhereInstallWritesTheUnit(t *testing.T) {
	for _, n := range []string{"work", "a"} {
		if got, want := runhelper.ServiceUnitPath(n), filepath.Join(UnitDir, RunHelperServiceUnit(n)); got != want {
			t.Errorf("%s, want %s", got, want)
		}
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

// The unit's list comes from the bytes written, not from the judged value: a
// path that is not UTF-8 (the real judging refuses one) is the same in the
// file and the unit, and a unit is never made from such a path itself.
func TestWriteHelperListsUnitMatchesTheFile(t *testing.T) {
	h := newListsHost(t, "work")
	f := runhelper.VarlinkFile{V: 1, Hidden: []runhelper.VarlinkHidden{{Path: "/run/systemd/a\xffb", Reason: runhelper.VarlinkReasonInterface}}}
	if _, err := WriteHelperLists(h.Host, "work", HelperOptions{}, judgeWith(f)); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(h.VarlinkFilePath("work"))
	pf, err := runhelper.ParseVarlinkFile(b)
	if err != nil || len(pf.Hidden) != 1 {
		t.Fatalf("%s: %v", b, err)
	}
	u, _ := os.ReadFile(h.path(filepath.Join(UnitDir, RunHelperServiceUnit("work"))))
	if !strings.Contains(string(u), "\nInaccessiblePaths=-"+pf.Hidden[0].Path+"\n") || strings.Contains(string(u), "\xff") {
		t.Errorf("the unit does not name the file's path %q:\n%s", pf.Hidden[0].Path, u)
	}
	if _, err := RunHelperServiceText("work", HelperOptions{HiddenSockets: []string{"/run/systemd/a\xffb"}}); err == nil {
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
