// The checker's units are Linux's: the fake host's paths and modes are a
// Unix file system's, so these tests do not run on Windows.

//go:build !windows

package install

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/checker"
)

// The goldens are written from AGENT-LINUX-CHECKER §2, §3.5, §3.6 and §7,
// for the pairing "work".
func read(t *testing.T, file string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCheckerTextGoldens(t *testing.T) {
	for _, c := range []struct{ file, got string }{
		{"vettid-checker-work.service", CheckerServiceText("work")},
		{"vettid-checker-work.path", CheckerPathText("work")},
		{"vettid-checker-work.conf", CheckerTmpfilesText("work")},
		{"vettid-checker.conf", CheckerSharedTmpfilesText()},
		{"vettid-policycheck.conf", PolicyCheckTmpfilesText()},
		{"vettid-policycheck.service", PolicyCheckServiceText()},
		{"vettid-policycheck-watch@.path", PolicyCheckWatchText()},
		{"vettid-policycheck.timer", PolicyCheckTimerText()},
		{"vettid-policycheck-req.path", PolicyCheckReqPathText()},
	} {
		if want := read(t, c.file); c.got != want {
			t.Errorf("%s:\n%s\nwant:\n%s", c.file, c.got, want)
		}
	}
}

// Another name changes every place the name appears, and nothing else.
func TestCheckerTextFollowsTheName(t *testing.T) {
	for _, n := range []string{"a", "my-agent-2", strings.Repeat("z", 32)} {
		for _, c := range []struct{ file, got string }{
			{"vettid-checker-work.service", CheckerServiceText(n)},
			{"vettid-checker-work.path", CheckerPathText(n)},
			{"vettid-checker-work.conf", CheckerTmpfilesText(n)},
		} {
			// "work" is also inside "PrivateNetwork": only the name's own
			// places are replaced.
			want := read(t, c.file)
			for _, o := range []string{"(work)", "--name work", "/work", "-work."} {
				want = strings.ReplaceAll(want, o, strings.ReplaceAll(o, "work", n))
			}
			if c.got != want {
				t.Errorf("%q, %s: differs from the golden with the name replaced", n, c.file)
			}
		}
	}
	if CheckerServiceUnit("x") != "vettid-checker-x.service" || CheckerPathUnit("x") != "vettid-checker-x.path" || CheckerTmpfiles("x") != "vettid-checker-x.conf" {
		t.Error("names")
	}
}

// What §2 and §7 forbid, whatever else changes: no MakeDirectory= on a
// path unit, nothing that hides the bus or narrows /proc in the checker's
// unit, and every folder of the tmpfiles.d files root's and 0700.
func TestCheckerTextKeepsItsRules(t *testing.T) {
	for _, s := range []string{CheckerPathText("work")} {
		if strings.Contains(s, "MakeDirectory") || !strings.Contains(s, "\nTriggerLimitIntervalSec=2s\nTriggerLimitBurst=200\n") ||
			!strings.Contains(s, "\nAfter=systemd-tmpfiles-setup.service\n") || !strings.Contains(s, "\nWantedBy=paths.target\n") {
			t.Errorf("path unit:\n%s", s)
		}
	}
	svc := CheckerServiceText("work")
	for _, bad := range []string{"InaccessiblePaths", "PrivatePIDs", "ProtectProc", "ProcSubset", "PrivateUsers", "RemainAfterExit", "[Install]"} {
		if strings.Contains(svc, bad) {
			t.Errorf("the checker's unit has %s", bad)
		}
	}
	for _, l := range []string{"Type=oneshot", "StartLimitIntervalSec=0", "NoNewPrivileges=yes", "ProtectSystem=strict"} {
		if !strings.Contains(svc, "\n"+l+"\n") {
			t.Errorf("the checker's unit has no %s", l)
		}
	}
	for _, s := range []string{CheckerTmpfilesText("work"), CheckerSharedTmpfilesText(), PolicyCheckTmpfilesText()} {
		for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
			if !strings.HasPrefix(l, "d /run/vettid-") && l != "d "+PolicyCheckStateDir+" 0700 root root -" || !strings.HasSuffix(l, " 0700 root root -") {
				t.Errorf("tmpfiles line %q", l)
			}
		}
	}
}

// fakeHost is a Host over a temporary folder with a recorded command list.
type fakeHost struct {
	Host
	calls []string
	fail  string // a command line (joined) that fails
}

func newFakeHost(t *testing.T) *fakeHost {
	t.Helper()
	f := &fakeHost{}
	f.Host = Host{Root: t.TempDir(), Run: func(name string, args ...string) error {
		line := name + " " + strings.Join(args, " ")
		f.calls = append(f.calls, line)
		if f.fail != "" && strings.HasPrefix(line, f.fail) {
			return errors.New("failed")
		}
		return nil
	}}
	return f
}

// makeRun makes pairing n's /run folders, as systemd-tmpfiles would.
func (f *fakeHost) makeRun(t *testing.T, n string) {
	t.Helper()
	for _, d := range []string{"/run/vettid-checker/" + n + "/req", "/run/vettid-checker/" + n + "/state/quarantine", "/run/vettid-policycheck/req"} {
		if err := os.MkdirAll(f.path(d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

// enabled is every unit named in a recorded `systemctl enable`.
func (f *fakeHost) enabled() []string {
	var out []string
	for _, c := range f.calls {
		if rest, ok := strings.CutPrefix(c, "systemctl enable -- "); ok {
			out = append(out, strings.Fields(rest)...)
		}
	}
	return out
}

func (f *fakeHost) names(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, d := range []string{UnitDir, TmpfilesDir, "/run"} {
		_ = filepath.WalkDir(f.path(d), func(p string, e os.DirEntry, err error) error {
			if err == nil && !e.IsDir() {
				r, _ := filepath.Rel(f.Root, p)
				out = append(out, r)
			}
			return nil
		})
	}
	slices.Sort(out)
	return out
}

func (f *fakeHost) dirs(t *testing.T) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(f.path("/run"), func(p string, e os.DirEntry, err error) error {
		if err == nil && e.IsDir() {
			r, _ := filepath.Rel(f.Root, p)
			out = append(out, r)
		}
		return nil
	})
	return out
}

func wantFiles(n string) []string {
	return []string{
		"etc/systemd/system/vettid-checker-" + n + ".path",
		"etc/systemd/system/vettid-checker-" + n + ".service",
		"etc/systemd/system/vettid-policycheck-req.path",
		"etc/systemd/system/vettid-policycheck-watch@.path",
		"etc/systemd/system/vettid-policycheck.service",
		"etc/systemd/system/vettid-policycheck.timer",
		"etc/tmpfiles.d/vettid-checker-" + n + ".conf",
		"etc/tmpfiles.d/vettid-checker.conf",
		"etc/tmpfiles.d/vettid-policycheck.conf",
	}
}

func TestAddCheckerWritesAndStartsInOrder(t *testing.T) {
	f := newFakeHost(t)
	if _, err := AddChecker(f.Host, "work"); err != nil {
		t.Fatal(err)
	}
	if got, want := f.names(t), wantFiles("work"); !slices.Equal(got, want) {
		t.Fatalf("files %v, want %v", got, want)
	}
	for file, want := range map[string]string{
		"etc/systemd/system/vettid-checker-work.service":    read(t, "vettid-checker-work.service"),
		"etc/systemd/system/vettid-checker-work.path":       read(t, "vettid-checker-work.path"),
		"etc/tmpfiles.d/vettid-checker-work.conf":           read(t, "vettid-checker-work.conf"),
		"etc/tmpfiles.d/vettid-checker.conf":                read(t, "vettid-checker.conf"),
		"etc/tmpfiles.d/vettid-policycheck.conf":            read(t, "vettid-policycheck.conf"),
		"etc/systemd/system/vettid-policycheck.service":     read(t, "vettid-policycheck.service"),
		"etc/systemd/system/vettid-policycheck.timer":       read(t, "vettid-policycheck.timer"),
		"etc/systemd/system/vettid-policycheck-watch@.path": read(t, "vettid-policycheck-watch@.path"),
		"etc/systemd/system/vettid-policycheck-req.path":    read(t, "vettid-policycheck-req.path"),
	} {
		b, err := os.ReadFile(filepath.Join(f.Root, file))
		if err != nil || string(b) != want {
			t.Errorf("%s: %q, %v", file, b, err)
		}
		if st, _ := os.Stat(filepath.Join(f.Root, file)); st == nil || st.Mode().Perm() != 0o644 {
			t.Errorf("%s: mode", file)
		}
	}
	// The folders are made before anything is enabled or started.
	watches, err := PolicyCheckWatchUnits()
	if err != nil {
		t.Fatal(err)
	}
	if len(watches) != 28+len(checker.HelperPrograms()) {
		t.Fatalf("%d watch units", len(watches))
	}
	w := strings.Join(watches, " ")
	want := []string{
		"systemd-tmpfiles --create -- /etc/tmpfiles.d/vettid-checker.conf /etc/tmpfiles.d/vettid-policycheck.conf /etc/tmpfiles.d/vettid-checker-work.conf",
		"systemctl daemon-reload",
		"systemctl disable -- vettid-policycheck.service", // an earlier build's enabling of the service
		"systemctl enable -- vettid-checker-work.path",
		"systemctl enable -- vettid-policycheck.timer vettid-policycheck-req.path " + w,
		"systemctl start -- vettid-checker-work.path",
		"systemctl start -- vettid-policycheck-req.path " + w,
		// the single unit of earlier builds goes only now (none here), and
		// then the one pass, and the timer for the daily repeat
		"systemctl stop -- vettid-policycheck.service",
		"systemctl start --no-block -- vettid-policycheck.service",
		"systemctl start -- vettid-policycheck.timer",
	}
	if !slices.Equal(f.calls, want) {
		t.Errorf("commands:\n%s\nwant:\n%s", strings.Join(f.calls, "\n"), strings.Join(want, "\n"))
	}
}

func addErr(h Host, n string) error { _, err := AddChecker(h, n); return err }

func TestAddCheckerRefusesABadNameAndStopsAtAFailedStep(t *testing.T) {
	f := newFakeHost(t)
	for _, n := range []string{"", "../x", "A", "a b", "con"} {
		if addErr(f.Host, n) == nil || RemoveChecker(f.Host, n) == nil {
			t.Errorf("%q accepted", n)
		}
	}
	if len(f.names(t)) != 0 || len(f.calls) != 0 {
		t.Error("a bad name changed something")
	}
	// A failed folder step starts and enables nothing.
	f.fail = "systemd-tmpfiles"
	if addErr(f.Host, "work") == nil {
		t.Fatal("no error")
	}
	if len(f.calls) != 1 {
		t.Errorf("commands after a failed tmpfiles: %v", f.calls)
	}
	// And nothing is left started by a failed enable.
	f = newFakeHost(t)
	f.fail = "systemctl enable"
	if addErr(f.Host, "work") == nil || slices.ContainsFunc(f.calls, func(c string) bool { return strings.HasPrefix(c, "systemctl start") }) {
		t.Errorf("a failed enable started a unit: %v", f.calls)
	}
}

// The shared files stay while another pairing has checker files, and go
// with the last; the per-pairing ones go with their own.
func TestRemoveCheckerKeepsTheSharedFilesUntilTheLast(t *testing.T) {
	f := newFakeHost(t)
	for _, n := range []string{"one", "two"} {
		if _, err := AddChecker(f.Host, n); err != nil {
			t.Fatal(err)
		}
		f.makeRun(t, n)
	}
	// the pass's record and a marker, which go with the last pairing only
	if err := os.MkdirAll(f.path(PolicyCheckStateDir), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"pending-one", "pending-two"} {
		if err := os.WriteFile(f.path(PolicyCheckStateDir+"/"+m), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f.calls = nil
	if err := RemoveChecker(f.Host, "one"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f.path(PolicyCheckStateDir + "/pending-two")); err != nil {
		t.Error("the shared state folder was removed with a pairing that was not the last")
	}
	if _, err := os.Stat(f.path(PolicyCheckStateDir + "/pending-one")); err == nil {
		t.Error("the removed pairing's marker is left")
	}
	if got, want := f.names(t), wantFiles("two"); !slices.Equal(got, want) {
		t.Fatalf("after the first uninstall: %v, want %v", got, want)
	}
	if want := []string{"systemctl stop -- vettid-checker-one.path", "systemctl stop -- vettid-checker-one.service", "systemctl disable -- vettid-checker-one.path", "systemctl daemon-reload"}; !slices.Equal(f.calls, want) {
		t.Errorf("commands:\n%v", f.calls)
	}
	if _, err := os.Stat(f.path("/run/vettid-checker/one")); err == nil {
		t.Error("the folder of the removed pairing is left")
	}
	if _, err := os.Stat(f.path("/run/vettid-checker/two/req")); err != nil {
		t.Error("the other pairing's folder was removed")
	}
	if _, err := os.Stat(f.path("/run/vettid-policycheck/req")); err != nil {
		t.Error("the shared folder was removed")
	}
	f.calls = nil
	if err := RemoveChecker(f.Host, "two"); err != nil {
		t.Fatal(err)
	}
	if got := f.names(t); len(got) != 0 {
		t.Errorf("after the last uninstall: %v", got)
	}
	if _, err := os.Stat(f.path(PolicyCheckStateDir)); err == nil {
		t.Error("the record and the markers are left after the last uninstall")
	}
	for _, d := range f.dirs(t) {
		if strings.Contains(d, "vettid") {
			t.Errorf("a folder is left: %s", d)
		}
	}
	watches, err := PolicyCheckWatchUnits()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"systemctl stop -- vettid-checker-two.path", "systemctl stop -- vettid-checker-two.service", "systemctl disable -- vettid-checker-two.path",
		"systemctl stop -- vettid-policycheck.timer", "systemctl stop -- vettid-policycheck-req.path", "systemctl stop -- vettid-policycheck.path",
	}
	for _, u := range watches {
		want = append(want, "systemctl stop -- "+u)
	}
	want = append(want, "systemctl stop -- vettid-policycheck.service", "systemctl reset-failed -- vettid-policycheck.service",
		"systemctl disable -- vettid-policycheck.timer", "systemctl disable -- vettid-policycheck-req.path", // no file of the single unit: nothing to disable
		"systemctl disable -- vettid-policycheck.service",
		"systemctl disable -- "+strings.Join(watches, " "), // the instances, while the template's file is there
		"systemctl daemon-reload")
	if !slices.Equal(f.calls, want) {
		t.Errorf("commands:\n%v", f.calls)
	}
	// Again: nothing to do, no error.
	if err := RemoveChecker(f.Host, "two"); err != nil {
		t.Error(err)
	}
}

// A pairing named so that its files look like a longer name's is its own:
// removing "a" doesn't count "a-b"'s files as its own and the reverse.
func TestRemoveCheckerCountsOnlyOtherPairings(t *testing.T) {
	f := newFakeHost(t)
	for _, n := range []string{"a", "a-b"} {
		if _, err := AddChecker(f.Host, n); err != nil {
			t.Fatal(err)
		}
	}
	if err := RemoveChecker(f.Host, "a"); err != nil {
		t.Fatal(err)
	}
	if got, want := f.names(t), wantFiles("a-b"); !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// A unit that can't be stopped keeps its files, so the removal can be
// run again; a parent folder with a stray entry is left.
func TestRemoveCheckerFailsClosed(t *testing.T) {
	f := newFakeHost(t)
	if _, err := AddChecker(f.Host, "work"); err != nil {
		t.Fatal(err)
	}
	f.fail = "systemctl stop"
	if RemoveChecker(f.Host, "work") == nil {
		t.Fatal("no error")
	}
	if got, want := f.names(t), wantFiles("work"); !slices.Equal(got, want) {
		t.Errorf("a failed stop removed files: %v", got)
	}
	f.fail = ""
	f.makeRun(t, "work")
	if err := os.MkdirAll(f.path("/run/vettid-checker/stray"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RemoveChecker(f.Host, "work"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f.path("/run/vettid-checker/stray")); err != nil {
		t.Error("a folder with no files of its own was removed")
	}
}

// plant makes a file (or, with a trailing "/", a folder) under the fake
// host's root.
func (f *fakeHost) plant(t *testing.T, p string) {
	t.Helper()
	full := f.path(p)
	if strings.HasSuffix(p, "/") {
		if err := os.MkdirAll(full, 0o755); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Which files make another pairing "remain" for the last-uninstall rule:
// exactly vettid-checker-<m>.service, .path or .conf, with <m> not empty,
// in the units' folder or the tmpfiles.d folder. Where one does, the shared
// files and /run/vettid-policycheck stay; where none does, they go.
func TestRemoveCheckerWhichFilesMakeAnotherPairing(t *testing.T) {
	const u, c = UnitDir + "/", TmpfilesDir + "/"
	for _, tc := range []struct {
		name   string
		file   string
		others bool
	}{
		{"only a service", u + "vettid-checker-other.service", true},
		{"only a path unit", u + "vettid-checker-other.path", true},
		{"only a tmpfiles file", c + "vettid-checker-other.conf", true},
		{"a name that is another's prefix", c + "vettid-checker-me-too.conf", true},
		{"no suffix", u + "vettid-checker-other", false},
		{"a drop-in folder alone", u + "vettid-checker-other.service.d/", false},
		{"an empty name", c + "vettid-checker-.conf", false},
		{"an empty name, a unit", u + "vettid-checker-.service", false},
		{"another suffix", u + "vettid-checker-other.service.bak", false},
		{"the shared file's own name", c + "vettid-checker.conf", false},
		{"a unit's name in the tmpfiles folder", c + "vettid-checker-other.service", true},
		{"a tmpfiles name in the units folder", u + "vettid-checker-other.conf", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeHost(t)
			if _, err := AddChecker(f.Host, "me"); err != nil {
				t.Fatal(err)
			}
			f.makeRun(t, "me")
			f.plant(t, tc.file)
			if err := RemoveChecker(f.Host, "me"); err != nil {
				t.Fatal(err)
			}
			for _, p := range []string{c + CheckerSharedTmpfiles, c + PolicyCheckTmpfiles, PolicyCheckDir} {
				if _, err := os.Lstat(f.path(p)); (err == nil) != tc.others {
					t.Errorf("%s: present %v, with another pairing %v", p, err == nil, tc.others)
				}
			}
			// The pairing's own are gone either way.
			for _, p := range []string{u + CheckerPathUnit("me"), u + CheckerServiceUnit("me"), c + CheckerTmpfiles("me"), "/run/vettid-checker/me"} {
				if _, err := os.Lstat(f.path(p)); err == nil {
					t.Errorf("%s is left", p)
				}
			}
		})
	}
}

// The files are written through a temporary file and a rename: a link at
// the destination is replaced and its target is not touched, no temporary
// file is left, and the link is reported (a unit masked with a link to
// /dev/null is unmasked by the file of the spec's text: chosen; not in the
// spec).
func TestAddCheckerReplacesALinkAndLeavesItsTarget(t *testing.T) {
	f := newFakeHost(t)
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	svc := f.path(UnitDir + "/" + CheckerServiceUnit("work"))
	conf := f.path(TmpfilesDir + "/" + CheckerSharedTmpfiles)
	for _, l := range []string{svc, conf} {
		if err := os.MkdirAll(filepath.Dir(l), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, l); err != nil {
			t.Fatal(err)
		}
	}
	replaced, err := AddChecker(f.Host, "work")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{TmpfilesDir + "/" + CheckerSharedTmpfiles, UnitDir + "/" + CheckerServiceUnit("work")}; !slices.Equal(replaced, want) {
		t.Errorf("replaced %v, want %v", replaced, want)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Errorf("the link's target was written: %q", b)
	}
	for l, want := range map[string]string{svc: CheckerServiceText("work"), conf: CheckerSharedTmpfilesText()} {
		st, err := os.Lstat(l)
		if err != nil || !st.Mode().IsRegular() {
			t.Errorf("%s is not a regular file now: %v", l, err)
		}
		if b, _ := os.ReadFile(l); string(b) != want {
			t.Errorf("%s: %q", l, b)
		}
	}
	if got, want := f.names(t), wantFiles("work"); !slices.Equal(got, want) {
		t.Errorf("files %v, want %v (a temporary file left?)", got, want)
	}
	// A second add replaces nothing.
	if replaced, err := AddChecker(f.Host, "work"); err != nil || len(replaced) != 0 {
		t.Errorf("second add: %v, %v", replaced, err)
	}
}

// Stopping names both units whatever files are there; a unit that is not
// loaded is stopped already, and any other failure ends the removal with
// the files kept.
func TestRemoveCheckerStopsBothUnitsAlways(t *testing.T) {
	f := newFakeHost(t)
	if err := os.MkdirAll(f.path(UnitDir+"/paths.target.wants"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The path unit's file is gone, its enabling link and the service's file
	// are left.
	f.plant(t, UnitDir+"/"+CheckerServiceUnit("work"))
	if err := os.Symlink("x", f.path(UnitDir+"/paths.target.wants/"+CheckerPathUnit("work"))); err != nil {
		t.Fatal(err)
	}
	// The shared timer's file is gone too, with its link in
	// timers.target.wants (a unit that is wanted by that target).
	if err := os.MkdirAll(f.path(UnitDir+"/timers.target.wants"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("x", f.path(UnitDir+"/timers.target.wants/"+PolicyCheckTimerUnit)); err != nil {
		t.Fatal(err)
	}
	f.Host.Run = func(name string, args ...string) error {
		line := name + " " + strings.Join(args, " ")
		f.calls = append(f.calls, line)
		if strings.HasPrefix(line, "systemctl stop") && strings.HasSuffix(line, "path") {
			return errors.New("Failed to stop: Unit vettid-checker-work.path not loaded.")
		}
		return nil
	}
	if err := RemoveChecker(f.Host, "work"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"systemctl stop -- vettid-checker-work.path", "systemctl stop -- vettid-checker-work.service",
		"systemctl stop -- vettid-policycheck.timer", "systemctl stop -- vettid-policycheck-req.path", "systemctl stop -- vettid-policycheck.path",
	}
	watches, err := PolicyCheckWatchUnits()
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range watches {
		want = append(want, "systemctl stop -- "+u)
	}
	want = append(want, "systemctl stop -- vettid-policycheck.service", "systemctl reset-failed -- vettid-policycheck.service", "systemctl daemon-reload")
	if !slices.Equal(f.calls, want) {
		t.Errorf("commands:\n%s", strings.Join(f.calls, "\n"))
	}
	for _, p := range []string{UnitDir + "/paths.target.wants/" + CheckerPathUnit("work"), UnitDir + "/" + CheckerServiceUnit("work"), UnitDir + "/timers.target.wants/" + PolicyCheckTimerUnit} {
		if _, err := os.Lstat(f.path(p)); err == nil {
			t.Errorf("%s is left", p)
		}
	}
	// Another failure of a stop is an error, with the service file kept.
	f = newFakeHost(t)
	f.plant(t, UnitDir+"/"+CheckerServiceUnit("work"))
	f.fail = "systemctl stop -- vettid-checker-work.service"
	if RemoveChecker(f.Host, "work") == nil {
		t.Error("a failed stop of the service passed")
	}
	if _, err := os.Lstat(f.path(UnitDir + "/" + CheckerServiceUnit("work"))); err != nil {
		t.Error("the service's file was removed after a failed stop")
	}
}

// The steps that fail: each stops the add or the remove where it is, with
// the later steps not run and the earlier ones' files kept.
func TestAddAndRemoveCheckerFailedSteps(t *testing.T) {
	// daemon-reload fails: nothing is enabled or started.
	f := newFakeHost(t)
	f.fail = "systemctl daemon-reload"
	if addErr(f.Host, "work") == nil {
		t.Fatal("a failed daemon-reload passed")
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "systemctl enable") || strings.HasPrefix(c, "systemctl start") {
			t.Errorf("after a failed daemon-reload: %s", c)
		}
	}
	// enable fails: nothing is started.
	f = newFakeHost(t)
	f.fail = "systemctl enable"
	if addErr(f.Host, "work") == nil || slices.ContainsFunc(f.calls, func(c string) bool { return strings.HasPrefix(c, "systemctl start") }) {
		t.Errorf("a failed enable: %v", f.calls)
	}
	// The service's file can't be written (a folder is in its place): no
	// command is run, no temporary file is left, and the units after it are
	// not written.
	f = newFakeHost(t)
	f.plant(t, UnitDir+"/"+CheckerServiceUnit("work")+"/")
	if addErr(f.Host, "work") == nil {
		t.Fatal("a failed write passed")
	}
	if len(f.calls) != 0 {
		t.Errorf("commands after a failed write: %v", f.calls)
	}
	if got := f.names(t); slices.ContainsFunc(got, func(n string) bool {
		return strings.Contains(n, ".tmp-") || strings.HasSuffix(n, CheckerPathUnit("work"))
	}) {
		t.Errorf("files after a failed write: %v", got)
	}
	// disable fails: the unit files stay, so the remove can be run again.
	f = newFakeHost(t)
	if err := addErr(f.Host, "work"); err != nil {
		t.Fatal(err)
	}
	f.fail = "systemctl disable"
	if RemoveChecker(f.Host, "work") == nil {
		t.Fatal("a failed disable passed")
	}
	if got, want := f.names(t), wantFiles("work"); !slices.Equal(got, want) {
		t.Errorf("a failed disable removed files: %v", got)
	}
	// daemon-reload fails at the end of a remove: reported, files gone.
	f.fail = "systemctl daemon-reload"
	if RemoveChecker(f.Host, "work") == nil {
		t.Error("a failed final daemon-reload passed")
	}
}

// What §2, §3.5 and §3.6 ask of the policy-check units, whatever else
// changes: no MakeDirectory= in any unit with PathChanged= (it would make
// polkit's folders, and the watched files as folders), nothing in any unit
// or tmpfiles.d file made under polkit's folders, the trigger limit
// written out, and §3.6's additions to the service.
func TestPolicyCheckTextKeepsItsRules(t *testing.T) {
	units := map[string]string{
		PolicyCheckServiceUnit:   PolicyCheckServiceText(),
		PolicyCheckWatchTemplate: PolicyCheckWatchText(),
		PolicyCheckReqPathUnit:   PolicyCheckReqPathText(),
		PolicyCheckTimerUnit:     PolicyCheckTimerText(),
		CheckerPathUnit("work"):  CheckerPathText("work"), CheckerServiceUnit("work"): CheckerServiceText("work"),
	}
	files := map[string]string{
		PolicyCheckTmpfiles: PolicyCheckTmpfilesText(), CheckerSharedTmpfiles: CheckerSharedTmpfilesText(), CheckerTmpfiles("work"): CheckerTmpfilesText("work"),
	}
	for name, text := range units {
		if strings.Contains(text, "MakeDirectory") {
			t.Errorf("%s has MakeDirectory=", name)
		}
		for _, l := range strings.Split(text, "\n") {
			k, v, _ := strings.Cut(l, "=")
			// A unit may watch polkit's folders, never write to or make one.
			if strings.Contains(v, "polkit-1") && k != "PathChanged" {
				t.Errorf("%s: %s", name, l)
			}
		}
	}
	for name, text := range files {
		if strings.Contains(text, "polkit") {
			t.Errorf("%s makes something under polkit's folders", name)
		}
	}
	for _, name := range []string{PolicyCheckWatchTemplate, PolicyCheckReqPathUnit} {
		if s := units[name]; !strings.Contains(s, "\nTriggerLimitIntervalSec=2s\nTriggerLimitBurst=200\n") || !strings.Contains(s, "\nWantedBy=paths.target\n") {
			t.Errorf("%s:\n%s", name, s)
		}
	}
	// The template watches one path, its instance's own, and starts the
	// service; the paths are in PolicyCheckWatchPaths (policywatch_test.go).
	watch := units[PolicyCheckWatchTemplate]
	if n := strings.Count(watch, "\nPathChanged="); n != 1 || !strings.Contains(watch, "\nPathChanged=%f\n") || !strings.Contains(watch, "\nUnit=vettid-policycheck.service\n") {
		t.Errorf("the template:\n%s", watch)
	}
	// The timer starts the service 2 minutes after boot and every 24 hours
	// after a start, with no random delay (it would delay the boot pass too)
	// and no calendar time.
	timer := units[PolicyCheckTimerUnit]
	for _, l := range []string{"OnBootSec=2min", "OnUnitActiveSec=24h", "WantedBy=timers.target"} {
		if !strings.Contains(timer, "\n"+l+"\n") {
			t.Errorf("the timer has no %s", l)
		}
	}
	for _, bad := range []string{"OnUnitInactiveSec", "OnCalendar", "Persistent", "OnActiveSec", "OnStartupSec", "RandomizedDelaySec"} {
		if strings.Contains(timer, bad) {
			t.Errorf("the timer has %s", bad)
		}
	}
	req := units[PolicyCheckReqPathUnit]
	for _, l := range []string{"DirectoryNotEmpty=/run/vettid-policycheck/req", "Unit=vettid-policycheck.service", "After=systemd-tmpfiles-setup.service"} {
		if !strings.Contains(req, "\n"+l+"\n") {
			t.Errorf("the request watch has no %s", l)
		}
	}
	svc := units[PolicyCheckServiceUnit]
	for _, l := range []string{
		"Type=oneshot", "StartLimitIntervalSec=0", "TimeoutStartSec=720",
		"After=nss-user-lookup.target sssd.service systemd-tmpfiles-setup.service",
		"ReadWritePaths=/etc/vettid-agent /run/vettid-policycheck /var/lib/vettid-policycheck -/var/lib/rpm -/usr/lib/sysimage/rpm",
		"CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_CHOWN",
		"ReadOnlyPaths=/run", "RestrictAddressFamilies=none", "SystemCallArchitectures=native", "RestrictNamespaces=yes", "ProtectControlGroups=yes",
		"ExecStart=" + ProgramPath + " policycheck",
	} {
		if !strings.Contains(svc, "\n"+l+"\n") {
			t.Errorf("the service has no %s", l)
		}
	}
	for _, bad := range []string{"RemainAfterExit", "User=", "[Install]", "WantedBy", "AF_INET", "AF_NETLINK", "AF_UNIX"} {
		if strings.Contains(svc, bad) {
			t.Errorf("the service has %s", bad)
		}
	}
}

// A shared unit that can't be stopped, at the last pairing's removal, ends
// the removal before any file is removed, and the removal can be run again.
func TestRemoveCheckerLastPairingFailedSharedStopKeepsFiles(t *testing.T) {
	f := newFakeHost(t)
	if _, err := AddChecker(f.Host, "work"); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{PolicyCheckServiceUnit, PolicyCheckPathUnit, PolicyCheckReqPathUnit, PolicyCheckTimerUnit} {
		f.fail = "systemctl stop -- " + u
		if RemoveChecker(f.Host, "work") == nil {
			t.Errorf("a failed stop of %s passed", u)
		}
		if got, want := f.names(t), wantFiles("work"); !slices.Equal(got, want) {
			t.Errorf("a failed stop of %s removed files: %v", u, got)
		}
	}
	// a reset of a failed state that fails, too
	f.fail = "systemctl reset-failed"
	if RemoveChecker(f.Host, "work") == nil {
		t.Error("a failed reset-failed passed")
	}
	if got, want := f.names(t), wantFiles("work"); !slices.Equal(got, want) {
		t.Errorf("a failed reset-failed removed files: %v", got)
	}
	f.fail = ""
	if err := RemoveChecker(f.Host, "work"); err != nil {
		t.Fatal(err)
	}
	if got := f.names(t); len(got) != 0 {
		t.Errorf("left: %v", got)
	}
}

// A second pairing's add writes the same shared units again and leaves the
// first pairing's files as they are; its remove, with the first still
// there, touches no shared unit.
func TestSharedPolicyCheckUnitsAreTheSameForEveryPairing(t *testing.T) {
	f := newFakeHost(t)
	for _, n := range []string{"one", "two"} {
		if _, err := AddChecker(f.Host, n); err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range []string{PolicyCheckServiceUnit, PolicyCheckWatchTemplate, PolicyCheckReqPathUnit, PolicyCheckTimerUnit} {
		if b, err := os.ReadFile(f.path(UnitDir + "/" + u)); err != nil || string(b) != read(t, u) {
			t.Errorf("%s: %v", u, err)
		}
	}
	f.calls = nil
	if err := RemoveChecker(f.Host, "two"); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "policycheck") {
			t.Errorf("a shared unit touched with another pairing left: %s", c)
		}
	}
	if got, want := f.names(t), wantFiles("one"); !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// No valid pairing name can make any unit or file name of a pairing equal
// to a shared one, and no two kinds of a pairing's names equal each other.
// By prefixes: every pairing name is "vettid-agent-", "vettid-runhelper-" or
// "vettid-checker-" followed by the name and a suffix, and the shared units
// are "vettid-policycheck" followed by "." or "-req.", so a name would have
// to start with one of the pairing prefixes and with "vettid-policycheck"
// together; the prefixes differ at their eighth character ("vettid-" and
// then a, r, c or p). The pairing's name rule (channel.ValidName) is
// ^[a-z0-9][a-z0-9-]{0,31}$ and it can't change that, since it only adds
// to the end. A table of edge names, and every name of one or two
// characters, check it by building the names.
func TestNoPairingNameMakesASharedUnitName(t *testing.T) {
	shared := []string{PolicyCheckServiceUnit, PolicyCheckPathUnit, PolicyCheckReqPathUnit, PolicyCheckTimerUnit, PolicyCheckTmpfiles, CheckerSharedTmpfiles}
	prefixes := []string{"vettid-agent-", "vettid-runhelper-", "vettid-checker-"}
	for _, s := range shared {
		for _, p := range prefixes {
			if strings.HasPrefix(s, p) || strings.HasPrefix(p, s) {
				t.Errorf("shared name %s and the pairing prefix %s overlap", s, p)
			}
		}
	}
	for i, a := range prefixes {
		for j, b := range prefixes {
			if i != j && strings.HasPrefix(a, b) {
				t.Errorf("the pairing prefixes %s and %s overlap", a, b)
			}
		}
	}
	names := []string{"policycheck", "policycheck-req", "req", "x", "a-b", "0", "polkitcheck", "policy", "check", "agent", "runhelper", "checker", "work",
		"-", "policycheck.path", "policycheck-req.path", strings.Repeat("z", 32), strings.Repeat("0-", 16)}
	const alnum = "abcdefghijklmnopqrstuvwxyz0123456789"
	for _, a := range alnum {
		names = append(names, string(a))
		for _, b := range alnum + "-" {
			names = append(names, string(a)+string(b))
		}
	}
	seen := map[string]string{}
	for _, n := range names {
		if !channel.ValidName(n) {
			continue // "-", dotted names and the like are not pairing names
		}
		for _, u := range []string{
			ConnectorServiceUnit(n), ConnectorSocketUnit(n), RunHelperServiceUnit(n), RunHelperSocketUnit(n),
			CheckerServiceUnit(n), CheckerPathUnit(n), CheckerTmpfiles(n),
		} {
			if slices.Contains(shared, u) {
				t.Errorf("pairing %q makes the shared name %s", n, u)
			}
			// Two kinds of a pairing's own names, or two pairings', never meet.
			if prev, ok := seen[u]; ok && prev != n {
				t.Errorf("%s is made by both %q and %q", u, prev, n)
			}
			seen[u] = n
		}
	}
	if len(seen) < 7*36 {
		t.Errorf("only %d names were tried", len(seen))
	}
	// The names it matters for are valid pairing names, so the table is not
	// empty of them.
	for _, n := range []string{"policycheck", "policycheck-req", "x"} {
		if !channel.ValidName(n) {
			t.Errorf("%q is not a valid pairing name", n)
		}
	}
}

// The folder is opened after the rename to make it durable, and a failure to
// open it is an error, with the replaced link still reported (the file is in
// place by then).
func TestWriteFileFolderOpenFailureIsAnError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens any folder")
	}
	f := newFakeHost(t)
	dir := f.path(UnitDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/nonexistent", filepath.Join(dir, "x.service")); err != nil {
		t.Fatal(err)
	}
	// Write and search, no read: the rename works, the folder can't be opened.
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	link, err := f.writeFile(UnitDir, "x.service", "text")
	if err == nil {
		t.Error("a folder that can't be opened is no error")
	}
	if !link {
		t.Error("the replaced link is not reported")
	}
	_ = os.Chmod(dir, 0o755)
	if b, _ := os.ReadFile(filepath.Join(dir, "x.service")); string(b) != "text" {
		t.Errorf("the file: %q", b)
	}
}

// A link replaced is reported even when a later step fails.
func TestAddCheckerReportsLinksWhenALaterStepFails(t *testing.T) {
	f := newFakeHost(t)
	f.fail = "systemd-tmpfiles"
	svc := f.path(UnitDir + "/" + CheckerServiceUnit("work"))
	if err := os.MkdirAll(filepath.Dir(svc), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", svc); err != nil {
		t.Fatal(err)
	}
	replaced, err := AddChecker(f.Host, "work")
	if err == nil {
		t.Fatal("no error")
	}
	if want := []string{UnitDir + "/" + CheckerServiceUnit("work")}; !slices.Equal(replaced, want) {
		t.Errorf("replaced %v, want %v", replaced, want)
	}
}

// A link replaced by the write whose folder then can't be opened is reported
// with the error.
func TestAddCheckerReportsTheLinkOfAWriteThatFailsAfterTheRename(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens any folder")
	}
	f := newFakeHost(t)
	svc := f.path(UnitDir + "/" + CheckerServiceUnit("work"))
	if err := os.MkdirAll(filepath.Dir(svc), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", svc); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(svc), 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(svc), 0o755) })
	replaced, err := AddChecker(f.Host, "work")
	if err == nil {
		t.Fatal("no error")
	}
	if want := []string{UnitDir + "/" + CheckerServiceUnit("work")}; !slices.Equal(replaced, want) {
		t.Errorf("replaced %v, want %v", replaced, want)
	}
}

// A host that ran an earlier build has the service in multi-user.target.wants
// (a link, here a plain file): the last uninstall removes it even when the
// unit file is already gone.
func TestRemoveCheckerRemovesAnEarlierBuildsServiceLink(t *testing.T) {
	f := newFakeHost(t)
	if _, err := AddChecker(f.Host, "work"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f.path(UnitDir + "/" + PolicyCheckServiceUnit)); err != nil {
		t.Fatal(err)
	}
	wants := f.path(UnitDir + "/multi-user.target.wants")
	if err := os.MkdirAll(wants, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(wants, PolicyCheckServiceUnit)
	if err := os.WriteFile(link, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RemoveChecker(f.Host, "work"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(link); err == nil {
		t.Error("the link of the earlier build is left")
	}
}

// The policy check watches the group sources' folders (§2, §11.4 "Group
// sources"), one unit each, whatever the golden file says.
func TestPolicyCheckWatchesTheGroupSources(t *testing.T) {
	paths := PolicyCheckWatchPaths()
	for _, p := range []string{"/etc/userdb", "/run/userdb", "/run/host/userdb", "/usr/lib/userdb", "/usr/local/lib/userdb", "/var/lib/systemd/home",
		"/run/systemd/userdb", "/run/nscd", "/var/run/nscd", "/etc/sssd", "/etc/sssd/conf.d", "/var/lib/sss/mc", "/var/lib/sss/pipes"} {
		if !slices.Contains(paths, p) {
			t.Errorf("%s is not watched", p)
		}
	}
}

// The instance for /etc/alternatives is always there, whether or not the
// folder is at install (systemd starts the unit only when the path itself
// appears), and the package check finds its link and the template by the
// paths it reads.
func TestPolicyWatchAlternativesIsAlwaysThere(t *testing.T) {
	f := newFakeHost(t)
	if _, err := AddChecker(f.Host, "one"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(f.path(UnitDir + "/" + PolicyCheckWatchTemplate))
	if err != nil || string(b) != PolicyCheckWatchText() || string(b) != read(t, "vettid-policycheck-watch@.path") {
		t.Errorf("the template: %v", err)
	}
	u, err := PolicyCheckWatchUnit(checker.AlternativesDir)
	if err != nil || !slices.Contains(f.enabled(), u) {
		t.Errorf("%q is not enabled: %v", u, err)
	}
	// the package check reads the template and the instance's link by these paths
	if checker.PolicyWatchUnit != UnitDir+"/"+PolicyCheckWatchTemplate || checker.AlternativesWatchLink != UnitDir+"/paths.target.wants/"+u {
		t.Errorf("%s %s", checker.PolicyWatchUnit, checker.AlternativesWatchLink)
	}
}
