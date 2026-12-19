package install

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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
	for _, s := range []string{CheckerPathText("work"), PolicyCheckReqPathText()} {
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
			if !strings.HasPrefix(l, "d /run/vettid-") || !strings.HasSuffix(l, " 0700 root root -") {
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
	// What systemd-tmpfiles makes of the files, for the removal.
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
		"etc/tmpfiles.d/vettid-checker-" + n + ".conf",
		"etc/tmpfiles.d/vettid-checker.conf",
		"etc/tmpfiles.d/vettid-policycheck.conf",
	}
}

func TestAddCheckerWritesAndStartsInOrder(t *testing.T) {
	f := newFakeHost(t)
	if err := AddChecker(f.Host, "work"); err != nil {
		t.Fatal(err)
	}
	if got, want := f.names(t), wantFiles("work"); !slices.Equal(got, want) {
		t.Fatalf("files %v, want %v", got, want)
	}
	for file, want := range map[string]string{
		"etc/systemd/system/vettid-checker-work.service": read(t, "vettid-checker-work.service"),
		"etc/systemd/system/vettid-checker-work.path":    read(t, "vettid-checker-work.path"),
		"etc/systemd/system/vettid-policycheck-req.path": read(t, "vettid-policycheck-req.path"),
		"etc/tmpfiles.d/vettid-checker-work.conf":        read(t, "vettid-checker-work.conf"),
		"etc/tmpfiles.d/vettid-checker.conf":             read(t, "vettid-checker.conf"),
		"etc/tmpfiles.d/vettid-policycheck.conf":         read(t, "vettid-policycheck.conf"),
	} {
		b, err := os.ReadFile(filepath.Join(f.Root, file))
		if err != nil || string(b) != want {
			t.Errorf("%s: %q, %v", file, b, err)
		}
		if st, _ := os.Stat(filepath.Join(f.Root, file)); st == nil || st.Mode().Perm() != 0o644 {
			t.Errorf("%s: mode", file)
		}
	}
	// The folders are made before anything is enabled or started; the
	// policy-check watch is not started while its oneshot is not there.
	want := []string{
		"systemd-tmpfiles --create -- /etc/tmpfiles.d/vettid-checker.conf /etc/tmpfiles.d/vettid-policycheck.conf /etc/tmpfiles.d/vettid-checker-work.conf",
		"systemctl daemon-reload",
		"systemctl enable -- vettid-checker-work.path vettid-policycheck-req.path",
		"systemctl start -- vettid-checker-work.path",
	}
	if !slices.Equal(f.calls, want) {
		t.Errorf("commands:\n%s\nwant:\n%s", strings.Join(f.calls, "\n"), strings.Join(want, "\n"))
	}
}

func TestAddCheckerStartsThePolicyCheckWatchWhenItsOneshotIsThere(t *testing.T) {
	f := newFakeHost(t)
	if err := os.MkdirAll(f.path(UnitDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.path(UnitDir+"/"+PolicyCheckServiceUnit), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := AddChecker(f.Host, "work"); err != nil {
		t.Fatal(err)
	}
	if last := f.calls[len(f.calls)-1]; last != "systemctl start -- vettid-checker-work.path vettid-policycheck-req.path" {
		t.Errorf("last command %q", last)
	}
}

func TestAddCheckerRefusesABadNameAndStopsAtAFailedStep(t *testing.T) {
	f := newFakeHost(t)
	for _, n := range []string{"", "../x", "A", "a b", "con"} {
		if AddChecker(f.Host, n) == nil || RemoveChecker(f.Host, n) == nil {
			t.Errorf("%q accepted", n)
		}
	}
	if len(f.names(t)) != 0 || len(f.calls) != 0 {
		t.Error("a bad name changed something")
	}
	// A failed folder step starts and enables nothing.
	f.fail = "systemd-tmpfiles"
	if AddChecker(f.Host, "work") == nil {
		t.Fatal("no error")
	}
	if len(f.calls) != 1 {
		t.Errorf("commands after a failed tmpfiles: %v", f.calls)
	}
	// And nothing is left started by a failed enable.
	f = newFakeHost(t)
	f.fail = "systemctl enable"
	if AddChecker(f.Host, "work") == nil || slices.ContainsFunc(f.calls, func(c string) bool { return strings.HasPrefix(c, "systemctl start") }) {
		t.Errorf("a failed enable started a unit: %v", f.calls)
	}
}

// The shared files stay while another pairing has checker files, and go
// with the last; the per-pairing ones go with their own.
func TestRemoveCheckerKeepsTheSharedFilesUntilTheLast(t *testing.T) {
	f := newFakeHost(t)
	for _, n := range []string{"one", "two"} {
		if err := AddChecker(f.Host, n); err != nil {
			t.Fatal(err)
		}
		f.makeRun(t, n)
	}
	f.calls = nil
	if err := RemoveChecker(f.Host, "one"); err != nil {
		t.Fatal(err)
	}
	if got, want := f.names(t), wantFiles("two"); !slices.Equal(got, want) {
		t.Fatalf("after the first uninstall: %v, want %v", got, want)
	}
	if want := []string{"systemctl stop -- vettid-checker-one.path vettid-checker-one.service", "systemctl disable -- vettid-checker-one.path", "systemctl daemon-reload"}; !slices.Equal(f.calls, want) {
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
	for _, d := range f.dirs(t) {
		if strings.Contains(d, "vettid") {
			t.Errorf("a folder is left: %s", d)
		}
	}
	if want := []string{
		"systemctl stop -- vettid-checker-two.path vettid-checker-two.service", "systemctl disable -- vettid-checker-two.path",
		"systemctl stop -- vettid-policycheck-req.path", "systemctl disable -- vettid-policycheck-req.path", "systemctl daemon-reload",
	}; !slices.Equal(f.calls, want) {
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
		if err := AddChecker(f.Host, n); err != nil {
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
	if err := AddChecker(f.Host, "work"); err != nil {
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
