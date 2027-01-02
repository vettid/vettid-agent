//go:build !windows

package install

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/checker"
)

// One watch for each of the 28 fixed paths and each allowed helper program:
// 12 polkit paths, /etc/alternatives, /etc/subgid, /etc/nsswitch.conf and the
// 13 group sources (RUNTIME §2; the card's 39 with the 11 helpers).
func TestPolicyCheckWatchPaths(t *testing.T) {
	paths := PolicyCheckWatchPaths()
	helpers := checker.HelperPrograms()
	if len(helpers) == 0 {
		t.Fatal("no helper programs")
	}
	if want := 28 + len(helpers); len(paths) != want {
		t.Errorf("%d paths, want %d", len(paths), want)
	}
	for _, base := range polkitBases {
		for _, e := range []string{"actions", "rules.d", "polkitd.conf"} {
			if !slices.Contains(paths, base+"/"+e) {
				t.Errorf("%s/%s is not watched", base, e)
			}
		}
	}
	for _, p := range append(append([]string{checker.AlternativesDir, "/etc/subgid", "/etc/nsswitch.conf"}, helpers...), checker.GroupSourceWatch...) {
		if !slices.Contains(paths, p) {
			t.Errorf("%s is not watched", p)
		}
	}
	units, err := PolicyCheckWatchUnits()
	if err != nil || len(units) != len(paths) {
		t.Fatalf("%d units for %d paths: %v", len(units), len(paths), err)
	}
	seen := map[string]bool{}
	for _, u := range units {
		if seen[u] || !strings.HasPrefix(u, "vettid-policycheck-watch@") || !strings.HasSuffix(u, ".path") {
			t.Errorf("unit %q", u)
		}
		seen[u] = true
	}
}

// The template: an instance watches its own path (%f) and starts the
// policy-check service, which a template's default Unit= would not.
func TestPolicyCheckWatchTemplate(t *testing.T) {
	text := PolicyCheckWatchText()
	for _, l := range []string{"PathChanged=%f", "Unit=vettid-policycheck.service", "TriggerLimitIntervalSec=2s", "TriggerLimitBurst=200", "WantedBy=paths.target"} {
		if !strings.Contains(text, "\n"+l+"\n") {
			t.Errorf("no %s", l)
		}
	}
	if strings.Count(text, "PathChanged=") != 1 || strings.Contains(text, "MakeDirectory") {
		t.Errorf("%s", text)
	}
	if PolicyCheckWatchTemplate != "vettid-policycheck-watch@.path" || checker.PolicyWatchUnit != UnitDir+"/"+PolicyCheckWatchTemplate {
		t.Error("names")
	}
}

// The names are `systemd-escape --path`'s (the root test compares them with
// the real command), for a folder, a file, a path with characters it changes
// and one that starts with a dot.
func TestEscapePath(t *testing.T) {
	for p, want := range map[string]string{
		"/etc/subgid":                  "etc-subgid",
		"/etc/polkit-1/rules.d":        `etc-polkit\x2d1-rules.d`,
		"/usr/libexec/pk-helper":       `usr-libexec-pk\x2dhelper`,
		"/run/host/userdb":             "run-host-userdb",
		"/usr/lib/x_y:z":               "usr-lib-x_y:z",
		"/etc/.hidden":                 "etc-.hidden",
		"/.hidden/x":                   `\x2ehidden-x`,
		"/a b/c\\d%e":                  `a\x20b-c\x5cd\x25e`,
		"/usr/libexec/polkit-1/pkexec": `usr-libexec-polkit\x2d1-pkexec`,
		"/":                            "-",
	} {
		if got, ok := escapePath(p); !ok || got != want {
			t.Errorf("%q: %q %v, want %q", p, got, ok, want)
		}
	}
	for _, bad := range []string{"rel", "/a//b", "/a/../b", "/a/", "/a\x00b", ""} {
		if _, ok := escapePath(bad); ok {
			t.Errorf("%q was escaped", bad)
		}
	}
	if _, err := PolicyCheckWatchUnit("/" + strings.Repeat("x", 300)); err == nil {
		t.Error("a name over 255 bytes")
	}
	if u, err := PolicyCheckWatchUnit("/etc/subgid"); err != nil || u != "vettid-policycheck-watch@etc-subgid.path" {
		t.Errorf("%q %v", u, err)
	}
}

// An upgrade (install over a build with the one path unit): the instances are
// enabled and started before the single unit is stopped, disabled and
// removed, and one pass is started after that, so no change falls between
// them (RUNTIME §2; CHECKER §3.6).
func TestAddCheckerUpgradeKeepsTheWatchesOverlapping(t *testing.T) {
	f := newFakeHost(t)
	f.plant(t, UnitDir+"/"+PolicyCheckPathUnit)
	f.plant(t, UnitDir+"/paths.target.wants/"+PolicyCheckPathUnit)
	if _, err := AddChecker(f.Host, "work"); err != nil {
		t.Fatal(err)
	}
	at := func(prefix string) int {
		for i, c := range f.calls {
			if strings.HasPrefix(c, prefix) {
				return i
			}
		}
		t.Fatalf("no %q in\n%s", prefix, strings.Join(f.calls, "\n"))
		return -1
	}
	enable := at("systemctl enable -- vettid-policycheck.timer")
	start := at("systemctl start -- vettid-policycheck-req.path")
	stop := at("systemctl stop -- vettid-policycheck.path")
	disable := at("systemctl disable -- vettid-policycheck.path")
	pass := at("systemctl start --no-block -- vettid-policycheck.service")
	if !(enable < start && start < stop && stop < disable && disable < pass) {
		t.Errorf("order %d %d %d %d %d:\n%s", enable, start, stop, disable, pass, strings.Join(f.calls, "\n"))
	}
	if _, err := os.Lstat(f.path(UnitDir + "/" + PolicyCheckPathUnit)); err == nil {
		t.Error("the single unit's file is left")
	}
	// A single unit that can't be stopped leaves the watches running and
	// starts no pass: the install says so.
	f = newFakeHost(t)
	f.plant(t, UnitDir+"/"+PolicyCheckPathUnit)
	f.fail = "systemctl stop -- vettid-policycheck.path"
	if addErr(f.Host, "work") == nil || slices.ContainsFunc(f.calls, func(c string) bool { return strings.HasPrefix(c, "systemctl start --no-block") }) {
		t.Errorf("a failed stop of the single unit: %v", f.calls)
	}
}

// The last uninstall stops and disables the instances it finds enabled that
// its list does not hold, too, and takes their links away.
func TestRemoveCheckerTakesAwayEveryInstance(t *testing.T) {
	f := newFakeHost(t)
	if _, err := AddChecker(f.Host, "work"); err != nil {
		t.Fatal(err)
	}
	extra := "vettid-policycheck-watch@usr-libexec-old.path"
	f.plant(t, UnitDir+"/paths.target.wants/"+extra)
	f.calls = nil
	if err := RemoveChecker(f.Host, "work"); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(f.calls, "systemctl stop -- "+extra) {
		t.Error("an instance that is not in the list was not stopped")
	}
	if _, err := os.Lstat(f.path(UnitDir + "/paths.target.wants/" + extra)); err == nil {
		t.Error("its link is left")
	}
	if _, err := os.Lstat(f.path(UnitDir + "/" + PolicyCheckWatchTemplate)); err == nil {
		t.Error("the template is left")
	}
}

// An instance that systemd has loaded and running, which is neither in this
// build's list nor enabled (one started by hand), is stopped and disabled by
// the last uninstall too.
func TestRemoveCheckerStopsALoadedInstanceThatIsNeitherListedNorEnabled(t *testing.T) {
	f := newFakeHost(t)
	if _, err := AddChecker(f.Host, "work"); err != nil {
		t.Fatal(err)
	}
	loaded := `vettid-policycheck-watch@usr-libexec-by\x2dhand.path`
	f.Out = func(name string, args ...string) ([]byte, error) {
		if name == "systemctl" && args[0] == "list-units" {
			return []byte("  " + loaded + " loaded active waiting VettID agent policy check trigger\n"), nil
		}
		return nil, nil
	}
	f.calls = nil
	if err := RemoveChecker(f.Host, "work"); err != nil {
		t.Fatal(err)
	}
	stopped, disabled := false, false
	for _, c := range f.calls {
		if c == "systemctl stop -- "+loaded {
			stopped = true
		}
		if strings.HasPrefix(c, "systemctl disable --") && strings.Contains(c, loaded) {
			disabled = true
		}
	}
	if !stopped || !disabled {
		t.Errorf("stopped %v disabled %v:\n%s", stopped, disabled, strings.Join(f.calls, "\n"))
	}
}

// The elevated status names each watch unit that is not active.
func TestPolicyWatchInactive(t *testing.T) {
	f := newFakeHost(t)
	units, err := PolicyCheckWatchUnits()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := PolicyWatchInactive(f.Host); err != nil || len(got) != 0 {
		t.Fatalf("%v %v", got, err)
	}
	down := map[string]bool{units[3]: true, units[len(units)-1]: true, PolicyCheckTimerUnit: true}
	h := f.Host
	h.Run = func(name string, args ...string) error {
		if name == "systemctl" && args[0] == "is-active" && down[args[len(args)-1]] {
			return errors.New("inactive")
		}
		return nil
	}
	got, err := PolicyWatchInactive(h)
	want := []string{units[3], units[len(units)-1], PolicyCheckTimerUnit}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("%v %v, want %v", got, err, want)
	}
}

// An upgrade stops the pass of the earlier build that is running before it
// starts its own (a start of a unit that is activating joins the old process),
// and takes away the enabled instances its list no longer has, once the new
// ones are running.
func TestAddCheckerUpgradeStopsTheOldPassAndTakesAwayObsoleteInstances(t *testing.T) {
	f := newFakeHost(t)
	obsolete := PolicyCheckWatchPrefix + `usr-libexec-gone\x2dhelper.path`
	f.plant(t, UnitDir+"/paths.target.wants/"+obsolete)
	current, _ := PolicyCheckWatchUnits()
	f.plant(t, UnitDir+"/paths.target.wants/"+current[0])
	if _, err := AddChecker(f.Host, "work"); err != nil {
		t.Fatal(err)
	}
	at := func(c string) int {
		for i, x := range f.calls {
			if x == c {
				return i
			}
		}
		t.Fatalf("no %q in\n%s", c, strings.Join(f.calls, "\n"))
		return -1
	}
	startNew := -1
	for i, c := range f.calls {
		if strings.HasPrefix(c, "systemctl start -- vettid-policycheck-req.path") {
			startNew = i
		}
	}
	stopObs := at("systemctl stop -- " + obsolete)
	stopPass := at("systemctl stop -- vettid-policycheck.service")
	pass := at("systemctl start --no-block -- vettid-policycheck.service")
	if !(startNew >= 0 && startNew < stopObs && startNew < stopPass && stopPass < pass) {
		t.Errorf("order %d %d %d %d:\n%s", startNew, stopObs, stopPass, pass, strings.Join(f.calls, "\n"))
	}
	if _, err := os.Lstat(f.path(UnitDir + "/paths.target.wants/" + obsolete)); err == nil {
		t.Error("the obsolete instance's link is left")
	}
	// this build's instances are not touched
	units, _ := PolicyCheckWatchUnits()
	for _, u := range units {
		for _, c := range f.calls {
			if c == "systemctl stop -- "+u {
				t.Errorf("%s was stopped", u)
			}
		}
	}
}
