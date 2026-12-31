//go:build linux

package install

// The policy check's watches on a real systemd (AGENT-LINUX-RUNTIME §2,
// §11.4 "What the watches don't see"): with one path unit for each watched
// path, every change below starts the service even though many of the
// watched paths do not exist. With the one path unit of earlier builds, a
// PathChanged= on a path that is absent hid some of them (measured on Ubuntu
// 26.04, systemd 259, and AlmaLinux 10.3, systemd 257). Root only, with
// VETTID_TEST_LINUX_ROOT=1, and only where nothing of the checker is there.

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/checker"
)

// startToken names the last start of the policy-check service: it changes
// at each start, whether or not the unit has ended since.
func startToken(t *testing.T) string {
	t.Helper()
	return show(t, PolicyCheckServiceUnit, "InvocationID") + "/" + show(t, PolicyCheckServiceUnit, "ExecMainStartTimestampMonotonic")
}

// watchRoot is the setup of these tests: the shared units installed over a
// program that ends at once (the test binary), all watches active and the
// pass install started over.
type watchRoot struct {
	t      *testing.T
	h      Host
	dropin string
}

func newWatchRoot(t *testing.T) *watchRoot {
	t.Helper()
	h, _, dropin := setupPolicyCheckRoot(t)
	waitFor(t, "the pass install started is over", 30*time.Second, func() bool {
		st := show(t, PolicyCheckServiceUnit, "ActiveState")
		return st == "inactive" || st == "failed"
	})
	w := &watchRoot{t: t, h: h, dropin: dropin}
	w.wantAllActive()
	return w
}

func (w *watchRoot) wantAllActive() {
	w.t.Helper()
	down, err := PolicyWatchInactive(w.h)
	if err != nil {
		w.t.Fatal(err)
	}
	// the timer is started by install too, so nothing is expected down
	if len(down) != 0 {
		w.t.Fatalf("watch units that are not active: %v", down)
	}
}

// starts makes the change and waits for the service to be started by it. The
// service is idle first, so a start that was already on its way is not taken
// for this one's.
func (w *watchRoot) starts(what string, change func()) {
	w.t.Helper()
	waitFor(w.t, "the service is idle before "+what, 30*time.Second, func() bool {
		return show(w.t, PolicyCheckServiceUnit, "ActiveState") != "activating"
	})
	time.Sleep(300 * time.Millisecond)
	before := startToken(w.t)
	change()
	waitFor(w.t, "the service started by: "+what, 15*time.Second, func() bool { return startToken(w.t) != before })
}

func mustWrite(t *testing.T, p string, b []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(p, b, mode); err != nil {
		t.Fatal(err)
	}
}

// renameOver makes a copy of p with the given content and renames it over p,
// as rpm and `sed -i` replace a file.
func renameOver(t *testing.T, p string, content []byte) {
	t.Helper()
	tmp := p + ".vettid-roottest-new"
	mustWrite(t, tmp, content, 0o644)
	if st, err := os.Stat(p); err == nil {
		_ = os.Chmod(tmp, st.Mode().Perm())
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		t.Fatal(err)
	}
}

// absentOrSkip makes the test aware of what it measures: the card's fault is
// shown with a watched path absent beside the one that changes.
func isAbsent(p string) bool { _, err := os.Lstat(p); return errors.Is(err, fs.ErrNotExist) }

// A replaced helper, a rewritten or replaced /etc/subgid, `sed -i` on
// /etc/nsswitch.conf, a retargeted alternatives link and a user removed with
// its subgid range each start the service, with the watched paths that are
// absent (/etc/userdb and most helpers) beside them.
func TestRootPolicyWatchEveryChangeStartsThePass(t *testing.T) {
	w := newWatchRoot(t)
	t.Logf("/etc/userdb absent: %v", isAbsent("/etc/userdb"))

	// A helper: one the host does not have, made here (a file in /usr/libexec
	// or /usr/lib that this test makes and takes away again), then replaced
	// by a rename and rewritten in place.
	var helper string
	for _, p := range checker.HelperPrograms() {
		if isAbsent(p) {
			if st, err := os.Stat(filepath.Dir(p)); err == nil && st.IsDir() {
				helper = p
				break
			}
		}
	}
	if helper == "" {
		t.Fatal("every helper is on this host")
	}
	t.Cleanup(func() { os.Remove(helper); os.Remove(helper + ".vettid-roottest-new") })
	w.starts("a helper appears", func() { mustWrite(t, helper, []byte("#!/bin/sh\n"), 0o755) })
	w.starts("a helper is replaced by a rename (as rpm does)", func() { renameOver(t, helper, []byte("#!/bin/sh\n# 2\n")) })
	w.starts("a helper is rewritten in place", func() { mustWrite(t, helper, []byte("#!/bin/sh\n# 3\n"), 0o755) })

	// /etc/subgid: made here if the host has none, then renamed over and
	// rewritten in place with its own content.
	if isAbsent("/etc/subgid") {
		t.Cleanup(func() { os.Remove("/etc/subgid") })
		w.starts("/etc/subgid appears", func() { mustWrite(t, "/etc/subgid", nil, 0o644) })
	}
	subgid, err := os.ReadFile("/etc/subgid")
	if err != nil {
		t.Fatal(err)
	}
	w.starts("/etc/subgid is renamed over", func() { renameOver(t, "/etc/subgid", subgid) })
	w.starts("/etc/subgid is rewritten in place", func() { mustWrite(t, "/etc/subgid", subgid, 0o644) })

	// sed -i on /etc/nsswitch.conf (a substitution that changes nothing)
	if _, err := os.Stat("/etc/nsswitch.conf"); err == nil {
		w.starts("sed -i on /etc/nsswitch.conf", func() {
			if out, err := exec.Command("sed", "-i", "--follow-symlinks", "s/^#vettid-roottest$//", "/etc/nsswitch.conf").CombinedOutput(); err != nil {
				t.Fatalf("sed -i: %v\n%s", err, out)
			}
		})
	} else {
		t.Log("no /etc/nsswitch.conf here")
	}

	// A user added and removed, with its subgid range (Debian's and Ubuntu's
	// userdel removes the range, which rewrites /etc/subgid).
	if _, err := exec.LookPath("useradd"); err == nil {
		const u = "vtwatchtest"
		t.Cleanup(func() { _ = exec.Command("userdel", "-f", u).Run() })
		w.starts("useradd", func() {
			if out, err := exec.Command("useradd", "-M", "-s", "/usr/sbin/nologin", u).CombinedOutput(); err != nil {
				t.Fatalf("useradd: %v\n%s", err, out)
			}
		})
		w.starts("userdel", func() {
			if out, err := exec.Command("userdel", u).CombinedOutput(); err != nil {
				t.Fatalf("userdel: %v\n%s", err, out)
			}
		})
	}
	w.wantAllActive()
}

// A link in /etc/alternatives retargeted, the first time too: the first
// `update-alternatives --set` after the link is made (the one path unit
// missed it in bursts) and then each following one.
func TestRootPolicyWatchRetargetedAlternativesLink(t *testing.T) {
	w := newWatchRoot(t)
	if _, err := exec.LookPath("update-alternatives"); err != nil {
		t.Skip("no update-alternatives")
	}
	if isAbsent(checker.AlternativesDir) {
		t.Skip("no /etc/alternatives")
	}
	const name = "vettid-roottest-alt"
	gen := "/usr/local/bin/" + name
	t.Cleanup(func() { _ = exec.Command("update-alternatives", "--remove-all", name).Run() })
	ua := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("update-alternatives", args...).CombinedOutput(); err != nil {
			t.Fatalf("update-alternatives %v: %v\n%s", args, err, out)
		}
	}
	w.starts("update-alternatives --install", func() {
		ua("--install", gen, name, "/bin/true", "10")
		ua("--install", gen, name, "/bin/false", "5")
	})
	w.starts("the first update-alternatives --set", func() { ua("--set", name, "/bin/false") })
	w.starts("the second update-alternatives --set", func() { ua("--set", name, "/bin/true") })
	w.starts("a link of /etc/alternatives retargeted by ln -sfn", func() {
		if out, err := exec.Command("ln", "-sfn", "/bin/false", checker.AlternativesDir+"/"+name).CombinedOutput(); err != nil {
			t.Fatalf("ln: %v\n%s", err, out)
		}
	})
	w.wantAllActive()
}

// A burst of 300 `update-alternatives --set` (and then 1000 retargetings of a
// link in /etc/alternatives) leaves every watch unit active, and a change after
// it still starts the service. The service takes two seconds here, as a pass
// takes some time: triggers during it are not queued, and the service has no
// start limit that could stop the watches (CHECKER §3.6).
func TestRootPolicyWatchBurstLeavesEveryUnitActive(t *testing.T) {
	w := newWatchRoot(t)
	if isAbsent(checker.AlternativesDir) {
		t.Skip("no /etc/alternatives")
	}
	mustWrite(t, w.dropin+"/slow.conf", []byte("[Service]\nExecStartPre=/bin/sleep 2\n"), 0o644)
	systemctl(t, "daemon-reload")
	link := checker.AlternativesDir + "/vettid-roottest-burst"
	t.Cleanup(func() { os.Remove(link); os.Remove(link + ".new") })
	if err := os.Symlink("/bin/true", link); err != nil {
		t.Fatal(err)
	}
	const name = "vettid-roottest-alt"
	if _, err := exec.LookPath("update-alternatives"); err == nil {
		gen := "/usr/local/bin/" + name
		t.Cleanup(func() { _ = exec.Command("update-alternatives", "--remove-all", name).Run() })
		w.starts("update-alternatives --install", func() {
			for _, args := range [][]string{{"--install", gen, name, "/bin/true", "10"}, {"--install", gen, name, "/bin/false", "5"}} {
				if out, err := exec.Command("update-alternatives", args...).CombinedOutput(); err != nil {
					t.Fatalf("update-alternatives %v: %v\n%s", args, err, out)
				}
			}
		})
		w.starts("300 update-alternatives --set", func() {
			for i := 0; i < 300; i++ {
				target := "/bin/false"
				if i%2 == 1 {
					target = "/bin/true"
				}
				if out, err := exec.Command("update-alternatives", "--set", name, target).CombinedOutput(); err != nil {
					t.Fatalf("update-alternatives --set: %v\n%s", err, out)
				}
			}
		})
		waitFor(t, "the service ends", 30*time.Second, func() bool { return show(t, PolicyCheckServiceUnit, "ActiveState") == "inactive" })
		w.wantAllActive()
	}
	w.starts("1000 retargetings of a link", func() {
		for i := 0; i < 1000; i++ {
			target := "/bin/false"
			if i%2 == 1 {
				target = "/bin/true"
			}
			if err := os.Symlink(target, link+".new"); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(link+".new", link); err != nil {
				t.Fatal(err)
			}
		}
	})
	waitFor(t, "the service ends", 30*time.Second, func() bool { return show(t, PolicyCheckServiceUnit, "ActiveState") == "inactive" })
	w.wantAllActive()
	for _, u := range policyCheckUnits[3:] {
		if res := show(t, u, "Result"); res != "success" {
			t.Errorf("%s: Result %s", u, res)
		}
	}
	w.starts("a change after the burst", func() {
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/bin/true", link); err != nil {
			t.Fatal(err)
		}
	})
}

// Each instance's name is `systemd-escape --path`'s, and its unit watches the
// path it is named for (%f): the property systemd reads is the path itself,
// whatever the path's characters.
func TestRootPolicyWatchNamesAreSystemdsAndWatchTheirPath(t *testing.T) {
	newWatchRoot(t)
	if _, err := exec.LookPath("systemd-escape"); err != nil {
		t.Skip("no systemd-escape")
	}
	paths := PolicyCheckWatchPaths()
	for _, p := range append(slices.Clone(paths), "/a b/c\\d%e", "/etc/.hidden", "/opt/x-y_z:w") {
		got, ok := escapePath(p)
		if !ok {
			t.Errorf("%q not escaped", p)
			continue
		}
		out, err := exec.Command("systemd-escape", "--path", "--", p).Output()
		if err != nil || strings.TrimSpace(string(out)) != got {
			t.Errorf("%q: %q, systemd-escape says %q (%v)", p, got, strings.TrimSpace(string(out)), err)
		}
	}
	for _, p := range paths {
		u, err := PolicyCheckWatchUnit(p)
		if err != nil {
			t.Fatal(err)
		}
		// systemd lists the path it watches: "PathChanged" with the unescaped path
		out, err := exec.Command("systemctl", "show", "--value", "-p", "Paths", "--", u).Output()
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.TrimSpace(string(out)); !strings.Contains(got, "PathChanged") || !strings.Contains(got, p) {
			t.Errorf("%s: Paths=%q does not hold %q", u, got, p)
		}
		if show(t, u, "Unit") != PolicyCheckServiceUnit {
			t.Errorf("%s: Unit=%s", u, show(t, u, "Unit"))
		}
	}
}

// An upgrade over a build with the one path unit: it is enabled and running,
// install enables the instances, then removes it, and starts one pass. The
// single unit's file, its link and its unit are gone and every instance is
// active (RUNTIME §2).
func TestRootPolicyWatchUpgradeRemovesTheSingleUnit(t *testing.T) {
	h := rootCheckerTest(t, "vtcg")
	cleanupChecker(t, h, "vtcg")
	legacy := UnitDir + "/" + PolicyCheckPathUnit
	t.Cleanup(func() {
		_ = exec.Command("systemctl", "disable", "--now", "--", PolicyCheckPathUnit).Run()
		_ = os.Remove(legacy)
		_ = exec.Command("systemctl", "daemon-reload").Run()
	})
	mustWrite(t, legacy, []byte("[Unit]\nDescription=VettID agent policy check triggers\n\n[Path]\nPathChanged=/etc/subgid\nPathChanged=/etc/vettid-roottest-absent\nUnit=vettid-policycheck.service\n\n[Install]\nWantedBy=paths.target\n"), 0o644)
	// the earlier build's service, which the install replaces
	mustWrite(t, UnitDir+"/"+PolicyCheckServiceUnit, []byte("[Service]\nType=oneshot\nExecStart=/bin/true\n"), 0o644)
	systemctl(t, "daemon-reload")
	systemctl(t, "enable", "--now", "--", PolicyCheckPathUnit)
	if show(t, PolicyCheckPathUnit, "ActiveState") != "active" {
		t.Fatal("the single unit is not active")
	}
	if _, err := AddChecker(h, "vtcg"); err != nil {
		t.Fatal(err)
	}
	gone(t, legacy)
	gone(t, UnitDir+"/paths.target.wants/"+PolicyCheckPathUnit)
	if l, a := show(t, PolicyCheckPathUnit, "LoadState"), show(t, PolicyCheckPathUnit, "ActiveState"); l != "not-found" || a != "inactive" {
		t.Errorf("the single unit after the upgrade: %s, %s", l, a)
	}
	down, err := PolicyWatchInactive(h)
	if err != nil || len(down) != 0 {
		t.Errorf("not active after the upgrade: %v %v", down, err)
	}
}
