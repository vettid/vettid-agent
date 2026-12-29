//go:build linux && runtest

package main

// Root tests of what the helper does when a run is to end at once and
// cannot (a kill that fails), and of a run that ends by itself at the
// moment something shows through (AGENT-LINUX-CHECKER §8). They use the
// runtest seams of the run helper (hidden_runtest_linux.go), set in the
// unit's environment. Run as root with VETTID_TEST_LINUX_ROOT=1.

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/runhelper"
)

// setupSeamed is setupHiddenHelper with seams in the unit's environment.
func setupSeamed(t *testing.T, seams ...string) *hEnv {
	t.Helper()
	ensureResolveDir(t)
	vf := machineFile(t)
	var hide []string
	for _, h := range vf.Hidden {
		hide = append(hide, h.Path)
	}
	env := "Environment=VETTID_TEST_HIDDEN=" + strings.Join(seams, ",")
	byMount := hideByMount()
	h := setupHelperWith(t, func(lines []string) []string {
		var out []string
		for _, l := range lines {
			if byMount && strings.HasPrefix(l, "ExecStart=") {
				l = gatedExecStart(l)
			}
			out = append(out, l)
			if strings.HasPrefix(l, "InaccessiblePaths=-/run/dbus") {
				if byMount {
					out = append(out, "BindReadOnlyPaths=-"+runhelper.ResolveDir)
				} else {
					out = append(out, hiddenUnitLines(hide)...)
				}
			}
			if l == "[Service]" {
				out = append(out, env)
			}
		}
		return out
	})
	if byMount {
		hideByMountWatcher(t, h, hide)
	}
	writeVarlink(t, h, vf)
	return h
}

// A kill by cgroup.kill that fails is made by pid: the run still ends at
// once, with hidden_path, and the helper exits 0.
func TestRootRunHelperHiddenKillFailsAndPidsEndTheRun(t *testing.T) {
	h := setupSeamed(t, "failkill")
	done := holdRun(t, h)
	t0 := time.Now()
	bindHidden(t, vtSockPath(t), "io.systemd.Manager")
	o := endedAtOnce(t, done, t0)
	if o.Signal != "KILL" || !strings.Contains(o.Err, textShown) {
		t.Errorf("%+v", o)
	}
	h.helperExitedClean(t)
	waitFor(t, "the run's processes to be gone", 20*time.Second, func() bool {
		return exec.Command("pgrep", "-f", "test.run=\\^TestRootProgram").Run() != nil
	})
}

// A run that can't be killed (cgroup.kill, the kill through the pidfds, and
// the cleaner's own kill all fail) is never shown to have ended: the run's
// end does not wait for what can't come, the slot is told out of use, and the
// helper exits with an error, so that the unit's stop ends what is left.
func TestRootRunHelperHiddenUnkillableRunMakesTheHelperFail(t *testing.T) {
	h := setupSeamed(t, "failkill", "failpids")
	done := holdRun(t, h, "VT_HOLD_SECS=50")
	t0 := time.Now()
	bindHidden(t, vtSockPath(t), "io.systemd.Manager")
	var res []outcome
	select {
	case res = <-done:
	case <-time.After(90 * time.Second):
		t.Fatal("the run did not end")
	}
	// No ten-second wait for the program or the cgroup (the cleaner's own
	// rounds are a few seconds).
	if d := time.Since(t0); d > 9*time.Second {
		t.Errorf("the run's end took %v", d)
	}
	if len(res) != 1 || !strings.Contains(res[0].Err, textShown) || res[0].Unclean == "" {
		t.Errorf("the run: %+v", res)
	}
	waitFor(t, "the helper to say it stopped with an error", 30*time.Second, func() bool {
		return strings.Contains(h.journal(), "the run helper stopped")
	})
	waitFor(t, "the unit's stop to end the run's processes", 30*time.Second, func() bool {
		return exec.Command("pgrep", "-f", "test.run=\\^TestRootProgram").Run() != nil
	})
}

// A run whose program ends by itself while something shows through is told
// hidden_path all the same: the loop that waits for its end sees two ready
// cases, and the choice between them is random, so it is made a few times.
func TestRootRunHelperHiddenRunEndingAtTheMomentIsTold(t *testing.T) {
	gate := "/run/vettid-policycheck/vtbr-" + randHex(t, 4)
	h := setupSeamed(t, "gate2="+gate)
	t.Cleanup(func() { os.Remove(gate + ".at"); os.Remove(gate + ".go") })
	for i := 0; i < 6; i++ {
		os.Remove(gate + ".at")
		os.Remove(gate + ".go")
		done := make(chan []outcome, 1)
		go func() { done <- h.connector("steps", "VT_STEPS=whoami") }()
		waitFor(t, "the run to wait before its loop", 30*time.Second, func() bool {
			_, err := os.Lstat(gate + ".at")
			return err == nil
		})
		time.Sleep(time.Second) // the program is gone by now
		bad := bindHidden(t, vtSockPath(t), "io.systemd.Manager")
		// The watch and the judging latch the helper; the run is still held.
		time.Sleep(2 * time.Second)
		if err := os.WriteFile(gate+".go", nil, 0o600); err != nil {
			t.Fatal(err)
		}
		var res []outcome
		select {
		case res = <-done:
		case <-time.After(60 * time.Second):
			t.Fatal("the run did not end")
		}
		if len(res) != 1 || !strings.Contains(res[0].Err, textShown) {
			t.Fatalf("round %d: %+v", i, res)
		}
		bad.l.Close()
		_ = os.Remove(bad.path)
		h.helperExitedClean(t)
	}
}

// With the seam "absentrefuses" (the runtest build lets an absent file through
// otherwise, for the tests' hand-made units; the production build always
// refuses) an absent varlink.json refuses every run as "not checked" with the
// code naming it, and the same helper with the file written runs
// (AGENT-LINUX-CHECKER §8, "The file as built": the install part is to make an
// absent file "not checked").
func TestRootRunHelperHiddenVarlinkAbsentRefuses(t *testing.T) {
	t.Run("absent", func(t *testing.T) {
		machineFile(t) // skips off root
		h := setupHelperWith(t, func(lines []string) []string {
			var out []string
			for _, l := range lines {
				out = append(out, l)
				if l == "[Service]" {
					out = append(out, "Environment=VETTID_TEST_HIDDEN=absentrefuses")
				}
			}
			return out
		})
		res := h.connector("steps", "VT_STEPS=whoami")
		if len(res) != 1 || res[0].Started || !strings.Contains(res[0].Err, textUpgrade) || !strings.Contains(res[0].Err, "is not there") {
			t.Fatalf("%+v", res)
		}
		h.helperExitedClean(t)
	})
	t.Run("written", func(t *testing.T) {
		h := setupSeamed(t, "absentrefuses")
		if res := h.connector("steps", "VT_STEPS=whoami"); len(res) != 1 || res[0].Err != "" || !res[0].Started {
			t.Fatalf("%+v", res)
		}
	})
}
