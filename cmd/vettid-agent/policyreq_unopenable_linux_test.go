//go:build linux

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/checker"
	"github.com/vettid/vettid-agent/internal/install"
)

func chmodT(t *testing.T, p string, m os.FileMode) {
	t.Helper()
	if err := os.Chmod(p, m); err != nil {
		t.Fatal(err)
	}
}

// refusal breaks the walk to the policy check's req/ in the way the name says
// and returns what repairs it. root is the folder the chain starts at, dir the
// policy-check folder in it.
func refusal(t *testing.T, cause, root, dir string) (repair func()) {
	t.Helper()
	real := filepath.Join(root, "real")
	switch cause {
	case "req/ open to others":
		chmodT(t, filepath.Join(dir, "req"), 0o777)
		return func() { chmodT(t, filepath.Join(dir, "req"), 0o700) }
	case "the policy check's folder open to its group":
		chmodT(t, dir, 0o770)
		return func() { chmodT(t, dir, 0o700) }
	case "a folder above it open to others":
		chmodT(t, root, 0o777)
		return func() { chmodT(t, root, 0o700) }
	case "req/ a link":
		if err := os.Mkdir(real, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dir, "req")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, filepath.Join(dir, "req")); err != nil {
			t.Fatal(err)
		}
		return func() {
			if err := os.Remove(filepath.Join(dir, "req")); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(dir, "req"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
	case "the policy check's folder a link":
		if err := os.Rename(dir, real); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, dir); err != nil {
			t.Fatal(err)
		}
		return func() {
			if err := os.Remove(dir); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(real, dir); err != nil {
				t.Fatal(err)
			}
		}
	case "another owner":
		old := policyChain
		policyChain = func() checker.Chain { c := old(); c.Owner++; return c }
		return func() { policyChain = old }
	}
	t.Fatalf("no cause %q", cause)
	return nil
}

var refusalCauses = []string{"req/ open to others", "the policy check's folder open to its group", "a folder above it open to others",
	"req/ a link", "the policy check's folder a link", "another owner"}

// A requests folder that the walk refuses makes the pass say so once in the
// log and in every part (req_unopenable), and wait before it ends, so that the
// path unit does not start it again at once; when the walk is accepted again
// during the wait, the pass writes a request (a folder made again is empty and
// starts no pass) and ends; once it is accepted, the pass is as it was.
func TestPolicyCheckWaitsWhenItsRequestFolderIsRefused(t *testing.T) {
	for _, cause := range refusalCauses {
		t.Run(cause, func(t *testing.T) {
			dir, waits, env := stuckEnv(t)
			root := filepath.Dir(dir)
			repair := refusal(t, cause, root, dir)
			var errb bytes.Buffer
			var pe *checker.PassEnv
			if got := policyCheckWith(nil, &errb, func() *checker.PassEnv { pe = env(); return pe }); got != 0 {
				t.Errorf("exit %d", got)
			}
			want := []string{"req_unopenable"}
			if got := pe.Base(&checker.Pairing{Name: "alpha"})(context.Background()).NotChecked; !slices.Equal(got, want) {
				t.Errorf("the pass's base: %v, want %v", got, want)
			}
			if len(*waits) != 3 {
				t.Errorf("waits %v, want three steps of %v", *waits, policyStuckStep)
			}
			if n := strings.Count(errb.String(), "is refused"); n != 1 || !strings.Contains(errb.String(), "policycheck: the requests folder ") {
				t.Errorf("log %q", errb.String())
			}
			// repaired during the wait: a request is written, and the wait ends
			*waits = nil
			policyStuckWait = time.Minute
			policyStuckSleep = func(d time.Duration) {
				*waits = append(*waits, d)
				if len(*waits) == 2 {
					repair()
				}
			}
			errb.Reset()
			policyCheckWith(nil, &errb, env)
			if len(*waits) != 2 {
				t.Errorf("waits %v, want two", *waits)
			}
			onlyRequest(t, dir)
			// accepted: no code, no wait
			*waits = nil
			policyCheckWith(nil, &errb, func() *checker.PassEnv { pe = env(); return pe })
			if got := pe.Base(&checker.Pairing{Name: "alpha"})(context.Background()).NotChecked; len(got) != 0 || len(*waits) != 0 {
				t.Errorf("after the repair: codes %v, waits %v", got, *waits)
			}
		})
	}
}

// A req/ that is not there is not refused: nothing starts a pass from it.
func TestPolicyCheckDoesNotWaitWithNoRequestFolder(t *testing.T) {
	dir, waits, env := stuckEnv(t)
	if err := os.Remove(filepath.Join(dir, "req")); err != nil {
		t.Fatal(err)
	}
	var errb bytes.Buffer
	var pe *checker.PassEnv
	policyCheckWith(nil, &errb, func() *checker.PassEnv { pe = env(); return pe })
	if got := pe.Base(&checker.Pairing{Name: "alpha"})(context.Background()).NotChecked; len(got) != 0 || len(*waits) != 0 || errb.Len() != 0 {
		t.Errorf("codes %v, waits %v, log %q", got, *waits, errb.String())
	}
}

func statusRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	chmodT(t, root, 0o700)
	oldHost, oldElev, oldOwner := statusWatchHost, statusWatchElevated, statusReqOwner
	t.Cleanup(func() { statusWatchHost, statusWatchElevated, statusReqOwner = oldHost, oldElev, oldOwner })
	statusWatchHost = install.Host{Root: root}
	statusReqOwner = uint32(os.Geteuid())
	statusWatchElevated = func() bool { return true }
	return root
}

func mkdirs(t *testing.T, root string, rel ...string) string {
	t.Helper()
	p := root
	for _, r := range rel {
		p = filepath.Join(p, r)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		chmodT(t, p, 0o700)
	}
	return p
}

// The elevated status names the level the walk refused, with no slash at the
// end, and for each cause only a fix that is safe: a link or a file is
// removed by itself (never with -r: that would go through the link) and the
// folders made again by systemd-tmpfiles; another owner and a mode open to
// others are repaired by systemd-tmpfiles alone (measured); /run and / get
// no command at all.
func TestStatusNamesTheLevelThatIsRefused(t *testing.T) {
	tf := "`systemd-tmpfiles --create '" + install.TmpfilesDir + "/" + install.PolicyCheckTmpfiles + "'`"
	cases := []struct {
		name   string
		break_ func(t *testing.T, root string)
		want   []string // in the text
		not    []string // not in the text
	}{
		{"req/ open to others", func(t *testing.T, root string) { chmodT(t, filepath.Join(root, "run/vettid-policycheck/req"), 0o777) },
			[]string{"is refused at /run/vettid-policycheck/req: it is open to its group or to others for writing", "Repair it with " + tf}, []string{"rm "}},
		{"the folder open to its group", func(t *testing.T, root string) { chmodT(t, filepath.Join(root, "run/vettid-policycheck"), 0o770) },
			[]string{"is refused at /run/vettid-policycheck: it is open", "Repair it with " + tf}, []string{"rm "}},
		{"req/ a link", func(t *testing.T, root string) {
			p := filepath.Join(root, "run/vettid-policycheck/req")
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(mkdirs(t, root, "elsewhere"), p); err != nil {
				t.Fatal(err)
			}
		}, []string{"is refused at /run/vettid-policycheck/req: it is a link", "Remove only that entry with `rm '/run/vettid-policycheck/req'` (never `rm -r` or `rm -rf`), then make the folders again with " + tf + "; `systemd-tmpfiles --create` alone leaves it as it is."}, []string{"rm -rf '", "rm -r '", "/req/"}},
		{"the folder a link", func(t *testing.T, root string) {
			p := filepath.Join(root, "run/vettid-policycheck")
			if err := os.Rename(p, filepath.Join(root, "moved")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(root, "moved"), p); err != nil {
				t.Fatal(err)
			}
		}, []string{"is refused at /run/vettid-policycheck: it is a link", "`rm '/run/vettid-policycheck'`"}, []string{"rm -rf '", "rm -r '", "rm '/run/vettid-policycheck/req'"}},
		{"a file in place of req/", func(t *testing.T, root string) {
			p := filepath.Join(root, "run/vettid-policycheck/req")
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, []string{"is refused at /run/vettid-policycheck/req: it is not a folder", "`rm '/run/vettid-policycheck/req'`"}, []string{"rm -rf '", "rm -r '"}},
		{"/run open to others: no command", func(t *testing.T, root string) { chmodT(t, filepath.Join(root, "run"), 0o777) },
			[]string{"is refused at /run: it is open", "Look at it with `ls -ld '/run'`"}, []string{"rm ", "systemd-tmpfiles", "chattr"}},
		{"the start open to others: no command", func(t *testing.T, root string) { chmodT(t, root, 0o777) },
			[]string{"is refused at /: it is open", "Look at it with `ls -ld '/'`"}, []string{"rm ", "systemd-tmpfiles"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := statusRoot(t)
			mkdirs(t, root, "run", "vettid-policycheck", "req")
			c.break_(t, root)
			// the last pass's part names the folder, or a stuck entry of it
			id := strings.Repeat("a", 32)
			for _, code := range []string{"req_unopenable", "req_stuck:" + id} {
				writeAdmin(t, root, "alpha", code)
				var out bytes.Buffer
				if n := statusPolicyReq("alpha", &out); n != 1 {
					t.Errorf("%s: exit %d", code, n)
				}
				// a refused level is the cause, so no entry of req/ is named
				// and no removal of one is asked for
				if strings.Contains(out.String(), "Remove it as root") || strings.Contains(out.String(), "is gone now") || strings.Contains(out.String(), "rm -rf") && !strings.Contains(out.String(), "never `rm -r` or `rm -rf`") {
					t.Errorf("%s: an entry is named beneath a refused level: %q", code, out.String())
				}
				// the pairing's own folder is walked too, and a level above
				// /run/vettid-checker can refuse it as well: this is the policy
				// check's line
				text := ""
				for _, l := range strings.SplitAfter(out.String(), "\n") {
					if strings.HasPrefix(l, "The policy check's requests folder /run/vettid-policycheck/req is refused at ") {
						text += l
					}
				}
				if strings.Count(text, "\n") != 1 {
					t.Errorf("%s: %q", code, out.String())
				}
				out.Reset()
				out.WriteString(text)
				for _, w := range c.want {
					if !strings.Contains(out.String(), w) {
						t.Errorf("%s: missing %q in %q", code, w, out.String())
					}
				}
				for _, w := range c.not {
					if strings.Contains(out.String(), w) {
						t.Errorf("%s: %q holds %q", code, out.String(), w)
					}
				}
				if strings.Contains(out.String(), "/ ") && strings.Contains(out.String(), "refused at //") {
					t.Errorf("%q", out.String())
				}
			}
		})
	}
}

// writeAdmin writes pairing name's admin.json under root with the policy
// part's not-checked codes.
func writeAdmin(t *testing.T, root, name string, codes ...string) {
	t.Helper()
	pol := checker.NotCheckedPolicy("policycheck:deadline")
	pol.NotChecked = codes
	f := checker.AdminFile{V: 1, Made: 1, Policy: pol}
	for _, np := range f.Parts.Named() {
		*np.Part = checker.UnbuiltPart(np.Name, 1)
	}
	f.Result = f.Canon().Merge()
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	d := filepath.Join(root, "etc", "vettid-agent", name)
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, checker.AdminName), b, 0o640); err != nil {
		t.Fatal(err)
	}
}

// A refused level is named even when the part of the last pass says nothing
// about it, for the pairing's own folder (its passes have no part to carry a
// code); a walk that is accepted, or a folder that is not there, says nothing.
func TestStatusNamesAPairingsRefusedRequestFolder(t *testing.T) {
	root := statusRoot(t)
	var out bytes.Buffer
	if n := statusPolicyReq("alpha", &out); n != 0 || out.Len() != 0 {
		t.Errorf("nothing there: %d %q", n, out.String())
	}
	req := mkdirs(t, root, "run", "vettid-checker", "alpha", "req")
	if n := statusPolicyReq("alpha", &out); n != 0 || out.Len() != 0 {
		t.Errorf("accepted: %d %q", n, out.String())
	}
	tf := "`systemd-tmpfiles --create '" + install.TmpfilesDir + "/" + install.CheckerTmpfiles("alpha") + "'`"
	chmodT(t, req, 0o772)
	n := statusPolicyReq("alpha", &out)
	for _, w := range []string{"Pairing alpha's requests folder /run/vettid-checker/alpha/req is refused at /run/vettid-checker/alpha/req: it is open to its group or to others for writing, so no request is answered and each pass waits", "Repair it with " + tf} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("missing %q in %q", w, out.String())
		}
	}
	if strings.Contains(out.String(), "result stays not checked") {
		t.Errorf("a pairing's refused folder writes no result: %q", out.String())
	}
	if n != 1 {
		t.Errorf("exit %d", n)
	}
	// the folder above, made by the shared file
	chmodT(t, req, 0o700)
	chmodT(t, filepath.Dir(filepath.Dir(req)), 0o770)
	out.Reset()
	if n := statusPolicyReq("alpha", &out); n != 1 || !strings.Contains(out.String(), "refused at /run/vettid-checker: ") ||
		!strings.Contains(out.String(), "'"+install.TmpfilesDir+"/"+install.CheckerSharedTmpfiles+"'") {
		t.Errorf("%d %q", n, out.String())
	}
}

// The admin.json of a part says the folder was refused, and it is accepted
// again: a new check is due, and nothing is asked for but the check.
func TestStatusRefusedFolderAcceptedAgain(t *testing.T) {
	root := statusRoot(t)
	mkdirs(t, root, "run", "vettid-policycheck", "req")
	writeAdmin(t, root, "alpha", "req_unopenable")
	var out bytes.Buffer
	want := "The policy check's requests folder /run/vettid-policycheck/req was refused at the last check and is accepted again, so a new check is due; the result stays not checked until it has run. To check now run `systemctl start vettid-policycheck.service`.\n"
	if n := statusPolicyReq("alpha", &out); n != 1 || out.String() != want {
		t.Errorf("%d %q", n, out.String())
	}
}

// A path that is not plain text gets no command, as `other` gets none.
func TestStatusRefusalFixNamesNoCommandForAnOddPath(t *testing.T) {
	for _, p := range []string{"/run/it's", "/run/a b", "/run/a\nb", "/run/$x", ""} {
		got := statusRefusalFix(checker.RefusedLink, p, "alpha", "")
		if strings.Contains(got, "rm ") || strings.Contains(got, "systemd-tmpfiles") || p != "" && strings.Contains(got, p) {
			t.Errorf("%q: %q", p, got)
		}
	}
	if !strings.Contains(statusRefusalFix(checker.RefusedLink, "/run/vettid-policycheck/req", "alpha", ""), "`rm '/run/vettid-policycheck/req'`") {
		t.Error("a plain path gets its command")
	}
}

// Another owner is repaired by systemd-tmpfiles alone, as a mode is (a
// measurement on Debian 13 and Ubuntu 26.04 shows both are), at the levels
// that a file of ours makes; /run and / have no file, and no command.
func TestStatusRefusalFixForAnotherOwner(t *testing.T) {
	tf := "`systemd-tmpfiles --create '" + install.TmpfilesDir + "/" + install.PolicyCheckTmpfiles + "'`"
	for _, level := range []string{"/run/vettid-policycheck", "/run/vettid-policycheck/req"} {
		for _, k := range []checker.RefusalKind{checker.RefusedOwner, checker.RefusedMode} {
			got := statusRefusalFix(k, level, "alpha", install.PolicyCheckServiceUnit)
			if !strings.HasPrefix(got, "Repair it with "+tf+".") || strings.Contains(got, "rm ") {
				t.Errorf("%s %v: %q", level, k, got)
			}
		}
	}
	for _, level := range []string{"/run", "/", "/run/vettid-checker/beta"} {
		got := statusRefusalFix(checker.RefusedOwner, level, "alpha", "")
		if strings.Contains(got, "systemd-tmpfiles") || strings.Contains(got, "rm ") || !strings.HasPrefix(got, "Look at it with `ls -ld '"+level+"'`") {
			t.Errorf("%s: %q", level, got)
		}
	}
	// the pairing's own files
	if got := statusRefusalFix(checker.RefusedOwner, "/run/vettid-checker/alpha", "alpha", ""); !strings.Contains(got, install.CheckerTmpfiles("alpha")) {
		t.Errorf("%q", got)
	}
	if got := statusRefusalFix(checker.RefusedOwner, "/run/vettid-checker", "alpha", ""); !strings.Contains(got, install.CheckerSharedTmpfiles) {
		t.Errorf("%q", got)
	}
}
