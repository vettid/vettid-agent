//go:build linux && nssdiff

package checker

// The differential of the group sources rule against the real glibc
// (AGENT-LINUX-RUNTIME §11.4, "Group sources"). It runs only with
// VETTID_TEST_NSS_DIFF=1, as root, on a glibc system (the nss-differential
// job of the CI workflow; ubuntu-26.04). Each case is a nsswitch.conf text
// made of the lines `group`, `initgroups` and `passwd` in every shape the
// generators can think of (blanks, tabs, comments, case, actions, brackets,
// NUL, CRLF, no final newline, long lines, a name ended by white space,
// backslashes, duplicates, lines without a colon) with made-up module words
// (vtprobe1...) that exist nowhere. The text is bind-mounted over
// /etc/nsswitch.conf in a private mount namespace (`unshare -m`), and
// `getent group`, `getent initgroups` and `getent passwd` run with
// LD_DEBUG=libs, whose log names every libnss_<word>.so.2 glibc looks for.
//
// The one property: whenever glibc looks for a probe module (it would take a
// group or a passwd entry from a module other than files), ReadGroupSources
// on the same text, under a test root, refuses. A plain form may pass and
// anything unusual may refuse; the test fails only for a probe module glibc
// used and the rule passed. With VETTID_TEST_NSS_DIFF_BLIND=1 the rule is
// replaced by one that looks at the `group:` line only (a test-only
// stand-in), and the test must then fail, which the CI job requires.

import (
	"bytes"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var probeRE = regexp.MustCompile(`libnss_(vtprobe[0-9]+)\.so`)

// nssDiffHand are the hand-made texts. "{p}" is a probe word.
var nssDiffHand = []string{
	"passwd: files\ngroup: files\n",
	"passwd: files\ngroup: files {p}\n",
	"passwd: files\ngroup: {p}\n",
	"passwd: files\ngroup: files\ninitgroups: files {p}\n",
	"passwd: files {p}\ngroup: files\n",
	"passwd: {p} files\ngroup: files\n",
	"passwd: files\ngroup: files\ngroup: files {p}\n",
	"passwd: files\ngroup: files {p}\ngroup: files\n",
	"passwd: files\ngroup: files\n# old \\\ngroup: files {p}\n",
	"passwd: files\ngroup: files \\\n {p}\n",
	"passwd: files\ngroup files {p}\n",
	"passwd: files\ngroup {p}\n",
	"passwd: files\ngroup {p}:x\n",
	"passwd {p} files\ngroup: files\n",
	"passwd: files\ngroup: files\ninitgroups {p}\n",
	"passwd: files\ngroup:\tfiles\t{p}\n",
	"passwd: files\ngroup\t:\tfiles\t{p}\n",
	"passwd: files\n\tgroup: files {p}\n",
	"passwd: files\n group : files {p}\n",
	"passwd: files\ngroup: files # {p}\n",
	"passwd: files\n#group: files {p}\ngroup: files\n",
	"passwd: files\ngroup: files{p}\n",
	"passwd: files\ngroup: files [NOTFOUND=return] {p}\n",
	"passwd: files\ngroup: files [SUCCESS=continue] {p}\n",
	"passwd: files\ngroup: files [SUCCESS=merge] {p}\n",
	"passwd: files\ngroup: files [!NOTFOUND=return] {p}\n",
	"passwd: files [SUCCESS=continue] {p}\ngroup: files\n",
	"passwd: files [SUCCESS=merge] {p}\ngroup: files\n",
	"passwd: files [NOTFOUND=return] {p}\ngroup: files\n",
	"passwd: files\ngroup: files [FOO=bar] {p}\n",
	"passwd: files\ngroup: files [ {p}\n",
	"passwd: files\ngroup: files ] {p}\n",
	"passwd: files\ngroup: [SUCCESS=return] files {p}\n",
	"passwd: files\nGROUP: {p}\ngroup: files\n",
	"passwd: files\nGroup: {p}\ngroup: files\n",
	"PASSWD: {p}\npasswd: files\ngroup: files\n",
	"passwd: files\ngroup: files {p}",
	"passwd: files\r\ngroup: files {p}\r\n",
	"passwd: files\r\ngroup: files\r\n",
	"passwd: files\ngroup: files\x00 {p}\n",
	"passwd: files\ngroup: files {p}\x00\n",
	"passwd: files\ngroup:\x00 {p}\n",
	"passwd: files\ngroup: files\n" + strings.Repeat(" ", 5000) + "group: {p}\n",
	"passwd: files\ngroup: files" + strings.Repeat(" ", 5000) + "{p}\n",
	"passwd: files\ngroup: files " + strings.Repeat("files ", 2000) + "{p}\n",
	"passwd: files\ngroup: " + strings.Repeat("a", 5000) + " {p}\n",
	"passwd: files\ngroup: files\n\n\n{p}\ngroup: {p}\n",
	"passwd: files\ngroup: files\ninitgroups: files\ninitgroups: {p}\n",
	"passwd: files\ngroup: files\ninitgroups: {p}\ninitgroups: files\n",
	"passwd: files\npasswd: {p}\ngroup: files\n",
	"group: files\npasswd: files\n",
	"group: {p}\n",
	"passwd: {p}\n",
	"",
	"\n",
	"# only a comment {p}\n",
	"passwd: files\ngroup: files\nshadow: {p}\nhosts: {p}\n",
}

func nssGen(r *rand.Rand) string {
	names := []string{"group", "group", "group", "passwd", "passwd", "initgroups", "GROUP", "Group", "shadow", "hosts", "gro", "groups"}
	seps := []string{":", ": ", " :", "\t:", ":\t", " ", "\t", "", ": \t", "::", " : "}
	words := []string{"files", "files", "{p}", "{p}", "files", "[NOTFOUND=return]", "[SUCCESS=continue]", "[SUCCESS=merge]",
		"[!SUCCESS=return]", "[SUCCESS=return]", "[", "]", "{p}:x", "\\", "systemdx", "FILES", "files\x00", "[success=continue]"}
	pre := []string{"", "", "", " ", "\t", "# ", "#", "  \t"}
	post := []string{"", "", "", " # c", "#", " #{p}", "\\"}
	ends := []string{"\n", "\n", "\n", "\r\n", "\n\n", "\\\n", "\x00\n", "\n#\n"}
	var b strings.Builder
	n := 2 + r.Intn(6)
	for i := 0; i < n; i++ {
		b.WriteString(pre[r.Intn(len(pre))])
		b.WriteString(names[r.Intn(len(names))])
		b.WriteString(seps[r.Intn(len(seps))])
		for j, k := 0, r.Intn(5); j < k; j++ {
			if r.Intn(40) == 0 {
				b.WriteString(strings.Repeat(" ", 4000+r.Intn(2000)))
			}
			b.WriteString(words[r.Intn(len(words))])
			b.WriteString([]string{" ", " ", "\t", "  ", ""}[r.Intn(5)])
		}
		b.WriteString(post[r.Intn(len(post))])
		if i == n-1 && r.Intn(4) == 0 {
			break // no final newline
		}
		b.WriteString(ends[r.Intn(len(ends))])
	}
	return b.String()
}

// probesUsed runs the three lookups against text in a private mount
// namespace and says which probe modules glibc looked for.
func probesUsed(t *testing.T, dir, text string) map[string]bool {
	t.Helper()
	f := filepath.Join(dir, "nsswitch.case")
	if err := os.WriteFile(f, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	script := `mount --bind "$1" /etc/nsswitch.conf || exit 99
export LD_DEBUG=libs
for a in "group vtnobody" "group root" "initgroups vtnobody" "initgroups root" "passwd vtnobody" "passwd root"; do getent $a 2>&1 >/dev/null; done`
	cmd := exec.Command("unshare", "-m", "sh", "-c", script, "sh", f)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if e, ok := err.(*exec.ExitError); ok {
			ee = e
		}
		if ee != nil && ee.ExitCode() == 99 {
			t.Fatalf("the bind mount failed:\n%s", out.String())
		}
		// getent exits 2 for "not found"; the script ignores it.
	}
	used := map[string]bool{}
	for _, m := range probeRE.FindAllStringSubmatch(out.String(), -1) {
		used[m[1]] = true
	}
	return used
}

func TestNssDifferential(t *testing.T) {
	if os.Getenv("VETTID_TEST_NSS_DIFF") != "1" {
		t.Skip("set VETTID_TEST_NSS_DIFF=1 (root, glibc, unshare)")
	}
	if os.Getuid() != 0 {
		t.Fatal("the differential must run as root")
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Fatal(err)
	}
	blind := os.Getenv("VETTID_TEST_NSS_DIFF_BLIND") == "1"
	// A control: a probe in group: is seen by glibc, so the log is read right.
	dir := t.TempDir()
	if u := probesUsed(t, dir, "passwd: files\ngroup: files vtprobe1\n"); !u["vtprobe1"] {
		t.Fatalf("glibc did not look for the probe module: the observation is blind")
	}
	if u := probesUsed(t, dir, "passwd: files\ngroup: files\n"); len(u) != 0 {
		t.Fatalf("a probe module from nowhere: %v", u)
	}

	seed := int64(20261228)
	if s := os.Getenv("VETTID_TEST_NSS_DIFF_SEED"); s != "" {
		fmt.Sscan(s, &seed)
	}
	t.Logf("seed %d", seed)
	r := rand.New(rand.NewSource(seed))
	var texts []string
	for _, h := range nssDiffHand {
		texts = append(texts, strings.ReplaceAll(h, "{p}", "vtprobe1"))
	}
	hand := len(texts)
	for i := 0; i < 400; i++ {
		texts = append(texts, strings.ReplaceAll(nssGen(r), "{p}", fmt.Sprintf("vtprobe%d", 1+r.Intn(3))))
	}
	var loaded, refused, passed int
	for i, text := range texts {
		used := probesUsed(t, dir, text)
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "etc/nsswitch.conf"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		var refuse bool
		if blind {
			refuse = !blindGroupLineOnly(text)
		} else {
			refuse = ReadGroupSources(root).Refuse
		}
		if refuse {
			refused++
		} else {
			passed++
		}
		if len(used) > 0 {
			loaded++
			if !refuse {
				t.Errorf("case %d: glibc looked for %v and the rule passed:\n%q", i, used, text)
			}
		}
	}
	if loaded == 0 || passed == 0 || refused == 0 {
		t.Fatalf("a vacuous run: loaded=%d passed=%d refused=%d", loaded, passed, refused)
	}
	if t.Failed() {
		return
	}
	fmt.Printf("PASS glibc-differential: hand=%d fuzz=%d loaded=%d passed=%d refused=%d\n", hand, len(texts)-hand, loaded, passed, refused)
}

// blindGroupLineOnly is the test-only stand-in of VETTID_TEST_NSS_DIFF_BLIND:
// it passes a text whose first `group:` line has no word but files.
func blindGroupLineOnly(text string) bool {
	for _, l := range strings.Split(text, "\n") {
		if rest, ok := strings.CutPrefix(l, "group:"); ok {
			for _, w := range strings.Fields(rest) {
				if w != "files" {
					return false
				}
			}
			return true
		}
	}
	return false
}
