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
// Two properties. First: whenever glibc looks for a probe module (it would
// take a group or a passwd entry from a module other than files),
// ReadGroupSources on the same text, under a test root, refuses. Second:
// whenever the rule passes, `getent initgroups`, `getent passwd` and `getent
// group` for a fixture member (who holds a supplementary group, and whose
// passwd and group files are bind-mounted too) give exactly what they give
// with the plainest nsswitch.conf, so a text that passes can't hide the local
// groups behind another source. A plain form may pass and anything unusual
// may refuse; the test fails only for a probe module glibc used and the rule
// passed, or a pass that changed the answer. With VETTID_TEST_NSS_DIFF_BLIND=1 the rule is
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
	// A text that crashes getent on glibc 2.44-2 (Fedora 45), minimized: a long
	// run of blanks, a NUL, a bracket and a name without a colon. The rule
	// refuses it (a NUL), and a crash on a text it refuses is only counted.
	strings.Repeat(" ", 99) + "files\x00  vtprobe3:x  \ngroup:] \\\ngroup\n",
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
	"passwd: files\n\vgroup: files {p}\n",
	"passwd: files\ngroup\f{p}\n",
	"passwd: files\ngroup: files\ninitgroups\r: {p}\n",
	"passwd: files\ngroup: files\r\n",
	"passwd: files\ngroup: files [SUCCESS=continue] systemd\n",
	"passwd: files\ngroup: files [SUCCESS=continue] sss\n",
	"passwd: files\ngroup: files [!NOTFOUND=continue] systemd\n",
	"passwd: files\ngroup: files [SUCCESS=merge] systemd\n",
	"passwd: files\ngroup: files\ninitgroups: files [SUCCESS=continue] systemd\n",
	"passwd: files\ngroup: files\ninitgroups: files [!NOTFOUND=continue] systemd\n",
	"passwd: files\ngroup: files\ninitgroups:\n",
	"passwd: files\ngroup: files",
	"passwd: files\n\r\f\v group: files {p}\n",
	"passwd: files\ngroup: {p} [NOTFOUND=return] files\n",
	"passwd: files\ngroup: systemd [NOTFOUND=return] files\n",
	"passwd: files\ngroup: files\ninitgroups: systemd [NOTFOUND=return] files\n",
	"passwd: files\ngroup: files\nhosts: files [FOO=return] dns\n",
	"\v# c\npasswd: files\ngroup: files\n",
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
	seps := []string{":", ": ", " :", "\t:", ":\t", " ", "\t", "", ": \t", "::", " : ", "\v:", ":\f", "\r:", ":\v ", "\f"}
	words := []string{"files", "files", "{p}", "{p}", "files", "systemd", "sss", "[NOTFOUND=return]", "[SUCCESS=continue]", "[SUCCESS=merge]",
		"[!SUCCESS=return]", "[SUCCESS=return]", "[", "]", "{p}:x", "\\", "systemdx", "FILES", "files\x00", "[success=continue]"}
	pre := []string{"", "", "", " ", "\t", "# ", "#", "  \t", "\v", "\f", "\r", "\v#", " \f"}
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
			b.WriteString([]string{" ", " ", "\t", "  ", "", "\v", "\f", "\r"}[r.Intn(8)])
		}
		b.WriteString(post[r.Intn(len(post))])
		if i == n-1 && r.Intn(4) == 0 {
			break // no final newline
		}
		b.WriteString(ends[r.Intn(len(ends))])
	}
	return b.String()
}

const (
	nssFixturePasswd = "root:x:0:0:r:/root:/bin/sh\nvtmember:x:59001:59001::/:/bin/sh\n"
	nssFixtureGroup  = "root:x:0:\nvtmember:x:59001:\nvtgrp:x:59002:vtmember\n"
	nssBaseline      = "passwd: files\ngroup: files\n"
)

// nssLookup runs the lookups against text in a private mount namespace (the
// fixture passwd and group files bind-mounted too) and says which probe
// modules glibc looked for and what the lookups answered. A command that
// ends other than found (0) or not found (2) is a failure of the test.
func nssLookup(t *testing.T, dir, text string) (used map[string]bool, answers string, crashed bool) {
	t.Helper()
	f := filepath.Join(dir, "nsswitch.case")
	pw, gr := filepath.Join(dir, "passwd"), filepath.Join(dir, "group")
	errf, outf := filepath.Join(dir, "debug.log"), filepath.Join(dir, "answers.txt")
	for p, c := range map[string]string{f: text, pw: nssFixturePasswd, gr: nssFixtureGroup, errf: "", outf: ""} {
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	script := `mount --bind "$1" /etc/nsswitch.conf || exit 99
mount --bind "$2" /etc/passwd || exit 99
mount --bind "$3" /etc/group || exit 99
export LD_DEBUG=libs
for a in "group vtnobody" "group root" "initgroups vtnobody" "initgroups root" "passwd vtnobody" "passwd root" "initgroups vtmember" "passwd vtmember" "group vtgrp" "group 59002"; do
  getent $a 2>>"$4" >>"$5"; echo "rc=$? $a" >>"$5"
done
exit 0`
	cmd := exec.Command("unshare", "-m", "sh", "-c", script, "sh", f, pw, gr, errf, outf)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("the lookups did not run: %v\n%s", err, out.String())
	}
	ans, err := os.ReadFile(outf)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(ans), "\n") {
		if !strings.HasPrefix(l, "rc=") || strings.HasPrefix(l, "rc=0 ") || strings.HasPrefix(l, "rc=2 ") {
			continue
		}
		// A getent that dies of a signal (rc 128+n) is a crash of glibc on
		// this text; the caller decides whether that is allowed.
		if rc, _, _ := strings.Cut(strings.TrimPrefix(l, "rc="), " "); len(rc) == 3 && rc >= "129" && rc <= "159" {
			crashed = true
			t.Logf("getent crashed (%s) on %q", l, text)
			continue
		}
		t.Errorf("a lookup ended unexpectedly: %s on %q", l, text)
	}
	dbg, err := os.ReadFile(errf)
	if err != nil {
		t.Fatal(err)
	}
	used = map[string]bool{}
	for _, m := range probeRE.FindAllStringSubmatch(string(dbg), -1) {
		used[m[1]] = true
	}
	return used, string(ans), crashed
}

// nssMutate changes a passing text a little: a byte replaced, inserted or
// deleted, a letter's case, a line repeated, a probe word put in.
func nssMutate(r *rand.Rand, base string) string {
	b := []byte(base)
	for n := 1 + r.Intn(3); n > 0 && len(b) > 0; n-- {
		i := r.Intn(len(b))
		switch r.Intn(6) {
		case 0:
			b[i] = byte(r.Intn(256))
		case 1:
			b = append(b[:i], append([]byte{[]byte(" \t\v\f\r\n:#[]\\!=\x00\x7f\xff")[r.Intn(16)]}, b[i:]...)...)
		case 2:
			b = append(b[:i], b[i+1:]...)
		case 3:
			if b[i] >= 'a' && b[i] <= 'z' {
				b[i] -= 32
			} else if b[i] >= 'A' && b[i] <= 'Z' {
				b[i] += 32
			}
		case 4:
			ls := strings.SplitAfter(string(b), "\n")
			k := r.Intn(len(ls))
			ls = append(ls[:k+1], ls[k:]...)
			b = []byte(strings.Join(ls, ""))
		case 5:
			b = append(b[:i], append([]byte(" vtprobe1 "), b[i:]...)...)
		}
	}
	return string(b)
}

var nssPassing = []string{
	"passwd: files\ngroup: files\n",
	"passwd: files systemd\ngroup: files systemd\n",
	"passwd: files systemd\ngroup: files systemd sss\ninitgroups: files\nhosts: files dns\n",
	"passwd: files systemd\ngroup: files [SUCCESS=merge] systemd\nshadow: files\n",
	"# a comment\npasswd:\tfiles\ngroup:\tfiles\ninitgroups: files [NOTFOUND=return]\nhosts: files mdns4_minimal [NOTFOUND=return] dns\n",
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
	dir := t.TempDir()
	// Controls: a probe in group: is seen by glibc, so the log is read right;
	// and the plainest file gives the baseline answers.
	nssEnsureFiles(t)
	if u, _, _ := nssLookup(t, dir, "passwd: files\ngroup: files vtprobe1\n"); !u["vtprobe1"] {
		t.Fatalf("glibc did not look for the probe module: the observation is blind")
	}
	u, baseline, bcrash := nssLookup(t, dir, nssBaseline)
	if bcrash {
		t.Fatalf("getent crashed on the baseline")
	}
	if len(u) != 0 || !regexp.MustCompile(`vtmember\s+59002\s*\nrc=0 initgroups vtmember`).MatchString(baseline) || !strings.Contains(baseline, "vtgrp:x:59002:vtmember") {
		t.Fatalf("the baseline: %v\n%s", u, baseline)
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
	fuzz := len(texts) - hand
	for i := 0; i < 400; i++ {
		texts = append(texts, nssMutate(r, nssPassing[r.Intn(len(nssPassing))]))
	}
	mutated := len(texts) - hand - fuzz
	// Every form of the closed list (§11.4 "Group sources") must pass the rule
	// and give the local file's answers.
	formsStart := len(texts)
	texts = append(texts, nssClosedForms()...)
	forms := len(texts) - formsStart
	var loaded, refused, passed, same, crashes int
	for i, text := range texts {
		used, answers, crashed := nssLookup(t, dir, text)
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "etc/nsswitch.conf"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		// PID 1 always serves io.systemd.DynamicUser, and the rule asks for
		// it as a socket when systemd is named; this is the only entry.
		gsPut(t, root, "/run/systemd/userdb/"+dynamicUserService, "")
		var refuse bool
		if blind {
			refuse = !blindGroupLineOnly(text)
		} else {
			refuse = ReadGroupSources(root, "").Refuse
		}
		if refuse && i >= formsStart {
			t.Errorf("case %d: the rule refused a form of the closed list:\n%q", i, text)
		}
		if refuse {
			refused++
		} else {
			passed++
			if crashed {
				// glibc crashed on a text the rule passed: the rule must refuse it.
				t.Errorf("case %d: getent crashed and the rule passed:\n%q", i, text)
			} else if answers != baseline {
				t.Errorf("case %d: the rule passed and the answers changed:\n%q\n%s", i, text, answers)
			} else {
				same++
			}
		}
		if crashed {
			crashes++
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
	fmt.Printf("PASS glibc-differential: hand=%d fuzz=%d mutated=%d loaded=%d passed=%d same=%d forms=%d refused=%d crashed=%d\n", hand, fuzz, mutated, loaded, passed, same, forms, refused, crashes)
}

// nssClosedForms are the texts of every combination of the closed list: for
// group: and initgroups: files first, then any order of the subsets of
// systemd and sss, each word with or without [SUCCESS=merge] (in either case);
// for passwd: the same words with no bracket. Each group form is paired with
// every initgroups form (and none), and the passwd forms go round.
func nssClosedForms() []string {
	orders := [][]string{{}, {"systemd"}, {"sss"}, {"systemd", "sss"}, {"sss", "systemd"}}
	var group []string
	for _, o := range orders {
		words := append([]string{"files"}, o...)
		for m := 0; m < 1<<len(words); m++ {
			var f []string
			for i, w := range words {
				f = append(f, w)
				if m&(1<<i) != 0 {
					if i%2 == 0 {
						f = append(f, "[SUCCESS=merge]")
					} else {
						f = append(f, "[success=Merge]")
					}
				}
			}
			group = append(group, strings.Join(f, " "))
		}
	}
	var passwd []string
	for _, o := range orders {
		passwd = append(passwd, strings.Join(append([]string{"files"}, o...), " "))
	}
	var out []string
	n := 0
	for _, g := range group {
		for _, ig := range append([]string{""}, group...) {
			text := "passwd: " + passwd[n%len(passwd)] + "\ngroup: " + g + "\n"
			if ig != "" {
				text += "initgroups: " + ig + "\n"
			}
			out = append(out, text)
			n++
		}
	}
	return out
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

// nssEnsureFiles writes the plainest /etc/nsswitch.conf, passwd and group
// where the image has none (AlmaLinux's has no nsswitch.conf), since the
// files are bind-mounted over. It says so in the log.
func nssEnsureFiles(t *testing.T) {
	t.Helper()
	for p, c := range map[string]string{
		"/etc/nsswitch.conf": nssBaseline,
		"/etc/passwd":        "root:x:0:0:root:/root:/bin/sh\n",
		"/etc/group":         "root:x:0:\n",
	} {
		if _, err := os.Lstat(p); err == nil {
			continue
		}
		t.Logf("%s is missing: writing a plain one to bind over", p)
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
