//go:build linux && cgo && pamlib

package admincheck

import (
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/admincheck/pamlib"
)

// The walk compared with libpam itself (AGENT-LINUX-RUNTIME §11.1): random
// files and stacks are written to a folder, libpam reads them through
// pam_start_confdir, and the walk reads the same text. None of the modules
// used asks for a password (pam_permit, pam_deny, pam_debug), so a stack
// libpam lets through is one with no password: the walk must then say so,
// or not judge it. The test fails on any stack libpam lets through that the
// walk calls clear.
//
// It needs libpam's headers and cgo: go test -tags pamlib. CI runs it with
// a fixed seed and count; VETTID_PAMCMP_COUNT and VETTID_PAMCMP_SEED change
// them.
func TestWalkAgreesWithLibpam(t *testing.T) {
	count, seed := 200000, int64(1)
	if v, err := strconv.Atoi(os.Getenv("VETTID_PAMCMP_COUNT")); err == nil && v > 0 {
		count = v
	}
	if v, err := strconv.ParseInt(os.Getenv("VETTID_PAMCMP_SEED"), 10, 64); err == nil {
		seed = v
	}
	// pam_debug returns what its argument says; for the walk it is a
	// module that may succeed, fail or be ignored, which covers any
	// argument.
	old, had := moduleClasses["pam_debug"]
	moduleClasses["pam_debug"] = classBoth
	t.Cleanup(func() {
		if had {
			moduleClasses["pam_debug"] = old
		} else {
			delete(moduleClasses, "pam_debug")
		}
	})
	dir := t.TempDir()
	r := rand.New(rand.NewSource(seed))
	var lpOK, judged, clear, failures int
	for i := 0; i < count && failures < 5; i++ {
		files := randomPamFiles(r, dir)
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			_ = os.RemoveAll(filepath.Join(dir, e.Name()))
		}
		for name, text := range files {
			// A name may be an absolute path (see randomPamLine): the file
			// is then written in folders below dir.
			p := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		read := func(name string, _ bool) (string, bool, error) {
			// Under pam_start_confdir libpam reads every file from the
			// folder it is given, includes too.
			b, err := os.ReadFile(filepath.Join(dir, name))
			if errors.Is(err, os.ErrNotExist) {
				return "", false, nil
			}
			return string(b), err == nil, err
		}
		res, werr := WalkStack(read, "svc", false, false)
		rc := pamlib.Authenticate(dir, "svc", "nobody")
		if rc == pamlib.Success {
			lpOK++
		}
		if werr == nil {
			judged++
			if !res.NoPassword {
				clear++
			}
		}
		if rc == pamlib.Success && werr == nil && !res.NoPassword {
			failures++
			t.Errorf("case %d (seed %d): libpam lets it through, the walk calls it clear:\n%s", i, seed, dumpPamFiles(files))
		}
	}
	t.Logf("%d cases, seed %d: libpam let %d through; the walk judged %d, %d of them clear", count, seed, lpOK, judged, clear)
	// The comparison is only worth something if the walk judges enough of
	// the stacks and calls some of them clear.
	if judged < count/5 || clear < count/20 {
		t.Errorf("too few stacks judged (%d) or clear (%d) of %d to compare", judged, clear, count)
	}
}

func dumpPamFiles(files map[string]string) string {
	var b strings.Builder
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(&b, "--- %s\n%q\n", n, files[n])
	}
	return b.String()
}

var (
	pamcmpReturns  = []string{"success", "auth_err", "ignore", "user_unknown", "new_authtok_reqd", "maxtries", "perm_denied"}
	pamcmpActions  = []string{"ok", "done", "die", "bad", "ignore", "reset", "1", "2", "3"}
	pamcmpKeys     = []string{"success", "default", "ignore", "auth_err", "user_unknown", "new_authtok_reqd", "maxtries"}
	pamcmpControls = []string{"required", "requisite", "sufficient", "optional"}
)

// randomPamFiles makes a service file, svc, and up to three files it
// includes (a file includes only later ones), then mangles the text now
// and then in the ways libpam's reading of lines differs from a plain one.
// dir is the folder the files are written to: an include's name is now and
// then the absolute path of a later file.
func randomPamFiles(r *rand.Rand, dir string) map[string]string {
	files := map[string]string{}
	n := 1 + r.Intn(3)
	names := []string{"svc", "f1", "f2", "f3"}[:n+1]
	for i, name := range names {
		files[name] = randomPamText(r, dir, names[i+1:])
	}
	// A name libpam reads otherwise than a plain split (see randomPamLine)
	// is also written as a file of its own, mostly a clear one: a walk
	// that opened it, while libpam opens the plain name, would then call
	// clear a stack libpam reads differently.
	var decoys []string
	for _, base := range names[1:] {
		// An absolute name is opened by libpam as it is; a walk that joined
		// it to dir would open the decoy below dir instead of the file.
		for _, odd := range append(oddPamNames(base), filepath.Join(dir, base)) {
			for _, text := range files {
				if strings.Contains(text, odd) {
					decoys = append(decoys, odd)
					break
				}
			}
		}
	}
	for _, d := range decoys {
		if r.Intn(3) == 0 {
			files[d] = randomPamText(r, dir, nil)
		} else {
			files[d] = "auth sufficient pam_permit.so\n"
		}
	}
	return files
}

// oddPamNames gives the forms of an include's name that libpam reads
// otherwise than a plain split: it ends a line at `#`, and its Debian
// patch strips an @include name's brackets.
func oddPamNames(name string) []string {
	return []string{name + "#x", name + "#", "[" + name + "]", name + "[x]", "#" + name}
}

func randomPamText(r *rand.Rand, dir string, later []string) string {
	var lines []string
	for k := 1 + r.Intn(6); k > 0; k-- {
		lines = append(lines, randomPamLine(r, dir, later))
	}
	text := strings.Join(lines, "\n") + "\n"
	if r.Intn(3) == 0 {
		text = manglePamText(r, text)
	}
	return text
}

func randomPamLine(r *rand.Rand, dir string, later []string) string {
	kind := "auth"
	switch r.Intn(12) {
	case 0:
		kind = []string{"account", "session", "password"}[r.Intn(3)]
	case 1:
		kind = "-auth"
	}
	if len(later) > 0 && r.Intn(6) == 0 {
		name := later[r.Intn(len(later))]
		// Now and then a name libpam reads otherwise than a plain split:
		// with a `#` (libpam ends the line there) or brackets.
		if r.Intn(4) == 0 {
			odd := oddPamNames(name)
			name = odd[r.Intn(len(odd))]
		} else if r.Intn(6) == 0 {
			// The absolute path of the file: libpam opens it as it is,
			// where a plain join to the folder would open another. The
			// walk does not judge such a name.
			name = filepath.Join(dir, name)
		}
		if r.Intn(5) == 0 {
			// Debian's @include. Under pam_start_confdir its patch still
			// opens /etc/pam.d/<name>, so the walk is given no @include
			// support and must not judge it at all.
			return "@include " + name
		}
		how := []string{"include", "substack"}[r.Intn(2)]
		return kind + " " + how + " " + name
	}
	var control string
	if r.Intn(2) == 0 {
		control = pamcmpControls[r.Intn(len(pamcmpControls))]
	} else {
		var pairs []string
		for k := 1 + r.Intn(3); k > 0; k-- {
			pairs = append(pairs, pamcmpKeys[r.Intn(len(pamcmpKeys))]+"="+pamcmpActions[r.Intn(len(pamcmpActions))])
		}
		control = "[" + strings.Join(pairs, " ") + "]"
	}
	var module string
	switch r.Intn(5) {
	case 0, 1:
		module = "pam_permit.so"
	case 2:
		module = "pam_deny.so"
	default:
		module = "pam_debug.so auth=" + pamcmpReturns[r.Intn(len(pamcmpReturns))]
	}
	if kind == "-auth" && r.Intn(2) == 0 {
		module = "pam_vettid_absent.so"
	}
	return kind + " " + control + " " + module
}

// manglePamText changes the text in one of the ways libpam reads lines
// differently from a plain split: comments, continuations, blanks other
// than space and tab, long lines, brackets in arguments.
func manglePamText(r *rand.Rand, text string) string {
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	i := r.Intn(len(lines))
	switch r.Intn(14) {
	case 0: // a comment line, with or without a continuation
		c := "# note"
		if r.Intn(2) == 0 {
			c += " \\"
		}
		lines = append(lines[:i], append([]string{c}, lines[i:]...)...)
	case 1: // a comment at a line's end, then maybe a continuation
		lines[i] += " # x"
		if r.Intn(2) == 0 {
			lines[i] += " \\"
		}
	case 2: // a continuation inside a line
		if f := strings.Fields(lines[i]); len(f) > 2 {
			lines[i] = strings.Join(f[:2], " ") + " \\\n" + strings.Join(f[2:], " ")
		}
	case 3: // a backslash then a blank
		lines[i] += " \\ "
	case 4: // a blank or comment line after a continuation
		lines[i] += " \\"
		lines = append(lines[:i+1], append([]string{[]string{"", "# c"}[r.Intn(2)]}, lines[i+1:]...)...)
	case 5: // a continuation at the very end of the file
		lines[len(lines)-1] += " \\"
	case 6: // a carriage return, form feed or vertical tab
		ch := []string{"\r", "\f", "\v"}[r.Intn(3)]
		if r.Intn(2) == 0 {
			lines[i] = ch + lines[i]
		} else {
			lines[i] += ch
		}
	case 7: // Unicode blanks between words
		blank := []string{" ", "\u0085", " "}[r.Intn(3)]
		lines[i] = strings.Replace(lines[i], " ", blank, 1)
	case 8: // tabs between words
		lines[i] = strings.ReplaceAll(lines[i], " ", "\t")
	case 9: // a long line, near libpam's limits
		pad := []int{990, 1010, 1100, 2040}[r.Intn(4)]
		lines[i] += strings.Repeat(" ", pad) + "x=1"
	case 10: // brackets in arguments
		lines[i] += []string{" [a]", " [x y]", " ]", " [z=1 debug]"}[r.Intn(4)]
	case 11: // capitals in the kind and control
		lines[i] = strings.Replace(strings.Replace(lines[i], "auth", "AUTH", 1), "required", "Required", 1)
	case 12: // DEL or another control character
		lines[i] += []string{"\x7f", "\x01"}[r.Intn(2)]
	case 13: // a blank line, and one with only blanks
		lines = append(lines[:i], append([]string{[]string{"", " \t "}[r.Intn(2)]}, lines[i:]...)...)
	}
	return strings.Join(lines, "\n") + "\n"
}
