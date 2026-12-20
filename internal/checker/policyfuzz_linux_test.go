//go:build linux

package checker

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

// TestPolicyFuzzAgainstPolkitLogic: a deterministic generator (a fixed seed)
// makes random `.policy` files, polkit_logic.py (polkit's own handlers) says
// which actions polkit loads, and policyHasYes must say yes wherever polkit
// loads a yes from an action that doesn't refuse whatever its defaults (an
// exec.path to an allowed helper counts: it is not refused). It needs python3
// and runs only with VETTID_TEST_POLICY_FUZZ=1 (VETTID_TEST_POLICY_FUZZ_SEED,
// VETTID_TEST_POLICY_FUZZ_N: 5000 cases by default).
func TestPolicyFuzzAgainstPolkitLogic(t *testing.T) {
	if os.Getenv("VETTID_TEST_POLICY_FUZZ") != "1" {
		t.Skip("set VETTID_TEST_POLICY_FUZZ=1 (needs python3)")
	}
	seed, n := int64(1), 5000
	if v, err := strconv.ParseInt(os.Getenv("VETTID_TEST_POLICY_FUZZ_SEED"), 10, 64); err == nil {
		seed = v
	}
	if v, err := strconv.Atoi(os.Getenv("VETTID_TEST_POLICY_FUZZ_N")); err == nil && v > 0 {
		n = v
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal("python3 is needed: ", err)
	}
	r := rand.New(rand.NewSource(seed))
	dir := t.TempDir()
	cases := make([]string, n)
	for i := range cases {
		cases[i] = fuzzPolicy(r)
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("c%06d.policy", i)), []byte(cases[i]), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command(py, filepath.Join("testdata", "policy_diff", "polkit_logic.py"), "dump", dir).Output()
	if err != nil {
		t.Fatalf("polkit_logic.py: %v", err)
	}
	var loaded map[string][]struct {
		ID, Any, Inactive, Active string
		ExecPath                  string `json:"exec_path"`
		ExecArgv1                 string `json:"exec_argv1"`
	}
	if err := json.Unmarshal(out, &loaded); err != nil {
		t.Fatal(err)
	}
	polkitYes, ourYes, bad := 0, 0, 0
	for i, c := range cases {
		want := false
		for _, a := range loaded[fmt.Sprintf("c%06d.policy", i)] {
			act := admincheck.Action{ID: a.ID, Any: admincheck.Default(a.Any), Inactive: admincheck.Default(a.Inactive),
				Active: admincheck.Default(a.Active), ExecPath: a.ExecPath, ExecArgv1: a.ExecArgv1}
			if (act.Any == admincheck.Yes || act.Inactive == admincheck.Yes || act.Active == admincheck.Yes) && !admincheck.AlwaysRefuses(act) {
				want = true
			}
		}
		got := policyHasYes([]byte(c))
		if want {
			polkitYes++
		}
		if got {
			ourYes++
		}
		if want && !got {
			if bad++; bad <= 5 {
				t.Errorf("polkit loads a yes, policyHasYes says no (case %d, seed %d):\n%s", i, seed, c)
			}
		}
	}
	t.Logf("seed %d: %d cases, polkit yes in %d, policyHasYes yes in %d, %d mismatches", seed, n, polkitYes, ourYes, bad)
	if polkitYes*10 < n {
		t.Fatalf("only %d of %d cases have a yes for polkit: the generator is too tame", polkitYes, n)
	}
}

var (
	fuzzWords   = []string{"no", "yes", "yes", "yes", "auth_self", "auth_admin", "auth_self_keep", "auth_admin_keep", "Yes", "YES", "bogus", ""}
	fuzzHelpers = []string{"/usr/libexec/gsd-backlight-helper", "/usr/libexec/gsd-wacom-led-helper", "/usr/lib/mutter-backlight-helper", "/usr/libexec/gvfsd-admin", "/bin/sh", "/usr/bin/pkexec", "/x"}
	fuzzIDs     = []string{"a.b", "a.c", "org.freedesktop.systemd1.manage-units", "org.freedesktop.policykit.exec", "org.gnome.software.dkms-test", "org.freedesktop.hostname1.set-hostname"}
	fuzzKeys    = []string{"org.freedesktop.policykit.exec.path", "org.freedesktop.policykit.exec.path", "org.freedesktop.policykit.exec.argv1", "org.example.k", ""}
)

// calm makes a case mostly well formed and ordinary (so that polkit loads a
// yes often); a wild one mixes everything. Set for each case by fuzzPolicy.
var calm bool

// odd says whether an unusual thing happens, one time in n (one in 8n when
// the case is calm).
func odd(r *rand.Rand, n int) bool {
	if calm {
		n *= 8
	}
	return r.Intn(n) == 0
}

// word is a value word, with the wrong ones among them when wild.
func word(r *rand.Rand) string {
	if calm {
		return fuzzWords[r.Intn(8)]
	}
	return pick(r, fuzzWords)
}

func pick(r *rand.Rand, l []string) string { return l[r.Intn(len(l))] }

// wrapText makes the text of an element from a word: plain, padded, split by
// a comment, a processing instruction or CDATA, with entities and character
// references, over several lines, or with a child element.
func wrapText(r *rand.Rand, w string) string {
	cut := func() (string, string) {
		if w == "" {
			return "", ""
		}
		i := r.Intn(len(w) + 1)
		return w[:i], w[i:]
	}
	if !odd(r, 2) {
		return w
	}
	switch r.Intn(14) {
	case 0:
		return " " + w + " "
	case 1:
		return "\n" + w + "\n"
	case 2:
		a, b := cut()
		return a + pick(r, []string{"<!-- c -->", "<!---->", "<?p x?>", "<?p?>"}) + b
	case 3:
		a, b := cut()
		return a + "<![CDATA[" + b + "]]>"
	case 4:
		return "<![CDATA[" + w + "]]>"
	case 5:
		if w == "" {
			return "&amp;"
		}
		i := r.Intn(len(w))
		return w[:i] + pick(r, []string{fmt.Sprintf("&#%d;", w[i]), fmt.Sprintf("&#x%x;", w[i])}) + w[i+1:]
	case 6:
		return w + pick(r, []string{"&amp;", "&lt;", "&#10;", "&#x20;"})
	case 7:
		return pick(r, fuzzWords) + "\n" + w
	case 8:
		return w + "\n" + pick(r, fuzzWords)
	case 9:
		return w + "<b/>"
	case 10:
		return "<x:b xmlns:x=\"u\"/>" + w
	case 11:
		a, b := cut()
		return a + pick(r, []string{"\t", "\r\n", " ", " "}) + b
	}
	return w
}

// elem makes an element: with text, empty, or self-closing; the name may be a
// prefixed or a changed one, and it may carry attributes.
func elem(r *rand.Rand, name, text string) string {
	attrs := ""
	if !odd(r, 2) {
		return "<" + name + ">" + text + "</" + name + ">"
	}
	switch r.Intn(12) {
	case 0:
		attrs = ` foo="1"`
	case 1:
		attrs = ` xmlns="urn:x"`
	case 2:
		attrs = ` xmlns:x="urn:x"`
	}
	open, closeName := name, name
	switch r.Intn(20) {
	case 0:
		open, closeName = "x:"+name, "x:"+name
		attrs += ` xmlns:x="urn:x"`
	case 1:
		open, closeName = strings.ToUpper(name), strings.ToUpper(name)
	case 2:
		open, closeName = name+"_x", name+"_x"
	}
	switch r.Intn(10) {
	case 0:
		return "<" + open + attrs + "/>"
	case 1:
		return "<" + open + attrs + "></" + closeName + ">"
	}
	return "<" + open + attrs + ">" + text + "</" + closeName + ">"
}

func fuzzJunk(r *rand.Rand) string {
	if calm && r.Intn(4) != 0 {
		return ""
	}
	switch r.Intn(8) {
	case 0:
		return "<!-- junk -->"
	case 1:
		return "<?junk x?>"
	case 2:
		return "\n  "
	case 3:
		return elem(r, "foo", pick(r, fuzzWords))
	case 4:
		return elem(r, "vendor", "v &amp; w")
	case 5:
		return elem(r, "description", wrapText(r, "d"))
	}
	return ""
}

func fuzzDefaults(r *rand.Rand) string {
	var b strings.Builder
	for i, k := 0, r.Intn(6); i < k; i++ {
		kind := pick(r, []string{"allow_any", "allow_inactive", "allow_active"})
		if odd(r, 15) {
			kind = pick(r, []string{"allow_foo", "allow", "allow_active_"})
		}
		b.WriteString(elem(r, kind, wrapText(r, word(r))))
		b.WriteString(fuzzJunk(r))
	}
	return elem(r, "defaults", b.String())
}

func fuzzAnnotate(r *rand.Rand) string {
	key := pick(r, fuzzKeys)
	v := pick(r, fuzzHelpers)
	if odd(r, 5) {
		v = pick(r, fuzzHelpers) + "\n" + pick(r, fuzzHelpers)
	}
	attr := ` key="` + key + `"`
	if odd(r, 1) {
		switch r.Intn(15) {
		case 0:
			attr = ""
		case 1:
			attr += ` extra="1"`
		}
	}
	text := wrapText(r, v)
	if odd(r, 1) {
		switch r.Intn(10) {
		case 0:
			return "<annotate" + attr + "/>"
		case 1:
			return "<annotate" + attr + "></annotate>"
		}
	}
	return "<annotate" + attr + ">" + text + "</annotate>"
}

func fuzzAction(r *rand.Rand) string {
	id := ` id="` + pick(r, fuzzIDs) + `"`
	if calm {
		id = ` id="` + pick(r, fuzzIDs[:2]) + `"`
	}
	if odd(r, 1) {
		switch r.Intn(20) {
		case 0:
			id = ""
		case 1:
			id += ` extra="1"`
		}
	}
	var kids []string
	for i, k := 0, 1+r.Intn(3); i < k; i++ {
		kids = append(kids, fuzzDefaults(r))
		if odd(r, 4) {
			kids = append(kids, fuzzDefaults(r)) // a second block
		}
	}
	for i, k := 0, r.Intn(3); i < k; i++ {
		kids = append(kids, fuzzAnnotate(r))
	}
	for i, k := 0, r.Intn(4); i < k; i++ {
		kids = append(kids, fuzzJunk(r))
	}
	switch x := r.Intn(10); {
	case !odd(r, 1):
	case x == 0:
		kids = append(kids, elem(r, "allow_active", word(r))) // directly in the action
	case x == 1:
		kids = append(kids, `<x:defaults xmlns:x="u"><x:allow_active>yes</x:allow_active></x:defaults>`)
	case x == 2:
		kids = append(kids, "<action id=\"a.n\"><defaults><allow_any>yes</allow_any></defaults></action>")
	}
	r.Shuffle(len(kids), func(i, j int) { kids[i], kids[j] = kids[j], kids[i] })
	return "<action" + id + ">" + strings.Join(kids, "") + "</action>"
}

func fuzzPolicy(r *rand.Rand) string {
	calm = r.Intn(3) != 0
	var b strings.Builder
	if r.Intn(2) == 0 {
		b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	}
	if r.Intn(4) == 0 {
		b.WriteString(`<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN" "http://www.freedesktop.org/standards/PolicyKit/1.0/policyconfig.dtd">` + "\n")
	}
	if r.Intn(4) == 0 {
		b.WriteString("<!-- header -->\n")
	}
	root, rootAttr := "policyconfig", ""
	wrap := ""
	switch x := r.Intn(14); {
	case !odd(r, 1):
	case x == 0:
		rootAttr = ` xmlns="urn:x"`
	case x == 1:
		root, rootAttr = "p:policyconfig", ` xmlns:p="urn:x"`
	case x == 2:
		wrap = "foo"
	case x == 3:
		root = "policyconfigs"
	}
	if wrap != "" {
		b.WriteString("<" + wrap + ">")
	}
	b.WriteString("<" + root + rootAttr + ">")
	for i, k := 0, 1+r.Intn(3); i < k; i++ {
		b.WriteString(fuzzJunk(r))
		b.WriteString(fuzzAction(r))
		b.WriteString("\n")
	}
	b.WriteString("</" + root + ">")
	if wrap != "" {
		b.WriteString("</" + wrap + ">")
	}
	s := b.String()
	if odd(r, 25) && len(s) > 10 { // malformed: cut short
		s = s[:r.Intn(len(s))]
	}
	if odd(r, 60) { // a NUL byte somewhere
		i := r.Intn(len(s) + 1)
		s = s[:i] + "\x00" + s[i:]
	}
	return s
}
