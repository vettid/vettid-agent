package checker

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/polkitscan"
)

const hexD = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// testBuild is the agent build the tests record.
const testBuild = "test-build/0"

// testBootID is the boot id the clear fixtures are stamped with.
const testBootID = "11111111-1111-1111-1111-111111111111"

func clearPart() AdminPart { return AdminPart{Made: 5, Result: ResultClear} }

// A valid file with every kind of content.
func sampleAdmin() AdminFile {
	f := AdminFile{V: 1, Made: 9, Result: ResultAdmin}
	f.Policy = AdminPolicy{
		AdminPart: AdminPart{Made: 9, Result: ResultNotChecked, NotChecked: []string{"external:policycheck", "checker:no_digest"}, Reported: []string{"x"}},
		D:         hexD, M: hexD, Subgid: hexD, Nsswitch: hexD, GroupSrc: hexD,
		Files: []FileDigest{{Path: "/usr/bin/a", Digest: hexD}, {Path: "/usr/share/polkit-1/actions/b.policy", Digest: hexD, Link: "../x/b.policy"}},
	}
	f.Parts = AdminParts{
		Groups: clearPart(), Kubernetes: clearPart(), Pam: clearPart(), Snapd: clearPart(),
		Sudo: AdminPart{Made: 3, Result: ResultAdmin, Admin: []string{"sudo_nopasswd"}},
	}
	return f
}

func mustMarshal(t *testing.T, f AdminFile) []byte {
	t.Helper()
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAdminRoundTrip(t *testing.T) {
	b := mustMarshal(t, sampleAdmin())
	f, err := ParseAdmin(b)
	if err != nil {
		t.Fatal(err)
	}
	if again := mustMarshal(t, f); !bytes.Equal(again, b) {
		t.Fatalf("not stable:\n%s\n%s", b, again)
	}
	if f.Policy.Files[1].Link != "../x/b.policy" || f.Policy.D != hexD || f.Parts.Sudo.Admin[0] != "sudo_nopasswd" {
		t.Fatalf("lost content: %+v", f)
	}
}

// Every shape the format refuses, each made from the valid file's text.
func TestAdminParserRefuses(t *testing.T) {
	good := string(mustMarshal(t, sampleAdmin()))
	cases := []struct{ name, text string }{
		{"empty", ""},
		{"not an object", "[]"},
		{"unknown top-level field", strings.Replace(good, `{"v":1,`, `{"v":1,"extra":1,`, 1)},
		{"unknown field in a part", strings.Replace(good, `"sudo":{`, `"sudo":{"extra":0,`, 1)},
		{"unknown field in a file entry", strings.Replace(good, `{"path":"/usr/bin/a",`, `{"x":1,"path":"/usr/bin/a",`, 1)},
		{"missing top-level field", strings.Replace(good, `"made":9,"result":"admin",`, `"result":"admin",`, 1)},
		{"missing part", strings.Replace(good, `,"snapd":{"made":5,"result":"clear","admin":[],"not_checked":[],"reported":[]}`, ``, 1)},
		{"missing digest", strings.Replace(good, `"d":"`+hexD+`",`, ``, 1)},
		{"missing link", strings.Replace(good, `"digest":"`+hexD+`","link":""`, `"digest":"`+hexD+`"`, 1)},
		{"wrong type: v as string", strings.Replace(good, `"v":1`, `"v":"1"`, 1)},
		{"wrong type: made as float", strings.Replace(good, `"made":9`, `"made":9.0`, 1)},
		{"wrong type: list as string", strings.Replace(good, `"admin":["sudo_nopasswd"]`, `"admin":"sudo_nopasswd"`, 1)},
		{"wrong type: result as number", strings.Replace(good, `"result":"admin","policy"`, `"result":2,"policy"`, 1)},
		{"null list", strings.Replace(good, `"reported":["x"]`, `"reported":null`, 1)},
		{"duplicate key", strings.Replace(good, `{"v":1,`, `{"v":1,"v":1,`, 1)},
		{"duplicate key in a part", strings.Replace(good, `"sudo":{"made":3,`, `"sudo":{"made":3,"made":3,`, 1)},
		{"key in another case", strings.Replace(good, `"result":"admin","policy"`, `"Result":"admin","policy"`, 1)},
		{"white space", strings.Replace(good, `{"v":1,`, `{ "v":1,`, 1)},
		{"trailing newline", good + "\n"},
		{"two objects", good + good},
		{"trailing garbage", good + "x"},
		{"version 2", strings.Replace(good, `"v":1`, `"v":2`, 1)},
		{"negative made", strings.Replace(good, `"made":9,"result"`, `"made":-1,"result"`, 1)},
		{"unknown result", strings.Replace(good, `"result":"admin","policy"`, `"result":"maybe","policy"`, 1)},
		{"top-level result is not the merge", strings.Replace(good, `"result":"admin","policy"`, `"result":"clear","policy"`, 1)},
		{"clear part with a reason", strings.Replace(good, `"snapd":{"made":5,"result":"clear","admin":[]`, `"snapd":{"made":5,"result":"clear","admin":["x"]`, 1)},
		{"admin part with no reason", strings.Replace(good, `"admin":["sudo_nopasswd"]`, `"admin":[]`, 1)},
		{"not-checked part with no code", strings.Replace(good, `"not_checked":["checker:no_digest","external:policycheck"]`, `"not_checked":[]`, 1)},
		{"codes unsorted", strings.Replace(good, `["checker:no_digest","external:policycheck"]`, `["external:policycheck","checker:no_digest"]`, 1)},
		{"codes repeated", strings.Replace(good, `["checker:no_digest","external:policycheck"]`, `["checker:no_digest","checker:no_digest"]`, 1)},
		{"code with text", strings.Replace(good, `"sudo_nopasswd"`, `"sudo rule: ALL"`, 1)},
		{"code in capitals", strings.Replace(good, `"sudo_nopasswd"`, `"Sudo"`, 1)},
		{"digest in capitals", strings.Replace(good, `"d":"`+hexD+`"`, `"d":"`+strings.ToUpper(hexD)+`"`, 1)},
		{"digest too short", strings.Replace(good, `"d":"`+hexD+`"`, `"d":"abcd"`, 1)},
		{"empty digest in a part that says it checked", strings.Replace(strings.Replace(good, `"d":"`+hexD+`"`, `"d":""`, 1), `"result":"not_checked","admin":[],"not_checked":["checker:no_digest","external:policycheck"]`, `"result":"clear","admin":[],"not_checked":[]`, 1)},
		{"relative path", strings.Replace(good, `"/usr/bin/a"`, `"usr/bin/a"`, 1)},
		{"unclean path", strings.Replace(good, `"/usr/bin/a"`, `"/usr/bin/../bin/a"`, 1)},
		{"files unsorted", strings.Replace(strings.Replace(good, `/usr/bin/a`, `/zzz`, 1), `/usr/share/polkit-1/actions/b.policy`, `/aaa`, 1)},
		{"control character in a link", strings.Replace(good, `../x/b.policy`, `..\u0001x`, 1)},
		{"an escape in another form", strings.Replace(good, `"result":"admin","policy"`, `"result":"adm\u0069n","policy"`, 1)},
		{"a slash escaped", strings.Replace(good, `"/usr/bin/a"`, `"\/usr/bin/a"`, 1)},
		{"made as minus zero", strings.Replace(good, `"made":9,"result"`, `"made":-0,"result"`, 1)},
		{"a part with an unknown result", strings.Replace(good, `"snapd":{"made":5,"result":"clear"`, `"snapd":{"made":5,"result":"maybe"`, 1)},
		{"a part with a negative time", strings.Replace(good, `"snapd":{"made":5,`, `"snapd":{"made":-5,`, 1)},
		{"a path with a control character", strings.Replace(good, `"/usr/bin/a"`, `"/usr/bin/a\u0001"`, 1)},
		{"oversize", good[:len(good)-1] + strings.Repeat(" ", MaxAdmin) + "}"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.text == good {
				t.Fatal("the case changed nothing")
			}
			if _, err := ParseAdmin([]byte(c.text)); err == nil {
				t.Fatalf("accepted: %.200s", c.text)
			}
		})
	}
	if _, err := ParseAdmin([]byte(good)); err != nil {
		t.Fatalf("the base case: %v", err)
	}
}

func TestAdminParserRefusesTooManyFilesAndCodes(t *testing.T) {
	f := sampleAdmin()
	f.Policy.Files = nil
	for i := 0; i <= maxAdminFiles; i++ {
		f.Policy.Files = append(f.Policy.Files, FileDigest{Path: "/f/" + strings.Repeat("0", 6-len(jsonInt(i))) + jsonInt(i), Digest: hexD})
	}
	if _, err := f.Marshal(); err == nil {
		t.Fatal("too many files written")
	}
	f = sampleAdmin()
	f.Policy.Reported = nil
	for i := 0; i <= maxAdminCodes; i++ {
		f.Policy.Reported = append(f.Policy.Reported, "c"+jsonInt(i))
	}
	if _, err := f.Marshal(); err == nil {
		t.Fatal("too many codes written")
	}
}

func jsonInt(i int) string { b, _ := json.Marshal(i); return string(b) }

func TestUnbuiltPart(t *testing.T) {
	p := UnbuiltPart("Sudo", 4)
	if p.Result != ResultNotChecked || len(p.NotChecked) != 1 || p.NotChecked[0] != "external:sudo" || p.Made != 4 || !p.valid() {
		t.Fatalf("%+v", p)
	}
}

// What the writer can't write, by the values themselves: the cases a text
// can't show because Go's encoder would change them.
func TestAdminValidateRefuses(t *testing.T) {
	mk := func(edit func(f *AdminFile)) AdminFile {
		f := sampleAdmin()
		edit(&f)
		f.Result = f.Canon().Merge()
		return f
	}
	longPath := "/" + strings.Repeat("a", maxAdminPathLen)
	for name, f := range map[string]AdminFile{
		"a part with an unknown result":        mk(func(f *AdminFile) { f.Parts.Snapd = AdminPart{Made: 1, Result: "maybe", NotChecked: []string{"x"}} }),
		"a part with a negative time":          mk(func(f *AdminFile) { f.Parts.Snapd.Made = -1 }),
		"the policy with a negative time":      mk(func(f *AdminFile) { f.Policy.Made = -1 }),
		"a file path with a control character": mk(func(f *AdminFile) { f.Policy.Files[0].Path = "/usr/bin/a\x01" }),
		"a file path that is not UTF-8":        mk(func(f *AdminFile) { f.Policy.Files[0].Path = "/usr/bin/\xff" }),
		"a link that is not UTF-8":             mk(func(f *AdminFile) { f.Policy.Files[1].Link = "\xff" }),
		"a link with a control character":      mk(func(f *AdminFile) { f.Policy.Files[1].Link = "a\nb" }),
		"a path of 4097 bytes":                 mk(func(f *AdminFile) { f.Policy.Files[0].Path = longPath }),
		"a link of 4097 bytes":                 mk(func(f *AdminFile) { f.Policy.Files[1].Link = strings.Repeat("a", maxAdminPathLen+1) }),
		"an absent record with a link":         mk(func(f *AdminFile) { f.Policy.Files[1].Digest = FileAbsent }),
		"an absent record in capitals":         mk(func(f *AdminFile) { f.Policy.Files[0].Digest = "ABSENT" }),
		"an empty digest":                      mk(func(f *AdminFile) { f.Policy.Files[0].Digest = "" }),
	} {
		if _, err := f.Marshal(); err == nil {
			t.Errorf("%s: written", name)
		}
	}
	ok := mk(func(f *AdminFile) {
		f.Policy.Files[0].Path = "/" + strings.Repeat("a", maxAdminPathLen-1)
		f.Policy.Files[1].Link = strings.Repeat("a", maxAdminPathLen)
	})
	if _, err := ok.Marshal(); err != nil {
		t.Errorf("the longest path and link: %v", err)
	}
	absent := mk(func(f *AdminFile) { f.Policy.Files[0].Digest = FileAbsent })
	if _, err := absent.Marshal(); err != nil {
		t.Errorf("an absent record: %v", err)
	}
}

func withRules(r AdminRules) AdminFile {
	f := sampleAdmin()
	f.Policy.Rules = r
	return f
}

// None, found and undecided round-trip, and the field is what RulesFrom
// makes of the scan's answer.
func TestAdminRulesRoundTrip(t *testing.T) {
	for _, r := range []AdminRules{
		{Verdict: RulesNone},
		{Verdict: RulesFound, Reason: "polkitscan:absence_grant"},
		{Verdict: RulesUndecided, Reason: "polkitscan:parse"},
		{Verdict: RulesUndecided, Reason: RulesReasonChanged},
	} {
		b := mustMarshal(t, withRules(r))
		f, err := ParseAdmin(b)
		if err != nil || f.Policy.Rules != r {
			t.Fatalf("%+v: %v %+v", r, err, f.Policy.Rules)
		}
	}
	for _, c := range []struct {
		v    polkitscan.Verdict
		r    polkitscan.Reason
		want AdminRules
	}{
		{polkitscan.None, polkitscan.ReasonClear, AdminRules{Verdict: RulesNone}},
		{polkitscan.None, polkitscan.ReasonOwnFile, AdminRules{Verdict: RulesNone}},
		{polkitscan.Found, polkitscan.ReasonAbsence, AdminRules{Verdict: RulesFound, Reason: "polkitscan:absence_grant"}},
		{polkitscan.Undecided, polkitscan.ReasonParse, AdminRules{Verdict: RulesUndecided, Reason: "polkitscan:parse"}},
		{polkitscan.Verdict("odd"), polkitscan.ReasonClear, AdminRules{Verdict: RulesUndecided, Reason: "polkitscan:internal"}},
		{polkitscan.Found, polkitscan.Reason("text of a rule"), AdminRules{Verdict: RulesUndecided, Reason: "polkitscan:internal"}},
	} {
		if got := RulesFrom(c.v, c.r); got != c.want {
			t.Errorf("%v %v: %+v", c.v, c.r, got)
		}
	}
}

func TestAdminRulesRefusals(t *testing.T) {
	for name, r := range map[string]AdminRules{
		"an unknown verdict":                  {Verdict: "maybe", Reason: "polkitscan:parse"},
		"no verdict with a reason":            {Reason: "polkitscan:parse"},
		"a reason on none":                    {Verdict: RulesNone, Reason: "polkitscan:clear"},
		"found without a reason":              {Verdict: RulesFound},
		"undecided without a reason":          {Verdict: RulesUndecided},
		"a reason that is text":               {Verdict: RulesFound, Reason: "a rule grants YES"},
		"a reason of another family":          {Verdict: RulesFound, Reason: "other:absence"},
		"a reason in capitals":                {Verdict: RulesUndecided, Reason: "polkitscan:Parse"},
		"a reason too long":                   {Verdict: RulesUndecided, Reason: "polkitscan:" + strings.Repeat("a", 41)},
		"a reason with a path":                {Verdict: RulesUndecided, Reason: "polkitscan:../x"},
		"a reason with a trailing line break": {Verdict: RulesUndecided, Reason: "polkitscan:parse\n"},
	} {
		if _, err := withRules(r).Marshal(); err == nil {
			t.Errorf("%s: written", name)
		}
	}
	// A verdict with no digest it was read under.
	f := withRules(AdminRules{Verdict: RulesNone})
	f.Policy.D = ""
	if _, err := f.Marshal(); err == nil {
		t.Error("none without D written")
	}
	f.Policy.Rules = AdminRules{Verdict: RulesFound, Reason: "polkitscan:absence_grant"}
	if _, err := f.Marshal(); err == nil {
		t.Error("found without D written")
	}
	f.Policy.Rules = UndecidedRules("polkitscan:read")
	if _, err := f.Marshal(); err != nil {
		t.Errorf("undecided without D: %v", err)
	}

	good := string(mustMarshal(t, withRules(AdminRules{Verdict: RulesFound, Reason: "polkitscan:absence_grant"})))
	for name, text := range map[string]string{
		"the field missing":      strings.Replace(good, `,"rules":{"verdict":"found","reason":"polkitscan:absence_grant"}`, ``, 1),
		"the reason missing":     strings.Replace(good, `,"reason":"polkitscan:absence_grant"`, ``, 1),
		"the verdict missing":    strings.Replace(good, `"verdict":"found",`, ``, 1),
		"an unknown verdict":     strings.Replace(good, `"verdict":"found"`, `"verdict":"yes"`, 1),
		"an unknown rules field": strings.Replace(good, `"rules":{`, `"rules":{"x":1,`, 1),
		"a reason on none":       strings.Replace(good, `"verdict":"found"`, `"verdict":"none"`, 1),
		"rules as a string":      strings.Replace(good, `{"verdict":"found","reason":"polkitscan:absence_grant"}`, `"found"`, 1),
		"null rules":             strings.Replace(good, `{"verdict":"found","reason":"polkitscan:absence_grant"}`, `null`, 1),
	} {
		if text == good {
			t.Errorf("%s: no change", name)
			continue
		}
		if _, err := ParseAdmin([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseAdmin([]byte(good)); err != nil {
		t.Fatal(err)
	}
}

func part(result string, admin, notChecked []string) AdminPart {
	return AdminPart{Made: 1, Result: result, Admin: admin, NotChecked: notChecked}
}

// The merge ranks as admincheck's outcome does: the member's admin, then not
// checked, then the service accounts' admin alone, then clear.
func TestAdminMergeRanking(t *testing.T) {
	member := part(ResultAdmin, []string{"sudo_nopasswd"}, nil)
	svc := part(ResultAdmin, []string{"svc_group:sudo"}, nil)
	nc := part(ResultNotChecked, nil, []string{"unreadable:x"})
	ncSvc := part(ResultNotChecked, []string{"svc_sudo_rule"}, []string{"unreadable:x"})
	clr := part(ResultClear, nil, nil)
	for name, c := range map[string]struct {
		a, b AdminPart
		want string
	}{
		"clear, clear":                    {clr, clr, ResultClear},
		"svc admin alone":                 {svc, clr, ResultAdmin},
		"svc admin and not checked":       {svc, nc, ResultNotChecked},
		"not checked with svc codes":      {ncSvc, clr, ResultNotChecked},
		"not checked and clear":           {nc, clr, ResultNotChecked},
		"member admin and not checked":    {member, nc, ResultAdmin},
		"member admin and svc admin":      {member, svc, ResultAdmin},
		"member admin and clear":          {member, clr, ResultAdmin},
		"svc admin, not checked with svc": {svc, ncSvc, ResultNotChecked},
	} {
		f := sampleAdmin()
		f.Policy.AdminPart = part(ResultClear, nil, nil)
		f.Policy.Reported = nil
		f.Policy.Scan = AdminScan{Verdict: ScanClean}                              // a clear policy part says it over a clean scan,
		f.Policy.Rules, f.Policy.Build = AdminRules{Verdict: RulesNone}, testBuild // rules that matter to none, and a build
		f.Policy.BootID, f.Policy.Written = testBootID, 1                          // and the stamps
		f.Parts = AdminParts{Groups: clr, Kubernetes: clr, Pam: clr, Snapd: c.a, Sudo: c.b}
		if got := f.Merge(); got != c.want {
			t.Errorf("%s: %s", name, got)
		}
		f.Parts.Snapd, f.Parts.Sudo = c.b, c.a // in either order
		if got := f.Merge(); got != c.want {
			t.Errorf("%s, swapped: %s", name, got)
		}
		f.Result = f.Merge()
		if _, err := f.Marshal(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// What a part may hold follows the same ranking.
func TestAdminPartValidity(t *testing.T) {
	for name, c := range map[string]struct {
		p  AdminPart
		ok bool
	}{
		"clear":                               {part(ResultClear, nil, nil), true},
		"clear with a reason":                 {part(ResultClear, []string{"x"}, nil), false},
		"clear with a not-checked code":       {part(ResultClear, nil, []string{"x"}), false},
		"admin with a member reason":          {part(ResultAdmin, []string{"sudo_nopasswd"}, nil), true},
		"admin with a service reason":         {part(ResultAdmin, []string{"svc_group"}, nil), true},
		"admin with no reason":                {part(ResultAdmin, nil, nil), false},
		"admin with a not-checked code":       {part(ResultAdmin, []string{"sudo_nopasswd"}, []string{"x"}), false},
		"not checked":                         {part(ResultNotChecked, nil, []string{"x"}), true},
		"not checked with a service reason":   {part(ResultNotChecked, []string{"svc_group"}, []string{"x"}), true},
		"not checked with a member reason":    {part(ResultNotChecked, []string{"sudo_nopasswd"}, []string{"x"}), false},
		"not checked with a mixed reason set": {part(ResultNotChecked, []string{"svc_group", "uid_zero"}, []string{"x"}), false},
		"not checked with no code":            {part(ResultNotChecked, []string{"svc_group"}, nil), false},
	} {
		if got := c.p.valid(); got != c.ok {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// The file's size is limited when it is written too.
func TestAdminMarshalLimit(t *testing.T) {
	f := sampleAdmin()
	f.Policy.Files = nil
	// About 1.2 MiB in 300 files, each within the limits.
	for i := 0; i < 300; i++ {
		f.Policy.Files = append(f.Policy.Files, FileDigest{Path: "/" + strings.Repeat("a", maxAdminPathLen-8) + jsonInt(1000+i), Digest: hexD})
	}
	if _, err := f.Marshal(); err == nil {
		t.Fatal("a file over 1 MiB was written")
	}
	f.Policy.Files = f.Policy.Files[:100]
	if _, err := f.Marshal(); err != nil {
		t.Fatalf("under the limit: %v", err)
	}
}

// A clear part holding not-checked codes, and the missing M.
func TestAdminValidateMore(t *testing.T) {
	f := sampleAdmin()
	f.Parts.Snapd = AdminPart{Made: 1, Result: ResultClear, NotChecked: []string{"x"}}
	f.Result = f.Merge()
	if _, err := f.Marshal(); err == nil {
		t.Error("a clear part with a not-checked code written")
	}
	g := withRules(AdminRules{Verdict: RulesNone})
	g.Policy.M = ""
	if _, err := g.Marshal(); err == nil {
		t.Error("none without M written")
	}
	g.Policy.Rules = UndecidedRules("polkitscan:read")
	if _, err := g.Marshal(); err != nil {
		t.Errorf("undecided without M: %v", err)
	}
	h := sampleAdmin()
	h.Policy.AdminPart = AdminPart{Made: 1, Result: ResultClear}
	h.Policy.M = ""
	h.Result = h.Merge()
	if _, err := h.Marshal(); err == nil {
		t.Error("a clear policy with no M written")
	}
}

// The policy part's detail for policycheck:rule_reaches_process: the safe
// text of ReachDetail, with the code, in a not-checked part, and left out
// when empty (so no byte of an ordinary file changes).
func TestAdminPolicyDetail(t *testing.T) {
	plain := string(mustMarshal(t, sampleAdmin()))
	if strings.Contains(plain, `"detail"`) {
		t.Fatalf("an empty detail is written: %s", plain)
	}
	if CodePolicyRuleReachesProcess != "policycheck:rule_reaches_process" || !codeRE.MatchString(CodePolicyRuleReachesProcess) {
		t.Fatalf("the code %q", CodePolicyRuleReachesProcess)
	}
	with := func(detail string, nc ...string) AdminFile {
		f := sampleAdmin()
		f.Policy.NotChecked = nc
		f.Policy.Detail = detail
		return f
	}
	good := with(ReachDetail("/usr/share/polkit-1/rules.d/50-a.rules", 12), CodePolicyRuleReachesProcess, "external:policycheck")
	b := mustMarshal(t, good)
	if !strings.Contains(string(b), `"detail":"/usr/share/polkit-1/rules.d/50-a.rules:12"`) {
		t.Errorf("%s", b)
	}
	if f, err := ParseAdmin(b); err != nil || f.Policy.Detail != good.Policy.Detail {
		t.Errorf("%+v %v", f.Policy, err)
	}
	// a file-level reason: the path alone
	if _, err := with("/etc/polkit-1/rules.d/.a.rules", CodePolicyRuleReachesProcess).Marshal(); err != nil {
		t.Error(err)
	}
	for name, f := range map[string]AdminFile{
		"unsafe bytes":      with("/etc/a\nb.rules:1", CodePolicyRuleReachesProcess),
		"a quote":           with(`/etc/a".rules:1`, CodePolicyRuleReachesProcess),
		"too long":          with(strings.Repeat("a", MaxDetail+1), CodePolicyRuleReachesProcess),
		"another code":      with("/etc/a.rules:1", "external:policycheck"),
		"no codes at all":   with("/etc/a.rules:1"),
		"the checker's one": with("/etc/a.rules:1", CodeRuleReachesProcess),
	} {
		if _, err := f.Marshal(); err == nil {
			t.Errorf("%s: written", name)
		}
	}
	// not in a clear or admin part
	clear := sampleAdmin()
	clear.Policy = AdminPolicy{AdminPart: AdminPart{Result: ResultClear}, D: hexD, M: hexD, Subgid: hexD, Nsswitch: hexD,
		Scan: AdminScan{Verdict: ScanClean}, Detail: "/etc/a.rules:1"}
	if _, err := clear.Marshal(); err == nil {
		t.Error("a detail in a clear part")
	}
	// and read back only canonically: a detail in other bytes is refused
	if _, err := ParseAdmin([]byte(strings.Replace(string(b), `"detail":"/usr`, `"detail" : "/usr`, 1))); err == nil {
		t.Error("a non-canonical detail was read")
	}
}

// The detail of pkg_locked is the lock file that was held, one of the fixed
// list exactly: written beside the code, read back, and refused for any other
// text or beside another code.
func TestAdminPolicyDetailPkgLocked(t *testing.T) {
	const locked = "pkg_locked" // the code is the checker's on Linux (locked)
	with := func(detail string, nc ...string) AdminFile {
		f := sampleAdmin()
		f.Policy.NotChecked = nc
		f.Policy.Detail = detail
		return f
	}
	for _, file := range PkgLockFiles {
		f := with(file, locked, "external:policycheck")
		b := mustMarshal(t, f)
		if !strings.Contains(string(b), `"detail":"`+file+`"`) {
			t.Errorf("%s: %s", file, b)
		}
		if g, err := ParseAdmin(b); err != nil || g.Policy.Detail != file {
			t.Errorf("%s: %v", file, err)
		}
	}
	// the exact bytes of the part
	b := string(mustMarshal(t, with("/var/lib/dpkg/lock-frontend", locked)))
	if !strings.Contains(b, `"not_checked":["pkg_locked"],`) || !strings.Contains(b, `"detail":"/var/lib/dpkg/lock-frontend"`) {
		t.Errorf("%s", b)
	}
	if len(PkgLockFiles) != 5 || PkgLockDetail("/var/lib/pacman/db.lck") == "" || PkgLockDetail("/var/lib/pacman2/db.lck") != "" ||
		PkgLockDetail("/var/lib/dpkg/lock-frontend ") != "" || PkgLockDetail("") != "" {
		t.Errorf("the list: %v", PkgLockFiles)
	}
	for name, f := range map[string]AdminFile{
		"a path outside the list":     with("/var/lib/pacman2/db.lck", locked),
		"a text":                      with("busy", locked),
		"a rule path":                 with("/etc/a.rules:1", locked),
		"a lock file, another code":   with("/var/lib/dpkg/lock", "external:policycheck"),
		"a lock file, no codes":       with("/var/lib/dpkg/lock"),
		"a lock file, the checker's ": with("/var/lib/dpkg/lock", CodeRuleReachesProcess),
	} {
		if _, err := f.Marshal(); err == nil {
			t.Errorf("%s: written", name)
		}
	}
	// the other two codes still take their free text beside pkg_locked
	if _, err := with("/etc/polkit-1/rules.d/a.rules:3", locked, CodePolicyRuleReachesProcess).Marshal(); err != nil {
		t.Error(err)
	}
	// not in a clear part
	clear := sampleAdmin()
	clear.Policy = AdminPolicy{AdminPart: AdminPart{Result: ResultClear}, D: hexD, M: hexD, Subgid: hexD, Nsswitch: hexD,
		Scan: AdminScan{Verdict: ScanClean}, Detail: "/var/lib/dpkg/lock"}
	if _, err := clear.Marshal(); err == nil {
		t.Error("a lock file in a clear part")
	}
}

// The build of the policy part: a clear part holds one; where there is one it
// is printable ASCII of at most maxBuildLen bytes, in any part.
func TestAdminBuildRules(t *testing.T) {
	for name, c := range map[string]struct {
		build string
		clear bool
		ok    bool
	}{
		"clear with a build":        {"v1.2.3/abc", true, true},
		"clear with spaces":         {"v 1/a b", true, true},
		"clear at the limit":        {strings.Repeat("x", maxBuildLen), true, true},
		"clear over the limit":      {strings.Repeat("x", maxBuildLen+1), true, false},
		"clear with no build":       {"", true, false},
		"clear with a newline":      {"v1\nx", true, false},
		"clear with a tab":          {"v1\tx", true, false},
		"clear with a DEL":          {"v1\x7fx", true, false},
		"clear with a non-ASCII":    {"v1/é", true, false},
		"not clear with no build":   {"", false, true},
		"not clear with a build":    {"v1/abc", false, true},
		"not clear, a bad build":    {"v1\n", false, false},
		"not clear over the limit":  {strings.Repeat("x", maxBuildLen+1), false, false},
		"not clear with a non-UTF8": {"v1\xff", false, false},
	} {
		f := allClear(AdminScan{Verdict: ScanClean})
		if !c.clear {
			f.Policy.AdminPart = AdminPart{Made: 9, Result: ResultNotChecked, NotChecked: []string{CodePolicyBuild}}
			f.Result = ResultNotChecked
		}
		f.Policy.Build = c.build
		b, err := f.Marshal()
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err == nil {
			if got, err := ParseAdmin(b); err != nil || got.Policy.Build != c.build {
				t.Errorf("%s: read back %v", name, err)
			}
		}
	}
	// "build" is a field of its own, in the canonical form
	b := mustMarshal(t, allClear(AdminScan{Verdict: ScanClean}))
	if !strings.Contains(string(b), `"groupsrc":"`+hexD+`","build":"`+testBuild+`","files":`) {
		t.Errorf("%s", b)
	}
	// a file with the field missing, or in another case, is refused
	for name, s := range map[string]string{
		"missing":     strings.Replace(string(b), `"build":"`+testBuild+`",`, ``, 1),
		"capitalized": strings.Replace(string(b), `"build"`, `"Build"`, 1),
		"repeated":    strings.Replace(string(b), `"build":"`+testBuild+`",`, `"build":"`+testBuild+`","build":"`+testBuild+`",`, 1),
	} {
		if _, err := ParseAdmin([]byte(s)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

var rulesFoundSample = AdminRules{Verdict: RulesFound, Reason: "polkitscan:absence_grant"}

// Completed and StandsInClear are two questions. Completed is whether the
// scan ran to its end (the base adds the reach code, with its file, for every
// completed scan); StandsInClear is the closed list of pairs a clear part may
// hold. The first is wider on purpose: an untrusted file is completed and
// never stands in a clear part.
func TestAdminRulesCompletedAndStandsInClear(t *testing.T) {
	for name, c := range map[string]struct {
		r            AdminRules
		done, stands bool
	}{
		"none":                    {AdminRules{Verdict: RulesNone}, true, true},
		"none with a reason":      {AdminRules{Verdict: RulesNone, Reason: "polkitscan:clear"}, true, false},
		"found, absence grant":    {AdminRules{Verdict: RulesFound, Reason: "polkitscan:absence_grant"}, true, true},
		"found, early return":     {AdminRules{Verdict: RulesFound, Reason: "polkitscan:early_return"}, true, true},
		"found, clear":            {AdminRules{Verdict: RulesFound, Reason: "polkitscan:clear"}, true, false},
		"found, parse":            {AdminRules{Verdict: RulesFound, Reason: "polkitscan:parse"}, true, false},
		"undecided, parse":        {UndecidedRules("polkitscan:parse"), true, true},
		"undecided, neg_group":    {UndecidedRules("polkitscan:neg_group"), true, true},
		"undecided, untrusted":    {UndecidedRules("polkitscan:untrusted"), true, false},
		"undecided, gone":         {UndecidedRules("polkitscan:gone"), true, false},
		"undecided, read":         {UndecidedRules("polkitscan:read"), true, false},
		"undecided, encoding":     {UndecidedRules("polkitscan:encoding"), true, false},
		"undecided, hidden_name":  {UndecidedRules("polkitscan:hidden_name"), true, false},
		"undecided, a new reason": {UndecidedRules("polkitscan:brand_new"), true, false},
		"undecided, internal":     {UndecidedRules("polkitscan:internal"), false, false},
		"not read":                {UndecidedRules(RulesReasonUnset), false, false},
		"no digest":               {UndecidedRules(RulesReasonNoDigest), false, false},
		"changed":                 {UndecidedRules(RulesReasonChanged), false, false},
		"canceled":                {UndecidedRules(RulesReasonCanceled), false, false},
		"unrecordable":            {UndecidedRules(RulesReasonUnrecordable), false, false},
		"found, with an external": {AdminRules{Verdict: RulesFound, Reason: "external:x"}, false, false},
		"no verdict":              {AdminRules{}, false, false},
	} {
		if got := c.r.Completed(); got != c.done {
			t.Errorf("%s: Completed %v", name, got)
		}
		if got := c.r.StandsInClear(); got != c.stands {
			t.Errorf("%s: StandsInClear %v", name, got)
		}
		f := allClear(AdminScan{Verdict: ScanClean})
		f.Policy.Rules = c.r
		if _, err := f.Marshal(); (err == nil) != c.stands {
			t.Errorf("%s: a clear part over it: %v", name, err)
		}
	}
}

// Every reason the scan of the rules has is sorted: on the closed list of a
// clear part or not. The reasons are read from the scan's own source, so a new
// one is refused (and this test fails) until someone decides which it is.
func TestEveryScanReasonIsSortedForClear(t *testing.T) {
	src, err := os.ReadFile("../polkitscan/scan.go")
	if err != nil {
		t.Fatal(err)
	}
	onList := map[string]bool{}
	for _, r := range clearFoundReasons {
		onList[r] = true
	}
	for _, r := range clearUndecidedReasons {
		onList[r] = true
	}
	// none's reasons, which the record drops; reach-only reasons; and every
	// reason about a file or folder that was not read or trusted, about the
	// scan itself, or a file's bytes rather than its rules
	notOnList := map[string]bool{
		"polkitscan:clear": true, "polkitscan:own_file": true, "polkitscan:not_loaded": true,
		"polkitscan:gone": true, "polkitscan:untrusted": true, "polkitscan:too_large": true,
		"polkitscan:too_many": true, "polkitscan:not_regular": true, "polkitscan:symlink": true,
		"polkitscan:read": true, "polkitscan:internal": true, "polkitscan:hidden_name": true,
		"polkitscan:encoding": true, "polkitscan:system_unit": true, "polkitscan:no_new_privileges": true,
	}
	seen := 0
	for _, m := range regexp.MustCompile(`Reason[A-Za-z]*\s+Reason = "(polkitscan:[a-z_]+)"`).FindAllStringSubmatch(string(src), -1) {
		seen++
		r := m[1]
		if onList[r] == notOnList[r] {
			t.Errorf("%s: on the list %v and on the excluded list %v; it must be on exactly one", r, onList[r], notOnList[r])
		}
	}
	if seen < 30 || seen != len(onList)+len(notOnList) {
		t.Errorf("%d reasons in the scan, %d on the two lists", seen, len(onList)+len(notOnList))
	}
}

// A clear part holds both stamps and every digest, the group sources' among
// them.
func TestAdminClearNeedsStampsAndDigests(t *testing.T) {
	for name, mut := range map[string]func(*AdminPolicy){
		"no boot id":           func(p *AdminPolicy) { p.BootID = "" },
		"no written time":      func(p *AdminPolicy) { p.Written = 0 },
		"no group sources":     func(p *AdminPolicy) { p.GroupSrc = "" },
		"no D":                 func(p *AdminPolicy) { p.D = "" },
		"no M":                 func(p *AdminPolicy) { p.M = "" },
		"no subgid digest":     func(p *AdminPolicy) { p.Subgid = "" },
		"no nsswitch digest":   func(p *AdminPolicy) { p.Nsswitch = "" },
		"a scan that overlaps": func(p *AdminPolicy) { p.Scan = AdminScan{Verdict: ScanOverlap, Reason: ScanReasonOverlap} },
	} {
		f := allClear(AdminScan{Verdict: ScanClean})
		mut(&f.Policy)
		if _, err := f.Marshal(); err == nil {
			t.Errorf("%s: a clear part written", name)
		}
	}
	if _, err := allClear(AdminScan{Verdict: ScanClean}).Marshal(); err != nil {
		t.Fatal(err)
	}
}
