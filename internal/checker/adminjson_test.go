package checker

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const hexD = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func clearPart() AdminPart { return AdminPart{Made: 5, Result: ResultClear} }

// A valid file with every kind of content.
func sampleAdmin() AdminFile {
	f := AdminFile{V: 1, Made: 9, Result: ResultAdmin}
	f.Policy = AdminPolicy{
		AdminPart: AdminPart{Made: 9, Result: ResultNotChecked, NotChecked: []string{"external:policycheck", "checker:no_digest"}, Reported: []string{"x"}},
		D:         hexD, Subgid: hexD, Nsswitch: hexD,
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

// The merge never says clear for what is not checked.
func TestAdminMerge(t *testing.T) {
	f := sampleAdmin()
	for _, c := range []struct {
		policy, sudo, want string
	}{
		{ResultClear, ResultClear, ResultClear},
		{ResultNotChecked, ResultClear, ResultNotChecked},
		{ResultClear, ResultNotChecked, ResultNotChecked},
		{ResultNotChecked, ResultAdmin, ResultAdmin},
		{ResultAdmin, ResultNotChecked, ResultAdmin},
	} {
		f.Policy.Result, f.Parts.Sudo.Result = c.policy, c.sudo
		if got := f.Merge(); got != c.want {
			t.Errorf("%v: %s", c, got)
		}
	}
}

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
}
