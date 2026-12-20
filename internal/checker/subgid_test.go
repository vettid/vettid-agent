package checker

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

const passwdText = "root:x:0:0:r:/root:/bin/sh\n" +
	"alice:x:1000:1000:a:/home/alice:/bin/sh\n" +
	"alias:x:1000:1000:a:/home/alice:/bin/sh\n" +
	"bob:x:1001:1001:b:/home/bob:/bin/sh\n" +
	"dup:x:1001:1001:b:/home/bob:/bin/sh\n" +
	"dup:x:1000:1000:c:/home/c:/bin/sh\n"

func accounts(t *testing.T) *admincheck.Accounts {
	t.Helper()
	a, err := admincheck.ParseAccounts(passwdText, "")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// Which lines are the member's, as newgidmap counts them: by name, by uid, by
// another account name with the member's uid.
func TestMemberRangesWhoseLine(t *testing.T) {
	acc := accounts(t)
	for name, c := range map[string]struct {
		file string
		want []SubRange
	}{
		"by name":                        {"alice:100000:65536\n", []SubRange{{100000, 65536}}},
		"by uid":                         {"1000:100000:10\n", []SubRange{{100000, 10}}},
		"by another name with the uid":   {"alias:200000:5\n", []SubRange{{200000, 5}}},
		"all three, in file order":       {"alice:100:1\n1000:200:1\nalias:300:1\n", []SubRange{{100, 1}, {200, 1}, {300, 1}}},
		"another member's line":          {"bob:100000:65536\n", nil},
		"another member's line by uid":   {"1001:100000:65536\n", nil},
		"a name known to nobody":         {"carol:100000:65536\n", nil},
		"a name that is a uid of nobody": {"4242:100000:65536\n", nil},
		// "dup" is listed first for uid 1001, as getpwnam gives it, so it is
		// bob's, though a later entry has the member's uid.
		"a name whose first entry is another uid": {"dup:100000:65536\n", nil},
		"blank lines and comments":                {"\n# alice:x:y\n\nalice:100:7\n", []SubRange{{100, 7}}},
		"an empty file":                           {"", nil},
		"the highest range":                       {"alice:4294967294:2\n", []SubRange{{4294967294, 2}}},
		"a name in other case is another":         {"Alice:100:1\n", nil},
	} {
		got, err := MemberRanges([]byte(c.file), acc, 1000)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v %v, want %v", name, got, err, c.want)
		}
	}
}

// A line of the member's that isn't exactly name:start:count in plain decimals
// is an error with the syntax reason.
func TestMemberRangesRefusesBadLines(t *testing.T) {
	acc := accounts(t)
	for name, line := range map[string]string{
		"a leading zero in the start": "alice:0100:5",
		"a leading zero in the count": "alice:100:05",
		"a double zero":               "alice:00:5",
		"a plus sign":                 "alice:+100:5",
		"a minus sign":                "alice:100:-5",
		"spaces in the start":         "alice: 100:5",
		"a space after the count":     "alice:100:5 ",
		"a carriage return":           "alice:100:5\r",
		"a hex number":                "alice:0x10:5",
		"letters":                     "alice:a:b",
		"an empty start":              "alice::5",
		"an empty count":              "alice:100:",
		"two fields":                  "alice:100",
		"one field":                   "alice",
		"four fields":                 "alice:100:5:1",
		"four fields, the last empty": "alice:100:5:",
		"by uid, two fields":          "1000:100",
		"by uid, four fields":         "1000:100:5:6",
		"by alias, a sign":            "alias:+1:5",
		"a number of eleven digits":   "alice:10000000000:5",
		"past the highest gid":        "alice:4294967295:2",
		"a count that is too large":   "alice:1:4294967296",
		"a count past 32 bits":        "alice:1:99999999999",
		"a decimal point":             "alice:1.0:5",
		"a thousands separator":       "alice:1,000:5",
		"a unicode digit":             "alice:١٠٠:5",
	} {
		_, err := MemberRanges([]byte("bob:1:1\n"+line+"\n"), acc, 1000)
		var se *SubgidError
		if !errors.As(err, &se) || se.Reason != ScanReasonSyntax {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A NUL anywhere, even in another's line, is refused.
	if _, err := MemberRanges([]byte("bob:1:1\x00\nalice:100:5\n"), acc, 1000); err == nil {
		t.Error("a NUL byte accepted")
	}
	// A good line after a bad one is not reached: the file is refused whole.
	if r, err := MemberRanges([]byte("alice:0100:5\nalice:100:5\n"), acc, 1000); err == nil || r != nil {
		t.Errorf("%v %v", r, err)
	}
}

// A file with a line to judge and a member the account file doesn't hold is
// an error, but a file with nothing to judge is not.
func TestMemberRangesNeedsTheMember(t *testing.T) {
	acc := accounts(t)
	if _, err := MemberRanges([]byte("alice:100:5\n"), acc, 4242); err == nil {
		t.Error("an unknown member accepted")
	}
	if _, err := MemberRanges([]byte("alice:100:5\n"), nil, 1000); err == nil {
		t.Error("no account file accepted")
	}
	if r, err := MemberRanges([]byte("# nothing\n\n"), nil, 1000); err != nil || r != nil {
		t.Errorf("%v %v", r, err)
	}
}

func TestMergeRanges(t *testing.T) {
	for name, c := range map[string]struct{ in, want []SubRange }{
		"none":             {nil, nil},
		"one":              {[]SubRange{{10, 5}}, []SubRange{{10, 5}}},
		"disjoint, sorted": {[]SubRange{{30, 5}, {10, 5}}, []SubRange{{10, 5}, {30, 5}}},
		"touching":         {[]SubRange{{10, 5}, {15, 5}}, []SubRange{{10, 10}}},
		"overlapping":      {[]SubRange{{10, 10}, {15, 10}}, []SubRange{{10, 15}}},
		"contained":        {[]SubRange{{10, 10}, {12, 2}}, []SubRange{{10, 10}}},
		"empty ones leave": {[]SubRange{{10, 0}, {20, 1}}, []SubRange{{20, 1}}},
		"equal":            {[]SubRange{{10, 10}, {10, 10}}, []SubRange{{10, 10}}},
	} {
		in := append([]SubRange(nil), c.in...)
		if got := MergeRanges(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v", name, got)
		}
		if !reflect.DeepEqual(in, c.in) {
			t.Errorf("%s: the input was changed", name)
		}
	}
}

func TestSubRangeHas(t *testing.T) {
	r := SubRange{100, 10}
	for g, want := range map[uint32]bool{99: false, 100: true, 109: true, 110: false} {
		if r.Has(g) != want {
			t.Errorf("%d: %v", g, !want)
		}
	}
	if (SubRange{100, 0}).Has(100) {
		t.Error("an empty range holds a gid")
	}
}

func recorded(sub, nss string, scan AdminScan) AdminPolicy {
	return AdminPolicy{Subgid: sub, Nsswitch: nss, Scan: scan}
}

// The helper accepts the ranges only from a clean verdict under digests that
// still match, and a local group inside a range stops it whatever the file
// says.
func TestDecideSubgid(t *testing.T) {
	ranges := []SubRange{{100000, 65536}, {1000000, 10}}
	clean := AdminScan{Verdict: ScanClean, Ranges: "100000:65536,1000000:10"}
	local := []admincheck.Group{{Name: "wheel", GID: 10}, {Name: "users", GID: 100}}
	for name, c := range map[string]struct {
		rec       AdminPolicy
		sub, nss  string
		local     []admincheck.Group
		accepted  bool
		code      string
		detailHas string
	}{
		"clean, digests match":                   {recorded("a", "b", clean), "a", "b", local, true, "", ""},
		"clean, subgid digest changed":           {recorded("a", "b", clean), "x", "b", local, false, SubgidNotChecked, ""},
		"clean, nsswitch digest changed":         {recorded("a", "b", clean), "a", "x", local, false, SubgidNotChecked, ""},
		"clean, no digest read now":              {recorded("a", "b", clean), "", "b", local, false, SubgidNotChecked, ""},
		"clean, no digest read now (nss)":        {recorded("a", "b", clean), "a", "", local, false, SubgidNotChecked, ""},
		"clean, none recorded, none now":         {recorded("", "", clean), "", "", local, false, SubgidNotChecked, ""},
		"overlap, digests match":                 {recorded("a", "b", AdminScan{Verdict: ScanOverlap, Reason: ScanReasonOverlap}), "a", "b", local, false, SubgidOverlap, ""},
		"undecided, digests match":               {recorded("a", "b", UndecidedScan(ScanReasonGetent)), "a", "b", local, false, SubgidUndecided, ""},
		"unset scan":                             {recorded("a", "b", UndecidedScan(ScanReasonUnset)), "a", "b", local, false, SubgidUndecided, ""},
		"an unknown verdict":                     {recorded("a", "b", AdminScan{Verdict: "fine"}), "a", "b", local, false, SubgidUndecided, ""},
		"no verdict":                             {recorded("a", "b", AdminScan{}), "a", "b", local, false, SubgidUndecided, ""},
		"a local group inside a range":           {recorded("a", "b", clean), "a", "b", []admincheck.Group{{Name: "sssd-mapped", GID: 165535}}, false, SubgidOverlap, "range 100000:65536 holds gid 165535"},
		"a local group in the second":            {recorded("a", "b", clean), "a", "b", []admincheck.Group{{Name: "x", GID: 1000009}}, false, SubgidOverlap, "range 1000000:10 holds gid 1000009, group x"},
		"a local group just outside":             {recorded("a", "b", clean), "a", "b", []admincheck.Group{{Name: "x", GID: 1000010}, {Name: "y", GID: 99999}}, true, "", ""},
		"a local overlap beats a changed digest": {recorded("a", "b", clean), "z", "b", []admincheck.Group{{Name: "x", GID: 100000}}, false, SubgidOverlap, "group x"},
	} {
		acc, code, detail := DecideSubgid(c.rec, c.sub, c.nss, ranges, c.local)
		if code != c.code || (code == "") != c.accepted || (acc != nil) != c.accepted {
			t.Errorf("%s: %v %q", name, acc, code)
			continue
		}
		if c.detailHas != "" && !strings.Contains(detail, c.detailHas) {
			t.Errorf("%s: detail %q", name, detail)
		}
		if c.accepted && !acc.Has(100000) && !acc.Has(165535) || c.accepted && acc.Has(165536) || c.accepted && acc.Has(99999) {
			t.Errorf("%s: accepted %v", name, acc)
		}
		if !c.accepted && detail != "" && c.code != SubgidOverlap {
			t.Errorf("%s: a detail for no overlap: %q", name, detail)
		}
	}
	// With no ranges a clean verdict accepts nothing, and says so.
	acc, code, _ := DecideSubgid(recorded("a", "b", clean), "a", "b", nil, local)
	if code != "" || acc.Has(1) {
		t.Errorf("%v %q", acc, code)
	}
	// The zero value accepts nothing.
	if (SubgidAccept(nil)).Has(0) {
		t.Error("nil accepts")
	}
}

func TestDecideSubgidDetailNamesSafely(t *testing.T) {
	_, _, d := DecideSubgid(recorded("a", "b", AdminScan{Verdict: ScanClean, Ranges: "500:5"}), "a", "b",
		[]SubRange{{500, 5}}, []admincheck.Group{{Name: "bad\nname\x1b[0m", GID: 502}})
	if strings.ContainsAny(d, "\n\x1b") || !strings.Contains(d, "range 500:5 holds gid 502") {
		t.Errorf("%q", d)
	}
}

// The ranges the scan recorded bind what may be accepted: a range the scan
// never saw (an alias added with the member's uid, a changed uid: /etc/passwd
// is under no digest) is "not checked" with both digests unchanged.
func TestDecideSubgidAcceptsOnlyWhatWasScanned(t *testing.T) {
	scanned := AdminScan{Verdict: ScanClean, Ranges: "100000:65536,1000000:10"}
	rec := recorded("a", "b", scanned)
	for name, c := range map[string]struct {
		now  []SubRange
		ok   bool
		want string // the accepted ranges, FormatRanges
	}{
		"the same":                       {[]SubRange{{100000, 65536}, {1000000, 10}}, true, "100000:65536,1000000:10"},
		"a subset: one of two":           {[]SubRange{{1000000, 10}}, true, "1000000:10"},
		"a subset: part of a range":      {[]SubRange{{100100, 50}}, true, "100100:50"},
		"a subset: none":                 {nil, true, ""},
		"a subset in two lines":          {[]SubRange{{100000, 10}, {100010, 10}}, true, "100000:20"},
		"an alias added after the scan":  {[]SubRange{{100000, 65536}, {1000000, 10}, {7000000, 5}}, false, ""},
		"a uid change to another's line": {[]SubRange{{7000000, 5}}, false, ""},
		"one gid more":                   {[]SubRange{{100000, 65537}}, false, ""},
		"one gid before":                 {[]SubRange{{99999, 65536}}, false, ""},
		"spanning the gap between":       {[]SubRange{{165000, 900000}}, false, ""},
	} {
		acc, code, _ := DecideSubgid(rec, "a", "b", c.now, nil)
		if c.ok != (code == "") || (!c.ok && code != SubgidNotChecked) || (c.ok && FormatRanges(acc) != c.want) || (!c.ok && acc != nil) {
			t.Errorf("%s: %v %q", name, acc, code)
		}
	}
	// A recorded text that is not canonical accepts nothing.
	for _, bad := range []string{"1:2,", "b:2", "1:0", "5:5,1:2", "1:5,3:5", "1:5,6:5", "01:5", "1:5 ", "1:2:3", "4294967295:2"} {
		acc, code, _ := DecideSubgid(recorded("a", "b", AdminScan{Verdict: ScanClean, Ranges: bad}), "a", "b", []SubRange{{1, 1}}, nil)
		if code != SubgidNotChecked || acc != nil {
			t.Errorf("%q: %v %q", bad, acc, code)
		}
	}
	// A clean scan of no ranges accepts none.
	acc, code, _ := DecideSubgid(recorded("a", "b", AdminScan{Verdict: ScanClean}), "a", "b", []SubRange{{1, 1}}, nil)
	if code != SubgidNotChecked || acc != nil {
		t.Errorf("%v %q", acc, code)
	}
}

func TestRangesText(t *testing.T) {
	if got := FormatRanges([]SubRange{{30, 5}, {10, 5}, {15, 5}, {10, 0}}); got != "10:10,30:5" {
		t.Error(got)
	}
	if FormatRanges(nil) != "" {
		t.Error("none")
	}
	for _, s := range []string{"", "1:1", "10:10,30:5", "0:4294967296"} {
		if r, ok := ParseRanges(s); !ok || FormatRanges(r) != s {
			t.Errorf("%q: %v %v", s, r, ok)
		}
	}
	if r, ok := ParseRanges("1:4294967296"); ok {
		t.Errorf("past the highest gid: %v", r)
	}
}

// A member that /etc/passwd lacks, with another's line the only one: nothing
// can be told of whose lines they are, so it fails closed.
func TestMemberRangesMissingMemberWithOnlyOthersLines(t *testing.T) {
	if _, err := MemberRanges([]byte("bob:100:5\n"), accounts(t), 4242); err == nil {
		t.Error("accepted")
	}
}

// The allowlist is over the whole file: anything outside it, in the member's
// line or another's, makes the file an error (the whole file is "could not
// check").
func TestMemberRangesAllowlistRefusesTheWholeFile(t *testing.T) {
	acc := accounts(t)
	long := func(n int) string { return "# " + strings.Repeat("x", n-3) + "\n" } // n bytes with the newline
	for name, file := range map[string]string{
		// 1: a count of 0 (shadow before 4.20 reads it as every gid)
		"the member's count of 0":         "alice:0:0\n",
		"the member's count of 0 by uid":  "1000:5:0\n",
		"another's count of 0":            "bob:100:0\n",
		"a count of 0 beside a good line": "alice:100:5\nalice:100:0\n",
		"a count of 00":                   "alice:100:00\n",
		// 2: owner spellings that shadow 4.20.5 reads as uids
		"a uid with a leading zero":       "01000:100:5\n",
		"a uid with a leading space":      " 1000:100:5\n",
		"a uid after a tab":               "\t1000:100:5\n",
		"a uid with a sign and a space":   " +1000:100:5\n",
		"a uid with a plus":               "+1000:100:5\n",
		"a uid with a trailing space":     "1000 :100:5\n",
		"a uid of zero with a tab":        "\t0:100:5\n",
		"a uid in hex":                    "0x3e8:100:5\n",
		"a uid in exponent form":          "1e3:100:5\n",
		"a negative uid":                  "-1000:100:5\n",
		"a uid past 32 bits that wraps":   "4294968296:100:5\n",
		"a unicode digit uid":             "١٠٠٠:100:5\n",
		"an empty owner":                  ":100:5\n",
		"a name with a space":             "al ice:100:5\n",
		"a name that starts with a digit": "1abc:100:5\n",
		"a name with an at sign":          "alice@dom:100:5\n",
		"a name with a backslash":         "DOM\\alice:100:5\n",
		"a name with a non-ASCII letter":  "ålice:100:5\n",
		"a name of 65 bytes":              strings.Repeat("a", 65) + ":100:5\n",
		// other members' lines are judged as well
		"another's bad shape":          "bob:x:y:z:1\n",
		"another's spaced owner":       "alice :100:5\n",
		"another's four fields":        "bob:100:5:1\n",
		"another's two fields":         "bob:100\n",
		"another's line with no colon": "bob\n",
		"another's tab":                "bob:100:5\t\n",
		"another's carriage return":    "bob:100:5\r\n",
		"another's leading zero":       "bob:0100:5\n",
		"a whitespace-only line":       " \n",
		"a tab-only line":              "\t\n",
		"a carriage return only":       "\r\n",
		// comments
		"a comment with leading white space": " # alice:100:5\n",
		"a comment after a tab":              "\t#x\n",
		// 4: the ends of the file and long lines
		"no final newline":                 "alice:100:5",
		"no final newline after a comment": "# c",
		"no final newline after a blank":   "alice:100:5\n\n# x",
		"a line of 1024 bytes":             long(1024),
		"a line of 2000 bytes":             long(2000),
		"a long member line":               "alice:100:5" + strings.Repeat(" ", 1100) + "\n",
		"a NUL in a comment":               "# a\x00b\n",
		// ranges
		"past the highest gid": "bob:4294967295:2\n",
		"a start with a sign":  "bob:+1:2\n",
	} {
		if r, err := MemberRanges([]byte(file), acc, 1000); err == nil {
			t.Errorf("%s: accepted %v", name, r)
		}
	}
	// What stays valid.
	for name, c := range map[string]struct {
		file string
		want string
	}{
		"empty":                       {"", ""},
		"a lone newline":              {"\n", ""},
		"comments and blanks":         {"# a\n\n#b\n", ""},
		"a 1023-byte line":            {long(1023) + "alice:100:5\n", "100:5"},
		"a name with dots and dashes": {"a.b-c_d:100:5\nalice:7:1\n", "7:1"},
		"a machine name":              {"host$:100:5\nalice:7:1\n", "7:1"},
		"a name of 64 bytes":          {strings.Repeat("a", 64) + ":100:5\nalice:7:1\n", "7:1"},
		"upper case is a name":        {"Alice:100:5\nalice:7:1\n", "7:1"},
		"the last gid":                {"alice:4294967294:2\n", "4294967294:2"},
		"the whole space":             {"alice:0:4294967296\n", "0:4294967296"},
		"a comment with spaces":       {"# some words here\nalice:7:1\n", "7:1"},
		"a comment after data":        {"alice:7:1\n# x\n", "7:1"},
	} {
		r, err := MemberRanges([]byte(c.file), acc, 1000)
		if err != nil || FormatRanges(r) != c.want {
			t.Errorf("%s: %v %v", name, r, err)
		}
	}
}

// An all-digit account name that equals a line's owner reads as a uid in one
// reader and a name in another: the file is refused. Without such a line it
// is not an issue.
func TestMemberRangesAllDigitAccountName(t *testing.T) {
	acc, err := admincheck.ParseAccounts(passwdText+"2000:x:2000:2000::/h:/bin/sh\n", "")
	if err != nil {
		t.Fatal(err)
	}
	for name, file := range map[string]string{
		"the name as an owner":       "2000:100:5\n",
		"the name beside a member's": "alice:7:1\n2000:100:5\n",
	} {
		if _, err := MemberRanges([]byte(file), acc, 1000); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if r, err := MemberRanges([]byte("alice:7:1\n"), acc, 1000); err != nil || FormatRanges(r) != "7:1" {
		t.Errorf("%v %v", r, err)
	}
	// An all-digit name that matches no owner is not a problem.
	if r, err := MemberRanges([]byte("1000:7:1\n"), acc, 1000); err != nil || FormatRanges(r) != "7:1" {
		t.Errorf("%v %v", r, err)
	}
}

// A failed read is no acceptance: whatever the recorded verdict says, a
// LoadSubgid or an /etc/group that failed gives SubgidUndecided and none.
func TestDecideSubgidFromFailedReads(t *testing.T) {
	rec := recorded("a", "b", AdminScan{Verdict: ScanClean, Ranges: "100:5"})
	st := SubgidState{Sum: "a", Ranges: []SubRange{{100, 5}}}
	acc, code, _ := DecideSubgidFrom(rec, st, nil, "b", nil, nil)
	if code != "" || !acc.Has(100) {
		t.Fatalf("%v %q", acc, code)
	}
	boom := errors.New("read failed")
	for name, c := range map[string]struct{ loadErr, groupErr error }{
		"a failed load":        {boom, nil},
		"a refused group file": {nil, boom},
		"both":                 {boom, boom},
	} {
		acc, code, _ := DecideSubgidFrom(rec, st, c.loadErr, "b", nil, c.groupErr)
		if code != SubgidUndecided || acc != nil || acc.Has(100) {
			t.Errorf("%s: %v %q", name, acc, code)
		}
	}
	// A failed load carries no state, and a nil list is still "none" to
	// DecideSubgid alone: only the From form is safe.
	if acc, code, _ := DecideSubgidFrom(rec, SubgidState{}, boom, "b", nil, nil); code != SubgidUndecided || acc != nil {
		t.Errorf("%v %q", acc, code)
	}
}
