package checker

import (
	"strings"
	"testing"
)

func withScan(s AdminScan) AdminFile {
	f := sampleAdmin()
	f.Policy.Scan = s
	return f
}

func TestAdminScanRoundTrip(t *testing.T) {
	for _, s := range []AdminScan{
		{Verdict: ScanClean},
		{Verdict: ScanOverlap, Reason: ScanReasonOverlap},
		UndecidedScan(ScanReasonGetent),
		UndecidedScan(ScanReasonChanged),
		UndecidedScan(RulesReasonUnrecordable),
	} {
		b := mustMarshal(t, withScan(s))
		f, err := ParseAdmin(b)
		if err != nil || f.Policy.Scan != s {
			t.Fatalf("%+v: %v %+v", s, err, f.Policy.Scan)
		}
		if !strings.Contains(string(b), `"subgid_scan":{"verdict":"`+s.Verdict+`"`) {
			t.Fatalf("not in the file: %s", b)
		}
	}
	// A value that was never set is not a verdict.
	f, err := ParseAdmin(mustMarshal(t, sampleAdmin()))
	if err != nil || f.Policy.Scan != UndecidedScan(ScanReasonUnset) {
		t.Fatalf("%v %+v", err, f.Policy.Scan)
	}
}

func TestAdminScanRefusals(t *testing.T) {
	for name, s := range map[string]AdminScan{
		"an unknown verdict":         {Verdict: "maybe", Reason: "external:subgid_getent"},
		"no verdict":                 {Reason: "external:subgid_getent"},
		"a reason on clean":          {Verdict: ScanClean, Reason: "external:x"},
		"overlap without a reason":   {Verdict: ScanOverlap},
		"undecided without a reason": {Verdict: ScanUndecided},
		"a reason that is text":      {Verdict: ScanOverlap, Reason: "group wheel"},
		"a reason of another family": {Verdict: ScanOverlap, Reason: "other:subgid"},
		"a reason in capitals":       {Verdict: ScanUndecided, Reason: "external:Subgid"},
		"a reason with a path":       {Verdict: ScanUndecided, Reason: "external:../x"},
		"a trailing line break":      {Verdict: ScanUndecided, Reason: "external:subgid_getent\n"},
	} {
		if _, err := withScan(s).Marshal(); err == nil {
			t.Errorf("%s: written", name)
		}
	}
	// A verdict other than undecided needs the two digests it was read under.
	for _, s := range []AdminScan{{Verdict: ScanClean}, {Verdict: ScanOverlap, Reason: ScanReasonOverlap}} {
		for _, clear := range []func(*AdminFile){func(f *AdminFile) { f.Policy.Subgid = "" }, func(f *AdminFile) { f.Policy.Nsswitch = "" }} {
			f := withScan(s)
			clear(&f)
			if _, err := f.Marshal(); err == nil {
				t.Errorf("%s without a digest written", s.Verdict)
			}
		}
	}
	f := withScan(UndecidedScan(ScanReasonNoDigest))
	f.Policy.Subgid, f.Policy.Nsswitch = "", ""
	if _, err := f.Marshal(); err != nil {
		t.Errorf("undecided without digests: %v", err)
	}
	// A policy that says clear says it over a clean scan only.
	for _, s := range []AdminScan{{Verdict: ScanOverlap, Reason: ScanReasonOverlap}, UndecidedScan(ScanReasonGetent)} {
		f := allClear(s)
		if _, err := f.Marshal(); err == nil {
			t.Errorf("clear over %+v written", s)
		}
	}
	if _, err := allClear(AdminScan{Verdict: ScanClean}).Marshal(); err != nil {
		t.Errorf("clear over a clean scan: %v", err)
	}

	// The ranges: canonical text for a clean scan (none is valid), nothing
	// for an overlap or an undecided.
	for _, r := range []string{"", "1:2", "524288:65536", "1:2,5:1,100:7"} {
		b := mustMarshal(t, withScan(AdminScan{Verdict: ScanClean, Ranges: r}))
		if f, err := ParseAdmin(b); err != nil || f.Policy.Scan.Ranges != r || !strings.Contains(string(b), `"ranges":"`+r+`"`) {
			t.Errorf("%q: %v", r, err)
		}
	}
	for name, s := range map[string]AdminScan{
		"unsorted":               {Verdict: ScanClean, Ranges: "5:1,1:2"},
		"overlapping":            {Verdict: ScanClean, Ranges: "1:5,3:5"},
		"touching, not merged":   {Verdict: ScanClean, Ranges: "1:5,6:5"},
		"a count of 0":           {Verdict: ScanClean, Ranges: "1:0"},
		"a leading zero":         {Verdict: ScanClean, Ranges: "01:5"},
		"a space":                {Verdict: ScanClean, Ranges: "1:5, 9:1"},
		"a trailing comma":       {Verdict: ScanClean, Ranges: "1:5,"},
		"three numbers":          {Verdict: ScanClean, Ranges: "1:5:6"},
		"past the highest gid":   {Verdict: ScanClean, Ranges: "4294967295:2"},
		"ranges on an overlap":   {Verdict: ScanOverlap, Reason: ScanReasonOverlap, Ranges: "1:2"},
		"ranges on an undecided": {Verdict: ScanUndecided, Reason: ScanReasonGetent, Ranges: "1:2"},
	} {
		if _, err := withScan(s).Marshal(); err == nil {
			t.Errorf("%s: written", name)
		}
	}

	good := string(mustMarshal(t, withScan(AdminScan{Verdict: ScanOverlap, Reason: ScanReasonOverlap})))
	for name, text := range map[string]string{
		"the field missing":    strings.Replace(good, `,"subgid_scan":{"verdict":"overlap","reason":"external:subgid_overlap","ranges":""}`, ``, 1),
		"the ranges missing":   strings.Replace(good, `,"ranges":""`, ``, 1),
		"ranges on an overlap": strings.Replace(good, `"ranges":""`, `"ranges":"1:2"`, 1),
		"the reason missing":   strings.Replace(good, `,"reason":"external:subgid_overlap"`, ``, 1),
		"an unknown field":     strings.Replace(good, `"subgid_scan":{`, `"subgid_scan":{"x":1,`, 1),
		"clean with a reason": strings.Replace(good, `"verdict":"overlap","reason":"external:subgid_overlap"`,
			`"verdict":"clean","reason":"external:subgid_overlap"`, 1),
		"a string":    strings.Replace(good, `{"verdict":"overlap","reason":"external:subgid_overlap","ranges":""}`, `"overlap"`, 1),
		"null":        strings.Replace(good, `{"verdict":"overlap","reason":"external:subgid_overlap","ranges":""}`, `null`, 1),
		"capitalized": strings.Replace(good, `"subgid_scan"`, `"Subgid_scan"`, 1),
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

// allClear is a file whose every part is clear, with the given scan.
func allClear(s AdminScan) AdminFile {
	f := sampleAdmin()
	f.Result = ResultClear
	f.Policy.AdminPart = AdminPart{Made: 9, Result: ResultClear}
	f.Parts.Sudo = clearPart()
	f.Policy.Scan = s
	f.Policy.Rules, f.Policy.Build = AdminRules{Verdict: RulesNone}, testBuild
	f.Policy.BootID, f.Policy.Written = testBootID, 1
	return f
}
