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

	good := string(mustMarshal(t, withScan(AdminScan{Verdict: ScanOverlap, Reason: ScanReasonOverlap})))
	for name, text := range map[string]string{
		"the field missing":  strings.Replace(good, `,"subgid_scan":{"verdict":"overlap","reason":"external:subgid_overlap"}`, ``, 1),
		"the reason missing": strings.Replace(good, `,"reason":"external:subgid_overlap"`, ``, 1),
		"an unknown field":   strings.Replace(good, `"subgid_scan":{`, `"subgid_scan":{"x":1,`, 1),
		"clean with a reason": strings.Replace(good, `"verdict":"overlap","reason":"external:subgid_overlap"`,
			`"verdict":"clean","reason":"external:subgid_overlap"`, 1),
		"a string":    strings.Replace(good, `{"verdict":"overlap","reason":"external:subgid_overlap"}`, `"overlap"`, 1),
		"null":        strings.Replace(good, `{"verdict":"overlap","reason":"external:subgid_overlap"}`, `null`, 1),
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
	return f
}
