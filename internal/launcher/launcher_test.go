package launcher

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"strconv"
	"strings"
	"testing"
)

const (
	tLogon = "S-1-5-5-0-123456"
	tSvc   = "S-1-5-80-1-2-3-4-5"
)

// TestListsPinned: the lists are AGENT-SEPARATE-ACCOUNT §3 (b), (c) and
// §2's, character for character.
func TestListsPinned(t *testing.T) {
	for _, c := range []struct{ name, got, want string }{
		{"own token lock", OwnTokenLock(), "D:P(A;;0xf01ff;;;SY)(A;;0x8;;;OW)(A;;0x8;;;BA)"},
		{"program default", ProgramDefaultList(tLogon, tSvc), "D:(A;;GA;;;" + tLogon + ")(A;;GA;;;SY)(A;;0x101001;;;" + tSvc + ")(A;;0x8;;;BA)(A;;0x100000;;;OW)"},
		{"program token", ProgramTokenList(tLogon), "D:P(A;;0xf01ff;;;SY)(A;;0xf01ff;;;" + tLogon + ")(A;;0x8;;;OW)(A;;0x8;;;BA)"},
		{"program process", ProgramProcessList(tLogon, tSvc), "D:P(A;;0x1fffff;;;" + tLogon + ")(A;;0x1fffff;;;SY)(A;;0x101051;;;" + tSvc + ")(A;;0x100000;;;OW)"},
		{"program thread", ProgramThreadList(tLogon, tSvc), "D:P(A;;0x1fffff;;;" + tLogon + ")(A;;0x1fffff;;;SY)(A;;0x100802;;;" + tSvc + ")(A;;0x100800;;;OW)"},
		{"key file", KeyFileList("S-1-5-21-1-2-3-1001"), "D:P(A;;FR;;;S-1-5-21-1-2-3-1001)"},
	} {
		if c.got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, c.got, c.want)
		}
	}
	if ReadOnlyWriteRights != 0xd0156 {
		t.Errorf("ReadOnlyWriteRights = %#x", ReadOnlyWriteRights)
	}
}

func TestStepClass(t *testing.T) {
	for step, want := range map[string]string{
		StepTokenOpen: ClassLock, StepTokenLock: ClassLock,
		StepLogonSID: ClassAccessList, StepProgramDefault: ClassAccessList,
		StepProgramTokenList: ClassAccessList, StepTokenReadBack: ClassAccessList,
		StepRestrictedToken: ClassRestricted, StepImage: ClassImage,
		StepSecretRead: ClassStart, StepKeyWrite: ClassStart, StepProgramStart: ClassStart, StepCwdHandle: ClassStart, StepCwdRights: ClassAccessList,
		StepCwd: ClassCwd, StepCwdList: ClassStart, StepCwdEntriesBusy: ClassCwdInUse, StepCwdEntriesDenied: ClassCwdDenied, StepReadOnlyCheck: ClassCwd, StepReport: ClassReport,
		"anything else": ClassStart,
	} {
		if got := StepClass(step); got != want {
			t.Errorf("StepClass(%q) = %q, want %q", step, got, want)
		}
	}
	// AGENT-PLAN §11 "Working folder in use" and "Working folder not
	// openable", character for character.
	for _, c := range []struct{ got, want string }{
		{TextEntriesBusy, "The program could not start: files in its working folder are held open by another program. Close the other program and try again."},
		{TextEntriesDenied, "The program could not start: it cannot open any file in its working folder. Check the folder's permissions and try again."},
	} {
		if c.got != c.want {
			t.Errorf("text:\n got %s\nwant %s", c.got, c.want)
		}
	}
}

// TestMemberText: the two working-folder refusals get their own §11
// texts, never "could not be started safely"; every other step gets that
// text with its §11 name.
func TestMemberText(t *testing.T) {
	if TextStartedSafely != "The program could not be started safely (%s)." {
		t.Errorf("TextStartedSafely = %q", TextStartedSafely)
	}
	if got := MemberText(StepCwdEntriesBusy); got != TextEntriesBusy {
		t.Errorf("MemberText(%q) = %q", StepCwdEntriesBusy, got)
	}
	if got := MemberText(StepCwdEntriesDenied); got != TextEntriesDenied {
		t.Errorf("MemberText(%q) = %q", StepCwdEntriesDenied, got)
	}
	for step := range knownSteps {
		got := MemberText(step)
		switch step {
		case StepCwdEntriesBusy, StepCwdEntriesDenied:
			if strings.Contains(got, "started safely") {
				t.Errorf("MemberText(%q) = %q, the safe-start text", step, got)
			}
		default:
			if want := "The program could not be started safely (" + StepClass(step) + ")."; got != want {
				t.Errorf("MemberText(%q) = %q, want %q", step, got, want)
			}
		}
	}
}

const (
	tReport = `\\.\pipe\vettid-run-0123456789abcdef`
	tSecret = `\\.\pipe\vettid-run-fedcba9876543210`
)

func baseArgs() []string {
	return []string{"-report", tReport, "-service", tSvc, "-cwd", `C:\work\run 1`,
		"-program", `C:\Program Files\Git\cmd\git.exe`, "-cmdline", `"C:\Program Files\Git\cmd\git.exe" status`}
}

func TestParseArgs(t *testing.T) {
	c, err := ParseArgs(baseArgs())
	if err != nil {
		t.Fatal(err)
	}
	if c.ReportPipe != tReport || c.Cwd != `C:\work\run 1` || c.ReadOnly || c.SecretPipe != "" {
		t.Errorf("parsed %+v", c)
	}
	ok := [][]string{
		append(baseArgs(), "-readonly"),
		append(baseArgs(), "-secret", tSecret, "-env", "API_TOKEN"),
		append(baseArgs(), "-secret", tSecret, "-key", `C:\state\run\key\k0123`),
	}
	for _, a := range ok {
		if _, err := ParseArgs(a); err != nil {
			t.Errorf("%q: %v", a, err)
		}
	}
	bad := map[string][]string{
		"no report":           baseArgs()[2:],
		"pipe short":          replaceArg(baseArgs(), "-report", `\\.\pipe\vettid-run-0123456789ab`),
		"pipe upper":          replaceArg(baseArgs(), "-report", `\\.\pipe\vettid-run-0123456789ABCDEF`),
		"pipe remote":         replaceArg(baseArgs(), "-report", `\\host\pipe\vettid-run-0123456789abcdef`),
		"service":             replaceArg(baseArgs(), "-service", `NT SERVICE\x`),
		"cwd relative":        replaceArg(baseArgs(), "-cwd", `work`),
		"cwd dotdot":          replaceArg(baseArgs(), "-cwd", `C:\work\..\Windows`),
		"cwd slash":           replaceArg(baseArgs(), "-cwd", `C:/work`),
		"cwd unc":             replaceArg(baseArgs(), "-cwd", `\?\C:\work`),
		"program relative":    replaceArg(baseArgs(), "-program", `git.exe`),
		"cmdline empty":       replaceArg(baseArgs(), "-cmdline", ``),
		"extra":               append(baseArgs(), "more"),
		"unknown flag":        append(baseArgs(), "-debug"),
		"env without secret":  append(baseArgs(), "-env", "X"),
		"key without secret":  append(baseArgs(), "-key", `C:\k`),
		"secret alone":        append(baseArgs(), "-secret", tSecret),
		"secret both":         append(baseArgs(), "-secret", tSecret, "-env", "X", "-key", `C:\k`),
		"secret is report":    append(baseArgs(), "-secret", tReport, "-env", "X"),
		"env name":            append(baseArgs(), "-secret", tSecret, "-env", "A=B"),
		"env name digit":      append(baseArgs(), "-secret", tSecret, "-env", "1A"),
		"cwd verbatim":        replaceArg(baseArgs(), "-cwd", `\\?\C:\work`),
		"cwd dot element":     replaceArg(baseArgs(), "-cwd", `C:\work\.\run`),
		"cwd colon":           replaceArg(baseArgs(), "-cwd", `C:\work\a:b`),
		"cmdline NUL":         replaceArg(baseArgs(), "-cmdline", "git\x00status"),
		"service paren":       replaceArg(baseArgs(), "-service", "S-1-5-80-1)(A;;FA;;;WD"),
		"pipe suffix":         replaceArg(baseArgs(), "-report", tReport+`\x`),
		"pipe too long":       replaceArg(baseArgs(), "-report", `\\.\pipe\vettid-run-`+strings.Repeat("a", 65)),
		"program device":      replaceArg(baseArgs(), "-program", `C:\tools\NUL`),
		"program device ext":  replaceArg(baseArgs(), "-program", `C:\tools\con.exe`),
		"program com":         replaceArg(baseArgs(), "-program", `C:\tools\COM1.txt`),
		"program con dot":     replaceArg(baseArgs(), "-program", `C:\tools\con.`),
		"program con space":   replaceArg(baseArgs(), "-program", `C:\tools\con `),
		"program com super":   replaceArg(baseArgs(), "-program", "C:\\tools\\COM\u00b9"),
		"program lpt super":   replaceArg(baseArgs(), "-program", "C:\\tools\\lpt\u00b3.txt"),
		"program slash":       replaceArg(baseArgs(), "-program", `C:/tools/git.exe`),
		"program slash later": replaceArg(baseArgs(), "-program", `C:\tools/git.exe`),
		"program stream":      replaceArg(baseArgs(), "-program", `C:\tools\git.exe:x`),
		"key device":          append(baseArgs(), "-secret", tSecret, "-key", `C:\state\key\aux`),
		"key stream":          append(baseArgs(), "-secret", tSecret, "-key", `C:\state\key\k:x`),
		"flag twice":          append(baseArgs(), "-cwd", `C:\other`),
		"readonly twice":      append(baseArgs(), "-readonly", "-readonly"),
		"key relative":        append(baseArgs(), "-secret", tSecret, "-key", `key\k`),
	}
	for name, a := range bad {
		if _, err := ParseArgs(a); !errors.Is(err, ErrUsage) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func replaceArg(a []string, flag, v string) []string {
	for i := range a {
		if a[i] == flag {
			a[i+1] = v
		}
	}
	return a
}

func TestReportRoundTrip(t *testing.T) {
	in := &Report{Kind: KindFinal, LogonSID: tLogon, Steps: []Step{{Name: StepTokenOpen, OK: true}, {Name: StepCwd, Error: "denied"}},
		CwdFinal: `C:\work`, CwdListable: true, PID: 7, TID: 9, ImageVolume: 1, ImageIndex: 1 << 40}
	var b bytes.Buffer
	if err := WriteFrame(&b, in); err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(&b, &Report{Kind: KindEarly, LogonSID: tLogon, Steps: []Step{{Name: StepTokenOpen, OK: true}}}); err != nil {
		t.Fatal(err)
	}
	out, err := ReadFrame(&b)
	if err != nil {
		t.Fatal(err)
	}
	if out.Failed() != StepCwd || out.PID != 7 || out.ImageIndex != 1<<40 || out.CwdFinal != `C:\work` {
		t.Errorf("read back %+v", out)
	}
	if e, err := ReadFrame(&b); err != nil || e.Kind != KindEarly || e.Failed() != "" {
		t.Errorf("second frame %+v, %v", e, err)
	}
	if _, err := ReadFrame(&b); err != io.EOF {
		t.Errorf("after the last frame: %v", err)
	}
}

func TestReportRefused(t *testing.T) {
	frame := func(s string) *bytes.Reader {
		b := make([]byte, 4+len(s))
		binary.LittleEndian.PutUint32(b, uint32(len(s)))
		copy(b[4:], s)
		return bytes.NewReader(b)
	}
	for name, r := range map[string]io.Reader{
		"empty frame":   frame(""),
		"unknown field": frame(`{"kind":"final","steps":[],"extra":1}`),
		"bad kind":      frame(`{"kind":"other","steps":[]}`),
		"trailing":      frame(`{"kind":"final","steps":[]}{}`),
		"bad logon SID": frame(`{"kind":"early","logon_sid":"S-1-5-21-1","steps":[]}`),
		"short":         bytes.NewReader([]byte{10, 0, 0, 0, '{'}),
		"oversized":     bytes.NewReader([]byte{0, 0, 2, 0}),
		"duplicate key": frame(`{"kind":"final","kind":"final","steps":[]}`),
		"key case":      frame(`{"Kind":"final","steps":[]}`),
		"spacing":       frame(`{"kind": "final","steps":[]}`),
		"over MaxFrame": bytes.NewReader(append([]byte{1, 0, 1, 0}, bytes.Repeat([]byte{' '}, MaxFrame+1)...)),
		"empty step":    frame(`{"kind":"final","steps":[{"name":"","ok":false}]}`),
		"unknown step":  frame(`{"kind":"final","steps":[{"name":"other","ok":true}]}`),
	} {
		if _, err := ReadFrame(r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if (&Report{Kind: KindFinal}).Failed() != StepReport {
		t.Error("a report with no steps does not fail closed")
	}
	for _, steps := range [][]Step{{{Name: "", OK: false}}, {{Name: "", OK: true}}, {{Name: StepTokenOpen, OK: true}, {Name: "other", OK: true}}} {
		if got := (&Report{Kind: KindFinal, Steps: steps}).Failed(); got != StepReport {
			t.Errorf("steps %+v: Failed() = %q, want %q", steps, got, StepReport)
		}
	}
}

// TestFrameCap: a valid report of exactly MaxFrame bytes is written and
// read; one byte more is refused by both sides.
func TestFrameCap(t *testing.T) {
	if MaxFrame != 65536 {
		t.Fatalf("MaxFrame is %d, want 65536", MaxFrame)
	}
	sized := func(n int) *Report {
		r := &Report{Kind: KindFinal, Steps: []Step{{Name: StepTokenOpen, OK: true}}, CwdFinal: "a"}
		b, _ := json.Marshal(r)
		r.CwdFinal = strings.Repeat("a", 1+n-len(b))
		if b, _ = json.Marshal(r); len(b) != n {
			t.Fatalf("made a report of %d bytes, want %d", len(b), n)
		}
		return r
	}
	var buf bytes.Buffer
	if err := WriteFrame(&buf, sized(MaxFrame)); err != nil {
		t.Fatalf("a report of exactly MaxFrame bytes: %v", err)
	}
	if r, err := ReadFrame(&buf); err != nil || len(r.CwdFinal) == 0 {
		t.Fatalf("reading a report of exactly MaxFrame bytes: %v", err)
	}
	over := sized(MaxFrame + 1)
	if err := WriteFrame(io.Discard, over); err == nil {
		t.Error("a report of MaxFrame+1 bytes was written")
	}
	b, _ := json.Marshal(over)
	frame := binary.LittleEndian.AppendUint32(nil, uint32(len(b)))
	if _, err := ReadFrame(bytes.NewReader(append(frame, b...))); err == nil {
		t.Error("a valid report of MaxFrame+1 bytes was read")
	}
}

func TestValidSID(t *testing.T) {
	for s, want := range map[string]bool{
		"S-1-5-18": true, "S-1-5-21-1-2-3-1001": true, "S-1-5-80-4294967295": true,
		"S-1-5-80-4294967296": false, "S-1-281474976710656-1": false, "S-1-5": false,
		"S-1-5-+1": false, "S-1-5--1": false, "S-1-5-1)(A;;FA;;;WD": false, "s-1-5-18": false,
		"S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15": true, "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16": false,
		"S-1-5-018": false, "S-1-05-18": false, "S-1-5-0": true, "S-1-0-0": true,
	} {
		if ValidSID(s) != want {
			t.Errorf("ValidSID(%q) = %v", s, !want)
		}
	}
	for s, want := range map[string]bool{
		"S-1-5-5-0-123456": true, "S-1-5-5-4294967295-4294967295": true, "S-1-5-5-0-4294967296": false,
		"S-1-5-5-1": false, "S-1-5-5-1-2-3": false, "S-1-5-21-1-2": false, "S-1-16-5-0-1": false,
	} {
		if ValidLogonSID(s) != want {
			t.Errorf("ValidLogonSID(%q) = %v", s, !want)
		}
	}
}

// TestKnownSteps: every Step constant declared in lists.go is a known
// step, and nothing else is (read from the source, so a new constant
// left out of knownSteps fails here).
func TestKnownSteps(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "lists.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var all []string
	ast.Inspect(f, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, name := range vs.Names {
			if !strings.HasPrefix(name.Name, "Step") || i >= len(vs.Values) {
				continue
			}
			lit, ok := vs.Values[i].(*ast.BasicLit)
			if !ok {
				t.Errorf("%s is not a literal", name.Name)
				continue
			}
			v, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, v)
		}
		return true
	})
	if len(all) == 0 {
		t.Fatal("no Step constants found in lists.go")
	}
	for _, s := range all {
		if !knownSteps[s] {
			t.Errorf("%q is not in knownSteps", s)
		}
	}
	if len(knownSteps) != len(all) {
		t.Errorf("knownSteps has %d names, lists.go declares %d Step constants", len(knownSteps), len(all))
	}
}
