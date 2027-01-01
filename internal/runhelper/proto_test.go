package runhelper

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/checker"
)

const goodRun = "0123456789abcdef0123456789abcdef"

func goodStart() Message {
	cwd := "/var/lib/vettid-agent-run/work/1-" + goodRun + "/work"
	return Message{Type: TypeStart, V: 1, Slot: 1, Run: goodRun, Argv: []string{"/usr/bin/true", "a"}, Env: []string{"A=b"}, Cwd: &cwd, SecretFile: true}
}

func TestFrameRoundTrip(t *testing.T) {
	m := goodStart()
	b, err := Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	body, err := ReadFrame(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unmarshal(body)
	if err != nil || got.Run != goodRun || got.Slot != 1 || *got.Cwd != *m.Cwd || !got.SecretFile {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestFrameRefusals(t *testing.T) {
	// A length of 0, or over the limit, and a truncated frame.
	for _, h := range [][]byte{{0, 0, 0, 0}, {0, 0x10, 0, 1}, {0xff, 0xff, 0xff, 0xff}} {
		if _, err := ReadFrame(bytes.NewReader(h)); err == nil {
			t.Errorf("header %x accepted", h)
		}
	}
	if _, err := ReadFrame(bytes.NewReader([]byte{0, 0, 0, 9, '{'})); err == nil {
		t.Error("a short body accepted")
	}
	for name, body := range map[string]string{
		"not json":           `nope`,
		"no type":            `{"run":"x"}`,
		"unknown type":       `{"type":"hello"}`,
		"unknown field":      `{"type":"refuse","run":"` + goodRun + `","x":1}`,
		"a field of another": `{"type":"refuse","run":"` + goodRun + `","argv":["/x"]}`,
		"a helper type":      `{"type":"cwd","run":"` + goodRun + `","final":"/x","bogus":true}`,
		"trailing data":      `{"type":"refuse","run":"` + goodRun + `"} {"type":"refuse"}`,
		"invalid utf-8":      "{\"type\":\"refuse\",\"run\":\"\xff\"}",
		"empty":              ``,
		"type not string":    `{"type":1}`,
	} {
		if _, err := Unmarshal([]byte(body)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := Marshal(Message{Type: "nope"}); err == nil {
		t.Error("an unknown type was marshaled")
	}
	big := Message{Type: TypeStart, Argv: []string{strings.Repeat("a", MaxFrame)}}
	if _, err := Marshal(big); err == nil {
		t.Error("a frame over the limit was marshaled")
	}
}

func TestCodes(t *testing.T) {
	e := Message{Type: TypeError, Code: CodeWord("bad_run")}
	b, _ := Marshal(e)
	body, _ := ReadFrame(bytes.NewReader(b))
	m, err := Unmarshal(body)
	if err != nil || m.ErrorCode() != "bad_run" {
		t.Fatalf("%v %q", err, m.ErrorCode())
	}
	if _, ok := m.ExitCode(); ok {
		t.Error("a word is not an exit code")
	}
	x := Message{Type: TypeExited, Code: CodeNumber(3)}
	if c, ok := x.ExitCode(); !ok || c != 3 || x.ErrorCode() != "" {
		t.Errorf("%v %v", c, ok)
	}
	// The slot message the helper sends at connect.
	clean := false
	if _, err := Marshal(Message{Type: TypeSlot, Slot: 2, Clean: &clean, Reason: "files"}); err != nil {
		t.Error(err)
	}
	_ = json.Valid
}

func TestCheckStart(t *testing.T) {
	if err := CheckStart(goodStart()); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Message){
		"version":         func(m *Message) { m.V = 2 },
		"type":            func(m *Message) { m.Type = TypeCheck },
		"slot 0":          func(m *Message) { m.Slot = 0 },
		"slot 3":          func(m *Message) { m.Slot = 3 },
		"short run":       func(m *Message) { m.Run = "abc" },
		"upper run":       func(m *Message) { m.Run = strings.ToUpper(goodRun) },
		"run with path":   func(m *Message) { m.Run = "../" + goodRun[:29] },
		"no argv":         func(m *Message) { m.Argv = nil },
		"relative argv0":  func(m *Message) { m.Argv = []string{"true"} },
		"argv NUL":        func(m *Message) { m.Argv = []string{"/x", "a\x00b"} },
		"many argv":       func(m *Message) { m.Argv = make([]string, 2000); m.Argv[0] = "/x" },
		"env no equals":   func(m *Message) { m.Env = []string{"A"} },
		"env empty name":  func(m *Message) { m.Env = []string{"=b"} },
		"env NUL":         func(m *Message) { m.Env = []string{"A=b\x00"} },
		"many env":        func(m *Message) { m.Env = make([]string, 200) },
		"cwd relative":    func(m *Message) { s := "work"; m.Cwd = &s },
		"cwd dotdot":      func(m *Message) { s := "/a/../b"; m.Cwd = &s },
		"cwd dot":         func(m *Message) { s := "/a/./b"; m.Cwd = &s },
		"cwd empty el":    func(m *Message) { s := "/a//b"; m.Cwd = &s },
		"cwd slash end":   func(m *Message) { s := "/a/"; m.Cwd = &s },
		"cwd tmp":         func(m *Message) { s := "/tmp"; m.Cwd = &s },
		"cwd under tmp":   func(m *Message) { s := "/tmp/x"; m.Cwd = &s },
		"cwd var tmp":     func(m *Message) { s := "/var/tmp/x"; m.Cwd = &s },
		"cwd shm":         func(m *Message) { s := "/dev/shm/x"; m.Cwd = &s },
		"cwd NUL":         func(m *Message) { s := "/a\x00"; m.Cwd = &s },
		"input slash":     func(m *Message) { m.Inputs = []string{"a/b"} },
		"input dotdot":    func(m *Message) { m.Inputs = []string{".."} },
		"input empty":     func(m *Message) { m.Inputs = []string{""} },
		"input colon":     func(m *Message) { m.Inputs = []string{"a:b"} },
		"input backslash": func(m *Message) { m.Inputs = []string{`a\b`} },
		"input long":      func(m *Message) { m.Inputs = []string{strings.Repeat("a", 256)} },
	}
	for name, mut := range cases {
		m := goodStart()
		mut(&m)
		if err := CheckStart(m); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// /tmpfoo is not under /tmp.
	m := goodStart()
	s := "/tmpfoo/x"
	m.Cwd = &s
	if err := CheckStart(m); err != nil {
		t.Errorf("/tmpfoo: %v", err)
	}
	// The refusal says cwd_not_allowed.
	s = "/tmp/x"
	if se, ok := CheckStart(m).(*StartError); !ok || se.Code != CodeCwdNotAllowed {
		t.Errorf("code: %v", CheckStart(m))
	}
	// 255 bytes is the longest name.
	m = goodStart()
	m.Inputs = []string{strings.Repeat("a", 255)}
	if err := CheckStart(m); err != nil {
		t.Errorf("a 255-byte name: %v", err)
	}
}

func TestDescriptorCount(t *testing.T) {
	m := goodStart()
	if Descriptors(m) != 5 {
		t.Errorf("%d", Descriptors(m))
	}
	m.SecretFile = false
	m.Inputs = []string{"a", "b"}
	if Descriptors(m) != 6 {
		t.Errorf("%d", Descriptors(m))
	}
	if RunDirName(2, goodRun) != "2-"+goodRun {
		t.Error("the run's folder name")
	}
}

func TestCheckCorePattern(t *testing.T) {
	for _, ok := range []string{"core", "core.%p", "/var/crash/core.%e.%p", "|/lib/systemd/systemd-coredump %P %u %g %s %t %c %h", "|/usr/lib/systemd/systemd-coredump %P\n"} {
		if err := CheckCorePattern(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "\n", "|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -- %E", "|/usr/bin/other", "|", "| ", "@/run/coredump.sock", "@@/run/x", "|/lib/systemd/systemd-coredump-evil", "|/lib/systemd/systemd-coredump\x0b%P", "|/lib/systemd/systemd-coredump\u00a0%P", "|/lib/systemd/systemd-coredump\t%P", "core\x1b[0m", "core\u00e9", "core\nx", "|/lib/systemd/systemd-coredump\u3000x"} {
		if err := CheckCorePattern(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// A refused core pattern names its handler, and says when it is apport
// (install's texts).
func TestCheckCorePatternNamesTheHandler(t *testing.T) {
	for p, want := range map[string]CoreHandlerError{
		"|/usr/share/apport/apport -p%p -- %E": {Handler: "/usr/share/apport/apport", Apport: true},
		"|/opt/x/handler %p\n":                 {Handler: "/opt/x/handler"},
		"@/run/x.sock":                         {Handler: "@/run/x.sock"},
		"@@/run/x.sock":                        {Handler: "@@/run/x.sock"},
		"|/lib/systemd/systemd-coredump-evil":  {Handler: "/lib/systemd/systemd-coredump-evil"},
		"":                                     {Empty: true},
	} {
		var he *CoreHandlerError
		if err := CheckCorePattern(p); !errors.As(err, &he) || he.Handler != want.Handler || he.Apport != want.Apport || he.Empty != want.Empty {
			t.Errorf("%q: %v", p, err)
		}
	}
}

func TestValidName(t *testing.T) {
	for _, ok := range []string{"a", "a.txt", "..a", "a b", "é"} {
		if !ValidName(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`, "a:b", "a\x00", "\xff"} {
		if ValidName(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

// The caps of a `start`: argv, environment and the folder's path.
func TestCheckStartCaps(t *testing.T) {
	ok := func(name string, edit func(*Message), want bool) {
		t.Helper()
		m := goodStart()
		edit(&m)
		if got := CheckStart(m) == nil; got != want {
			t.Errorf("%s: accepted %v, want %v", name, got, want)
		}
	}
	ok("a good start", func(*Message) {}, true)
	many := func(n int) []string {
		var s []string
		for i := 0; i < n; i++ {
			s = append(s, "A=b")
		}
		return s
	}
	ok("128 environment strings", func(m *Message) { m.Env = many(128) }, true)
	ok("129 environment strings", func(m *Message) { m.Env = many(129) }, false)
	ok("an environment string at the cap", func(m *Message) { m.Env = []string{"A=" + strings.Repeat("x", 4161+131072-2)} }, true)
	ok("an environment string over the cap", func(m *Message) { m.Env = []string{"A=" + strings.Repeat("x", 4161+131072-1)} }, false)
	ok("an environment string with no name", func(m *Message) { m.Env = []string{"=x"} }, false)
	ok("an environment string with a NUL", func(m *Message) { m.Env = []string{"A=b\x00"} }, false)
	args := func(n int) []string {
		s := []string{"/usr/bin/true"}
		for len(s) < n {
			s = append(s, "a")
		}
		return s
	}
	ok("1024 arguments", func(m *Message) { m.Argv = args(1024) }, true)
	ok("1025 arguments", func(m *Message) { m.Argv = args(1025) }, false)
	ok("an argument at the cap", func(m *Message) { m.Argv = []string{"/x", strings.Repeat("a", 131072)} }, true)
	ok("an argument over the cap", func(m *Message) { m.Argv = []string{"/x", strings.Repeat("a", 131073)} }, false)
	cwd := func(s string) func(*Message) { return func(m *Message) { m.Cwd = &s } }
	long := "/" + strings.Repeat("a", 4095)
	ok("a path of 4096 bytes", cwd(long), true)
	ok("a path of 4097 bytes", cwd(long+"a"), false)
	ok("a relative path", cwd("work"), false)
	ok("a dot dot", cwd("/var/lib/../x"), false)
	ok("an empty element", cwd("/var//x"), false)
	ok("a temporary folder", cwd("/tmp/x"), false)
	ok("a temporary folder itself", cwd("/var/tmp"), false)
	ok("a NUL", cwd("/a\x00b"), false)
}

// An `admin` message carries its generation, from 1: one without it, with
// zero or a negative one is not a message, and no other type may carry one.
func TestAdminGenerationIsValidatedOnRead(t *testing.T) {
	b, err := Marshal(Message{Type: TypeAdmin, Run: goodRun, Gen: 7, Result: "clear"})
	if err != nil {
		t.Fatal(err)
	}
	m, err := Unmarshal(b[4:])
	if err != nil || m.Gen != 7 {
		t.Errorf("%+v %v", m, err)
	}
	for name, body := range map[string]string{
		"no gen":          `{"type":"admin","result":"clear"}`,
		"zero":            `{"type":"admin","gen":0,"result":"clear"}`,
		"negative":        `{"type":"admin","gen":-1,"result":"clear"}`,
		"a string":        `{"type":"admin","gen":"1","result":"clear"}`,
		"a fraction":      `{"type":"admin","gen":1.5,"result":"clear"}`,
		"too large":       `{"type":"admin","gen":18446744073709551616,"result":"clear"}`,
		"on another type": `{"type":"ended","gen":1}`,
	} {
		if _, err := Unmarshal([]byte(body)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := Unmarshal([]byte(`{"type":"admin","gen":1,"result":"clear"}`)); err != nil {
		t.Error(err)
	}
}

// An `admin` message that names a process (the held-groups refusal) goes
// through the real framing: Marshal then Unmarshal gives the same message. A
// detail that is empty, too long or not what checker.SafeDetail gives is not
// a message, and no other type may carry one.
func TestAdminDetailRoundTripsAndIsValidatedOnRead(t *testing.T) {
	sent := Message{Type: TypeAdmin, Run: goodRun, Gen: 4, Result: AdminNotChecked,
		Reasons: []string{checker.CodeGroupsDiffer}, Detail: "pid 4242 thread 4243 (sleep)"}
	b, err := Marshal(sent)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unmarshal(b[4:])
	if err != nil || !reflect.DeepEqual(got, sent) {
		t.Fatalf("%+v %v", got, err)
	}
	for name, body := range map[string]string{
		"empty":        `{"type":"admin","gen":1,"result":"not_checked","detail":""}`,
		"too long":     `{"type":"admin","gen":1,"result":"not_checked","detail":"` + strings.Repeat("a", checker.MaxDetail+1) + `"}`,
		"a newline":    `{"type":"admin","gen":1,"result":"not_checked","detail":"a\nb"}`,
		"an escape":    `{"type":"admin","gen":1,"result":"not_checked","detail":"a\u001bb"}`,
		"a quote":      `{"type":"admin","gen":1,"result":"not_checked","detail":"a\"b"}`,
		"not a string": `{"type":"admin","gen":1,"result":"not_checked","detail":5}`,
		"null":         `{"type":"admin","gen":1,"result":"not_checked","detail":null}`,
		"on ended":     `{"type":"ended","detail":"pid 1 (x)"}`,
		"on error":     `{"type":"error","detail":"pid 1 (x)"}`,
		"on slot":      `{"type":"slot","slot":1,"detail":"pid 1 (x)"}`,
	} {
		if _, err := Unmarshal([]byte(body)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := Unmarshal([]byte(`{"type":"admin","gen":1,"result":"not_checked","detail":"` + strings.Repeat("a", checker.MaxDetail) + `"}`)); err != nil {
		t.Errorf("a detail of the longest size: %v", err)
	}
}
