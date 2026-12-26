package request

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/launcher"
	"github.com/vettid/vettid-agent/internal/vaultconn"
)

const runHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func runReq() RunRequest {
	return RunRequest{ItemID: itemID, FieldID: "pw", Program: `C:\Program Files\Git\cmd\git.exe`, SHA256: runHash,
		Argv: []string{"git", "push"}, How: HowEnv, Name: "GIT_PASSWORD_X", Env: map[string]string{"GH_HOST": "example.com"}}
}

// runBody is item.run's answer, with the value as JSON text.
func runBody(value string) string {
	return `{"item_id":"` + itemID + `","field_id":"pw","value":` + value + `}`
}

// TestRunSendsAndParses: item.run is sent with the request's members
// (cwd and env only when given, name only for env and file); its answer's
// value is decoded into bytes of its own, which Wipe zeroes; the body
// sent is zeroed once the request ends; neither the log nor the result's
// printed forms hold the value.
func TestRunSendsAndParses(t *testing.T) {
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) {
		return ok(runBody(`"` + secret + `\u00e9\n"`)), nil
	}, nil)
	out, err := e.c.Run(context.Background(), runReq())
	if err != nil || out.Result == nil || out.Result.Run == nil {
		t.Fatalf("Run: %+v, %v", out, err)
	}
	v := out.Result.Run.Value
	if string(v) != secret+"é\n" || out.Result.Op != OpRun {
		t.Fatalf("value %q, op %q", v, out.Result.Op)
	}
	copies := e.conn.copies()
	if len(copies) != 1 {
		t.Fatalf("%d copies", len(copies))
	}
	// The value carries its request's id.
	if out.RequestID == "" || out.RequestID != copies[0].id {
		t.Errorf("the value's request id %q, sent %q", out.RequestID, copies[0].id)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(copies[0].body), &m); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"op": "item.run", "item_id": itemID, "field_id": "pw", "program": `C:\Program Files\Git\cmd\git.exe`,
		"sha256": runHash, "argv": []any{"git", "push"}, "how": "env", "name": "GIT_PASSWORD_X",
		"env": map[string]any{"GH_HOST": "example.com"}}
	if fmt.Sprint(m) != fmt.Sprint(want) {
		t.Errorf("sent %v\nwant %v", m, want)
	}
	for _, s := range []string{out.Result.String(), fmt.Sprintf("%v %+v %s", *out.Result, out.Result.Run, out.Result.Run), e.log.String()} {
		noSecretIn(t, "printed", s)
	}
	j, _ := json.Marshal(out.Result.Run)
	noSecretIn(t, "JSON", string(j))
	// Nor as encoding/json writes a []byte: base64.
	if b64 := base64.StdEncoding.EncodeToString(v); strings.Contains(string(j), b64) || strings.Contains(string(j), b64[:len(b64)-4]) {
		t.Errorf("the JSON form holds the value in base64: %s", j)
	}
	var lb bytes.Buffer
	slog.New(slog.NewTextHandler(&lb, nil)).Info("x", "res", *out.Result)
	noSecretIn(t, "slog", lb.String())
	out.Result.Wipe()
	if !bytes.Equal(v, make([]byte, len(v))) {
		t.Error("Wipe left the value")
	}

	// stdin: no name; a cwd is sent; no env.
	r := runReq()
	r.How, r.Name, r.Env, r.Cwd = HowStdin, "", nil, `C:\work`
	if _, err := e.c.Run(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	m = nil
	_ = json.Unmarshal([]byte(e.conn.copies()[1].body), &m)
	if _, has := m["name"]; has || m["cwd"] != `C:\work` || m["how"] != "stdin" {
		t.Errorf("sent %v", m)
	}
	if _, has := m["env"]; has {
		t.Errorf("env sent: %v", m)
	}
}

// TestRunWithheldAskedAgain: an answer without `value` (the vault's
// cached copy, unmarked: §8.2's backstop) or marked withheld is asked
// again once as a new request; the value comes from that one. Twice
// without a value ends it withheld, with nothing to run.
func TestRunWithheldAskedAgain(t *testing.T) {
	for name, cp := range map[string]string{
		"no value":             `{"item_id":"` + itemID + `","field_id":"pw"}`,
		"marked":               `{"item_id":"` + itemID + `","field_id":"pw","withheld":true}`,
		"marked, with a value": `{"item_id":"` + itemID + `","field_id":"pw","value":"` + stale + `","withheld":true}`,
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, func(n int, _ string) (*vaultconn.Response, error) {
				if n == 1 {
					return ok(cp), nil
				}
				return ok(runBody(`"` + secret + `"`)), nil
			}, nil)
			out, err := e.c.Run(context.Background(), runReq())
			if err == nil && out.Pending {
				out, err = status(t, e, out.RequestID)
			}
			if err != nil || out.Result == nil || string(out.Result.Run.Value) != secret {
				t.Fatalf("Run: %+v, %v", out, err)
			}
			if c := e.conn.copies(); len(c) != 2 || c[0].id == c[1].id {
				t.Errorf("copies %v: want two requests", c)
			}
			out.Result.Wipe()

			e = newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(cp), nil }, nil)
			out, err = e.c.Run(context.Background(), runReq())
			if err == nil && out.Pending {
				out, err = status(t, e, out.RequestID)
			}
			if !errors.Is(err, ErrWithheld) {
				t.Errorf("twice without a value: %+v, %v", out, err)
			}
			if c := e.conn.copies(); len(c) != 2 || c[0].id == c[1].id {
				t.Errorf("withheld every time: copies %v, want two requests", c)
			}
		})
	}
}

// TestRunAnswerChecked: an answer about another item or field, or whose
// value is not a string, is not an answer: no value is handed on.
func TestRunAnswerChecked(t *testing.T) {
	for _, body := range []string{
		`{"item_id":"01JB2Z6V9K3M4N5P6Q7R8S9XYA","field_id":"pw","value":"` + secret + `"}`,
		`{"item_id":"` + itemID + `","field_id":"other","value":"` + secret + `"}`,
		runBody(`{"city":"` + secret + `"}`),
		runBody(`null`),
		runBody(`42`),
		`not json`,
		// A second value member, in any case: encoding/json would take the
		// last, and the first is never copied.
		runBody(`"` + stale + `","value":"` + secret + `"`),
		runBody(`"` + stale + `","Value":"` + secret + `"`),
		`{"VALUE":"` + stale + `","item_id":"` + itemID + `","field_id":"pw","value":"` + secret + `"}`,
		// Over §10.7's 16,384 bytes, decoded.
		runBody(`"` + strings.Repeat("a", MaxRunValue+1) + `"`),
		runBody(`"` + strings.Repeat(`\u00e9`, MaxRunValue/2) + `a"`),
		runBody("\"" + strings.Repeat("\xff", MaxRunValue/3+1) + "\""),
	} {
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(body), nil }, nil)
		out, err := e.c.Run(context.Background(), runReq())
		if !errors.Is(err, ErrProtocol) {
			t.Errorf("%s: %+v, %v", body, out, err)
		}
	}
}

// TestRunApprovedFolder: the answer's folders.cwd (VAULT-MESSAGING
// 0.100.31 §10.11) is read into RunValue.Cwd; one missing, given twice
// (in any case), or that can't be read (no boolean write among them) is
// nil, and the value is still the answer's. RunValue.Folders says
// whether the answer has folders at all.
func TestRunApprovedFolder(t *testing.T) {
	head := `{"item_id":"` + itemID + `","field_id":"pw","value":"` + secret + `"`
	for _, tc := range []struct {
		folders string
		want    *CatalogFolder
	}{
		{`,"folders":{"cwd":{"path":"C:\\m\\proj","write":true}}`, &CatalogFolder{`C:\m\proj`, true}},
		{`,"folders":{"cwd":{"path":"C:\\m\\proj","write":false},"output":{"path":"C:\\m\\out","write":true}}`, &CatalogFolder{`C:\m\proj`, false}},
		{`,"folders":{"cwd":{"path":"C:\\m\\proj","write":false}}`, &CatalogFolder{`C:\m\proj`, false}},
		{`,"folders":{"cwd":{"path":"C:\\m\\proj"},"output":{"path":"C:\\m\\out","write":true}}`, nil},
		{`,"folders":{"cwd":{"path":"C:\\m\\proj","write":null}}`, nil},
		{``, nil},
		{`,"folders":{}`, nil},
		{`,"folders":{"output":{"path":"C:\\m\\out","write":true}}`, nil},
		{`,"folders":null`, nil},
		{`,"folders":{"cwd":null}`, nil},
		{`,"folders":{"cwd":{"write":true}}`, nil},
		{`,"folders":{"cwd":{"path":7,"write":true}}`, nil},
		{`,"folders":{"cwd":{"path":"C:\\m","write":"yes"}}`, nil},
		{`,"folders":{"cwd":{"path":"C:\\m","write":false,"Write":true}}`, nil},
		{`,"folders":{"cwd":{"path":"C:\\m","PATH":"C:\\n","write":true}}`, nil},
		{`,"folders":{"cwd":{"path":"C:\\m"},"CWD":{"path":"C:\\n","write":true}}`, nil},
		{`,"folders":{"cwd":{"path":"C:\\m"}},"Folders":{"cwd":{"path":"C:\\n","write":true}}`, nil},
		// Only the exact names count.
		{`,"folders":{"cwd":{"path":"C:\\m","Write":true}}`, nil},
		{`,"folders":{"cwd":{"Path":"C:\\m","write":true}}`, nil},
		{`,"folders":{"Cwd":{"path":"C:\\m","write":true}}`, nil},
		{`,"Folders":{"cwd":{"path":"C:\\m","write":true}}`, nil},
		{`,"folders":{"cwd":{"path":null,"write":true}}`, nil},
	} {
		body := head + tc.folders + `}`
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(body), nil }, nil)
		out, err := e.c.Run(context.Background(), runReq())
		if err != nil || out.Result == nil || string(out.Result.Run.Value) != secret {
			t.Fatalf("%s: %+v %v", body, out, err)
		}
		if got := out.Result.Run.Cwd; (got == nil) != (tc.want == nil) || got != nil && *got != *tc.want {
			t.Errorf("%s: %+v, want %+v", tc.folders, got, tc.want)
		}
		if got, want := out.Result.Run.Folders, tc.folders != ""; got != want {
			t.Errorf("%s: folders given %v, want %v", tc.folders, got, want)
		}
	}
}

// TestRunRefusals: the vault's run refusals carry their codes and §11's
// texts; env_not_allowed names the refused variables (only names that
// follow the rule, once each); cwd_not_allowed chooses its text by
// `where`, never carrying the path.
func TestRunRefusals(t *testing.T) {
	cases := []struct {
		code, body string
		want       *Error
	}{
		{"program_not_allowed", ``, &Error{Code: "program_not_allowed", Text: TextProgramNotAllowed}},
		{"env_not_allowed", `{"names":["NODE_OPTIONS","GH_HOST","NODE_OPTIONS","bad name","x"]}`,
			&Error{Code: "env_not_allowed", Text: fmt.Sprintf(TextEnvNotAllowed, "NODE_OPTIONS, GH_HOST"), Names: []string{"NODE_OPTIONS", "GH_HOST"}}},
		{"env_not_allowed", `garbage`, &Error{Code: "env_not_allowed", Text: fmt.Sprintf(TextEnvNotAllowed, "none named")}},
		{"cwd_not_allowed", `{"where":"cwd","path":"C:\\Users\\m\\secret-folder"}`, &Error{Code: "cwd_not_allowed", Text: TextCwdNotShared, Where: "cwd"}},
		{"cwd_not_allowed", `{"where":"input","path":"C:\\Users\\m\\secret-folder\\a.txt"}`, &Error{Code: "cwd_not_allowed", Text: TextFilesNotAllowed, Where: "input"}},
		{"cwd_not_allowed", `{"where":"output","path":"x"}`, &Error{Code: "cwd_not_allowed", Text: TextFilesNotAllowed, Where: "output"}},
		{"cwd_not_allowed", `{"where":"elsewhere"}`, &Error{Code: "cwd_not_allowed", Text: TextCwdNotShared, Where: "cwd"}},
	}
	for _, c := range cases {
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) {
			return &vaultconn.Response{Type: "agent.request", ErrorCode: c.code, Body: json.RawMessage(c.body)}, nil
		}, nil)
		_, err := e.c.Run(context.Background(), runReq())
		var re *Error
		if !errors.As(err, &re) || re.Code != c.want.Code || re.Text != c.want.Text || re.Where != c.want.Where ||
			fmt.Sprint(re.Names) != fmt.Sprint(c.want.Names) {
			t.Errorf("%s %s: %+v", c.code, c.body, err)
		}
		if re != nil && strings.Contains(re.Text, "secret-folder") {
			t.Errorf("the path is in the text: %q", re.Text)
		}
	}
}

// TestRunRequestChecked: a request of the wrong shape is refused as
// bad_request before anything is sent.
func TestRunRequestChecked(t *testing.T) {
	long := strings.Repeat("a", MaxArg+1)
	many := make([]string, MaxArgv+1)
	big := make([]string, 9)
	for i := range big {
		big[i] = strings.Repeat("b", MaxArg)
	}
	tooManyEnv := map[string]string{}
	for i := range MaxRunEnv + 1 {
		tooManyEnv[fmt.Sprintf("V%d", i)] = "x"
	}
	for name, mod := range map[string]func(*RunRequest){
		"item":          func(r *RunRequest) { r.ItemID = "x" },
		"field":         func(r *RunRequest) { r.FieldID = "a b" },
		"no program":    func(r *RunRequest) { r.Program = "" },
		"hash":          func(r *RunRequest) { r.SHA256 = strings.ToUpper(runHash) },
		"short hash":    func(r *RunRequest) { r.SHA256 = runHash[:63] },
		"no argv":       func(r *RunRequest) { r.Argv = nil },
		"65 args":       func(r *RunRequest) { r.Argv = many },
		"long arg":      func(r *RunRequest) { r.Argv = []string{long} },
		"argv total":    func(r *RunRequest) { r.Argv = big },
		"NUL arg":       func(r *RunRequest) { r.Argv = []string{"a\x00b"} },
		"NUL cwd":       func(r *RunRequest) { r.Cwd = "C:\\a\x00" },
		"how":           func(r *RunRequest) { r.How = "pipe" },
		"env no name":   func(r *RunRequest) { r.Name = "" },
		"file bad name": func(r *RunRequest) { r.How, r.Name = HowFile, "lower" },
		"stdin name":    func(r *RunRequest) { r.How = HowStdin },
		"env bad name":  func(r *RunRequest) { r.Env = map[string]string{"1X": "v"} },
		"env is name":   func(r *RunRequest) { r.Env = map[string]string{r.Name: "v"} },
		"env value":     func(r *RunRequest) { r.Env = map[string]string{"V": long} },
		"env NUL":       func(r *RunRequest) { r.Env = map[string]string{"V": "\x00"} },
		"33 env":        func(r *RunRequest) { r.Env = tooManyEnv },
		// Invalid UTF-8: encoding/json would send U+FFFD, a string other
		// than the one run.
		"UTF-8 program": func(r *RunRequest) { r.Program = "C:\\a\xff.exe" },
		"UTF-8 arg":     func(r *RunRequest) { r.Argv = []string{"git", "\xc3"} },
		"UTF-8 cwd":     func(r *RunRequest) { r.Cwd = "/w\x80" },
		"UTF-8 env":     func(r *RunRequest) { r.Env = map[string]string{"V": "\xed\xa0\x80"} },
		// Absolute paths only (§10.11).
		"bare program":     func(r *RunRequest) { r.Program = "git.exe" },
		"relative program": func(r *RunRequest) { r.Program = `bin\git.exe` },
		"drive-relative":   func(r *RunRequest) { r.Program = `C:git.exe` },
		"UNC program":      func(r *RunRequest) { r.Program = `\\srv\share\git.exe` },
		"// program":       func(r *RunRequest) { r.Program = "//srv/git" },
		"/\\ program":      func(r *RunRequest) { r.Program = `/\srv` },
		"root program":     func(r *RunRequest) { r.Program = "/" },
		"drive program":    func(r *RunRequest) { r.Program = `C:\` },
		"relative cwd":     func(r *RunRequest) { r.Cwd = "work" },
		"UNC cwd":          func(r *RunRequest) { r.Cwd = `\\srv\share` },
		"C:\\\\ cwd":       func(r *RunRequest) { r.Cwd = `C:\\x` },
		"long program":     func(r *RunRequest) { r.Program = "/" + strings.Repeat("a", MaxPath) },
		"control program":  func(r *RunRequest) { r.Program = "/usr/bin/git\t" },
		"format cwd":       func(r *RunRequest) { r.Cwd = "/w\u202e" },
		"separator cwd":    func(r *RunRequest) { r.Cwd = "/w\u2028" },
	} {
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(runBody(`"` + secret + `"`)), nil }, nil)
		r := runReq()
		mod(&r)
		_, err := e.c.Run(context.Background(), r)
		var re *Error
		if !errors.As(err, &re) || re.Code != "bad_request" {
			t.Errorf("%s: %v", name, err)
		}
		if n := len(e.conn.copies()); n != 0 {
			t.Errorf("%s: %d sent", name, n)
		}
	}
}

// TestRunLimitsAccepted pins §10.11's limits and accepts each at its
// bound: 64 arguments, an argument of 4,096 bytes, 32,768 in all, 32
// variables, values of 4,096 bytes, paths of 4,096 bytes, and the roots
// as a cwd.
func TestRunLimitsAccepted(t *testing.T) {
	if MaxArgv != 64 || MaxArg != 4096 || MaxArgvTotal != 32768 || MaxRunEnv != 32 || MaxEnvValue != 4096 ||
		MaxPath != 4096 || MaxRunValue != 16384 {
		t.Fatal("a limit is not the spec's")
	}
	full := make([]string, 8)
	for i := range full {
		full[i] = strings.Repeat("a", MaxArg)
	}
	env := map[string]string{}
	for i := range MaxRunEnv {
		env[fmt.Sprintf("V%d", i)] = strings.Repeat("v", MaxEnvValue)
	}
	for name, mod := range map[string]func(*RunRequest){
		"64 args":      func(r *RunRequest) { r.Argv = make([]string, MaxArgv) },
		"argv total":   func(r *RunRequest) { r.Argv = full },
		"32 env":       func(r *RunRequest) { r.Env = env },
		"long program": func(r *RunRequest) { r.Program = "/" + strings.Repeat("a", MaxPath-1) },
		"long cwd":     func(r *RunRequest) { r.Cwd = `D:/` + strings.Repeat("a", MaxPath-3) },
		"POSIX":        func(r *RunRequest) { r.Program, r.Cwd = "/usr/bin/git", "/home/m/w" },
		"root cwd":     func(r *RunRequest) { r.Cwd = "/" },
		"drive cwd":    func(r *RunRequest) { r.Cwd = `c:\` },
		"UTF-8":        func(r *RunRequest) { r.Argv, r.Cwd = []string{"git", "é€😀"}, `C:\Users\é` },
	} {
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(runBody(`"` + secret + `"`)), nil }, nil)
		r := runReq()
		mod(&r)
		out, err := e.c.Run(context.Background(), r)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		out.Result.Wipe()
	}
}

// TestRunValueBounds: a value of exactly 16,384 bytes is taken; the
// buffer it is decoded into is never moved, and one refused is zeroed.
func TestRunValueBounds(t *testing.T) {
	var bufs [][]byte
	valueBuf = func(n int) []byte {
		b := make([]byte, 0, n)
		bufs = append(bufs, b[:n])
		return b
	}
	t.Cleanup(func() { valueBuf = func(n int) []byte { return make([]byte, 0, n) } })
	at := strings.Repeat("€", MaxRunValue/3) + "a"
	for _, c := range []struct {
		raw  string
		want string
		ok   bool
	}{
		{`"` + at + `"`, at, true},
		{`"` + strings.Repeat(`\u20ac`, MaxRunValue/3) + `a"`, at, true},
		{"\"" + strings.Repeat("\xff", MaxRunValue/3) + "a\"", strings.Repeat("\uFFFD", MaxRunValue/3) + "a", true},
		{`"` + at + `b"`, "", false},
		{`"` + at + strings.Repeat("b", 100) + `"`, "", false},
		{`"` + at + `\ud83d\ude00"`, "", false},
		{"\"" + strings.Repeat("\xff", MaxRunValue/3) + "\xff\"", "", false},
		{`"` + strings.Repeat("a", 100) + `\x"`, "", false},
	} {
		bufs = nil
		got, ok := decodeValue([]byte(c.raw))
		if ok != c.ok || ok && string(got) != c.want {
			t.Errorf("%.20q…: %v, %d bytes", c.raw, ok, len(got))
		}
		if len(bufs) != 1 {
			t.Fatalf("%d buffers", len(bufs))
		}
		if ok && &got[:1][0] != &bufs[0][0] {
			t.Errorf("%.20q…: the value moved out of its buffer", c.raw)
		}
		if !ok && !bytes.Equal(bufs[0], make([]byte, len(bufs[0]))) {
			t.Errorf("%.20q…: the refused value's buffer was not zeroed", c.raw)
		}
		clear(got)
	}
}

// TestAnswerTypeChecked: a response of another type is not the answer,
// whatever it holds: no value is handed on, and its body is zeroed, for
// a value and for a refusal.
func TestAnswerTypeChecked(t *testing.T) {
	for _, resp := range []*vaultconn.Response{
		{Type: "item.run", OK: true, Body: json.RawMessage(runBody(`"` + secret + `"`))},
		{Type: "", OK: true, Body: json.RawMessage(runBody(`"` + secret + `"`))},
		{Type: "agent.request.x", ErrorCode: "forbidden"},
		{Type: "agent.request.x", ErrorCode: "env_not_allowed", Body: json.RawMessage(`{"names":["` + secret + `"]}`)},
	} {
		body := resp.Body
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return resp, nil }, nil)
		out, err := e.c.Run(context.Background(), runReq())
		if !errors.Is(err, ErrProtocol) {
			t.Errorf("type %q: %+v, %v", resp.Type, out, err)
		}
		if !bytes.Equal(body, make([]byte, len(body))) {
			t.Errorf("type %q: the body was not zeroed", resp.Type)
		}
	}
}

// TestDecodeValue: the value is decoded exactly as encoding/json
// decodes a string (escapes, surrogate pairs, a lone surrogate and
// invalid UTF-8 as U+FFFD), and anything but one string is refused.
func TestDecodeValue(t *testing.T) {
	check := func(raw string) {
		t.Helper()
		var s string
		jerr := json.Unmarshal([]byte(raw), &s)
		got, ok := decodeValue([]byte(raw))
		if (jerr == nil) != ok || ok && string(got) != s {
			t.Fatalf("%q: got %q %v, encoding/json %q %v", raw, got, ok, s, jerr)
		}
	}
	for _, raw := range []string{
		`""`, `"a"`, ` "a" `, `"\"\\\/\b\f\n\r\t"`, `"\u0041\u00e9\u20ac"`, `"\ud83d\ude00"`, `"\ud83d"`, `"\ude00"`,
		`"\ud83d\u0041"`, `"\ud83dx"`, `"\ud83d\ud83d\ude00"`, "\"\x80\"", "\"\xff\xfe\"", "\"\xc3\"", "\"\xe2\x82\"",
		"\"\xed\xa0\x80\"", `"\u12"`, `"\x"`, `"\"`, `"a`, `a"`, `"a"b"`, "\"\x01\"", `"\uD83D\uDE00"`, `"\uFFFD"`,
		`42`, `{}`, `"`, ``,
	} {
		check(raw)
	}
	// encoding/json leaves a string unchanged for null; a value is never
	// null.
	if _, ok := decodeValue([]byte(`null`)); ok {
		t.Error("null taken for a string")
	}
	alphabet := []string{`\`, `"`, `u`, `d8`, `dc`, `3d`, `00`, `e9`, `n`, `/`, "\x80", "\xff", "\xc3", "\xa9", "\xed", "\xa0",
		"\xf0\x9f", "\x98\x80", "a", "\x01", "é", `\ud83d`, `\ude00`}
	rng := rand.New(rand.NewPCG(1, 2))
	for range 200000 {
		var b strings.Builder
		b.WriteByte('"')
		for range rng.IntN(8) {
			b.WriteString(alphabet[rng.IntN(len(alphabet))])
		}
		b.WriteByte('"')
		check(b.String())
	}
}

// TestRunReferredValueZeroedOnArrival: a run referred to the phone whose
// tool call returned pending is not started by this build: its value,
// when the approval brings it, is zeroed as it arrives (the whole buffer
// it was decoded into), and Status answers run_not_started, with nothing
// handed on. One never approved stays pending, then lapses as any
// request does.
// runPendingText is TextRunPending, word for word.
const runPendingText = "Your vault has not answered this run yet; it may be asking your phone. Once it is approved, the run starts on its own, even if this session has ended: check its result with leash.check_status. If the connector's service stops first, or a pair or forget is made, or the connection to your vault ends, the run does not start."

func TestRunReferredValueZeroedOnArrival(t *testing.T) {
	// valueBuf runs on the request's goroutine.
	var mu sync.Mutex
	var bufs [][]byte
	valueBuf = func(n int) []byte {
		b := make([]byte, 0, n)
		mu.Lock()
		bufs = append(bufs, b[:n])
		mu.Unlock()
		return b
	}
	got := func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(bufs)
	}
	t.Cleanup(func() { valueBuf = func(n int) []byte { return make([]byte, 0, n) } })
	approve := make(chan struct{})
	// Closed on every way out, so a failure does not leave the request
	// waiting for its approval.
	approveNow := sync.OnceFunc(func() { close(approve) })
	t.Cleanup(approveNow)
	var e *env
	e = newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		waiting(e, id, time.Now().Add(2*time.Second))
		<-approve
		return ok(runBody(`"` + secret + `"`)), nil
	}, nil)
	out, err := e.c.Run(context.Background(), runReq())
	if err != nil || !out.Pending || out.RequestID == "" || out.Text != runPendingText {
		t.Fatalf("Run: %+v, %v", out, err)
	}
	if o, err := e.c.Status(context.Background(), out.RequestID); err != nil || !o.Pending || !o.Waiting || o.Text != runPendingText {
		t.Fatalf("Status while waiting: %+v, %v", o, err)
	}
	approveNow()
	eventually(t, "the value's arrival", func() bool { return len(got()) == 1 })
	res, err := status(t, e, out.RequestID)
	var re *Error
	if !errors.As(err, &re) || re.Code != "run_not_started" || res != nil ||
		re.Text != "Your phone approved the run, but this version of the connector cannot start a run after an approval yet. Nothing was run." {
		t.Fatalf("Status: %+v, %v", res, err)
	}
	if b := got()[0]; !bytes.Equal(b, make([]byte, len(b))) {
		t.Error("the value was not zeroed on arrival")
	}
	noSecretIn(t, "the log", e.log.String())

	// Never approved: pending while held, then the hold lapses.
	e = newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		waiting(e, id, time.Now().Add(300*time.Millisecond))
		time.Sleep(time.Second)
		return nil, context.DeadlineExceeded
	}, nil)
	out, err = e.c.Run(context.Background(), runReq())
	if err != nil || !out.Pending {
		t.Fatalf("Run, never approved: %+v, %v", out, err)
	}
	if o, err := e.c.Status(context.Background(), out.RequestID); err != nil || !o.Pending || o.Text != runPendingText {
		t.Fatalf("Status while held: %+v, %v", o, err)
	}
	if res, err := status(t, e, out.RequestID); err == nil || errors.Is(err, ErrRunNotStarted) {
		t.Fatalf("Status after the hold: %+v, %v", res, err)
	}
}

// TestRunAnsweredInTimeHandedOn: a run whose value comes within the tool
// call's wait is handed to the caller, not zeroed, and never to Late.
func TestRunAnsweredInTimeHandedOn(t *testing.T) {
	var e *env
	e = newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		waiting(e, id, time.Now().Add(2*time.Second))
		return ok(runBody(`"` + secret + `"`)), nil
	}, nil)
	r := runReq()
	lates := make(chan struct{}, 1)
	r.Late = func(string, *Result, *Error) { lates <- struct{}{} }
	out, err := e.c.Run(context.Background(), r)
	if err != nil || out.Pending || out.Result == nil || string(out.Result.Run.Value) != secret {
		t.Fatalf("Run: %+v, %v", out, err)
	}
	out.Result.Wipe()
	e.c.Close()
	select {
	case <-lates:
		t.Error("Late was called for an answer within the call")
	case <-time.After(100 * time.Millisecond):
	}
}

// TestRunWipeClearsCapacity: Wipe clears the value's whole buffer, past
// its length.
func TestRunWipeClearsCapacity(t *testing.T) {
	buf := []byte("0123456789")
	r := &Result{Op: OpRun, Run: &RunValue{Value: buf[:3]}}
	r.Wipe()
	if !bytes.Equal(buf, make([]byte, len(buf))) {
		t.Errorf("after Wipe: %q", buf)
	}
}

// TestRunLateValueNotReferred: a run's value that comes after its tool
// call returned, with no referral, is zeroed on arrival too, and Status
// answers run_not_started without saying the phone approved it: after a
// slow answer (pending), and after silence (vault_unreachable with the
// request's id).
func TestRunLateValueNotReferred(t *testing.T) {
	t.Cleanup(func() { valueBuf = func(n int) []byte { return make([]byte, 0, n) } })
	for _, silent := range []bool{false, true} {
		var mu sync.Mutex
		var bufs [][]byte
		valueBuf = func(n int) []byte {
			b := make([]byte, 0, n)
			mu.Lock()
			bufs = append(bufs, b[:n])
			mu.Unlock()
			return b
		}
		got := func() [][]byte {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(bufs)
		}
		release := make(chan struct{})
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) {
			<-release
			return ok(runBody(`"` + secret + `"`)), nil
		}, nil)
		if silent {
			// Nothing from the vault since the call began.
			e.conn.mu.Lock()
			e.conn.alive, e.conn.contact = false, time.Time{}
			e.conn.mu.Unlock()
		}
		var id string
		out, err := e.c.Run(context.Background(), runReq())
		var ue *Error
		switch {
		case silent && errors.As(err, &ue) && ue.Code == "vault_unreachable" && ue.RequestID != "":
			id = ue.RequestID
		case !silent && err == nil && out.Pending && !out.Waiting:
			id = out.RequestID
		default:
			t.Fatalf("Run (silent %v): %+v, %v", silent, out, err)
		}
		close(release)
		eventually(t, "the value's arrival", func() bool { return len(got()) == 1 })
		res, err := status(t, e, id)
		var re *Error
		if !errors.As(err, &re) || re.Code != "run_not_started" || res != nil ||
			re.Text != "Your vault's answer came after this call ended, so nothing was run. Try again." {
			t.Fatalf("Status (silent %v): %+v, %v", silent, res, err)
		}
		if b := got()[0]; !bytes.Equal(b, make([]byte, len(b))) {
			t.Errorf("silent %v: the value was not zeroed on arrival", silent)
		}
	}
}

// TestRunLateHandedToRun: with RunRequest.Late, a referred run's late
// outcome goes to Late, once, after the client's lock: the value (not
// zeroed), the vault's refusal, or ErrStopped when the client closes
// while the run waits. Status keeps only ErrRunHandedOn.
func TestRunLateHandedToRun(t *testing.T) {
	type got struct {
		res *Result
		err *Error
	}
	for _, how := range []string{"approved", "denied", "closed", "value at close"} {
		approve := make(chan struct{})
		answerNow := sync.OnceFunc(func() { close(approve) })
		t.Cleanup(answerNow)
		var e *env
		e = newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
			waiting(e, id, time.Now().Add(5*time.Second))
			if how == "closed" {
				<-e.c.life.Done()
				return nil, context.Canceled
			}
			if how == "value at close" {
				// The vault's value comes as the client closes.
				<-e.c.life.Done()
				return ok(runBody(`"` + secret + `"`)), nil
			}
			<-approve
			if how == "denied" {
				return refused("denied"), nil
			}
			return ok(runBody(`"` + secret + `"`)), nil
		}, nil)
		lates := make(chan got, 2)
		lateIDs := make(chan string, 2)
		r := runReq()
		r.Late = func(id string, res *Result, err *Error) {
			// Called after the lock: the client answers here.
			_, _ = e.c.Status(context.Background(), "01JB2Z6V9K3M4N5P6Q7R8S9XY0")
			lateIDs <- id
			lates <- got{res, err}
		}
		out, err := e.c.Run(context.Background(), r)
		if err != nil || !out.Pending || out.Text != runPendingText {
			t.Fatalf("%s: Run: %+v, %v", how, out, err)
		}
		if how == "closed" || how == "value at close" {
			e.c.Close()
		} else {
			answerNow()
		}
		var g got
		select {
		case g = <-lates:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: Late was not called", how)
		}
		// Late is told the request's id: it may come before the caller
		// has read Run's answer.
		if id := <-lateIDs; id != out.RequestID || id == "" {
			t.Errorf("%s: Late was given the id %q, Run answered %q", how, id, out.RequestID)
		}
		switch how {
		case "approved":
			if g.err != nil || g.res == nil || g.res.Run == nil || string(g.res.Run.Value) != secret {
				t.Errorf("approved: %+v %v", g.res, g.err)
			}
			g.res.Wipe()
		case "denied":
			if g.res != nil || g.err == nil || g.err.Code != "denied" {
				t.Errorf("denied: %+v %v", g.res, g.err)
			}
		case "closed", "value at close":
			if g.res != nil || g.err != ErrStopped {
				t.Errorf("%s: %+v %v", how, g.res, g.err)
			}
		}
		if how == "approved" || how == "denied" {
			if res, err := status(t, e, out.RequestID); res != nil || !errors.Is(err, ErrRunHandedOn) {
				t.Errorf("%s: Status: %+v, %v", how, res, err)
			}
		}
		select {
		case g := <-lates:
			t.Errorf("%s: Late called twice: %+v", how, g)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// TestRunStatusApart: with RunsApart, Status gives no run's status: a
// run pending, and one whose late outcome went to its run, both answer
// ErrExpired, as an unknown id does. Without it, the pending run is
// pending.
func TestRunStatusApart(t *testing.T) {
	for _, apart := range []bool{false, true} {
		approve := make(chan struct{})
		var e *env
		e = newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
			waiting(e, id, time.Now().Add(5*time.Second))
			<-approve
			return refused("denied"), nil
		}, func(o *Options) { o.RunsApart = apart })
		late := make(chan struct{})
		r := runReq()
		r.Late = func(string, *Result, *Error) { close(late) }
		out, err := e.c.Run(context.Background(), r)
		if err != nil || !out.Pending {
			t.Fatalf("apart %v: Run: %+v, %v", apart, out, err)
		}
		res, err := e.c.Status(context.Background(), out.RequestID)
		switch {
		case apart && (res != nil || !errors.Is(err, ErrExpired)):
			t.Errorf("apart: Status while pending: %+v, %v; want ErrExpired", res, err)
		case !apart && (err != nil || res == nil || !res.Pending):
			t.Errorf("not apart: Status while pending: %+v, %v; want pending", res, err)
		}
		close(approve)
		select {
		case <-late:
		case <-time.After(10 * time.Second):
			t.Fatalf("apart %v: Late was not called", apart)
		}
		if apart {
			if res, err := e.c.Status(context.Background(), out.RequestID); res != nil || !errors.Is(err, ErrExpired) {
				t.Errorf("apart: Status once handed on: %+v, %v; want ErrExpired", res, err)
			}
		}
	}
}

// TestCwdProblem: a cwd is a clean absolute path (AGENT-PLAN §4.9 "The
// directory"); the root itself is one.
func TestCwdProblem(t *testing.T) {
	for _, p := range []string{`C:\`, `C:\m\proj`, `c:/m/proj`, `/`, `/home/m/proj`, `C:\m\proj.d\a b`, `C:\m\...x`,
		`C:\m\auxiliary`, `C:\m\com10`, `C:\m\console`, `/m/aux`, `/m/con.txt`} {
		if what := CwdProblem(p); what != "" {
			t.Errorf("%q: %s", p, what)
		}
	}
	for _, p := range []string{"", `proj`, `C:`, `C:proj`, `C:\m\`, `/home/`, `C:\m\\p`, `//srv/s`, `\\srv\s`,
		`C:\m\.`, `C:\m\..\p`, `/a/./b`, `C:\m\p:x`,
		`C:\m\...`, `C:\m\. .\p`, `/m/ `, `/m/.. `, `C:\m\aux`, `C:\m\AUX.txt`, `c:/m/nul`, `C:\m\com1.`, `C:\m\lpt¹`, `C:\m\conin$`, `C:\m\p` + "\x07", `C:\m\p` + "\u200e", `C:\m\p` + "\u2029",
		`C:\` + strings.Repeat("c", MaxPath)} {
		if CwdProblem(p) == "" {
			t.Errorf("%q passed", p)
		}
	}
}

// TestDeviceNameAsLauncher: the form check's device-name rule is the
// launcher's: for each element, a drive path the form passes is one the
// launcher takes as -cwd, and one it refuses the launcher refuses.
func TestDeviceNameAsLauncher(t *testing.T) {
	for _, el := range []string{"con", "CON", "con.txt", "aux.d", "aux.", "aux ", "aux .x", "nul..", "prn", "com0", "COM9", "com\u00b9",
		"lpt\u00b3.x", "conin$", "CONOUT$.log", "auxiliary", "com10", "console", "lpt", "c0n", "nul_", "x.aux", "a b"} {
		p := `C:\m\` + el
		_, err := launcher.ParseArgs([]string{"-report", `\\.\pipe\vettid-run-0123456789abcdef`, "-service", "S-1-5-18",
			"-cwd", p, "-program", `C:\tools\git.exe`, "-cmdline", "git"})
		if form, launch := CwdProblem(p) == "", err == nil; form != launch {
			t.Errorf("%q: the form passes it %v, the launcher takes it %v", p, form, launch)
		}
	}
}

func gitReq() RunRequest {
	return RunRequest{ItemID: itemID, FieldID: "pw", Program: `C:\Program Files\Git\cmd\git.exe`, SHA256: runHash,
		Argv: []string{`C:\Program Files\Git\cmd\git.exe`}, How: HowEnv,
		Git: &RunGit{Op: GitPush, URL: "https://github.com/acme/site.git", Branch: "agent/fix-1"}}
}

// gitBody is item.run's answer with git's member as given.
func gitBody(git string) string {
	return `{"item_id":"` + itemID + `","field_id":"pw","value":"` + secret + `"` + git + `}`
}

// TestRunGitSent: a transfer's item.run carries git {op, url, branch}
// and argv [program], how env with no name, no cwd and no env; the
// answer's git is read into RunValue.Git, and GitMatches compares it
// with the request.
func TestRunGitSent(t *testing.T) {
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) {
		return ok(gitBody(`,"git":{"op":"push","url":"https://github.com/acme/site.git","branch":"agent/fix-1","user":"x-access-token"}`)), nil
	}, nil)
	r := gitReq()
	out, err := e.c.Run(context.Background(), r)
	if err != nil || out.Result == nil || out.Result.Run == nil {
		t.Fatalf("Run: %+v, %v", out, err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(e.conn.copies()[0].body), &m); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"op": "item.run", "item_id": itemID, "field_id": "pw", "program": `C:\Program Files\Git\cmd\git.exe`,
		"sha256": runHash, "argv": []any{`C:\Program Files\Git\cmd\git.exe`}, "how": "env",
		"git": map[string]any{"op": "push", "url": "https://github.com/acme/site.git", "branch": "agent/fix-1"}}
	if fmt.Sprint(m) != fmt.Sprint(want) {
		t.Errorf("sent %v\nwant %v", m, want)
	}
	v := out.Result.Run
	if g := v.Git; g == nil || *g != (RunGitAnswer{"push", "https://github.com/acme/site.git", "agent/fix-1", "x-access-token"}) {
		t.Fatalf("git %+v", v.Git)
	}
	if !v.GitMatches(r.Git) {
		t.Error("the answer does not match its own request")
	}
	for name, g := range map[string]RunGit{
		"op":          {GitFetch, r.Git.URL, r.Git.Branch},
		"url":         {GitPush, "https://github.com/acme/site", r.Git.Branch},
		"branch":      {GitPush, r.Git.URL, "agent/fix-2"},
		"branch case": {GitPush, r.Git.URL, "Agent/fix-1"},
	} {
		if v.GitMatches(&g) {
			t.Errorf("%s: matched", name)
		}
	}
	if v.GitMatches(nil) || (&RunValue{}).GitMatches(r.Git) || (*RunValue)(nil).GitMatches(r.Git) {
		t.Error("a missing git matched")
	}
}

// TestRunGitAnswerRead: the answer's git is nil when it is missing, has
// a member missing, given twice (in any case), in another case, of
// another type, or one more; or when user breaks its rule. The value is
// still read: the caller starts nothing without git.
func TestRunGitAnswerRead(t *testing.T) {
	good := `"op":"fetch","url":"https://h.example/r","branch":"main","user":"`
	for _, tc := range []struct {
		git string
		ok  bool
	}{
		{`,"git":{` + good + `x-access-token"}`, true},
		{`,"git":{` + good + `gitlab+deploy-token-1"}`, true},
		{`,"git":{` + good + `a.b_c-d+e@f"}`, true},
		{`,"git":{` + good + strings.Repeat("u", 128) + `"}`, true},
		{``, false},
		{`,"git":null`, false},
		{`,"git":{}`, false},
		{`,"git":"push"`, false},
		{`,"git":{` + good + strings.Repeat("u", 129) + `"}`, false},
		{`,"git":{` + good + `"}`, false},
		{`,"git":{` + good + `a b"}`, false},
		{`,"git":{` + good + `a:b"}`, false},
		{`,"git":{` + good + `a\u0000"}`, false},
		{`,"git":{"op":"fetch","url":"https://h.example/r","branch":"main"}`, false},
		{`,"git":{"op":"fetch","url":"https://h.example/r","user":"u","branch":7}`, false},
		{`,"git":{"op":"fetch","url":"https://h.example/r","branch":"main","user":null}`, false},
		{`,"git":{"op":null,"url":"https://h.example/r","branch":"main","user":"u"}`, false},
		{`,"git":{` + good + `u","extra":1}`, false},
		{`,"git":{` + good + `u","User":"v"}`, false},
		{`,"git":{"op":"fetch","url":"https://h.example/r","Branch":"main","user":"u"}`, false},
		{`,"git":{"op":"fetch","url":"https://h.example/r","branch":"main","user":"u","op":"push"}`, false},
		{`,"git":{` + good + `u"},"GIT":{` + good + `u"}`, false},
		{`,"Git":{` + good + `u"}`, false},
	} {
		body := gitBody(tc.git)
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(body), nil }, nil)
		out, err := e.c.Run(context.Background(), gitReq())
		if err != nil || out.Result == nil || string(out.Result.Run.Value) != secret {
			t.Fatalf("%s: %+v %v", tc.git, out, err)
		}
		if got := out.Result.Run.Git != nil; got != tc.ok {
			t.Errorf("%s: read %v, want %v", tc.git, out.Result.Run.Git, tc.ok)
		}
	}
}

// TestRunGitRequestChecked: a transfer's request in any other form is
// refused before anything is sent.
func TestRunGitRequestChecked(t *testing.T) {
	for name, mod := range map[string]func(*RunRequest){
		"op":           func(r *RunRequest) { r.Git.Op = "clone" },
		"op case":      func(r *RunRequest) { r.Git.Op = "Push" },
		"two args":     func(r *RunRequest) { r.Argv = append(r.Argv, "push") },
		"stdin":        func(r *RunRequest) { r.How = HowStdin },
		"file":         func(r *RunRequest) { r.How, r.Name = HowFile, "X" },
		"name":         func(r *RunRequest) { r.Name = "GIT_PASSWORD" },
		"cwd":          func(r *RunRequest) { r.Cwd = `C:\work` },
		"env":          func(r *RunRequest) { r.Env = map[string]string{"A": "b"} },
		"url host":     func(r *RunRequest) { r.Git.URL = "https://GitHub.com/acme/site.git" },
		"url scheme":   func(r *RunRequest) { r.Git.URL = "http://github.com/acme/site.git" },
		"url IP":       func(r *RunRequest) { r.Git.URL = "https://127.1/r" },
		"url empty":    func(r *RunRequest) { r.Git.URL = "" },
		"branch":       func(r *RunRequest) { r.Git.Branch = "a..b" },
		"branch dash":  func(r *RunRequest) { r.Git.Branch = "-x" },
		"branch empty": func(r *RunRequest) { r.Git.Branch = "" },
		"pattern":      func(r *RunRequest) { r.Git.Branch = "agent/*" },
	} {
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(runBody(`"` + secret + `"`)), nil }, nil)
		r := gitReq()
		g := *r.Git
		r.Git = &g
		mod(&r)
		_, err := e.c.Run(context.Background(), r)
		var re *Error
		if !errors.As(err, &re) || re.Code != "bad_request" {
			t.Errorf("%s: %v", name, err)
		}
		if n := len(e.conn.copies()); n != 0 {
			t.Errorf("%s: %d sent", name, n)
		}
	}
	// Without git, a name is still needed for env.
	r := gitReq()
	r.Git = nil
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(runBody(`"` + secret + `"`)), nil }, nil)
	if _, err := e.c.Run(context.Background(), r); err == nil {
		t.Error("env with no name, without git: sent")
	}
}
