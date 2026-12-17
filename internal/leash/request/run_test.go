package request

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strings"
	"testing"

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
	} {
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(body), nil }, nil)
		out, err := e.c.Run(context.Background(), runReq())
		if !errors.Is(err, ErrProtocol) {
			t.Errorf("%s: %+v, %v", body, out, err)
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

// TestJSONStringBytes: the value is decoded exactly as encoding/json
// decodes a string (escapes, surrogate pairs, a lone surrogate and
// invalid UTF-8 as U+FFFD), and anything but one string is refused.
func TestJSONStringBytes(t *testing.T) {
	check := func(raw string) {
		t.Helper()
		var s string
		jerr := json.Unmarshal([]byte(raw), &s)
		got, ok := jsonStringBytes([]byte(raw))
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
	if _, ok := jsonStringBytes([]byte(`null`)); ok {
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
