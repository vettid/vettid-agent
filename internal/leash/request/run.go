package request

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/vettid/vettid-vault/vms/envelope"
)

// OpRun is agent.request's item.run (VAULT-MESSAGING §10.11 "Ways to use
// a secret"): the value of one field, for the one process the connector
// starts (AGENT-PLAN §4.9 "Run").
const OpRun = "item.run"

// The ways item.run gives the value to the process.
const (
	HowEnv   = "env"
	HowStdin = "stdin"
	HowFile  = "file"
)

// Bounds of item.run (VAULT-MESSAGING §10.11).
const (
	MaxArgv      = 64
	MaxArg       = 4096
	MaxArgvTotal = 32768
	MaxRunEnv    = 32
	MaxEnvValue  = 4096
)

// runNameRE is the name rule's pattern (VAULT-MESSAGING §10.11 item.run).
// The names it also refuses (the minimal set, loader and code-loading
// names) are the caller's to check (internal/run); the vault checks them
// too.
var runNameRE = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)

var sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// RunRequest is what item.run sends: the program as the connector
// resolved it and the hash of the bytes it will run, the command, and
// how the value is given.
type RunRequest struct {
	ItemID, FieldID string
	// Program is the absolute path the connector resolved for Argv[0];
	// SHA256 the file's hash as it read it, 64 lower-case hex digits.
	Program, SHA256 string
	Argv            []string
	// Cwd is the working folder; empty leaves it out (the run's own
	// folder, VAULT-MESSAGING 0.93.0).
	Cwd string
	// How is HowEnv, HowStdin or HowFile; Name is the variable for env
	// and file, and empty for stdin.
	How, Name string
	// Env is the request's own variables; nil or empty leaves it out.
	Env map[string]string
}

// check refuses a request the vault would refuse as bad_request for its
// shape (VAULT-MESSAGING §10.11), before anything is sent.
func (r *RunRequest) check() *Error {
	switch {
	case !envelope.ValidULID(r.ItemID):
		return badInput("item_id is not an item id")
	case !fieldIDRE.MatchString(r.FieldID):
		return badInput("field_id is not a field id")
	case r.Program == "" || strings.ContainsRune(r.Program, 0):
		return badInput("the program has no path")
	case !sha256RE.MatchString(r.SHA256):
		return badInput("the program's hash is not 64 lower-case hex digits")
	case len(r.Argv) == 0 || len(r.Argv) > MaxArgv:
		return badInput(fmt.Sprintf("argv must hold 1 to %d strings", MaxArgv))
	case strings.ContainsRune(r.Cwd, 0):
		return badInput("cwd holds a NUL character")
	}
	total := 0
	for _, a := range r.Argv {
		if len(a) > MaxArg {
			return badInput(fmt.Sprintf("each argument must be at most %d bytes", MaxArg))
		}
		if strings.ContainsRune(a, 0) {
			return badInput("an argument holds a NUL character")
		}
		total += len(a)
	}
	if total > MaxArgvTotal {
		return badInput(fmt.Sprintf("argv must be at most %d bytes in all", MaxArgvTotal))
	}
	switch r.How {
	case HowEnv, HowFile:
		if !runNameRE.MatchString(r.Name) {
			return badInput("name must be a variable name (A-Z, 0-9 and _, not starting with a digit)")
		}
	case HowStdin:
		if r.Name != "" {
			return badInput("name is not used with how stdin")
		}
	default:
		return badInput("how must be env, stdin or file")
	}
	if len(r.Env) > MaxRunEnv {
		return badInput(fmt.Sprintf("env must hold at most %d variables", MaxRunEnv))
	}
	for k, v := range r.Env {
		switch {
		case !runNameRE.MatchString(k):
			return badInput("an env name is not a variable name")
		case k == r.Name:
			return badInput("env names the variable that holds the value")
		case len(v) > MaxEnvValue:
			return badInput(fmt.Sprintf("each env value must be at most %d bytes", MaxEnvValue))
		case strings.ContainsRune(v, 0):
			return badInput("an env value holds a NUL character")
		}
	}
	return nil
}

// Run asks the vault for the value of one field, for the run r describes
// (agent.request{op: "item.run"}). The value comes in the Result's Run,
// which the caller owns: it zeroes it with Result.Wipe once the process
// has ended. An answer that carries no value (the vault's cached copy)
// is asked again as a new request, as for item.get (§4.4). A request the
// vault refers to the member returns pending, as other requests do.
func (c *Client) Run(ctx context.Context, r RunRequest) (*Outcome, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	m := map[string]any{"op": OpRun, "item_id": r.ItemID, "field_id": r.FieldID, "program": r.Program,
		"sha256": r.SHA256, "argv": r.Argv, "how": r.How}
	if r.Cwd != "" {
		m["cwd"] = r.Cwd
	}
	if r.Name != "" {
		m["name"] = r.Name
	}
	if len(r.Env) > 0 {
		m["env"] = r.Env
	}
	body, err := json.Marshal(m)
	if err != nil {
		return nil, badInput("the request could not be encoded")
	}
	return c.do(ctx, &entry{op: OpRun, itemID: r.ItemID, fieldID: r.FieldID, body: body})
}

// RunValue is item.run's answer: the field's value, decoded from its JSON
// string into bytes of its own.
type RunValue struct {
	ItemID  string
	FieldID string
	Value   []byte
}

// parseRun reads item.run's answer {item_id, field_id, value}. A missing
// `value` is the vault's cached copy (§8.2's backstop: errWithheld); a
// value that is not a string, or an answer about another item or field,
// is not an answer.
func parseRun(e *entry, body json.RawMessage) (*Result, error) {
	var b struct {
		ItemID  string          `json:"item_id"`
		FieldID string          `json:"field_id"`
		Value   json.RawMessage `json:"value"`
	}
	err := json.Unmarshal(body, &b)
	defer clear(b.Value) // a copy of part of the body
	switch {
	case err != nil || b.ItemID != e.itemID || b.FieldID != e.fieldID:
		return nil, errParse
	case b.Value == nil:
		return nil, errWithheld
	}
	v, ok := jsonStringBytes(b.Value)
	if !ok {
		clear(v)
		return nil, errParse
	}
	return &Result{Op: OpRun, Run: &RunValue{ItemID: b.ItemID, FieldID: b.FieldID, Value: v}}, nil
}

// jsonStringBytes decodes the JSON string raw into a new byte slice,
// never a Go string (which could not be zeroed), as encoding/json decodes
// a string: escapes resolved, a lone surrogate escape and invalid UTF-8
// each become U+FFFD. It reports false for anything but one string
// (surrounding white space allowed).
func jsonStringBytes(raw []byte) ([]byte, bool) {
	s := trimSpace(raw)
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return nil, false
	}
	s = s[1 : len(s)-1]
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '"' || c < 0x20:
			return out, false
		case c == '\\':
			if i+1 >= len(s) {
				return out, false
			}
			switch s[i+1] {
			case '"', '\\', '/':
				out = append(out, s[i+1])
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				r, ok := hex4(s[i+2:])
				if !ok {
					return out, false
				}
				i += 6
				if utf16.IsSurrogate(r) {
					// A pair when a low surrogate escape follows; a lone one
					// is U+FFFD.
					if r2, ok := lowSurrogate(s[i:]); ok {
						if d := utf16.DecodeRune(r, r2); d != utf8.RuneError {
							out = utf8.AppendRune(out, d)
							i += 6
							continue
						}
					}
					r = utf8.RuneError
				}
				out = utf8.AppendRune(out, r)
				continue
			default:
				return out, false
			}
			i += 2
		case c < utf8.RuneSelf:
			out = append(out, c)
			i++
		default:
			r, n := utf8.DecodeRune(s[i:])
			if r == utf8.RuneError && n == 1 {
				out = utf8.AppendRune(out, utf8.RuneError)
			} else {
				out = append(out, s[i:i+n]...)
			}
			i += n
		}
	}
	return out, true
}

// lowSurrogate reads a `\uXXXX` escape at the start of s, if it is one.
func lowSurrogate(s []byte) (rune, bool) {
	if len(s) < 6 || s[0] != '\\' || s[1] != 'u' {
		return 0, false
	}
	return hex4(s[2:])
}

func hex4(s []byte) (rune, bool) {
	if len(s) < 4 {
		return 0, false
	}
	var r rune
	for _, c := range s[:4] {
		switch {
		case '0' <= c && c <= '9':
			c -= '0'
		case 'a' <= c && c <= 'f':
			c = c - 'a' + 10
		case 'A' <= c && c <= 'F':
			c = c - 'A' + 10
		default:
			return 0, false
		}
		r = r<<4 | rune(c)
	}
	return r, true
}

func trimSpace(b []byte) []byte {
	isSpace := func(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }
	for len(b) > 0 && isSpace(b[0]) {
		b = b[1:]
	}
	for len(b) > 0 && isSpace(b[len(b)-1]) {
		b = b[:len(b)-1]
	}
	return b
}

// Texts of item.run's refusals (AGENT-PLAN §11).
const (
	TextProgramNotAllowed = "This item may be used only with the programs you allowed on your phone."
	// TextEnvNotAllowed: %s is the names the vault refused.
	TextEnvNotAllowed = "Your vault does not let this program receive these variables: %s. You can allow them for this program on your phone."
	// TextCwdNotShared: cwd_not_allowed for the working folder (where
	// "cwd").
	TextCwdNotShared = "That folder is not shared with the connector for this item. Share it on your phone and with `vettid-agent share`."
	// TextFilesNotAllowed: cwd_not_allowed for an input or the output
	// folder (where "input" or "output").
	TextFilesNotAllowed = "That file or folder is not in the folders you allowed for this item. Add its folder on your phone (with changes allowed for a folder to save files into), then try again."
)

// ErrProgramNotAllowed answers program_not_allowed.
var ErrProgramNotAllowed = &Error{Code: "program_not_allowed", Text: TextProgramNotAllowed}

// envNotAllowed is the error for env_not_allowed, whose body {names}
// names the variables refused (VAULT-MESSAGING 0.85.3 §10.11). A name
// that does not follow the name rule, or a repeated one, is left out, and
// at most MaxRunEnv are kept (chosen; not in the spec, as for
// way_not_allowed); a body that does not parse names none.
func envNotAllowed(body json.RawMessage) *Error {
	var b struct {
		Names []string `json:"names"`
	}
	_ = json.Unmarshal(body, &b)
	var names []string
	for _, n := range b.Names {
		if len(names) == MaxRunEnv {
			break
		}
		if runNameRE.MatchString(n) && !contains(names, n) {
			names = append(names, n)
		}
	}
	list := "none named"
	if len(names) > 0 {
		list = strings.Join(names, ", ")
	}
	return &Error{Code: "env_not_allowed", Text: fmt.Sprintf(TextEnvNotAllowed, list), Names: names}
}

// cwdNotAllowed is the error for cwd_not_allowed, whose body {where,
// path} says what was outside the item's folders (VAULT-MESSAGING 0.93.0
// §10.11). The path is never carried on: the text is chosen by where
// alone, the working folder's when where is missing or unknown (chosen;
// not in the spec).
func cwdNotAllowed(body json.RawMessage) *Error {
	var b struct {
		Where string `json:"where"`
	}
	_ = json.Unmarshal(body, &b)
	switch b.Where {
	case "input", "output":
		return &Error{Code: "cwd_not_allowed", Text: TextFilesNotAllowed, Where: b.Where}
	}
	return &Error{Code: "cwd_not_allowed", Text: TextCwdNotShared, Where: "cwd"}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
