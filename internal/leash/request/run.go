package request

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/vettid/vettid-agent/internal/gittransfer"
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
	// MaxPath bounds a run's program and cwd (§10.11 "Program strings").
	MaxPath = 4096
	// MaxRunValue bounds the value an answer may carry: a field's value is
	// at most 16,384 bytes (§10.7).
	MaxRunValue = 16384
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
	// Git, when set, makes it a git transfer's request (VAULT-MESSAGING
	// 0.101.0 §10.11 "Git transfers"): Argv is [Argv[0]] only, How is
	// HowEnv with no Name, and Cwd and Env are empty.
	Git *RunGit
	// Late, if set, takes the run's final outcome when it comes after Run
	// returned (pending, or an error with the request's id): the
	// request's id, then the value (res, which Late then owns and wipes)
	// or why there is none (err). It may come before Run's caller has
	// read Run's answer: the id is given here too. It is called once, on
	// the request's goroutine, after the client's lock is released, and
	// must not block for long. Without it a late value is zeroed on
	// arrival (ErrRunNotStarted, ErrRunLate).
	Late func(id string, res *Result, err *Error)
}

// RunGit is item.run's `git`: a transfer's operation and place.
type RunGit struct {
	Op, URL, Branch string
}

// The operations of a git transfer.
const (
	GitFetch = "fetch"
	GitPush  = "push"
)

// gitUserRE is a git entry's `user`: 1–128 bytes of A–Z a–z 0–9 . _ - +
// @ (VAULT-MESSAGING 0.101.0 §10.11 "Git transfers").
var gitUserRE = regexp.MustCompile(`^[A-Za-z0-9._\-+@]{1,128}$`)

// checkGit refuses a git transfer's request in any other form than
// §10.11's: the vault refuses it as bad_request, never as a match.
func (r *RunRequest) checkGit() *Error {
	g := r.Git
	switch {
	case g.Op != GitFetch && g.Op != GitPush:
		return badInput("git's op must be fetch or push")
	case len(r.Argv) != 1:
		return badInput("a git transfer's argv is the program alone")
	case r.How != HowEnv || r.Name != "":
		return badInput("a git transfer's how is env, with no name")
	case r.Cwd != "" || len(r.Env) > 0:
		return badInput("a git transfer has no cwd and no env")
	}
	if _, err := gittransfer.CheckURL(g.URL); err != nil {
		return badInput("git's url: " + err.Error())
	}
	if err := gittransfer.CheckBranch(g.Branch); err != nil {
		return badInput("git's branch: " + err.Error())
	}
	return nil
}

// check refuses a request the vault would refuse as bad_request for its
// shape (VAULT-MESSAGING §10.11), before anything is sent.
func (r *RunRequest) check() *Error {
	if r.Git != nil {
		if err := r.checkGit(); err != nil {
			return err
		}
	}
	switch {
	case !envelope.ValidULID(r.ItemID):
		return badInput("item_id is not an item id")
	case !fieldIDRE.MatchString(r.FieldID):
		return badInput("field_id is not a field id")
	case !sha256RE.MatchString(r.SHA256):
		return badInput("the program's hash is not 64 lower-case hex digits")
	case len(r.Argv) == 0 || len(r.Argv) > MaxArgv:
		return badInput(fmt.Sprintf("argv must hold 1 to %d strings", MaxArgv))
	}
	if what := pathProblem(r.Program, false); what != "" {
		return badInput("the program " + what)
	}
	if r.Cwd != "" {
		if what := CwdProblem(r.Cwd); what != "" {
			return badInput("cwd " + what)
		}
	}
	total := 0
	for _, a := range r.Argv {
		// Valid UTF-8, so the bytes measured are the bytes sent: encoding/json
		// would send each invalid byte as U+FFFD, and the vault would
		// approve a string other than the one run.
		switch {
		case len(a) > MaxArg:
			return badInput(fmt.Sprintf("each argument must be at most %d bytes", MaxArg))
		case strings.ContainsRune(a, 0):
			return badInput("an argument holds a NUL character")
		case !utf8.ValidString(a):
			return badInput("an argument is not valid UTF-8")
		}
		total += len(a)
	}
	if total > MaxArgvTotal {
		return badInput(fmt.Sprintf("argv must be at most %d bytes in all", MaxArgvTotal))
	}
	switch r.How {
	case HowEnv, HowFile:
		if r.Git != nil {
			// The value's variables are the connector's (checkGit).
			break
		}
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
		case !utf8.ValidString(v):
			return badInput("an env value is not valid UTF-8")
		}
	}
	return nil
}

// pathProblem checks a run's program (root false) or cwd (root true)
// against §10.11's "Program strings": valid UTF-8 of at most MaxPath
// bytes, with no control, format (Cf) or line or paragraph separator
// character, and absolute: "/" followed by a name (never "//"), or a
// drive path "X:\\" or "X:/". A cwd may be the root itself. It returns
// what is wrong, or "". The rest (a clean path, the "~" rule) is the
// vault's to check, and the connector's resolution's.
func pathProblem(p string, root bool) string {
	switch {
	case p == "":
		return "has no path"
	case len(p) > MaxPath:
		return fmt.Sprintf("must be at most %d bytes", MaxPath)
	case !utf8.ValidString(p):
		return "is not valid UTF-8"
	}
	for _, c := range p {
		if unicode.IsControl(c) || unicode.In(c, unicode.Cf, unicode.Zl, unicode.Zp) {
			return "holds a control, format or line-separator character"
		}
	}
	sep := func(c byte) bool { return c == '/' || c == '\\' }
	n := 0 // the root's length
	switch {
	case p[0] == '/':
		n = 1
	case len(p) >= 3 && ('A' <= p[0] && p[0] <= 'Z' || 'a' <= p[0] && p[0] <= 'z') && p[1] == ':' && sep(p[2]):
		n = 3
	default:
		return "is not an absolute path"
	}
	switch {
	case len(p) == n && !root:
		return "is not an absolute path"
	case len(p) > n && sep(p[n]):
		return "is not an absolute path"
	}
	return ""
}

// deviceName is a Windows reserved device name, alone or with an
// extension: the launcher's own rule (internal/launcher, absPath).
var deviceName = regexp.MustCompile(`(?i)^(con|prn|aux|nul|conin\$|conout\$|(com|lpt)[0-9\x{b9}\x{b2}\x{b3}])(\..*)?$`)

// CwdProblem checks a run's cwd (AGENT-PLAN §4.9 "The directory"):
// pathProblem's checks, and a clean path: no trailing separator but the
// root's, no empty, "." or ".." element, no element of only dots and
// spaces (VAULT-MESSAGING §10.11, 0.93.1: Windows trims them, so such an
// element can name "." or ".."), and no ":" in an element after the
// root. In a drive path, no element is a reserved device name (CON,
// AUX, COM1, …), alone or with an extension, trailing dots and spaces
// ignored: the launcher refuses one (launcher.ParseArgs), so it is
// refused before the member is asked (chosen; not in the spec). It
// returns what is wrong, or "".
func CwdProblem(p string) string {
	if what := pathProblem(p, true); what != "" {
		return what
	}
	n := 1
	if p[0] != '/' {
		n = 3
	}
	if len(p) == n {
		return ""
	}
	for _, el := range strings.Split(strings.ReplaceAll(p[n:], `\`, "/"), "/") {
		switch {
		case el == "":
			return "is not a clean path (an empty element, or a separator at its end)"
		case el == "." || el == "..":
			return "is not a clean path (a . or .. element)"
		case strings.Trim(el, ". ") == "":
			return "is not a clean path (an element of only dots and spaces)"
		case n == 3 && deviceName.MatchString(strings.TrimRight(el, ". ")):
			return "names a device (such as CON, AUX or COM1) in an element"
		case strings.Contains(el, ":"):
			return "holds a : after its root"
		}
	}
	return ""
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
	if r.Git != nil {
		m["git"] = map[string]string{"op": r.Git.Op, "url": r.Git.URL, "branch": r.Git.Branch}
	}
	body, err := json.Marshal(m)
	if err != nil {
		return nil, badInput("the request could not be encoded")
	}
	e := &entry{op: OpRun, itemID: r.ItemID, fieldID: r.FieldID, body: body, late: r.Late}
	out, err := c.do(ctx, e)
	if out != nil && out.Result != nil {
		// A run's value carries its request's id too: a run started with
		// it may outlive the call, and its answer is then asked for under
		// that id (chosen; not in the spec).
		out.RequestID = e.id
	}
	return out, err
}

// RunValue is item.run's answer: the field's value, decoded from its JSON
// string into bytes of its own.
type RunValue struct {
	ItemID  string
	FieldID string
	Value   []byte
	// Folders: the answer has a `folders` member (VAULT-MESSAGING
	// 0.100.31 §10.11); a vault before it sends none.
	Folders bool
	// Cwd is the item's folders entry the vault decided the run's cwd on
	// (`folders.cwd`), as the approval showed it; nil when the answer has
	// none, or one that can't be read.
	Cwd *CatalogFolder
	// Git is the answer's `git` (VAULT-MESSAGING 0.101.0 §10.11 "Git
	// transfers"): the transfer as the vault judged it, with the user
	// name sent with the secret; nil when the answer has none, or one
	// that can't be read. A transfer starts only with one that
	// GitMatches its request.
	Git *RunGitAnswer
}

// RunGitAnswer is the answer's `git`.
type RunGitAnswer struct {
	Op, URL, Branch, User string
}

// GitMatches says whether the answer's `git` is there, and names the
// request's op, url and branch exactly; the connector starts nothing
// otherwise (§10.11 "Git transfers", "The answer").
func (v *RunValue) GitMatches(g *RunGit) bool {
	return v != nil && g != nil && v.Git != nil && v.Git.Op == g.Op && v.Git.URL == g.URL && v.Git.Branch == g.Branch
}

// parseRun reads item.run's answer {item_id, field_id, value}. A missing
// `value` is the vault's cached copy (§8.2's backstop: errWithheld); a
// value that is not a string, a value over MaxRunValue bytes, a second
// `value` member (in any case, as encoding/json would match it), or an
// answer about another item or field, is not an answer. The value is
// decoded straight from the body into one buffer of its own: no other
// copy of it is made.
func parseRun(e *entry, body json.RawMessage) (*Result, error) {
	raw, n, ok := member(body, "value")
	if !ok || n > 1 {
		return nil, errParse
	}
	// encoding/json skips the value member here: only the ids are read.
	var b struct {
		ItemID  string `json:"item_id"`
		FieldID string `json:"field_id"`
	}
	switch {
	case json.Unmarshal(body, &b) != nil || b.ItemID != e.itemID || b.FieldID != e.fieldID:
		return nil, errParse
	case n == 0:
		return nil, errWithheld
	}
	v, ok := decodeValue(raw)
	if !ok {
		return nil, errParse
	}
	_, _, nf, _ := exactMember(body, "folders")
	return &Result{Op: OpRun, Run: &RunValue{ItemID: b.ItemID, FieldID: b.FieldID, Value: v, Folders: nf > 0, Cwd: runCwd(body), Git: runGit(body)}}, nil
}

// runGit is the answer's `git`, {op, url, branch, user}: nil if it is
// missing, a name is not exactly one of these (or `git`), a member is
// given twice (in any case), one is not a string, or user breaks its
// rule. The user name decides who the server takes the transfer to be,
// so nothing is read loosely.
func runGit(body []byte) *RunGitAnswer {
	g, ok := onlyMember(body, "git")
	if !ok {
		return nil
	}
	n := 0
	if !eachMember(g, func([]byte, []byte) { n++ }) || n != 4 {
		return nil
	}
	var out [4]string
	for i, name := range []string{"op", "url", "branch", "user"} {
		raw, ok := onlyMember(g, name)
		if !ok || !bytes.HasPrefix(bytes.TrimSpace(raw), []byte(`"`)) || json.Unmarshal(raw, &out[i]) != nil {
			return nil
		}
	}
	if !gitUserRE.MatchString(out[3]) {
		return nil
	}
	return &RunGitAnswer{Op: out[0], URL: out[1], Branch: out[2], User: out[3]}
}

// runCwd is the answer's `folders.cwd`, {path, write}: nil if `folders`
// or its `cwd` is missing, a name is not exactly `folders`, `cwd`,
// `path` or `write`, a member is given twice (in any case), or it can't
// be read (a path that is not a string, a write that is missing or not a
// boolean). Its write gives write access, so nothing is read loosely. A
// run in a member folder starts only with one (AGENT-PLAN §4.9, step 3),
// so nil fails closed.
func runCwd(body []byte) *CatalogFolder {
	fs, ok := onlyMember(body, "folders")
	if !ok {
		return nil
	}
	c, ok := onlyMember(fs, "cwd")
	if !ok {
		return nil
	}
	path, ok1 := onlyMember(c, "path")
	write, ok2 := onlyMember(c, "write")
	var p string
	var w bool
	if !ok1 || !ok2 || json.Unmarshal(path, &p) != nil || json.Unmarshal(write, &w) != nil ||
		!bytes.HasPrefix(bytes.TrimSpace(path), []byte(`"`)) || !isBool(write) {
		return nil
	}
	return &CatalogFolder{Path: p, Write: w}
}

// isBool reports whether raw is a JSON boolean (null, which
// encoding/json reads into a bool unchanged, is not one).
func isBool(raw []byte) bool {
	t := bytes.TrimSpace(raw)
	return bytes.Equal(t, []byte("true")) || bytes.Equal(t, []byte("false"))
}

// exactMember finds body's member named exactly name: its raw text, how
// many have that exact name, and how many have it in any case; false if
// body is not a JSON object.
func exactMember(body []byte, name string) (raw []byte, exact, anyCase int, ok bool) {
	ok = eachMember(body, func(key, v []byte) {
		if key != nil && bytes.EqualFold(key, []byte(name)) {
			anyCase++
			if string(key) == name {
				raw, exact = v, exact+1
			}
		}
	})
	return raw, exact, anyCase, ok
}

// onlyMember is body's member named exactly name, when it is the only
// one with that name in any case.
func onlyMember(body []byte, name string) ([]byte, bool) {
	raw, exact, anyCase, ok := exactMember(body, name)
	return raw, ok && exact == 1 && anyCase == 1
}

// member finds the members of the JSON object body named name (a short
// lower-case name) in any case (encoding/json's match), without copying
// them: it returns the last one's raw text, a part of body, and how many
// there are. It reports false if body is not a JSON object.
func member(body []byte, name string) (raw []byte, n int, ok bool) {
	ok = eachMember(body, func(key, v []byte) {
		if key != nil && bytes.EqualFold(key, []byte(name)) {
			raw, n = v, n+1
		}
	})
	return raw, n, ok
}

// eachMember calls f with each member of the JSON object body, in order:
// its decoded name (nil when it is over 64 bytes of JSON: no name this
// package reads is that long) and its value's raw text, a part of body.
// The name's buffer is reused between calls. It reports false, calling
// nothing, if body is not a JSON object.
func eachMember(body []byte, f func(key, raw []byte)) bool {
	if !json.Valid(body) {
		return false
	}
	s := trimSpace(body)
	if len(s) == 0 || s[0] != '{' {
		return false
	}
	key := make([]byte, 0, 64)
	i := skipSpace(s, 1)
	for i < len(s) && s[i] == '"' {
		end := stringEnd(s, i)
		// A key is not secret; one too long to be a name read here is
		// not decoded.
		var keyOK bool
		key, keyOK = key[:0], false
		if end-i <= 64 {
			key, keyOK = appendJSONString(key, s[i:end])
		}
		i = skipSpace(s, end)
		i = skipSpace(s, i+1) // the colon
		vEnd := valueEnd(s, i)
		if keyOK {
			f(key, s[i:vEnd])
		} else {
			f(nil, s[i:vEnd])
		}
		i = skipSpace(s, vEnd)
		if i < len(s) && s[i] == ',' {
			i = skipSpace(s, i+1)
		}
	}
	return true
}

// The scanners below run on text json.Valid accepted.

func skipSpace(s []byte, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i++
	}
	return i
}

// stringEnd returns the index just past the string that starts at s[i].
func stringEnd(s []byte, i int) int {
	for i++; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return len(s)
}

// valueEnd returns the index just past the value that starts at s[i].
func valueEnd(s []byte, i int) int {
	depth := 0
	for i < len(s) {
		switch c := s[i]; {
		case c == '"':
			i = stringEnd(s, i)
			if depth == 0 {
				return i
			}
			continue
		case c == '{' || c == '[':
			depth++
		case c == '}' || c == ']':
			if depth == 0 {
				return i
			}
			depth--
			if depth == 0 {
				return i + 1
			}
		case depth == 0 && (c == ',' || c == ' ' || c == '\t' || c == '\n' || c == '\r'):
			return i
		}
		i++
	}
	return i
}

// decodeValue decodes the JSON string raw into a new byte slice, never a
// Go string (which could not be zeroed). The slice is allocated once, for
// the most the value can take (MaxRunValue, and a rune more), so it is
// never moved, leaving a copy behind; on any failure it is zeroed. It
// reports false for anything but one string, and for a value over
// MaxRunValue bytes.
func decodeValue(raw []byte) ([]byte, bool) {
	s := trimSpace(raw)
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return nil, false
	}
	// Each byte of text decodes to at most 3 bytes (an invalid byte becomes
	// U+FFFD).
	out := valueBuf(min(3*len(s), MaxRunValue+utf8.UTFMax))
	out, ok := appendJSONString(out, s)
	if !ok {
		clear(out[:cap(out)])
		return nil, false
	}
	return out, true
}

// valueBuf allocates decodeValue's buffer (a test sees it through this).
var valueBuf = func(n int) []byte { return make([]byte, 0, n) }

// appendJSONString decodes the JSON string s (quotes included) onto out,
// as encoding/json decodes a string: escapes resolved, a lone surrogate
// escape and invalid UTF-8 each become U+FFFD. It stops, reporting false,
// before out would pass MaxRunValue bytes, so it never grows past
// MaxRunValue+utf8.UTFMax: within that capacity, out is never moved. It
// reports false for anything but one string.
func appendJSONString(out, s []byte) ([]byte, bool) {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return out, false
	}
	s = s[1 : len(s)-1]
	for i := 0; i < len(s); {
		if len(out) > MaxRunValue {
			return out, false
		}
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
	return out, len(out) <= MaxRunValue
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
