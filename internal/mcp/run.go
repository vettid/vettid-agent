package mcp

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/vettid/vettid-agent/internal/leash/request"
	runs "github.com/vettid/vettid-agent/internal/run"

	"github.com/vettid/vettid-vault/vms/envelope"
)

// runNameSchema is the rule for a variable's name (AGENT-PLAN §4.9
// "The environment"; VAULT-MESSAGING §10.11 item.run). The names the rule
// also refuses (the minimal set, loader and code-loading names) are
// checked by the connector, not the schema.
const runNameSchema = `{"type":"string","pattern":"^[A-Z_][A-Z0-9_]{0,63}$"}`

// runWithSecretDef is leash.run_with_secret (AGENT-PLAN §4.1, §4.9 "Run").
// Its input is the spec's, less inputs and output, which come with the
// copy-back.
var runWithSecretDef = toolDef{
	Name:  ToolRunWithSecret,
	Title: "Run a program with a field's value",
	Description: "Runs one program with one field's value from the member's VettID vault, given to that program only: in the " +
		"environment variable name (how \"env\"), written to its standard input (how \"stdin\"), or in an owner-only file " +
		"whose path is in the variable name and replaces each argument that is exactly {secret_file} (how \"file\"). The " +
		"value never enters this conversation: use leash.execute_action where it suffices, then this, and " +
		"leash.request_secret only as the last resort. argv[0] is an absolute path, or a bare name looked up on the " +
		"connector's fixed search path only; no shell is involved unless argv[0] is one. Only for an item whose ways " +
		"(leash.list_available) include run, with a program the item allows; the member's phone may be asked first, and " +
		"shows the program, every argument, the folder and how the value is passed. The program gets a minimal " +
		"environment plus env. It is ended after timeout_seconds (1 to 600, default 60). Result: " +
		"{\"status\":\"ok\",\"exit_code\",\"timed_out\",\"stdout\",\"stderr\",\"truncated\",\"redacted\"}: standard output and " +
		"standard error are each read up to 1 MiB, every occurrence of the value and of its common encodings is replaced " +
		"with [REDACTED] (redacted counts them), and each is cut to 64 KiB (truncated says something was left out). Or " +
		"{\"status\":\"pending\",\"request_id\",\"waiting_for_approval\",\"message\"} when the vault has not answered " +
		"within this call: once approved, the run starts on its own, even if this session has ended, and " +
		"leash.check_status on its request_id, from the same user account, gives its answer (pending while it runs) for " +
		"10 minutes after it ends; if the connector's service stops, a pair or forget is made, or the connection to the vault ends first, a run still waiting does not start. Or an error, such as vault_unreachable with a request_id. Runs need the connector installed in its own account; otherwise the error is " +
		"separate_account_required.",
	InputSchema: json.RawMessage(`{"type":"object","properties":{` +
		`"item_id":` + ulidSchema + `,` +
		`"field_id":` + fieldIDSchema + `,` +
		`"argv":{"type":"array","items":{"type":"string","maxLength":4096},"minItems":1,"maxItems":64,` +
		`"description":"The program and its arguments: argv[0] an absolute path or a bare name; at most 4096 bytes each and 32768 in all."},` +
		`"cwd":{"type":"string","description":"The working folder, an absolute path the item's folders allow, at most 4096 bytes; the run's own folder if absent."},` +
		`"how":{"type":"string","enum":["env","stdin","file"],"description":"How the value is given to the program."},` +
		`"name":` + runNameSchema[:len(runNameSchema)-1] + `,"description":"The variable for how env or file; not with stdin."},` +
		`"env":{"type":"object","maxProperties":32,"propertyNames":` + runNameSchema + `,` +
		`"additionalProperties":{"type":"string","maxLength":4096},` +
		`"description":"More variables for the program, each one the item allows for this program; each value at most 4096 bytes."},` +
		`"timeout_seconds":{"type":"integer","minimum":1,"maximum":600,"default":60}` +
		`},"required":["item_id","field_id","argv","how"],"additionalProperties":false}`),
	Annotations: annotations{Title: "Run a program with a field's value", OpenWorldHint: true},
}

// Runs runs a program with one field's value: the service's (AGENT-PLAN
// §4.9 "Run", AG14). Run checks the call, asks the vault (item.run), runs
// the program and returns its answer, which holds no value; or pending,
// when the vault referred the run to the member's phone; or an error
// (*request.Error, the vault's or the connector's own code and §11's
// text). Run owns the value: it never reaches this package.
type Runs interface {
	Run(ctx context.Context, c RunCall) (*RunOutcome, error)
	// Status answers leash.check_status for a run Run returned pending
	// for, when Runs keeps it (known): its pending state, its answer, or
	// its error. Unknown ids go to the request client.
	Status(ctx context.Context, requestID string) (o *RunOutcome, known bool, err error)
}

// RunCall is a leash.run_with_secret call, its arguments as the agent
// gave them (checked for their types and the schema's bounds here, and
// for the rest by Runs).
type RunCall struct {
	ItemID, FieldID string
	Argv            []string
	// Cwd is empty when absent; Name too, and Env is nil.
	Cwd       string
	How, Name string
	Env       map[string]string
	Timeout   time.Duration
}

// RunOutcome is a run's outcome: Pending (the vault referred it) or
// Answer.
type RunOutcome struct {
	Pending *RunPending
	Answer  *RunAnswer
}

// RunPending is a run that is not answered yet: its request's id, whether
// the vault holds it for the member's approval, and the text to show (as
// request.Outcome's, which may hold a Result: this holds none).
type RunPending struct {
	RequestID string
	Waiting   bool
	Text      string
}

// RunAnswer is a run's answer (AGENT-PLAN §4.9 "The output"): Stdout and
// Stderr already redacted and cut, as UTF-8.
type RunAnswer struct {
	// Exited says the program exited by itself, with ExitCode.
	Exited    bool
	ExitCode  uint32
	TimedOut  bool
	Stdout    []byte
	Stderr    []byte
	Truncated bool
	Redacted  int
}

// The bounds of timeout_seconds (AGENT-PLAN §4.9 "The process").
const (
	MinRunTimeout     = 1
	MaxRunTimeout     = 600
	DefaultRunTimeout = 60
)

// runsHere says whether this server runs programs: only in the service
// (InService) and only with Runs. Anywhere else the tool is the
// same-account refusal (AGENT-PLAN AG14, §4.9 "Only there"), so a
// connector in the agent's own account never runs a program, whatever
// it was given.
func (s *Server) runsHere() bool { return s.o.InService && s.o.Runs != nil }

// checkRun is the run tool's check before anything else of a call
// (tool.check): an invalid call is answered bad_request before
// Options.BeforeCall, which may ask the vault (the hold's recheck), and
// before Runs.
func checkRun(args json.RawMessage) *toolOut {
	c, ok := parseRunArgs(args)
	if !ok {
		return badArguments()
	}
	if out := cwdForm(c.Cwd); out != nil {
		return out
	}
	return nil
}

// cwdForm answers a cwd whose form is wrong (request.CwdProblem) with
// bad_request, naming what is wrong; nil for none or a good one.
func cwdForm(cwd string) *toolOut {
	if cwd == "" {
		return nil
	}
	if what := request.CwdProblem(cwd); what != "" {
		return errorOut(&request.Error{Code: "bad_request", Text: "The request is not valid: cwd " + what + "."}, time.Time{})
	}
	return nil
}

// TextRunPending is a run's pending text, whatever the vault said
// (request.TextRunPending).
const TextRunPending = request.TextRunPending

// runWithSecret answers leash.run_with_secret. Where this server does not
// run programs (runsHere) every call answers separate_account_required,
// and nothing is sent to the vault: a connector never runs a program in
// its own process. Otherwise the call has passed checkRun, and is run;
// its answer is collected here, in this call, never through
// leash.check_status.
func (s *Server) runWithSecret(ctx context.Context, args json.RawMessage) *toolOut {
	if !s.runsHere() {
		return errorOut(SeparateAccountRequired(), time.Time{})
	}
	c, ok := parseRunArgs(args)
	if !ok {
		return badArguments()
	}
	if out := cwdForm(c.Cwd); out != nil {
		return out
	}
	return s.runOutcomeOut(s.o.Runs.Run(ctx, c))
}

// runOutcomeOut is a run's outcome as the tool's (or check_status's)
// result. A pending run's text is the run's own: TextRunRunning for a
// started run, TextRunStarting for one being started, TextRunPending
// otherwise, whatever text came with it.
func (s *Server) runOutcomeOut(o *RunOutcome, err error) *toolOut {
	switch {
	case err != nil:
		return errorOut(err, s.o.Now())
	case o == nil || (o.Pending == nil) == (o.Answer == nil):
		// Neither, or both: not an outcome.
		return errorOut(nil, s.o.Now())
	case o.Pending != nil:
		text := TextRunPending
		if o.Pending.Text == request.TextRunRunning || o.Pending.Text == request.TextRunStarting {
			text = o.Pending.Text
		}
		return pendingOut(&request.Outcome{Pending: true, RequestID: o.Pending.RequestID, Waiting: o.Pending.Waiting, Text: text})
	}
	return runAnswerOut(o.Answer)
}

var (
	runNameRE = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	fieldIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
)

// parseRunArgs reads a call's arguments as the input schema and
// item.run have them (VAULT-MESSAGING §10.11), before anything is
// converted: one object of the schema's members, each once and never
// null, item_id, field_id, argv and how present; valid UTF-8 with no lone
// surrogate escape (encoding/json would turn either into U+FFFD, a string
// other than the one sent), and no NUL in any string; item_id a ULID and
// field_id a field id; argv 1 to 64 strings, none null, each at most
// 4,096 bytes and 32,768 in all; how env, stdin or file, with name for
// env and file and none for stdin; cwd, when present, 1 to 4,096 bytes;
// env an object of at most 32 strings, each name once, not name, none
// null, each at most 4,096 bytes; each variable name (name and env's) by
// the name rule and none a run may not set (run.ValidName: the minimal
// and the code-loading names); timeout_seconds an integer from 1 to 600
// (60 when absent). The rest (cwd's form, the program) is Runs' to check.
func parseRunArgs(args json.RawMessage) (RunCall, bool) {
	if !utf8.Valid(args) || loneSurrogate(args) {
		return RunCall{}, false
	}
	var a struct {
		ItemID         *string          `json:"item_id"`
		FieldID        *string          `json:"field_id"`
		Argv           *[]*string       `json:"argv"`
		Cwd            *string          `json:"cwd"`
		How            *string          `json:"how"`
		Name           *string          `json:"name"`
		Env            *json.RawMessage `json:"env"`
		TimeoutSeconds *int             `json:"timeout_seconds"`
	}
	if !decodeArgs(args, &a, "item_id", "field_id", "argv", "cwd", "how", "name", "env", "timeout_seconds") ||
		a.ItemID == nil || a.FieldID == nil || a.Argv == nil || a.How == nil {
		return RunCall{}, false
	}
	c := RunCall{ItemID: *a.ItemID, FieldID: *a.FieldID, How: *a.How, Timeout: DefaultRunTimeout * time.Second}
	if !envelope.ValidULID(c.ItemID) || !fieldIDRE.MatchString(c.FieldID) {
		return RunCall{}, false
	}
	if n := len(*a.Argv); n < 1 || n > request.MaxArgv {
		return RunCall{}, false
	}
	total := 0
	for _, p := range *a.Argv {
		if p == nil || len(*p) > request.MaxArg || strings.ContainsRune(*p, 0) {
			return RunCall{}, false
		}
		total += len(*p)
		c.Argv = append(c.Argv, *p)
	}
	if total > request.MaxArgvTotal {
		return RunCall{}, false
	}
	switch c.How {
	case request.HowEnv, request.HowStdin, request.HowFile:
	default:
		return RunCall{}, false
	}
	if a.Cwd != nil {
		// Present, it names a folder: "" is not one, nor absent.
		if *a.Cwd == "" || len(*a.Cwd) > request.MaxPath || strings.ContainsRune(*a.Cwd, 0) {
			return RunCall{}, false
		}
		c.Cwd = *a.Cwd
	}
	if a.Name != nil {
		if !runNameRE.MatchString(*a.Name) || !runs.ValidName(*a.Name) {
			return RunCall{}, false
		}
		c.Name = *a.Name
	}
	if (c.How == request.HowStdin) != (c.Name == "") {
		// env and file need the variable; stdin has none.
		return RunCall{}, false
	}
	if a.Env != nil {
		if !checkObject(*a.Env, runNameRE.MatchString) {
			return RunCall{}, false
		}
		var env map[string]string
		if json.Unmarshal(*a.Env, &env) != nil || len(env) > request.MaxRunEnv {
			return RunCall{}, false
		}
		for k, v := range env {
			if len(v) > request.MaxEnvValue || strings.ContainsRune(v, 0) || k == c.Name || !runs.ValidName(k) {
				return RunCall{}, false
			}
		}
		c.Env = env
	}
	if a.TimeoutSeconds != nil {
		if *a.TimeoutSeconds < MinRunTimeout || *a.TimeoutSeconds > MaxRunTimeout {
			return RunCall{}, false
		}
		c.Timeout = time.Duration(*a.TimeoutSeconds) * time.Second
	}
	return c, true
}

// loneSurrogate reports whether the JSON text b holds a \u escape of a
// surrogate that is not part of a pair (a high one followed by a low one).
func loneSurrogate(b []byte) bool {
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' || i+1 >= len(b) {
			continue
		}
		if b[i+1] != 'u' {
			i++ // the escaped character
			continue
		}
		r, ok := hex4(b[i+2:])
		if !ok {
			return false // not valid JSON: decodeArgs refuses it
		}
		i += 5
		switch {
		case 0xDC00 <= r && r <= 0xDFFF:
			return true
		case 0xD800 <= r && r <= 0xDBFF:
			if i+6 < len(b) && b[i+1] == '\\' && b[i+2] == 'u' {
				if r2, ok := hex4(b[i+3:]); ok && 0xDC00 <= r2 && r2 <= 0xDFFF {
					i += 6
					continue
				}
			}
			return true
		}
	}
	return false
}

func hex4(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var r rune
	for _, c := range b[:4] {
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

// runAnswerOut is a run's answer as the tool's result: {status: "ok",
// exit_code, timed_out, stdout, stderr, truncated, redacted}. exit_code
// is null when the program did not exit by itself (its time limit, or
// the service's stop, ended it) (chosen; not in the spec, which has no
// signal on Windows). It holds no value, so it is sent in both forms as
// other results are (AGENT-PLAN §4.9 "The output").
func runAnswerOut(a *RunAnswer) *toolOut {
	var exit *uint32
	if a.Exited {
		exit = &a.ExitCode
	}
	body, err := json.Marshal(struct {
		Status    string  `json:"status"`
		ExitCode  *uint32 `json:"exit_code"`
		TimedOut  bool    `json:"timed_out"`
		Stdout    string  `json:"stdout"`
		Stderr    string  `json:"stderr"`
		Truncated bool    `json:"truncated"`
		Redacted  int     `json:"redacted"`
	}{"ok", exit, a.TimedOut, string(a.Stdout), string(a.Stderr), a.Truncated, a.Redacted})
	if err != nil {
		return errorOut(nil, time.Time{})
	}
	return &toolOut{body: body, logCode: "ok"}
}
