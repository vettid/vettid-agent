// Package runhelper is the Linux run helper and its connector-side client
// (AGENT-LINUX-RUNTIME §6 to §9): the one root component of the
// separate-account mode. This file is the protocol of §7: frames over the
// helper's socket, the messages, and the checks on a `start` that need no
// descriptor. It is plain Go, so it is built and tested on every platform.
package runhelper

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/vettid/vettid-agent/internal/checker"
)

// Limits of the protocol.
const (
	ProtocolVersion = 1
	// MaxFrame is the longest frame body (§7).
	MaxFrame = 1 << 20
	// MaxSecretFile caps the `file` secret's bytes (chosen; §7).
	MaxSecretFile = 64 << 10
	// MaxProgram caps the program's memory file (§7).
	MaxProgram = 512 << 20
	// The connector's own caps of AGENT-PLAN §4.9, as a backstop (§7),
	// where the plan names none for the whole (chosen; not in the spec).
	maxArgv     = 1024
	maxEnv      = 128
	maxEnvBytes = 4096 + 64 + 1 // internal/run's value cap, a name and the "="
	maxArgBytes = 128 << 10
	// maxName is one path element's most bytes (§7).
	maxName = 255
)

// Message types, from the connector.
const (
	TypeStart     = "start"
	TypeCheck     = "check"
	TypeGo        = "go"
	TypeRefuse    = "refuse"
	TypeTerminate = "terminate"
	TypeCollected = "collected"
)

// Message types, from the helper.
const (
	TypeAdmin   = "admin"
	TypeCwd     = "cwd"
	TypeStarted = "started"
	TypeExited  = "exited"
	TypeOutputs = "outputs"
	TypeEnded   = "ended"
	TypeError   = "error"
	// TypeSlot is sent once per slot that is out of use when a connection
	// opens (chosen; not in the spec: §7 has no message that tells a
	// new connection why a slot can't be used, and `status` must say so).
	TypeSlot = "slot"
)

// The helper's error codes (short and fixed; the connector maps them to
// its own texts).
const (
	CodeBadRequest     = "bad_request"     // a frame or a field the helper does not accept
	CodeBadDescriptors = "bad_descriptors" // the wrong descriptors, or of the wrong kind
	CodeBadSlot        = "bad_slot"        // slot not 1 or 2, or busy, or out of use
	CodeBadRun         = "bad_run"         // a run id that is malformed, used, or not this connection's
	CodeCwdNotAllowed  = "cwd_not_allowed" // §7: cwd not acceptable
	CodeMemberIsAdmin  = "member_is_admin" // the administrator check (§11.5)
	// CodeServiceAdmin: the connector's or a runner's account holds a sudo
	// or doas rule, or an administrator's group (§11.3, "held to more")
	// (chosen; not in the spec: §11.3 says only that runs are refused).
	CodeServiceAdmin   = "service_account_admin"
	CodeRunFailed      = "run_failed"       // the run could not be made or started
	CodeNotSupported   = "not_supported"    // a field this part of the helper does not take
	CodeSlotOutOfUse   = "slot_out_of_use"  // the slot's cleanup was not confirmed
	CodeCoreHandler    = "core_handler"     // /proc/sys/kernel/core_pattern is a handler §6 refuses
	CodeHelperNotReady = "helper_not_ready" // the helper's own start checks failed
	// CodeHiddenPath: a path the unit hides showed through, and the run was
	// ended at once (AGENT-LINUX-CHECKER §8; the code is chosen there, not in
	// the spec).
	CodeHiddenPath = "hidden_path"
	// CodeHelperRestart: the helper found a resolver file it binds replaced
	// (or missing, once), before the run started, and ends itself; nothing
	// of the run was done, and the connector sends the request again to the
	// helper the socket unit starts (chosen; not in the spec).
	CodeHelperRestart = "helper_restart"
	// CodeResolverFiles: a resolver file the unit binds is not a regular file
	// of the resolver's account that others can't write; the run is refused
	// (chosen; not in the spec).
	CodeResolverFiles = "resolver_files"
)

// Admin results (§11.3).
const (
	AdminAdmin      = "admin"
	AdminClear      = "clear"
	AdminNotChecked = "not_checked"
)

// Message is every frame's JSON object. A field is used only by the
// types of its table row in §7; any other field on a type is refused.
type Message struct {
	Type string `json:"type"`
	V    int    `json:"v,omitempty"`
	Slot int    `json:"slot,omitempty"`
	Run  string `json:"run,omitempty"`

	Argv       []string `json:"argv,omitempty"`
	Env        []string `json:"env,omitempty"`
	Cwd        *string  `json:"cwd,omitempty"`
	SecretFile bool     `json:"secret_file,omitempty"`
	Inputs     []string `json:"inputs,omitempty"`

	Final    string `json:"final,omitempty"`
	Writable bool   `json:"writable,omitempty"`

	At string `json:"at,omitempty"`
	// Gen numbers an `admin` result from the helper's one count, from 1
	// (chosen; not in the spec): a clear or not-checked result takes its
	// number when its check begins, an admin result when it completes, so
	// a clear outranks an admin only if its whole check began after that
	// admin was found. The connector orders results by it, not by the time
	// stamp.
	Gen      uint64   `json:"gen,omitempty"`
	Result   string   `json:"result,omitempty"`
	Reasons  []string `json:"reasons,omitempty"`
	Reported []string `json:"reported,omitempty"`
	// Detail goes with an `admin` result that is not checked for the
	// checker's held-groups code: the process (pid and program), or for groups_source
	// the group source (§11.4, "Group sources"), made safe (chosen; not in the spec).
	Detail string `json:"detail,omitempty"`

	// Code is a number for `exited` and a word for `error`.
	Code   json.RawMessage `json:"code,omitempty"`
	Signal string          `json:"signal,omitempty"`

	Files   []string `json:"files,omitempty"`
	Dropped []Drop   `json:"dropped,omitempty"`

	Clean  *bool  `json:"clean,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// Drop is an output the helper did not keep.
type Drop struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// fields are the JSON keys each type may carry; `type` is always allowed.
var fields = map[string][]string{
	TypeStart:     {"v", "slot", "run", "argv", "env", "cwd", "secret_file", "inputs"},
	TypeCheck:     {"run"},
	TypeGo:        {"run", "final"},
	TypeRefuse:    {"run"},
	TypeTerminate: {"run"},
	TypeCollected: {"run"},
	TypeAdmin:     {"run", "at", "gen", "result", "reasons", "reported", "detail"},
	TypeCwd:       {"run", "final", "writable"},
	TypeStarted:   {"run"},
	TypeExited:    {"run", "code", "signal"},
	TypeOutputs:   {"run", "files", "dropped"},
	TypeEnded:     {"run", "clean", "reason"},
	TypeError:     {"run", "code"},
	TypeSlot:      {"slot", "clean", "reason"},
}

// ErrFrame is a frame that is too long, truncated or not a message: the
// connection is ended.
var ErrFrame = errors.New("a frame is not valid")

// Marshal is a message as a frame: a 4-byte big-endian length, then the
// JSON object.
func Marshal(m Message) ([]byte, error) {
	if _, ok := fields[m.Type]; !ok {
		return nil, fmt.Errorf("unknown message type %q", m.Type)
	}
	body, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	if len(body) > MaxFrame {
		return nil, ErrFrame
	}
	out := make([]byte, 4, 4+len(body))
	binary.BigEndian.PutUint32(out, uint32(len(body)))
	return append(out, body...), nil
}

// Unmarshal reads one frame's body as a message of a known type, with no
// field the type does not carry, no unknown field, no trailing data and
// well-formed UTF-8.
func Unmarshal(body []byte) (Message, error) {
	if len(body) == 0 || len(body) > MaxFrame || !utf8.Valid(body) {
		return Message{}, ErrFrame
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(body, &keys); err != nil {
		return Message{}, ErrFrame
	}
	var typ string
	if raw, ok := keys["type"]; !ok || json.Unmarshal(raw, &typ) != nil {
		return Message{}, ErrFrame
	}
	allowed, ok := fields[typ]
	if !ok {
		return Message{}, ErrFrame
	}
	for k := range keys {
		if k != "type" && !contains(allowed, k) {
			return Message{}, ErrFrame
		}
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var m Message
	if err := dec.Decode(&m); err != nil {
		return Message{}, ErrFrame
	}
	if dec.More() {
		return Message{}, ErrFrame
	}
	// An `admin` result carries its generation, from 1.
	if m.Type == TypeAdmin && m.Gen == 0 {
		return Message{}, ErrFrame
	}
	// A `detail` is the process a held-groups refusal names (or the group source
	// of groups_source): not empty, at
	// most MaxDetail bytes, and exactly what checker.SafeDetail gives (so no
	// byte that is not safe to show the member). Only `admin` may carry one;
	// the field list refuses it elsewhere.
	if _, has := keys["detail"]; has {
		if m.Detail == "" || len(m.Detail) > checker.MaxDetail || m.Detail != checker.SafeDetail(m.Detail) {
			return Message{}, ErrFrame
		}
	}
	return m, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// ReadFrame reads one frame's body from r (no descriptors: the helper's
// own reader, which takes them, is in fds_linux.go).
func ReadFrame(r io.Reader) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n == 0 || n > MaxFrame {
		return nil, ErrFrame
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body, nil
}

// ErrorCode is the word of an `error` message.
func (m Message) ErrorCode() string {
	var s string
	if json.Unmarshal(m.Code, &s) != nil {
		return ""
	}
	return s
}

// ExitCode is the number of an `exited` message.
func (m Message) ExitCode() (int, bool) {
	var n int
	if m.Code == nil || json.Unmarshal(m.Code, &n) != nil {
		return 0, false
	}
	return n, true
}

// CodeWord is the `code` of an `error` message.
func CodeWord(code string) json.RawMessage {
	b, _ := json.Marshal(code)
	return b
}

// CodeNumber is the `code` of an `exited` message.
func CodeNumber(n int) json.RawMessage {
	b, _ := json.Marshal(n)
	return b
}

var runRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ValidRun reports whether s is a run id: 32 lowercase hexadecimal
// digits.
func ValidRun(s string) bool { return runRE.MatchString(s) }

// ValidName reports whether s is one path element (§7): at most 255
// bytes, not empty, not "." or "..", and with no "/", "\", ":" or NUL;
// valid UTF-8 as well.
func ValidName(s string) bool {
	return s != "" && len(s) <= maxName && s != "." && s != ".." && utf8.ValidString(s) &&
		!strings.ContainsAny(s, "/\\:\x00")
}

// StartError is a refusal of a `start`: Code is the helper's error code.
type StartError struct {
	Code string
	Msg  string
}

func (e *StartError) Error() string { return e.Code + ": " + e.Msg }

func bad(code, format string, a ...any) error {
	return &StartError{Code: code, Msg: fmt.Sprintf(format, a...)}
}

// refusedCwdRoots are the folders that name another folder in a run's view
// than the helper's (§7).
var refusedCwdRoots = []string{"/tmp", "/var/tmp", "/dev/shm"}

// ValidCwd checks a `cwd`: absolute, no empty, "." or ".." element, no
// NUL, and not under /tmp, /var/tmp or /dev/shm (§7).
func ValidCwd(cwd string) error {
	if !strings.HasPrefix(cwd, "/") || strings.IndexByte(cwd, 0) >= 0 || !utf8.ValidString(cwd) || len(cwd) > 4096 {
		return bad(CodeCwdNotAllowed, "the folder is not an absolute path")
	}
	if cwd != "/" {
		for _, el := range strings.Split(cwd[1:], "/") {
			if el == "" || el == "." || el == ".." {
				return bad(CodeCwdNotAllowed, "the folder's path is not clean")
			}
		}
	}
	for _, r := range refusedCwdRoots {
		if cwd == r || strings.HasPrefix(cwd, r+"/") {
			return bad(CodeCwdNotAllowed, "the folder is a temporary one")
		}
	}
	return nil
}

// CheckStart checks a `start`'s fields, before anything is made and
// before any descriptor is looked at (§7). It checks no descriptor and no
// state of the helper.
func CheckStart(m Message) error {
	if m.Type != TypeStart || m.V != ProtocolVersion {
		return bad(CodeBadRequest, "not a start of this version")
	}
	if m.Slot != 1 && m.Slot != 2 {
		return bad(CodeBadSlot, "the slot is not 1 or 2")
	}
	if !ValidRun(m.Run) {
		return bad(CodeBadRun, "the run is not 32 hexadecimal digits")
	}
	if len(m.Argv) == 0 || len(m.Argv) > maxArgv {
		return bad(CodeBadRequest, "argv has no entry or too many")
	}
	if a := m.Argv[0]; !strings.HasPrefix(a, "/") || strings.IndexByte(a, 0) >= 0 {
		return bad(CodeBadRequest, "argv[0] is not an absolute path")
	}
	for _, a := range m.Argv {
		if len(a) > maxArgBytes || strings.IndexByte(a, 0) >= 0 {
			return bad(CodeBadRequest, "an argument is too long or holds a NUL byte")
		}
	}
	if len(m.Env) > maxEnv {
		return bad(CodeBadRequest, "too many environment strings")
	}
	for _, e := range m.Env {
		name, _, ok := strings.Cut(e, "=")
		if !ok || name == "" || len(e) > maxEnvBytes+maxArgBytes || strings.IndexByte(e, 0) >= 0 {
			return bad(CodeBadRequest, "an environment string is not NAME=value")
		}
	}
	if m.Cwd != nil {
		if err := ValidCwd(*m.Cwd); err != nil {
			return err
		}
	}
	for _, n := range m.Inputs {
		if !ValidName(n) {
			return bad(CodeBadRequest, "an input's name is not one path element")
		}
	}
	return nil
}

// Descriptors is how many descriptors a `start` must carry: the program,
// the three standard streams, the secret's file if there is one, then one
// per input (§7).
func Descriptors(m Message) int {
	n := 4 + len(m.Inputs)
	if m.SecretFile {
		n++
	}
	return n
}

// RunDirName is the run's folder under the run root (§7; chosen name):
// "<slot>-<run>".
func RunDirName(slot int, run string) string { return fmt.Sprintf("%d-%s", slot, run) }
