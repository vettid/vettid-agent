// Package checker is the checker oneshot of AGENT-LINUX-CHECKER: the root
// program that answers the run helper's requests for the polkit and logind
// half of the administrator check, through files (§3), and the shared
// names, codes and files of the request and its result. Its bus questions
// to polkitd and logind are in ask.go and bus_linux.go.
package checker

import (
	"bytes"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"strconv"
)

// BaseDir is the folder of the pairings' checker folders (§2).
const BaseDir = "/run/vettid-checker"

// Dir is pairing n's folder, root's and 0700 (§2).
func Dir(n string) string { return path.Join(BaseDir, n) }

// The folders below a pairing's folder (§2).
const (
	TmpName        = "tmp"
	ReqName        = "req"
	ResName        = "res"
	StateName      = "state"
	QuarantineName = "quarantine" // under state
	TimeoutsFile   = "timeouts.json"
	LoadFile       = "load.json"
)

// The sizes of §3.1 and §3.3.
const (
	MaxRequest = 4 << 10
	MaxResult  = 64 << 10
	MaxRecord  = 4 << 10
)

// The results (§3.2).
const (
	ResultClear      = "clear"
	ResultAdmin      = "admin"
	ResultNotChecked = "not_checked"
)

// The reason codes the checker side gives (the checker's own words; the
// helper's own are in the runhelper package). Each is "checker:<name>", a
// code the administrator check carries through admincheck.Name
// (chosen; not in the spec: the note leaves the codes to the code PR, §7).
const (
	CodeNoBus     = "checker:no_bus"     // C1's asker: no bus question is made yet
	CodeNoMember  = "checker:no_member"  // the member's uid could not be read
	CodeNoBoot    = "checker:no_boot"    // the boot id could not be read
	CodeSettling  = "checker:settling"   // polkit's inputs changed and did not stand still in time
	CodeChanged   = "checker:changed"    // they changed during the questions, and the budget ended
	CodeSlow      = "checker:slow_"      // and the slowest input's label
	CodeNoRecord  = "checker:no_digest"  // polkit's inputs could not be digested
	CodeNoDigest  = "checker:no_digest_" // and the input that could not be read
	CodeLate      = "checker:late"       // the pass ran past its budget
	CodeNoClock   = "checker:no_clock"   // CLOCK_BOOTTIME could not be read
	CodeNoFolders = "checker:folders"    // the checker's own folders are wrong
)

// The reason codes of the bus questions (part C2; "checker:<name>", chosen;
// not in the spec, which leaves the codes to the code PR, §7). A code says
// what could not be checked and never carries a name, a path or a text from
// the bus.
const (
	CodeBus            = "checker:bus"             // the system bus could not be reached
	CodePolkitDown     = "checker:polkit_down"     // polkitd could not be reached, though it has a route
	CodePolkitVersion  = "checker:polkit_version"  // polkit older than 122, or its version unreadable
	CodePolkitReply    = "checker:polkit_reply"    // a reply of polkitd or the bus that is not what the interface says
	CodePolkitActions  = "checker:polkit_actions"  // the actions could not be listed, or the list is empty
	CodePolkitCheck    = "checker:polkit_check"    // an action polkit lists was not answered
	CodePolkitPidfd    = "checker:polkit_pidfd"    // a pidfd could not be made or sent (polkit 124 and later)
	CodeLogind         = "checker:logind"          // logind could not answer
	CodeLogindChanged  = "checker:logind_changed"  // the sessions changed during the questions
	CodeSessionProcess = "checker:session_process" // a session with no process of the member's to ask through
	CodeNoSessionSubj  = "checker:nosession"       // the no-session subject could not be made or confirmed
	CodeConditions     = "checker:conditions"      // the allowlist's conditions could not be read
	CodeBudget         = "checker:budget"          // the pass's time ended during the questions
	CodePolkitRoute    = "checker:polkit_route"    // whether a polkit route exists could not be told
	CodePolkitIdentity = "checker:polkit_identity" // polkitd's identity could not be read, before or after the questions
	// CodeGroupsUnchecked is a pass that has no scan of the groups the
	// member holds (AGENT-LINUX-RUNTIME §11.5) wired in: no answer is clear
	// without one. The production checker wires one in.
	CodeGroupsUnchecked = "checker:groups_unchecked"
	// The scan's own codes (chosen; not in the spec, §7 of the checker's
	// note leaves the codes to the code PR). None carries a name, a pid or
	// a path.
	CodeGroupsDiffer = "checker:groups_differ" // a process of the member holds groups other than the group database gives
	CodeGroupsProc   = "checker:groups_proc"   // /proc could not be scanned as §11.4 requires
	CodeGroupsDB     = "checker:groups_db"     // the member's groups could not be read from the group database
	// CodeGroupsSource is a group source other than the local group file, a
	// change in the sources during the scan, or an unreadable nsswitch.conf
	// (§11.4, "Group sources"). The spec's text for the code name follows in
	// a later AGENT-LINUX-RUNTIME round.
	CodeGroupsSource = "checker:groups_source"
)

// The reason codes of the hop to the member's service manager (C7g2a;
// AGENT-LINUX-RUNTIME §11.4; "checker:<name>", chosen; not in the spec). A
// code says what could not be checked and never carries a name, a pid, a
// path or a text from the bus or from the hop.
const (
	CodeHop     = "checker:hop"      // the hop unit could not be started, failed or ended before the waiting process was found
	CodeHopTime = "checker:hop_time" // the hop did not finish within its time
	// CodeHopPid: the waiting unit's cgroup.procs is not one line of one pid
	// in the allowed form, or the process it names is not a process of this
	// member's manager.
	CodeHopPid = "checker:hop_pid"
	// CodeHopPidCount: no pid in the waiting unit's cgroup.procs within the
	// bound, or more than one (C7g2b1).
	CodeHopPidCount = "checker:hop_pid_count"
	// CodeHopSubject is any failure of the manager subject alone (C7g2b1):
	// the hop, or a check of its process before or after the question. It
	// comes with the hop's own code when there is one. The display session
	// that can't be read is CodeLogind instead (the subject alone is lost).
	CodeHopSubject = "checker:hop_subject"
)

// CodeRuleReachesProcess is a rules file polkitd may load that is not our
// own, not listed for that property and not parsed to its end by the strict
// grammar, or whose name begins with "." or "#": a polkit rule that can tell
// the member's processes, or two moments, apart (AGENT-LINUX-RUNTIME §11.4,
// "Rules that reach the process"; AGENT-LINUX-CHECKER §3.2 step 3). The
// result's detail is ReachDetail's text. Chosen; not in the spec's list of
// codes beyond this name.
const CodeRuleReachesProcess = "checker:rule_reaches_process"

// ReasonGrant is the administrator reason of a polkit grant (§11.4): its
// name is the action's id, its last 40 bytes when longer (chosen; not in the
// spec).
const ReasonGrant = "polkit_grant"

// The reason codes the helper's side gives for what it saw itself (§3.3,
// §3.5); the same words, "checker:<name>". No name carries a path, a file's
// text or an id.
const (
	CodeBusy      = "checker:busy"       // six requests are outstanding: try again
	CodeTimeout   = "checker:timeout"    // no result in 22 seconds
	CodeTimeouts  = "checker:timeouts"   // three or more in a row: run the elevated status
	CodeBadResult = "checker:bad_result" // a result the helper does not accept
	CodeNoRequest = "checker:no_request" // the request could not be written
	CodeNoReason  = "checker:no_reason"  // a result that says not checked or admin with no code
)

// idRE is a request's name: 32 lowercase hexadecimal digits (§3.1).
var idRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ValidID says whether s is a request id.
func ValidID(s string) bool { return idRE.MatchString(s) }

// RequestBody is the content of a request, exactly (§3.1).
func RequestBody(id string) []byte { return []byte(`{"v":1,"id":"` + id + `"}`) }

// RequestOK says whether b is exactly the request of id.
func RequestOK(id string, b []byte) bool { return ValidID(id) && bytes.Equal(b, RequestBody(id)) }

// Result is the checker's answer to one request (§3.2).
type Result struct {
	V          int      `json:"v"`
	ID         string   `json:"id"`
	UID        uint32   `json:"uid"`
	Boot       string   `json:"boot"`
	Made       int64    `json:"made"` // CLOCK_BOOTTIME, nanoseconds
	Result     string   `json:"result"`
	Reasons    []string `json:"reasons"`
	NotChecked []string `json:"not_checked"`
	Polkit     string   `json:"polkit"`
	// Detail is what a code is about, for the member's refusal text, in
	// SafeDetail's alphabet: the process of a held-groups code (its pid and
	// program; written for groups_differ and groups_proc), or the first
	// rules file and line of rule_reaches_process (ReachDetail). The helper
	// keeps it only for groups_differ and rule_reaches_process; absent for
	// every other result. Not part of the code.
	Detail string `json:"detail,omitempty"`
	// ManagerPID and ManagerStart are the member's user manager as the
	// checker read it over the bus while it scanned the groups the member
	// holds: the MainPID of user@<uid>.service, and that process's start
	// time (field 22 of its stat file). The helper's own scan takes the
	// "(sd-pam)" exemption from them (AGENT-LINUX-RUNTIME §11.3, §11.5), only
	// while the process at that pid still has that start time. Written only
	// when the checker read one, both or neither, never zero (chosen; not in
	// the spec).
	ManagerPID   int    `json:"manager_pid,omitempty"`
	ManagerStart uint64 `json:"manager_start,omitempty"`
}

// MaxManagerPID is the highest pid a manager can have: PID_MAX_LIMIT - 1
// (pid_max is at most 1<<22, and pids are below it).
const MaxManagerPID = 1<<22 - 1

// Marshal is the result's file content: empty lists are lists, never null.
func (r Result) Marshal() ([]byte, error) {
	if r.Reasons == nil {
		r.Reasons = []string{}
	}
	if r.NotChecked == nil {
		r.NotChecked = []string{}
	}
	r.V = 1
	return json.Marshal(r)
}

// ErrBadResult is any result the helper does not accept.
var ErrBadResult = errors.New("the result is not one the helper accepts")

// ParseResult reads a result strictly: one JSON object with exactly the
// fields of §3.2 and nothing after it, "v" 1, a known "result" word.
// The id, uid and boot are the caller's to compare.
func ParseResult(b []byte) (Result, error) {
	var raw struct {
		V          *int      `json:"v"`
		ID         *string   `json:"id"`
		UID        *uint32   `json:"uid"`
		Boot       *string   `json:"boot"`
		Made       *int64    `json:"made"`
		Result     *string   `json:"result"`
		Reasons    *[]string `json:"reasons"`
		NotChecked *[]string `json:"not_checked"`
		Polkit     *string   `json:"polkit"`
		Detail     *string   `json:"detail"`

		ManagerPID   *int    `json:"manager_pid"`
		ManagerStart *uint64 `json:"manager_start"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil || dec.More() {
		return Result{}, ErrBadResult
	}
	var junk json.RawMessage
	if err := dec.Decode(&junk); err == nil {
		return Result{}, ErrBadResult
	}
	if raw.V == nil || *raw.V != 1 || raw.ID == nil || raw.UID == nil || raw.Boot == nil ||
		raw.Made == nil || raw.Result == nil || raw.Reasons == nil || raw.NotChecked == nil || raw.Polkit == nil {
		return Result{}, ErrBadResult
	}
	switch *raw.Result {
	case ResultClear, ResultAdmin, ResultNotChecked:
	default:
		return Result{}, ErrBadResult
	}
	r := Result{V: 1, ID: *raw.ID, UID: *raw.UID, Boot: *raw.Boot, Made: *raw.Made, Result: *raw.Result,
		Reasons: *raw.Reasons, NotChecked: *raw.NotChecked, Polkit: *raw.Polkit}
	if raw.Detail != nil {
		r.Detail = *raw.Detail
	}
	// The manager's pid and start time come together, or not at all, and
	// are what a manager can have: more than PID 1, at most pid_max's
	// ceiling, and a start time above zero. A zero written is not canonical
	// (the encoder leaves it out), so it is refused here and again below.
	if (raw.ManagerPID == nil) != (raw.ManagerStart == nil) {
		return Result{}, ErrBadResult
	}
	if raw.ManagerPID != nil {
		if *raw.ManagerPID <= 1 || *raw.ManagerPID > MaxManagerPID || *raw.ManagerStart == 0 {
			return Result{}, ErrBadResult
		}
		// Only a clear result names a manager: the scan that read it ended
		// clean (an admin or not-checked result has none to rely on).
		if r.Result != ResultClear {
			return Result{}, ErrBadResult
		}
		r.ManagerPID, r.ManagerStart = *raw.ManagerPID, *raw.ManagerStart
	}
	// The checker's output is canonical, and Go's decoder is lenient (a
	// duplicate key, a key in another case, a number in another form): so
	// what is read must encode to exactly the bytes read, or it is refused,
	// not emulated.
	if canon, err := r.Marshal(); err != nil || !bytes.Equal(canon, b) {
		return Result{}, ErrBadResult
	}
	return r, nil
}

// Record is the checker's load record (§5.2).
type Record struct {
	Boot      string `json:"boot"`
	Digest    string `json:"digest"`
	Meta      string `json:"meta"`
	FirstSeen int64  `json:"first_seen"` // CLOCK_BOOTTIME, nanoseconds
}

// Marshal is the record's file content.
func (r Record) Marshal() ([]byte, error) { return json.Marshal(r) }

// ParseRecord reads a load record: the fields of §5.2 and nothing else,
// byte-identical to the canonical encoding, or it is refused.
func ParseRecord(b []byte) (Record, error) {
	var r Record
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Record{}, ErrBadResult
	}
	if canon, err := r.Marshal(); err != nil || !bytes.Equal(canon, b) {
		return Record{}, ErrBadResult
	}
	return r, nil
}

// Timeouts is state/timeouts.json (§3.3): the timeouts in a row, with the
// boot they were counted in.
type Timeouts struct {
	Boot  string `json:"boot"`
	Count int    `json:"count"`
}

// Marshal is the file's content.
func (t Timeouts) Marshal() ([]byte, error) { return json.Marshal(t) }

// ParseTimeouts reads timeouts.json, canonical bytes only.
func ParseTimeouts(b []byte) (Timeouts, error) {
	var t Timeouts
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		return Timeouts{}, ErrBadResult
	}
	if canon, err := t.Marshal(); err != nil || !bytes.Equal(canon, b) {
		return Timeouts{}, ErrBadResult
	}
	return t, nil
}

// Next is the record after a pass has read the digest D and the meta M at
// now (§5.2 step 3): the old one if boot, D and M all equal it, else a new
// one, so first_seen is the time of the last change of any kind.
func (r Record) Next(boot, d, m string, now int64) Record {
	// A first_seen in the future can't be this boot's: it is not trusted.
	if r.Boot == boot && r.Digest == d && r.Meta == m && r.FirstSeen <= now {
		return r
	}
	return Record{Boot: boot, Digest: d, Meta: m, FirstSeen: now}
}

// Settle is how long D and M must stand unchanged (§5.2 step 4 (b)).
const Settle int64 = 2e9

// Loaded says whether the record shows polkit's inputs loaded (§5.2 step
// 4): (a) polkitd started after first_seen (startedAfter is true only when
// that is known; "unknown" never satisfies it), or (b) D and M have stood
// for Settle. wait is the time left to (b) otherwise.
func (r Record) Loaded(now int64, startedAfter bool) (loaded bool, wait int64) {
	if startedAfter {
		return true, 0
	}
	if left := r.FirstSeen + Settle - now; left > 0 {
		return false, left
	}
	return true, 0
}

// MaxDetail bounds a result's detail.
const MaxDetail = 96

// SafeDetail makes s safe to carry in a result and a refusal text: only
// letters, digits, space and ._()-:/ , every other byte a "?", at most
// MaxDetail bytes. A program's name comes from the member's own process, so
// it is never taken as it is.
func SafeDetail(s string) string { return safeBytes(s, MaxDetail) }

// safeBytes is SafeDetail with the bound max.
func safeBytes(s string, max int) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(b) < max; i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == ' ', c == '.', c == '_', c == '(', c == ')', c == '-', c == ':', c == '/':
			b = append(b, c)
		default:
			b = append(b, '?')
		}
	}
	return string(b)
}

// ReachDetail is the detail of rule_reaches_process: <path>:<line> of the
// first failing rules file, or <path> alone for a failure of the file as a
// whole (line 0), in SafeDetail's alphabet, at most MaxDetail bytes with the
// line, the path cut from the left first and then beginning with "..."
// (AGENT-LINUX-RUNTIME §11.4).
func ReachDetail(path string, line int) string {
	suffix := ""
	if line > 0 {
		suffix = ":" + strconv.Itoa(line)
	}
	p := safeBytes(path, len(path))
	if keep := MaxDetail - len(suffix); keep <= 0 {
		p = ""
	} else if len(p) > keep {
		// cut on the left: it begins with "...", so that a file name's own
		// words can't pass for ours, and the whole still fits
		if keep < 3 {
			p = p[len(p)-keep:]
		} else {
			p = "..." + p[len(p)-(keep-3):]
		}
	}
	return p + suffix
}

// SafeName makes a program's name safe for a detail: SafeDetail's alphabet
// without "(", ")", ":" and "/", so that a name can't read as another process
// or another part of the detail.
func SafeName(s string) string {
	b := []byte(SafeDetail(s))
	for i, c := range b {
		switch c {
		case '(', ')', ':', '/':
			b[i] = '?'
		}
	}
	return string(b)
}

// userdbFolders hold the drop-in records systemd's userdb reads (§11.4,
// "Group sources").
var userdbFolders = []string{"/etc/userdb", "/run/userdb", "/run/host/userdb", "/usr/lib/userdb", "/usr/local/lib/userdb"}

// GroupSourceWatch are the folders the policy check's path unit watches for
// the group sources (§2, §11.4 "Group sources"): the five userdb folders,
// the services of systemd's userdb, nscd's folders and sssd's.
var GroupSourceWatch = append(append([]string{}, userdbFolders...),
	homedFolder, "/run/systemd/userdb", "/run/nscd", "/var/run/nscd", "/etc/sssd", "/etc/sssd/conf.d", "/var/lib/sss/mc", "/var/lib/sss/pipes")

// homedFolder holds systemd-homed's identities: a record there with the
// member's own name adds its memberOf (§11.4, "Group sources").
const (
	homedFolder       = "/var/lib/systemd/home"
	homedRecordSuffix = ".identity"
)

// PolicyAskFile is the helper's record of its requests for a pass, in the
// pairing's state/ folder (§3.6).
const PolicyAskFile = "policycheck.json"

// PolicyAsk is state/policycheck.json (§3.6): the boot it was written in, and
// the time of the first and of the last request, in CLOCK_BOOTTIME
// nanoseconds. First is 0 when the first request's time has restarted or no
// request was made. The layout is chosen (not in the spec).
type PolicyAsk struct {
	Boot  string `json:"boot"`
	First int64  `json:"first"`
	Last  int64  `json:"last"`
}

// Marshal is the file's content.
func (a PolicyAsk) Marshal() ([]byte, error) { return json.Marshal(a) }

// ParsePolicyAsk reads policycheck.json: canonical bytes only, with times
// that are not negative and a last request no earlier than the first
// (or 0 for both).
func ParsePolicyAsk(b []byte) (PolicyAsk, error) {
	var a PolicyAsk
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return PolicyAsk{}, ErrBadResult
	}
	if canon, err := a.Marshal(); err != nil || !bytes.Equal(canon, b) || !bootIDRE.MatchString(a.Boot) || a.First < 0 || a.Last < a.First {
		return PolicyAsk{}, ErrBadResult
	}
	return a, nil
}
