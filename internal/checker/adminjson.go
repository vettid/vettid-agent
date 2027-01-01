package checker

// The format of /etc/vettid-agent/<n>/admin.json, the last administrator
// check (AGENT-LINUX-RUNTIME §2, §11.3, §11.4): root's file with the
// connector's group, mode 0640. The runtime note fixes what it holds (the
// time, the reasons and the reported settings as fixed codes, never a rule's
// or a file's text; the policy check's digests, §11.4; the findings of the
// other checks, which the policy-check oneshot carries forward) and leaves
// the layout to the code, so the layout is chosen (not in the spec).
//
//	{"v":1,"made":<unix seconds>,"result":"clear"|"admin"|"not_checked",
//	 "policy":{"made":..,"result":..,"admin":[..],"not_checked":[..],"reported":[..],
//	           "d":"<sha-256>","m":"<sha-256>","subgid":"<sha-256>","nsswitch":"<sha-256>","groupsrc":"<sha-256>","build":"<text>",
//	           "files":[{"path":"/..","digest":"<sha-256>"|"absent","link":"<target>"},..]},
//	 "parts":{"groups":{..},"kubernetes":{..},"pam":{..},"snapd":{..},"sudo":{..}}}
//
// Only "policy" is the policy-check oneshot's: it rewrites that part and
// carries "parts" forward. The elevated status writes the whole file, the
// policy part included (§11.3, §11.4), under the same lock. "parts" are the
// findings of the other checks, each with the shape of a part's first five
// keys. The top-level "result" is the merge of all six.
//
// The policy part's "result", "admin" and "not_checked" are the policy
// check's own. The member's service-manager subject is the checker oneshot's,
// asked at each run's request (§11.4, "C7h"), and the run helper's
// external:policycheck hold is not written here. The policy part is clear
// only where PkgRound.Apply's decideClear says so. The subgid scan's verdict (§11.4) has a field of its own, "subgid_scan"
// (AdminScan; chosen, not in the spec), bound to the digests of /etc/subgid
// and nsswitch.conf it was read under.
//
// The canonical-bytes rule (chosen; not in the spec): the file is written
// canonically (this file's Marshal) and read only if it is exactly what
// Marshal gives for what it holds, so an unknown field, a missing one, a
// wrong type, a repeated or differently cased key, a number or an escape in
// another form, white space, or anything after the object is refused
// without emulating a lenient reader. The 1 MiB limit on the file, 2048
// files and 256 codes in a list are chosen too (not in the spec).

import (
	"bytes"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/polkitscan"
)

// Limits (chosen; not in the spec).
const (
	MaxAdmin        = 1 << 20 // bytes of the file
	maxAdminFiles   = 2048    // entries of policy.files
	maxAdminCodes   = 256     // codes in one list
	maxAdminPathLen = 4096    // a path or a link's target (PATH_MAX)
	maxBuildLen     = 128     // bytes of the agent's build
)

// ErrBadAdmin is any admin.json that is not exactly the format.
var ErrBadAdmin = errors.New("admin.json is not in the format")

// AdminPart is one check's finding: when it was made (unix seconds, for
// the member's status only; never compared with a clock), its result, and
// the codes of AGENT-LINUX-RUNTIME §11.3: the reasons the member is an
// administrator, what could not be checked, and the reported settings.
type AdminPart struct {
	Made       int64    `json:"made"`
	Result     string   `json:"result"`
	Admin      []string `json:"admin"`
	NotChecked []string `json:"not_checked"`
	Reported   []string `json:"reported"`
}

// FileDigest is one allowed helper program's or one `.policy` file's
// record (§11.4): its path and SHA-256, and for a link the target string
// (dpkg doesn't record a link's target, so it is recorded here and a
// changed one counts as a changed file); "" for a file that is not a link.
// An allowed helper that is not there is recorded at the first component that
// is not there, with the digest FileAbsent and no link (§11.4 "A helper that
// isn't there"; the word in the digest's place is chosen, not in the spec).
// That record stands under the missing component: the helper's own path only
// when no link is met on the way and its last component is the one missing;
// otherwise a folder on the way, or a component reached through a link.
// Several helpers may share it. So a lookup by the
// helper's path alone isn't enough: a reader that compares a helper walks its
// path again and compares each link and the component it stops at.
type FileDigest struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
	Link   string `json:"link"`
}

// FileAbsent is the digest of the record of a path that is not there. No
// SHA-256 in hex is a word, so it can't be taken for a file's digest.
const FileAbsent = "absent"

// The verdicts of the scan of polkit's rules (internal/polkitscan), and the
// codes of the reasons this file gives itself for an "undecided" (chosen; not
// in the spec). A reason is "polkitscan:<word>" from the scan or
// "external:<word>" from the policy check.
const (
	RulesNone      = "none"
	RulesFound     = "found"
	RulesUndecided = "undecided"
	// The reasons of an undecided that the writer gives: the two checks did
	// not agree (or the rules changed under the digest), the policy is not
	// recorded, the digest D could not be made, or the field was not set.
	RulesReasonChanged      = "external:policy_changed"
	RulesReasonUnrecordable = "external:policy_unrecordable"
	RulesReasonNoDigest     = "external:rules_no_digest"
	RulesReasonUnset        = "external:rules_not_read"
	RulesReasonCanceled     = "external:rules_canceled" // the pass's context ended (its deadline, or a cancel)
)

var reasonRE = regexp.MustCompile(`^(polkitscan|external):[a-z0-9_]{1,40}$`)

// AdminRules is the verdict of the scan of polkit's rules and why: "none"
// (no rule grants on a group's absence, proved) with an empty reason, "found"
// or "undecided" with the scan's reason code, never a rule's text. The run
// helper will apply the member's subset rule only from a "none" whose digest
// still matches (a later part builds that).
//
// The verdict is bound to D, the policy part's "d": D (AGENT-LINUX-CHECKER
// §5.2) hashes every file of the four rules.d folders, because InputsUnder
// lists them among the inputs and Inputs.RulesDirs is those same folders, so
// "d" is what the verdict was read under, and the rules are not written
// into "files" again (chosen; not in the spec). "m" is M beside it (§5.2:
// the inodes and ctimes of the same inputs): a rules file written and put
// back leaves D as it was and changes M, so the later helper uses "none"
// only when both still match. A verdict other than
// "undecided" holds only with a D and an M.
type AdminRules struct {
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
}

// RulesFrom is the scan's answer as the field: a reason is kept for found and
// undecided only, and an answer that is not one of the three, or whose reason
// is not a fixed code, is undecided.
func RulesFrom(v polkitscan.Verdict, r polkitscan.Reason) AdminRules {
	switch v {
	case polkitscan.None:
		return AdminRules{Verdict: RulesNone}
	case polkitscan.Found, polkitscan.Undecided:
		if reasonRE.MatchString(string(r)) {
			return AdminRules{Verdict: string(v), Reason: string(r)}
		}
	}
	return AdminRules{Verdict: RulesUndecided, Reason: string(polkitscan.ReasonInternal)}
}

// Completed says whether the scan of the rules ran to its end over the files
// it was given, so that its verdict, whatever it is, is the scan's own answer
// and stands in a clear part (§11.4: "found" and "undecided" are the exact
// group rule's to handle, and the files that can reach the process are
// refused beside it, by CodePolicyRuleReachesProcess). A scan that was not
// completed is one that was not read, has no digest, whose files changed, that
// was canceled or never set (the reasons "external:..."), or that failed
// itself (polkitscan:internal). A scan that ran but met a folder or file it
// could not read or trust (polkitscan:read, :untrusted and the like) is
// completed: it says so as its verdict, and the same file is a rules file that
// can reach the process (CodePolicyRuleReachesProcess), which is refused beside
// it. "none" is always completed.
func (r AdminRules) Completed() bool {
	switch r.Verdict {
	case RulesNone:
		return true
	case RulesFound, RulesUndecided:
		return strings.HasPrefix(r.Reason, "polkitscan:") &&
			r.Reason != string(polkitscan.ReasonInternal)
	}
	return false
}

// The closed list of verdict and reason pairs a clear part may hold
// (AdminRules.StandsInClear). The recorded "none" carries no reason (RulesFrom
// drops the scan's "clear", "own_file", "not_loaded" and a listed file's
// reason); "found" is one of the two grants the scan proves; "undecided" is
// only a reason about the content of a file that was read in full and did not
// fit the grammar. Every other reason of the scan is about a file or folder
// that was not read or trusted (and is refused beside it by
// CodePolicyRuleReachesProcess), about the scan itself, or about reach alone,
// and is not on the list. A new reason is refused until someone adds it here.
var (
	clearFoundReasons = []string{
		string(polkitscan.ReasonAbsence), string(polkitscan.ReasonEarlyReturn),
	}
	clearUndecidedReasons = []string{
		string(polkitscan.ReasonParse), string(polkitscan.ReasonUnterminated), string(polkitscan.ReasonTemplate),
		string(polkitscan.ReasonRegex), string(polkitscan.ReasonEscape), string(polkitscan.ReasonHTMLComment),
		string(polkitscan.ReasonUnicode), string(polkitscan.ReasonUnknownToken), string(polkitscan.ReasonUnknownCall),
		string(polkitscan.ReasonEval), string(polkitscan.ReasonAlias), string(polkitscan.ReasonLoop),
		string(polkitscan.ReasonHelper), string(polkitscan.ReasonComputed), string(polkitscan.ReasonGroupName),
		string(polkitscan.ReasonNegGroup), string(polkitscan.ReasonNonYesGroup), string(polkitscan.ReasonAdminGroup),
		string(polkitscan.ReasonReturnLine), string(polkitscan.ReasonDeep),
	}
)

// StandsInClear says whether the verdict and reason are a pair of the closed
// list above, the only ones a clear part may hold: checked by Validate and by
// decideClear. It is not Completed: Completed is wider on purpose, because the
// base adds the reach code (with its file as the detail) for every completed
// scan, and an untrusted, gone or unreadable file must keep its own code and
// detail; such a scan is completed but never stands in a clear part.
func (r AdminRules) StandsInClear() bool {
	switch r.Verdict {
	case RulesNone:
		return r.Reason == ""
	case RulesFound:
		return slices.Contains(clearFoundReasons, r.Reason)
	case RulesUndecided:
		return slices.Contains(clearUndecidedReasons, r.Reason)
	}
	return false
}

// Undecided is the field for a verdict nobody can rely on, with the reason.
func UndecidedRules(reason string) AdminRules {
	return AdminRules{Verdict: RulesUndecided, Reason: reason}
}

// The verdicts of the subgid scan (AGENT-LINUX-RUNTIME §11.4) and the codes
// of the reasons for an overlap or an undecided (chosen; not in the spec;
// "external:<word>", never a range's, group's or file's text).
const (
	ScanClean     = "clean"     // no gid of the member's ranges resolves to a group
	ScanOverlap   = "overlap"   // a gid of a range resolves to a group
	ScanUndecided = "undecided" // the scan could not be made or its answer could not be relied on

	ScanReasonOverlap      = "external:subgid_overlap"
	ScanReasonUnread       = "external:subgid_unread"        // /etc/subgid, or /etc/passwd where it is needed, can't be read
	ScanReasonSyntax       = "external:subgid_syntax"        // a line of the member's is not name:start:count in plain decimals
	ScanReasonNoGetent     = "external:subgid_no_getent"     // getent can't be started
	ScanReasonGetent       = "external:subgid_getent"        // getent exited other than 0 or 2, or answered against its exit
	ScanReasonTimeout      = "external:subgid_timeout"       // the time limit of the scan passed
	ScanReasonCanceled     = "external:subgid_canceled"      // the caller's context ended it
	ScanReasonChanged      = "external:subgid_changed"       // a digest changed between the readings
	ScanReasonGroupsSource = "external:subgid_groups_source" // a group source other than /etc/group (§11.4, "Group sources")
	ScanReasonNoDigest     = "external:subgid_no_digest"
	ScanReasonUnset        = "external:subgid_not_run" // the field was not set, or no scan was made
)

// AdminScan is the subgid scan's verdict and why: "clean" with an empty
// reason, "overlap" or "undecided" with a fixed code. The run helper accepts
// subgids as fewer real groups only from a "clean" whose digests ("subgid"
// and "nsswitch" of the policy part, which it was read under) still match
// (§11.4). A verdict other than "undecided" holds only with both digests.
//
// Ranges are the member's ranges the scan covered, merged and sorted (see
// FormatRanges; chosen; not in the spec): "" for none, and always "" for an
// overlap or an undecided (nothing is accepted from them). A clean verdict
// carries them because the lines that count as the member's depend on
// /etc/passwd, which no digest covers: the helper accepts only ranges inside
// these (DecideSubgid).
type AdminScan struct {
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
	Ranges  string `json:"ranges"`
}

// UndecidedScan is the field for a scan nobody can rely on, with the reason.
func UndecidedScan(reason string) AdminScan {
	return AdminScan{Verdict: ScanUndecided, Reason: reason}
}

func (r AdminScan) valid() bool {
	switch r.Verdict {
	case ScanClean:
		_, ok := ParseRanges(r.Ranges)
		return r.Reason == "" && ok
	case ScanOverlap, ScanUndecided:
		return reasonRE.MatchString(r.Reason) && r.Ranges == ""
	}
	return false
}

func (r AdminRules) valid() bool {
	switch r.Verdict {
	case RulesNone:
		return r.Reason == ""
	case RulesFound, RulesUndecided:
		return reasonRE.MatchString(r.Reason)
	}
	return false
}

// AdminPolicy is the policy-check oneshot's part: a part, and the digests
// the helper compares at a run start: D of polkit's inputs (AGENT-LINUX-
// CHECKER §5.2), the digests of /etc/subgid and nsswitch.conf (§11.5), and
// the files' (§11.4). A digest that could not be made is "", which only a
// not-checked part may hold.
type AdminPolicy struct {
	AdminPart
	D        string `json:"d"`
	M        string `json:"m"`
	Subgid   string `json:"subgid"`
	Nsswitch string `json:"nsswitch"`
	GroupSrc string `json:"groupsrc"` // GroupSources.Digest
	// Build is the agent's own build, as `vettid-agent version` knows it
	// (§11.4, "what each run's start compares": the agent's build; chosen
	// layout, not in the spec). A clear part holds one; "" is a part
	// written by something that did not know it.
	Build string       `json:"build"`
	Files []FileDigest `json:"files"`
	Rules AdminRules   `json:"rules"`
	Scan  AdminScan    `json:"subgid_scan"`
	// Where and when the part was written (§11.4, "What an old clear stands
	// for"; chosen; not in the spec's format): the boot's id, the time of the
	// writing in CLOCK_BOOTTIME (nanoseconds), and the time of the last part
	// that wasn't policycheck:deadline, which the pass's order goes by. "" and
	// 0 where the writer had no clock.
	BootID  string `json:"boot_id"`
	Written int64  `json:"written_boottime"`
	Order   int64  `json:"order_boottime"`
	// Detail is the first rules file that can reach the process, as
	// ReachDetail writes it (<path>:<line>, or <path>), with the code
	// CodePolicyRuleReachesProcess in not_checked (AGENT-LINUX-RUNTIME §11.4,
	// "Rules that reach the process"); or the place a link leads outside,
	// with CodePkgLinkOutside; or the lock file the last probe saw held, one
	// of PkgLockFiles, with CodePkgLocked (PkgChecker.PackagePolicy writes
	// it). It is left out when empty.
	Detail string `json:"detail,omitempty"`
}

// The codes of a part that is not clear for a reason no other code names
// (chosen; not in the spec, which has the part "not checked" and no code for
// these).
const (
	// CodePolicyRules: the scan of polkit's rules was not completed (not read,
	// no D or M, what it read changed, canceled, or failed itself;
	// AdminRules.Completed).
	CodePolicyRules = "policycheck:rules"
	// CodePolicyScan: the subgid scan is not clean.
	CodePolicyScan = "policycheck:scan"
	// CodePolicyDigests: the group sources' digest is missing (a missing D or M
	// is the rules verdict's, a missing subgid or nsswitch digest the scan's).
	CodePolicyDigests = "policycheck:digests"
	// CodePolicyStamp: the boot's id or the time could not be read when the
	// part was written, so it has no stamp a run start can compare.
	CodePolicyStamp = "policycheck:stamp"
	// CodePolicyBuild: the agent's build is not recorded (the part's "build"
	// is empty or not one the format takes).
	CodePolicyBuild = "policycheck:build"
)

// CodePolicyRuleReachesProcess is the policy part's code for a rules file
// that can reach the process (the checker oneshot's is
// CodeRuleReachesProcess); its detail is in AdminPolicy.Detail. Chosen; not
// in the spec beyond the name.
const CodePolicyRuleReachesProcess = "policycheck:rule_reaches_process"

// CodePkgLinkOutside: a `.policy` file's chain of links leaves the folders the
// policy check's path unit watches (judgeLinks), so the action is "could not
// check"; the place is in the part's detail (chosen; not in the spec).
const CodePkgLinkOutside = "pkg_link_outside"

// PkgLockFiles is the fixed list of §11.4 of the lock files a package
// manager's lock can be held on; the detail of pkg_locked is one of them,
// exactly, and never a path read from a program or a file (chosen; not in
// the spec: the list is the five lock paths of the three managers).
var PkgLockFiles = []string{
	"/var/lib/dpkg/lock-frontend",
	"/var/lib/dpkg/lock",
	"/var/lib/rpm/.rpm.lock",
	"/usr/lib/sysimage/rpm/.rpm.lock",
	"/var/lib/pacman/db.lck",
}

// PkgLockDetail is file when it is on PkgLockFiles, "" otherwise.
func PkgLockDetail(file string) string {
	if slices.Contains(PkgLockFiles, file) {
		return file
	}
	return ""
}

// AdminParts are the findings of the other checks, which the policy-check
// oneshot carries forward and never writes (§11.4). The names are those of
// §11.4's list: "the snapd and Kubernetes items, the sudo, PAM and group
// findings" (chosen: the five names).
type AdminParts struct {
	Groups     AdminPart `json:"groups"`
	Kubernetes AdminPart `json:"kubernetes"`
	Pam        AdminPart `json:"pam"`
	Snapd      AdminPart `json:"snapd"`
	Sudo       AdminPart `json:"sudo"`
}

// AdminFile is admin.json.
type AdminFile struct {
	V      int         `json:"v"`
	Made   int64       `json:"made"`
	Result string      `json:"result"`
	Policy AdminPolicy `json:"policy"`
	Parts  AdminParts  `json:"parts"`
}

// Named returns the other parts with their names, in the file's order.
func (p *AdminParts) Named() []struct {
	Name string
	Part *AdminPart
} {
	return []struct {
		Name string
		Part *AdminPart
	}{{"groups", &p.Groups}, {"kubernetes", &p.Kubernetes}, {"pam", &p.Pam}, {"snapd", &p.Snapd}, {"sudo", &p.Sudo}}
}

var (
	codeRE   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}(:[a-z0-9_.-]{1,40})?$`)
	digestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	bootIDRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

func sortedUnique(l []string) []string {
	out := append([]string{}, l...)
	sort.Strings(out)
	n := 0
	for i, s := range out {
		if i == 0 || s != out[n-1] {
			out[n] = s
			n++
		}
	}
	return out[:n]
}

func (p AdminPart) canon() AdminPart {
	p.Admin, p.NotChecked, p.Reported = sortedUnique(p.Admin), sortedUnique(p.NotChecked), sortedUnique(p.Reported)
	return p
}

// Canon is f with its lists sorted and without repeats, and no list nil.
func (f AdminFile) Canon() AdminFile {
	f.Policy.AdminPart = f.Policy.AdminPart.canon()
	f.Policy.Files = append([]FileDigest{}, f.Policy.Files...)
	if f.Policy.Rules == (AdminRules{}) { // never set: not a verdict
		f.Policy.Rules = UndecidedRules(RulesReasonUnset)
	}
	if f.Policy.Scan == (AdminScan{}) {
		f.Policy.Scan = UndecidedScan(ScanReasonUnset)
	}
	sort.Slice(f.Policy.Files, func(i, j int) bool { return f.Policy.Files[i].Path < f.Policy.Files[j].Path })
	for _, n := range f.Parts.Named() {
		*n.Part = n.Part.canon()
	}
	return f
}

// memberAdmin says whether the part is an administrator's by a reason that
// is the member's own: an admin result with a code that is not one of the
// service accounts' ("svc_", admincheck.ServiceReason).
func (p AdminPart) memberAdmin() bool {
	if p.Result != ResultAdmin {
		return false
	}
	for _, c := range p.Admin {
		if !admincheck.ServiceReason(c) {
			return true
		}
	}
	return false
}

// Merge is the result of the whole file, ranked as admincheck's outcome
// ranks it (Collector.Outcome) and as the service reads it
// (applyAdminFrom): the member's admin first, then not checked (which may
// carry the service accounts' codes), then an admin of the service accounts'
// alone, then clear. The ranking is the spec's ("never writes clear for what
// it didn't check", RUNTIME §11.4) as built in admincheck; the merge of parts
// is chosen (not in the spec).
func (f AdminFile) Merge() string {
	parts := []AdminPart{f.Policy.AdminPart}
	for _, n := range f.Parts.Named() {
		parts = append(parts, *n.Part)
	}
	notChecked, svcAdmin := false, false
	for _, p := range parts {
		switch {
		case p.memberAdmin():
			return ResultAdmin
		case p.Result == ResultAdmin:
			svcAdmin = true
		case p.Result == ResultNotChecked:
			notChecked = true
		}
	}
	switch {
	case notChecked:
		return ResultNotChecked
	case svcAdmin:
		return ResultAdmin
	}
	return ResultClear
}

func validResult(r string) bool {
	return r == ResultClear || r == ResultAdmin || r == ResultNotChecked
}

func validCodes(l []string) bool {
	if len(l) > maxAdminCodes {
		return false
	}
	for i, c := range l {
		if !codeRE.MatchString(c) || (i > 0 && l[i-1] >= c) { // sorted, no repeat
			return false
		}
	}
	return true
}

func (p AdminPart) valid() bool {
	if p.Made < 0 || !validResult(p.Result) || !validCodes(p.Admin) || !validCodes(p.NotChecked) || !validCodes(p.Reported) {
		return false
	}
	// As admincheck's outcome has it: an admin result holds reasons and no
	// not-checked code (a member's admin outranks them, and the service
	// accounts' alone are only given when nothing is unchecked); a
	// not-checked result may carry the service accounts' codes, never one of
	// the member's.
	switch p.Result {
	case ResultClear:
		return len(p.Admin) == 0 && len(p.NotChecked) == 0
	case ResultAdmin:
		return len(p.Admin) > 0 && len(p.NotChecked) == 0
	}
	for _, c := range p.Admin {
		if !admincheck.ServiceReason(c) {
			return false
		}
	}
	return len(p.NotChecked) > 0
}

// validBuild says whether b is a build the format takes: not empty, at most
// maxBuildLen bytes, printable ASCII only (a space is allowed).
func validBuild(b string) bool {
	if b == "" || len(b) > maxBuildLen {
		return false
	}
	for i := 0; i < len(b); i++ {
		if b[i] < 0x20 || b[i] > 0x7e {
			return false
		}
	}
	return true
}

func plainText(s string) bool {
	if len(s) > maxAdminPathLen || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// Validate says whether f holds only what the format allows. It judges f
// as it is: Canon first for a value that was built, not read.
func (f AdminFile) Validate() error {
	bad := func() error { return ErrBadAdmin }
	if f.V != 1 || f.Made < 0 || !validResult(f.Result) || f.Result != f.Merge() {
		return bad()
	}
	if !f.Policy.AdminPart.valid() {
		return bad()
	}
	for _, n := range f.Parts.Named() {
		if !n.Part.valid() {
			return bad()
		}
	}
	// A digest that could not be made is "": only a part that says it could
	// not check holds one.
	for _, d := range []string{f.Policy.D, f.Policy.M, f.Policy.Subgid, f.Policy.Nsswitch, f.Policy.GroupSrc} {
		if d == "" && f.Policy.Result != ResultNotChecked || d != "" && !digestRE.MatchString(d) {
			return bad()
		}
	}
	// The agent's build is recorded in a clear part; where there is one it is
	// a build the format takes.
	if f.Policy.Build != "" && !validBuild(f.Policy.Build) || f.Policy.Result == ResultClear && f.Policy.Build == "" {
		return bad()
	}
	if !f.Policy.Rules.valid() || f.Policy.Rules.Verdict != RulesUndecided && (f.Policy.D == "" || f.Policy.M == "") {
		return bad()
	}
	// The scan's verdict is bound to the two digests it was read under, and
	// a policy that says clear says it only over a clean scan.
	if !f.Policy.Scan.valid() || f.Policy.Scan.Verdict != ScanUndecided && (f.Policy.Subgid == "" || f.Policy.Nsswitch == "") ||
		f.Policy.Result == ResultClear && (f.Policy.Scan.Verdict != ScanClean || !f.Policy.Rules.StandsInClear()) {
		return bad()
	}
	// A clear part is written with both stamps: the run start decides by the
	// boot's id whether M is compared (§11.4).
	if f.Policy.Result == ResultClear && (f.Policy.BootID == "" || f.Policy.Written <= 0) {
		return bad()
	}
	if f.Policy.BootID != "" && !bootIDRE.MatchString(f.Policy.BootID) || f.Policy.Written < 0 || f.Policy.Order < 0 {
		return bad()
	}
	// A detail is the safe text of ReachDetail (or the place a link leads
	// outside, CodePkgLinkOutside, or the lock file of CodePkgLocked, which
	// is one of PkgLockFiles), and goes only in a not-checked part. A detail
	// that is a lock file and no more is allowed beside CodePkgLocked (which
	// needs no free text); any other detail needs CodePolicyRuleReachesProcess
	// or CodePkgLinkOutside, which take a free text.
	if d := f.Policy.Detail; d != "" {
		free := slices.Contains(f.Policy.NotChecked, CodePolicyRuleReachesProcess) || slices.Contains(f.Policy.NotChecked, CodePkgLinkOutside)
		lock := slices.Contains(f.Policy.NotChecked, "pkg_locked") && PkgLockDetail(d) != ""
		if d != SafeDetail(d) || f.Policy.Result != ResultNotChecked || !free && !lock {
			return bad()
		}
	}
	if len(f.Policy.Files) > maxAdminFiles {
		return bad()
	}
	for i, e := range f.Policy.Files {
		absent := e.Digest == FileAbsent && e.Link == ""
		if !path.IsAbs(e.Path) || path.Clean(e.Path) != e.Path || !plainText(e.Path) || !plainText(e.Link) || !digestRE.MatchString(e.Digest) && !absent {
			return bad()
		}
		if i > 0 && f.Policy.Files[i-1].Path >= e.Path {
			return bad()
		}
	}
	return nil
}

// Marshal is the file's content: the canonical form of f, refused if f is
// not valid.
func (f AdminFile) Marshal() ([]byte, error) {
	f = f.Canon()
	if err := f.Validate(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(f)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxAdmin {
		return nil, ErrBadAdmin
	}
	return b, nil
}

// ParseAdmin reads admin.json strictly (see the top of this file).
func ParseAdmin(b []byte) (AdminFile, error) {
	if len(b) > MaxAdmin {
		return AdminFile{}, ErrBadAdmin
	}
	var f AdminFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return AdminFile{}, ErrBadAdmin
	}
	// What was read must be exactly what Marshal gives for it: Go's decoder
	// would otherwise keep the last of two equal keys, match "Result" to
	// "result", read null as an empty list and leave a missing field zero.
	canon, err := f.Marshal()
	if err != nil || !bytes.Equal(canon, b) {
		return AdminFile{}, ErrBadAdmin
	}
	return f.Canon(), nil
}

// UnbuiltPart is a part nothing has written yet: "not checked", with the
// code external:<name> of the part that is not built here
// (admincheck.NExternal; AGENT-LINUX-RUNTIME §11.4, "never writes clear for
// what it didn't check").
func UnbuiltPart(name string, made int64) AdminPart {
	return AdminPart{Made: made, Result: ResultNotChecked, NotChecked: []string{"external:" + strings.ToLower(name)}}
}
