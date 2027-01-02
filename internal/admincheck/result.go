package admincheck

import (
	"slices"
	"sort"
	"strings"
)

// The administrator check's result (AGENT-LINUX-RUNTIME §11.3): admin
// (with reasons), clear, or not checked (with what could not be checked).
// Reasons and reported settings are fixed codes, never a rule's or a
// file's text: a code is a word, or a word and a short name from a fixed
// set or one passed through Name (lower case letters, digits, "_", "-",
// "." only, at most 40), written "code:name" (chosen; not in the spec:
// §11.3 says "fixed codes" and §11.1 says "naming the file, entry, module
// or service").

// Results (the same words as the helper's `admin` message, §7).
const (
	OutAdmin      = "admin"
	OutClear      = "clear"
	OutNotChecked = "not_checked"
)

// Outcome is what a check came to.
type Outcome struct {
	Result   string
	Reasons  []string // for admin: why; for not_checked: what could not be checked
	Reported []string // settings that refuse nothing (§11.1, "Reported, not counted")
	// Gen is the helper's count of the checks it has completed, set by the
	// helper's checker (0: not set). It orders results that were computed at
	// different times, which a clock can't (the protocol's `gen`).
	Gen uint64
	// Detail is what the not-checked reason is about, for the member's text:
	// the process of the held-groups scan (its pid and program) or the rules
	// file and line of rule_reaches_process.
	Detail string
}

// maxName is the longest name a code carries.
const maxName = 40

// Name makes s safe to carry in a code: lower case, only [a-z0-9_.-], at
// most maxName bytes; anything else makes "other".
func Name(s string) string {
	s = strings.ToLower(strings.TrimSuffix(s, ".so"))
	if s == "" || len(s) > maxName {
		return "other"
	}
	for _, c := range []byte(s) {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return "other"
		}
	}
	return s
}

// code joins a word and a name.
func code(word, name string) string {
	if name == "" {
		return word
	}
	return word + ":" + Name(name)
}

// The reasons a member is an administrator (§11.1).
const (
	RUIDZero          = "uid_zero"
	RUIDOverflow      = "uid_overflow"
	RGroup            = "group"              // :name of a refusing group
	RUsrLocalWritable = "usr_local_writable" // /usr/local, bin or sbin can be written
	REmptyPassword    = "empty_password"     // :member, :root or :other
	RSudoNoPassword   = "sudo_nopasswd"      // a rule or Defaults without a password
	RSudoExempt       = "sudo_exempt_group"
	RSudoTimestamp    = "sudo_timestamp" // :dir or :owner the member can use
	RSudoTimeout      = "sudo_timeout"   // negative, or over a day
	RSudoPlugin       = "sudo_plugin"    // a policy plugin other than sudoers_policy
	RDoasNopass       = "doas_nopass"
	RPamNoPassword    = "pam_nopassword"   // :service
	RRootService      = "root_service"     // :name of the service the member can command
	RInputChangeable  = "input_changeable" // :class of the input
)

// The service accounts' reasons (§11.3, "held to more"): the member is not
// the administrator here, so these are told apart by their "svc_" prefix.
const (
	RSvcGroup = "svc_group"
	RSvcSudo  = "svc_sudo_rule"
	RSvcDoas  = "svc_doas_rule"
	svcPrefix = "svc_"
)

// ServiceReason says whether r is one of the service accounts' reasons.
func ServiceReason(r string) bool { return strings.HasPrefix(r, svcPrefix) }

// What could not be checked (§11.1 "Every check fails closed").
const (
	NUnreadable   = "unreadable"    // :class of a file that could not be read
	NUnparsed     = "unparsed"      // :class of a file or output that could not be parsed
	NUnknownPam   = "unknown_pam"   // :module
	NUnknownEntry = "unknown_entry" // :entry of sudo's Defaults or a rule's options
	NSudo         = "sudo"          // :why a sudo call failed
	NSudoImpl     = "sudo_impl"     // :name a setuid sudo the code does not know
	NSudoersHosts = "sudoers_other_hosts"
	NTimeout      = "timeout"
	NRetryLater   = "retry_later"
	NNoChecker    = "no_checker"  // a helper started with no checker
	NProbe        = "probe"       // :service a root service's probe could not be judged
	NInput        = "input"       // :class an input's owner or mode could not be read
	NExternal     = "external"    // :what a part of the check that is not built here
	NPolicyCheck  = "policycheck" // external:policycheck, held until the policy-check oneshot lands
	NGroups       = "groups"      // the group database can't name the member's groups
)

// Collector gathers findings.
type Collector struct {
	admin, notChecked, reported []string
}

func (c *Collector) addTo(l *[]string, s string) {
	for _, x := range *l {
		if x == s {
			return
		}
	}
	*l = append(*l, s)
}

// Admin adds a reason the member is an administrator.
func (c *Collector) Admin(word, name string) { c.addTo(&c.admin, code(word, name)) }

// NotChecked adds something that could not be checked.
func (c *Collector) NotChecked(word, name string) { c.addTo(&c.notChecked, code(word, name)) }

// Report adds a reported setting.
func (c *Collector) Report(word, name string) { c.addTo(&c.reported, code(word, name)) }

// AnyAdmin says whether a reason was added.
func (c *Collector) AnyAdmin() bool { return len(c.admin) > 0 }

// Outcome is the verdict. The member's part decides first: admin if a
// reason that is the member's own was found (an administrator stays one
// though something else could not be checked), else not checked if
// anything could not be. Only when the member's part is clear is a
// result admin through the service's own accounts alone (the "svc_"
// reasons): a result that is not complete never reads as one about the
// service only, and never lifts the member's refusal. The service's
// reasons ride along in the not-checked result too, so they are not lost.
func (c *Collector) Outcome() Outcome {
	r := Outcome{Reported: sorted(c.reported)}
	var member, svc []string
	for _, a := range c.admin {
		if ServiceReason(a) {
			svc = append(svc, a)
		} else {
			member = append(member, a)
		}
	}
	switch {
	case len(member) > 0:
		r.Result, r.Reasons = OutAdmin, sorted(c.admin)
	case len(c.notChecked) > 0:
		r.Result, r.Reasons = OutNotChecked, sorted(append(slices.Clone(c.notChecked), svc...))
	case len(svc) > 0:
		r.Result, r.Reasons = OutAdmin, sorted(svc)
	default:
		r.Result = OutClear
	}
	return r
}

// ServiceReasons are the service accounts' reasons of an outcome, whatever
// its result.
func (o Outcome) ServiceReasons() []string {
	var out []string
	for _, r := range o.Reasons {
		if ServiceReason(r) {
			out = append(out, r)
		}
	}
	return out
}

func sorted(l []string) []string {
	if len(l) == 0 {
		return nil
	}
	o := append([]string(nil), l...)
	sort.Strings(o)
	return o
}
