package admincheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Reading sudo (AGENT-LINUX-RUNTIME §11.2): the output of `sudo -V` and
// `sudo -ll -U <user>`, and `cvtsudoers -f json -e`, which keeps every
// host's rules. Everything the code can't classify fails closed: it is
// "could not check", never let through.

// errUnclassified is a line or a value the code does not know how to read.
var errUnclassified = errors.New("sudo's output holds something the code does not know")

// Version is what `sudo -V` says of the implementation.
type Version struct {
	// Original: the original sudo of version 1.9 or later. Other says what
	// else it is ("sudo_rs", "old", "unknown"), for a code.
	Original bool
	Other    string
	// TimeoutMinutes is the compiled-in `timestamp_timeout` (15 on Debian
	// and Ubuntu, 5 upstream), or -1 when -V did not say.
	TimeoutMinutes float64
	// SudoersPath is the sudoers file -V names, "" if it did not say.
	SudoersPath string
}

var sudoVersionRE = regexp.MustCompile(`^Sudo version ([0-9]+)\.([0-9]+)`)
var sudoTimeoutRE = regexp.MustCompile(`^Authentication timestamp timeout: (-?[0-9.]+) minutes$`)

// ParseSudoV reads `sudo -V` (as root, LC_ALL=C).
func ParseSudoV(out string) Version {
	v := Version{TimeoutMinutes: -1}
	first := true
	for _, l := range strings.Split(out, "\n") {
		if first {
			first = false
			switch m := sudoVersionRE.FindStringSubmatch(l); {
			case m != nil:
				maj, _ := strconv.Atoi(m[1])
				min, _ := strconv.Atoi(m[2])
				if maj > 1 || (maj == 1 && min >= 9) {
					v.Original = true
				} else {
					v.Other = "old"
				}
			case strings.HasPrefix(l, "sudo-rs"):
				v.Other = "sudo_rs"
			default:
				v.Other = "unknown"
			}
			continue
		}
		if p, ok := strings.CutPrefix(l, "Sudoers path: "); ok && strings.HasPrefix(p, "/") {
			v.SudoersPath = p
		}
		if m := sudoTimeoutRE.FindStringSubmatch(l); m != nil {
			if f, err := strconv.ParseFloat(m[1], 64); err == nil {
				v.TimeoutMinutes = f
			}
		}
	}
	return v
}

// entry is one `Defaults` entry or one rule option: "!name", "name",
// "name=value", "name+=value", "name-=value".
type entry struct {
	Neg   bool
	Name  string
	Op    string // "", "=", "+=" or "-="
	Value string
}

// splitTop splits s at commas outside double quotes (and not after a
// backslash), trimming each part.
func splitTop(s string) []string {
	var parts []string
	var b strings.Builder
	quoted, esc := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case esc:
			b.WriteByte(c)
			esc = false
		case c == '\\':
			b.WriteByte(c)
			esc = true
		case c == '"':
			b.WriteByte(c)
			quoted = !quoted
		case c == ',' && !quoted:
			parts = append(parts, strings.TrimSpace(b.String()))
			b.Reset()
		default:
			b.WriteByte(c)
		}
	}
	if t := strings.TrimSpace(b.String()); t != "" || len(parts) > 0 {
		parts = append(parts, t)
	}
	return parts
}

func unescape(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

var entryNameRE = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

// parseEntry reads one entry as sudo prints it.
func parseEntry(s string) (entry, error) {
	e := entry{}
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "!") {
		e.Neg = true
		s = strings.TrimSpace(s[1:])
	}
	name := s
	if i := strings.IndexAny(s, "=+-"); i > 0 {
		name = strings.TrimSpace(s[:i])
		rest := s[i:]
		switch {
		case strings.HasPrefix(rest, "+="):
			e.Op, rest = "+=", rest[2:]
		case strings.HasPrefix(rest, "-="):
			e.Op, rest = "-=", rest[2:]
		case strings.HasPrefix(rest, "="):
			e.Op, rest = "=", rest[1:]
		default:
			return entry{}, errUnclassified
		}
		rest = strings.TrimSpace(rest)
		if len(rest) >= 2 && rest[0] == '"' && rest[len(rest)-1] == '"' {
			rest = rest[1 : len(rest)-1]
		}
		e.Value = unescape(rest)
	}
	if !entryNameRE.MatchString(name) {
		return entry{}, errUnclassified
	}
	e.Name = name
	return e, nil
}

// LLRule is one entry of `sudo -ll`: its options, as entries.
type LLRule struct {
	Options []entry
}

// LL is `sudo -ll -U <user>` read.
type LL struct {
	NotAllowed  bool
	MayRun      bool    // the line that says the user may run commands
	Defaults    []entry // "Matching Defaults entries"
	CmdDefaults []entry // "Runas and Command-specific defaults"
	Rules       []LLRule
}

var (
	llNotAllowedRE = regexp.MustCompile(`^User \S+ is not allowed to run sudo on \S+\.$`)
	llMayRunRE     = regexp.MustCompile(`^User \S+ may run the following commands on \S+:$`)
	llBindingRE    = regexp.MustCompile(`(^|\s)Defaults[@:!>]`)
)

// ParseLL reads `sudo -ll -U <user>` (LC_ALL=C). A line it can't classify
// is an error.
func ParseLL(out string) (*LL, error) {
	ll := &LL{}
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	indented := func(i int) (string, bool) {
		if i < len(lines) && strings.HasPrefix(lines[i], "    ") && strings.TrimSpace(lines[i]) != "" {
			return strings.TrimSpace(lines[i]), true
		}
		return "", false
	}
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		switch {
		case l == "":
		case strings.HasPrefix(l, "Matching Defaults entries for ") && strings.HasSuffix(l, ":"):
			var parts []string
			for ; ; i++ {
				t, ok := indented(i + 1)
				if !ok {
					break
				}
				parts = append(parts, t)
			}
			for _, p := range splitTop(strings.Join(parts, " ")) {
				e, err := parseEntry(p)
				if err != nil {
					return nil, err
				}
				ll.Defaults = append(ll.Defaults, e)
			}
		case strings.HasPrefix(l, "Runas and Command-specific defaults for ") && strings.HasSuffix(l, ":"):
			var text []string
			for ; ; i++ {
				t, ok := indented(i + 1)
				if !ok {
					break
				}
				text = append(text, t)
			}
			joined := strings.Join(text, " ")
			idx := llBindingRE.FindAllStringIndex(joined, -1)
			if len(idx) == 0 {
				return nil, errUnclassified
			}
			for k, m := range idx {
				end := len(joined)
				if k+1 < len(idx) {
					end = idx[k+1][0]
				}
				seg := strings.TrimSpace(joined[m[0]:end])
				// "Defaults>root insults, !lecture": the binding, then the entries.
				_, rest, ok := strings.Cut(seg, " ")
				if !ok {
					return nil, errUnclassified
				}
				for _, p := range splitTop(rest) {
					e, err := parseEntry(p)
					if err != nil {
						return nil, err
					}
					ll.CmdDefaults = append(ll.CmdDefaults, e)
				}
			}
		case llNotAllowedRE.MatchString(l):
			ll.NotAllowed = true
		case llMayRunRE.MatchString(l):
			// The rules follow.
			ll.MayRun = true
		case strings.HasPrefix(l, "Sudoers entry:") || strings.HasPrefix(l, "LDAP Role:") || strings.HasPrefix(l, "sssd Role:"):
			r := LLRule{}
			cmds := false
			for ; ; i++ {
				if i+1 >= len(lines) {
					break
				}
				n := lines[i+1]
				if strings.HasPrefix(n, "\t") && cmds {
					continue
				}
				t, ok := indented(i + 1)
				if !ok {
					break
				}
				k, v, _ := strings.Cut(t, ":")
				v = strings.TrimSpace(v)
				switch k {
				case "RunAsUsers", "RunAsGroups", "Order":
				case "Options":
					for _, p := range splitTop(v) {
						e, err := parseEntry(p)
						if err != nil {
							return nil, err
						}
						r.Options = append(r.Options, e)
					}
				case "Commands":
					cmds = true
				default:
					return nil, errUnclassified
				}
			}
			if !cmds {
				return nil, errUnclassified
			}
			ll.Rules = append(ll.Rules, r)
		default:
			return nil, errUnclassified
		}
	}
	if ll.NotAllowed && len(ll.Rules) > 0 {
		return nil, errUnclassified
	}
	return ll, nil
}

// benign is the list of Defaults entries and rule options known not to
// touch authentication (§11.2). A name maps to the polarities it is on the
// list with: "both", or "neg" (only its negation).
var benign = map[string]string{
	"env_reset": "both", "env_keep": "both", "env_delete": "both",
	"mail_badpass": "both", "secure_path": "both", "use_pty": "both", "lecture": "both",
	"insults": "both", "logfile": "both",
	"visiblepw": "neg", "badpass_message": "both", "passwd_tries": "both", "passwd_timeout": "both",
	"pwfeedback": "both", "editor": "both", "requiretty": "both", "always_set_home": "both",
	"set_home": "both", "match_group_by_gid": "both", "always_query_group_plugin": "both",
	// Each of these still asks for a password; its account's empty
	// password is judged separately.
	"rootpw": "both", "targetpw": "both", "runaspw": "both",
	// The tags and per-rule options of the stock files and of common use
	// (chosen; not in the spec: §11.2 lists only Defaults entries, and a
	// rule's Options are judged against the same list).
	"setenv": "both", "noexec": "both", "exec": "both", "follow": "both", "mail": "both",
	"intercept": "both", "sudoedit_follow": "both", "umask": "both", "umask_override": "both",
	"runcwd": "both", "runchroot": "both", "command_timeout": "both", "notbefore": "both",
	"notafter": "both", "timeout": "both", "cwd": "both", "chroot": "both",
}

// benignPrefixes are the families of entries that only log: log_*, syslog*.
var benignPrefixes = []string{"log_", "syslog"}

func isBenign(e entry) bool {
	pol, ok := benign[e.Name]
	if !ok {
		for _, p := range benignPrefixes {
			if strings.HasPrefix(e.Name, p) {
				return true
			}
		}
		return false
	}
	return pol == "both" || (pol == "neg" && e.Neg)
}

// Facts are what the judging of sudo's entries needs of the system.
type Facts struct {
	Subject Subject
	// DefaultTimeout is the compiled-in timestamp_timeout, minutes (-1: unknown).
	DefaultTimeout float64
	// DirChangeable says whether the subject can write the folder (or the
	// path's nearest folder that exists), for a timestampdir.
	DirChangeable func(dir string) (bool, error)
}

// sudoJudge applies §11.1's rules to sudo's entries and gathers what they say.
type sudoJudge struct {
	f Facts
	c *Collector
	// rootpw, targetpw, runaspw are set when an entry asks for another
	// account's password, so that account's empty password counts.
	rootpw, targetpw, runaspw bool
	// runasDefault is the value of runas_default, "" for root.
	runasDefault string
}

// merge takes what another sudo's judging found out about the passwords of
// other accounts.
func (j *sudoJudge) merge(o sudoJudge) {
	j.rootpw = j.rootpw || o.rootpw
	j.targetpw = j.targetpw || o.targetpw
	j.runaspw = j.runaspw || o.runaspw
	if o.runasDefault != "" {
		j.runasDefault = o.runasDefault
	}
}

// maxTimeoutMinutes is a day: past it, after one use, sudo does not ask
// again for that long (chosen in §11.1).
const maxTimeoutMinutes = 24 * 60

// entry judges one Defaults entry or rule option.
func (j *sudoJudge) entry(e entry) {
	switch e.Name {
	case "authenticate":
		if e.Neg {
			j.c.Admin(RSudoNoPassword, "")
		}
		return
	case "exempt_group":
		if e.Neg || e.Value == "" {
			return
		}
		for _, g := range strings.FieldsFunc(e.Value, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' }) {
			g = strings.TrimPrefix(g, "%")
			if gid, ok := parseHashID(g); ok {
				if j.f.Subject.InGID(gid) {
					j.c.Admin(RSudoExempt, "")
				}
				continue
			}
			for _, n := range j.f.Subject.Groups {
				if n == g {
					j.c.Admin(RSudoExempt, "")
				}
			}
		}
		return
	case "timestampdir":
		if e.Neg || e.Value == "" || e.Op == "-=" {
			j.c.NotChecked(NUnknownEntry, e.Name)
			return
		}
		ch, err := false, error(nil)
		if j.f.DirChangeable != nil {
			ch, err = j.f.DirChangeable(e.Value)
		} else {
			err = errors.New("no way to judge")
		}
		switch {
		case err != nil:
			j.c.NotChecked(NInput, "timestampdir")
		case ch:
			j.c.Admin(RSudoTimestamp, "dir")
		}
		return
	case "timestampowner":
		if e.Neg || e.Value == "" {
			j.c.NotChecked(NUnknownEntry, e.Name)
			return
		}
		v := strings.TrimSpace(e.Value)
		if id, ok := parseHashID(v); ok {
			if id == j.f.Subject.User.UID {
				j.c.Admin(RSudoTimestamp, "owner")
			}
		} else if v == j.f.Subject.User.Name {
			j.c.Admin(RSudoTimestamp, "owner")
		}
		return
	case "timestamp_timeout":
		if e.Neg || e.Value == "" {
			j.c.NotChecked(NUnknownEntry, e.Name)
			return
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(e.Value), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			j.c.NotChecked(NUnknownEntry, e.Name)
			return
		}
		switch {
		case f < 0 || f > maxTimeoutMinutes:
			j.c.Admin(RSudoTimeout, "")
		case j.f.DefaultTimeout >= 0 && f > j.f.DefaultTimeout:
			j.c.Report("timestamp_timeout_long", "")
		case j.f.DefaultTimeout < 0 && f > 5:
			j.c.Report("timestamp_timeout_long", "")
		}
		return
	case "timestamp_type":
		switch strings.TrimSpace(e.Value) {
		case "tty", "kernel":
		case "global", "ppid":
			j.c.Report("timestamp_type_global", "")
		default:
			j.c.NotChecked(NUnknownEntry, e.Name)
		}
		return
	case "tty_tickets":
		if e.Neg {
			j.c.Report("no_tty_tickets", "")
		}
		return
	case "rootpw", "targetpw", "runaspw":
		if !e.Neg {
			switch e.Name {
			case "rootpw":
				j.rootpw = true
			case "targetpw":
				j.targetpw = true
			default:
				j.runaspw = true
			}
		}
		return
	case "runas_default":
		if !e.Neg {
			j.runasDefault = e.Value
		}
		return
	}
	if !isBenign(e) {
		j.c.NotChecked(NUnknownEntry, e.Name)
	}
}

func parseHashID(s string) (uint32, bool) {
	if !strings.HasPrefix(s, "#") {
		return 0, false
	}
	return u32(s[1:])
}

// JudgeLL judges `sudo -ll -U` for the subject (this host's view): every
// entry of "Matching Defaults", of the command-specific blocks and of each
// rule's options. A rule that applies and asks for no password is found
// through its `!authenticate`.
func (j *sudoJudge) ll(ll *LL) {
	for _, e := range ll.Defaults {
		j.entry(e)
	}
	for _, e := range ll.CmdDefaults {
		j.entry(e)
	}
	for _, r := range ll.Rules {
		for _, e := range r.Options {
			j.entry(e)
		}
	}
}

// ---- cvtsudoers -f json -e: the rules for every host ----

type jsonDoc struct {
	Defaults  []jsonDefaults `json:"Defaults"`
	UserSpecs []jsonSpec     `json:"User_Specs"`
}

type jsonDefaults struct {
	Binding []json.RawMessage `json:"Binding"`
	Options []json.RawMessage `json:"Options"`
}

type jsonSpec struct {
	UserList  []json.RawMessage `json:"User_List"`
	HostList  []json.RawMessage `json:"Host_List"`
	CmndSpecs []jsonCmndSpec    `json:"Cmnd_Specs"`
}

type jsonCmndSpec struct {
	Options []json.RawMessage `json:"Options"`
}

// Rules is the cvtsudoers output, parsed.
type Rules struct {
	doc jsonDoc
}

// ParseRulesJSON reads `cvtsudoers -f json -e`. An empty or malformed
// document is an error, not "no rules": a program that printed nothing
// (cvtsudoers reads standard input without a file name) must not read as
// a clear result.
func ParseRulesJSON(b []byte) (*Rules, error) {
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, errUnclassified
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	var r Rules
	if err := dec.Decode(&r.doc); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errUnclassified
	}
	return &r, nil
}

// item is a member of a list in the JSON: one kind and its value, and
// whether it is negated.
type item struct {
	Kind    string
	Value   string
	Number  int64
	Negated bool
}

var itemKinds = map[string]bool{
	"username": true, "usergroup": true, "netgroup": true, "nonunixgroup": true,
	"userid": true, "usergid": true, "hostname": true, "command": true,
	"runasusers": false,
}

func parseItem(raw json.RawMessage) (item, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return item{}, err
	}
	it := item{}
	for k, v := range m {
		if k == "negated" {
			if err := json.Unmarshal(v, &it.Negated); err != nil {
				return item{}, err
			}
			continue
		}
		if !itemKinds[k] || it.Kind != "" {
			return item{}, errUnclassified
		}
		it.Kind = k
		if k == "userid" || k == "usergid" {
			if err := json.Unmarshal(v, &it.Number); err != nil {
				return item{}, err
			}
		} else if err := json.Unmarshal(v, &it.Value); err != nil {
			return item{}, err
		}
	}
	if it.Kind == "" {
		return item{}, errUnclassified
	}
	return it, nil
}

// sameName compares a name in a rule with an account's. A positive item
// matches without regard to case (sudo's case_insensitive_user and
// case_insensitive_group are on by default); a negation matches only the
// exact name, so a setting that turns the option off, or sudo-rs, can't
// make an exclusion wider than what it excludes (chosen; not in the spec).
func sameName(it item, name string) bool {
	if it.Negated {
		return it.Value == name
	}
	return strings.EqualFold(it.Value, name)
}

// matches says whether a user list applies to the subject: the last item
// that matches decides, so "ALL, !bob" leaves bob out. A netgroup or a
// non-Unix group, which this build can't resolve, counts as a match, and
// a negated one excludes nobody (§11.2: "one it can't resolve counts").
func matches(list []json.RawMessage, s Subject) (bool, error) {
	res := false
	for _, raw := range list {
		it, err := parseItem(raw)
		if err != nil {
			return false, err
		}
		m := false
		switch it.Kind {
		case "username":
			// sudo compares user and group names without regard to case
			// (case_insensitive_user and case_insensitive_group are on by
			// default, sudoers(5)).
			m = it.Value == "ALL" || sameName(it, s.User.Name)
			if strings.HasPrefix(it.Value, "#") {
				if id, ok := parseHashID(it.Value); ok {
					m = id == s.User.UID
				}
			}
		case "userid":
			m = it.Number == int64(s.User.UID)
		case "usergroup":
			m = it.Value == "ALL"
			for _, g := range s.Groups {
				if sameName(it, g) {
					m = true
				}
			}
		case "usergid":
			m = it.Number >= 0 && it.Number <= math.MaxUint32 && s.InGID(uint32(it.Number))
		case "netgroup", "nonunixgroup":
			// Unresolved: a positive one may include the subject, so it
			// counts as a match; a negated one may not exclude it, so it
			// does not apply (chosen; not in the spec: §11.2 says only that
			// one it can't resolve counts).
			m = !it.Negated
		default:
			return false, errUnclassified
		}
		if m {
			res = !it.Negated
		}
	}
	return res, nil
}

// optionEntries reads the options of a Defaults entry or a rule: each
// element is {"name": true|false|"value"|number} or {"operation":
// "list_add", "name": [...]}.
func optionEntries(raws []json.RawMessage) ([]entry, error) {
	var out []entry
	for _, raw := range raws {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, err
		}
		op := ""
		if o, ok := m["operation"]; ok {
			if err := json.Unmarshal(o, &op); err != nil {
				return nil, err
			}
			delete(m, "operation")
		}
		if len(m) != 1 {
			return nil, errUnclassified
		}
		for name, v := range m {
			if !entryNameRE.MatchString(name) {
				return nil, errUnclassified
			}
			e := entry{Name: name}
			switch op {
			case "":
			case "list_add":
				e.Op = "+="
			case "list_remove":
				e.Op = "-="
			case "list_assign":
				e.Op = "="
			default:
				return nil, errUnclassified
			}
			var b bool
			var s string
			var n float64
			var l []string
			switch {
			case json.Unmarshal(v, &b) == nil:
				e.Neg = !b
			case json.Unmarshal(v, &s) == nil:
				e.Op, e.Value = "=", s
			case json.Unmarshal(v, &n) == nil:
				e.Op, e.Value = "=", strconv.FormatFloat(n, 'f', -1, 64)
			case json.Unmarshal(v, &l) == nil:
				if e.Op == "" {
					e.Op = "="
				}
				e.Value = strings.Join(l, " ")
			default:
				return nil, errUnclassified
			}
			out = append(out, e)
		}
	}
	return out, nil
}

// Judge applies §11.1 to the rules of every host: every Defaults entry,
// whatever it is bound to, and every option of every rule that applies
// to the subject, whatever its host, command and run-as user.
func (r *Rules) judgeInto(j *sudoJudge) error {
	for _, d := range r.doc.Defaults {
		// A binding is not matched to the subject: in the JSON a user
		// binding (Defaults:name) and a run-as binding (Defaults>name)
		// have the same shape, and a run-as binding applies to the member
		// whoever it names. Every entry counts, whatever it is bound to
		// (chosen; not in the spec: §11.2 says only that a binding to a
		// host, a command or a run-as user counts whatever it names).
		for _, raw := range d.Binding {
			if _, err := parseItem(raw); err != nil {
				return err
			}
		}
		es, err := optionEntries(d.Options)
		if err != nil {
			return err
		}
		for _, e := range es {
			j.entry(e)
		}
	}
	for _, s := range r.doc.UserSpecs {
		ok, err := matches(s.UserList, j.f.Subject)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		for _, cs := range s.CmndSpecs {
			es, err := optionEntries(cs.Options)
			if err != nil {
				return err
			}
			for _, e := range es {
				j.entry(e)
			}
		}
	}
	return nil
}

// Holds says whether any rule applies to the subject (a service account
// with a sudo rule, whatever its options, §11.3).
func (r *Rules) Holds(s Subject) (bool, error) {
	for _, sp := range r.doc.UserSpecs {
		ok, err := matches(sp.UserList, s)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}
