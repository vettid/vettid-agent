package admincheck

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// The authentication stack walk of AGENT-LINUX-RUNTIME §11.1: the `auth`
// lines of a PAM service, with include, substack and @include followed;
// every path through the control values is walked, and the stack counts if
// some path reaches overall success without a module that asks for the
// password (or a factor a program can't supply) having succeeded.

type actKind int

const (
	actIgnore actKind = iota
	actOK
	actDone
	actBad
	actDie
	actReset
	actJump
)

type action struct {
	kind actKind
	n    int
}

// PamLine is one `auth` line.
type PamLine struct {
	Include   string // the file named by include, substack or @include
	Substack  bool
	AtInclude bool   // @include, which only Debian's libpam knows
	Module    string // the module's base name, without ".so"
	Args      []string
	Optional  bool // the type had a leading "-": the module may not be installed
	succ      action
	fail      []action
	ign       action    // the action for a module that returns PAM_IGNORE
	sub       []PamLine // a substack's lines, after expansion
	rawModule string
}

var jumpRE = regexp.MustCompile(`^[1-9][0-9]{0,2}$`)

var errPam = errors.New("a line of a PAM file does not parse")

// splitPam splits a line into fields: white-space separated, with a
// "[...]" group and a "..." quoted argument each one field.
func splitPam(l string) ([]string, error) {
	var out []string
	i := 0
	for i < len(l) {
		switch l[i] {
		case ' ', '\t':
			i++
		case '[':
			j := strings.IndexByte(l[i:], ']')
			if j < 0 {
				return nil, errPam
			}
			out = append(out, l[i:i+j+1])
			i += j + 1
		default:
			j := i
			for j < len(l) && l[j] != ' ' && l[j] != '\t' {
				if l[j] == '[' { // an argument with a bracketed value
					k := strings.IndexByte(l[j:], ']')
					if k < 0 {
						return nil, errPam
					}
					j += k
				}
				j++
			}
			out = append(out, l[i:j])
			i = j
		}
	}
	return out, nil
}

var failureValues = map[string]bool{
	"open_err": true, "symbol_err": true, "service_err": true, "system_err": true, "buf_err": true,
	"perm_denied": true, "auth_err": true, "cred_insufficient": true, "authinfo_unavail": true,
	"user_unknown": true, "maxtries": true, "new_authtok_reqd": true, "acct_expired": true,
	"session_err": true, "cred_unavail": true, "cred_expired": true, "cred_err": true,
	"no_module_data": true, "conv_err": true, "authtok_err": true, "authtok_recover_err": true,
	"authtok_lock_busy": true, "authtok_disable_aging": true, "try_again": true,
	"abort": true, "authtok_expired": true, "module_unknown": true, "bad_item": true,
	"conv_again": true, "incomplete": true,
}

func parseAction(s string) (action, error) {
	switch s {
	case "ignore":
		return action{kind: actIgnore}, nil
	case "ok":
		return action{kind: actOK}, nil
	case "done":
		return action{kind: actDone}, nil
	case "bad":
		return action{kind: actBad}, nil
	case "die":
		return action{kind: actDie}, nil
	case "reset":
		return action{kind: actReset}, nil
	}
	// A jump is 1 to 999 (libpam refuses 0, and makes every result bad);
	// anything else is not judged.
	if jumpRE.MatchString(s) {
		n, _ := strconv.Atoi(s)
		return action{kind: actJump, n: n}, nil
	}
	return action{}, errPam
}

// parseControl gives the action for success, the actions a failure may
// take (every value named other than success and ignore, and default), and
// the action for PAM_IGNORE: pam.conf(5)'s expansion of the four keywords
// has ignore=ignore for required and requisite, and default=ignore for
// sufficient and optional; in the bracket form it is the ignore value, else
// default.
func parseControl(c string) (succ action, fail []action, ign action, err error) {
	switch c {
	case "required":
		return action{kind: actOK}, []action{{kind: actBad}}, action{kind: actIgnore}, nil
	case "requisite":
		return action{kind: actOK}, []action{{kind: actDie}}, action{kind: actIgnore}, nil
	case "sufficient":
		return action{kind: actDone}, []action{{kind: actIgnore}}, action{kind: actIgnore}, nil
	case "optional":
		return action{kind: actOK}, []action{{kind: actIgnore}}, action{kind: actIgnore}, nil
	}
	if !strings.HasPrefix(c, "[") || !strings.HasSuffix(c, "]") {
		return action{}, nil, action{}, errPam
	}
	def := action{kind: actBad}
	succ = def
	haveSucc, haveIgn, haveDef := false, false, false
	var named []action
	for _, kv := range strings.Fields(c[1 : len(c)-1]) {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return action{}, nil, action{}, errPam
		}
		a, err := parseAction(v)
		if err != nil {
			return action{}, nil, action{}, err
		}
		switch {
		case k == "default":
			// Two of them: the first wins, as in Linux-PAM.
			if !haveDef {
				def, haveDef = a, true
			}
		case k == "success":
			succ, haveSucc = a, true
		case k == "ignore":
			ign, haveIgn = a, true
		case failureValues[k]:
			named = append(named, a)
		default:
			return action{}, nil, action{}, errPam
		}
	}
	if !haveSucc {
		succ = def
	}
	if !haveIgn {
		ign = def
	}
	fail = append(named, def)
	return succ, fail, ign, nil
}

// plainText says whether a file is text this reading and libpam can't take
// apart differently: only tab, newline and the printable ASCII bytes, no
// backslash at all, and no line of 1,000 bytes or more. libpam's own
// line assembly (continuations, comments, the limit of its buffer, what
// counts as a blank) differs between its versions, so any file that could
// depend on it is not judged (chosen; not in the spec). The check covers
// every byte of every file read, comments included.
func plainText(text string) bool {
	run := 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '\n':
			run = 0
			continue
		case c == '\t', c >= 0x20 && c <= 0x7e && c != '\\':
		default:
			return false
		}
		if run++; run >= maxPamLineBytes {
			return false
		}
	}
	return true
}

// pamIncludeName says whether an include's, a substack's or an @include's
// file name is one the walk reads as libpam does: letters, digits, `.`,
// `_` and `-` only, and not `.` or `..` (chosen; not in the spec). Any
// other name is not judged.
func pamIncludeName(n string) bool {
	if n == "" || n == "." || n == ".." {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// maxPamLineBytes is the length from which a line is not judged.
const maxPamLineBytes = 1000

// ParsePam reads the `auth` lines of one file.
func ParsePam(text string) ([]PamLine, error) {
	if !plainText(text) {
		return nil, errPam
	}
	var out []PamLine
	for _, raw := range strings.Split(text, "\n") {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		// A `#` after a line's start: libpam ends the line there (an
		// include's name included), the plain split does not. That
		// matters only for the lines the walk reads, `auth`, `-auth` and
		// @include lines, so only there is it not judged; the type field
		// decides, and one that itself holds a `#` is not a known type.
		// The lines of the other types are skipped below, whatever
		// follows their type field.
		if strings.Contains(l, "#") {
			first := strings.ToLower(strings.FieldsFunc(l, func(r rune) bool { return r == ' ' || r == '\t' })[0])
			if strings.Contains(first, "#") || strings.HasPrefix(first, "@include") ||
				strings.TrimPrefix(first, "-") == "auth" {
				return nil, errPam
			}
		}
		if strings.HasPrefix(strings.ToLower(l), "@include") {
			// Debian's patch takes a whole first word "@include" (any
			// case) and one name; "@includefoo" and the like are not the
			// directive, and libpam would read them as a module line.
			f := strings.Fields(l)
			if !strings.EqualFold(f[0], "@include") || len(f) != 2 || !pamIncludeName(f[1]) {
				return nil, errPam
			}
			out = append(out, PamLine{Include: f[1], AtInclude: true})
			continue
		}
		f, err := splitPam(l)
		if err != nil {
			return nil, err
		}
		if len(f) < 3 {
			return nil, errPam
		}
		typ := f[0]
		opt := strings.HasPrefix(typ, "-")
		typ = strings.TrimPrefix(typ, "-")
		switch typ {
		case "account", "password", "session":
			continue
		case "auth":
		default:
			return nil, errPam
		}
		// libpam strips brackets at a word's start and splits inside a
		// bracketed word: any bracket after the control field (a module's
		// name or arguments, an include's name) is not judged.
		for _, w := range f[2:] {
			if strings.ContainsAny(w, "[]") {
				return nil, errPam
			}
		}
		line := PamLine{Optional: opt}
		switch f[1] {
		case "include", "substack":
			if len(f) != 3 || !pamIncludeName(f[2]) {
				return nil, errPam
			}
			line.Include, line.Substack = f[2], f[1] == "substack"
			// The substack's result is counted as one module's, with the
			// actions of `required` (chosen; not in the spec: the manual
			// says only that it counts as one module).
			line.succ, line.fail, line.ign, _ = parseControl("required")
		default:
			line.succ, line.fail, line.ign, err = parseControl(f[1])
			if err != nil {
				return nil, err
			}
			line.rawModule = f[2]
			line.Module = strings.TrimSuffix(path.Base(f[2]), ".so")
			line.Args = f[3:]
		}
		out = append(out, line)
	}
	return out, nil
}

// PamFiles finds a PAM service's text: /etc/pam.d/<name>, else
// /usr/lib/pam.d, else /usr/share/pam.d (§11.1). etcOnly looks in
// /etc/pam.d alone (Debian's @include opens a relative name only there).
type PamFiles func(name string, etcOnly bool) (text string, found bool, err error)

const maxPamDepth = 8

// maxPamReads bounds the files and lines one service's include walk reads
// in all: includes that fan out (each file naming several others) are
// refused, not walked to the end, so the work is bounded whatever the files
// say.
const (
	maxPamReads = 128
	maxPamLines = 20000
)

// pamBudget is what is left of the include walk's work.
type pamBudget struct {
	reads, lines int
	// atInclude says the distribution's libpam knows @include (Debian's
	// patch); elsewhere the line is one module that always fails.
	atInclude bool
}

// expand reads a service's lines with each include inlined (a substack's
// lines kept as a unit).
func expand(files PamFiles, name string, etcOnly bool, depth int, b *pamBudget) ([]PamLine, error) {
	if depth > maxPamDepth {
		return nil, fmt.Errorf("PAM includes nest too deep")
	}
	if name == "" || strings.Contains(name, "/") || strings.HasPrefix(name, ".") {
		return nil, errPam
	}
	if b.reads++; b.reads > maxPamReads {
		return nil, errPamWork
	}
	text, found, err := files(name, etcOnly)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, errNoPamFile
	}
	lines, err := ParsePam(text)
	if err != nil {
		return nil, err
	}
	if b.lines += len(lines); b.lines > maxPamLines {
		return nil, errPamWork
	}
	var out []PamLine
	for _, l := range lines {
		if l.Include == "" {
			out = append(out, l)
			continue
		}
		if l.AtInclude && !b.atInclude {
			return nil, errPamAtInclude
		}
		// On Debian's libpam every kind of include opens a relative name in
		// /etc/pam.d only; elsewhere the three folders are searched.
		sub, err := expand(files, l.Include, b.atInclude, depth+1, b)
		if err != nil {
			return nil, err
		}
		if l.Substack {
			out = append(out, PamLine{Substack: true, sub: sub, Include: l.Include, succ: l.succ, fail: l.fail, ign: l.ign})
			continue
		}
		out = append(out, sub...)
	}
	return out, nil
}

var (
	errNoPamFile    = errors.New("a PAM file is missing")
	errPamWork      = errors.New("the PAM includes are too many to walk")
	errPamAtInclude = errors.New("@include in a PAM file of a libpam that may not know it")
	errPamIgnore    = errors.New("a PAM module's ignore result meets ok or done")
	errPamJump      = errors.New("a PAM jump leaves its substack")
)

// moduleClass is how the walk treats a module.
type moduleClass int

const (
	classUnknown moduleClass = iota
	classPermit
	classDeny
	classRootok
	classTimestamp
	classDecider
	classBoth
)

// The classes of §11.1; the lists live here, with a test.
var moduleClasses = map[string]moduleClass{
	"pam_permit": classPermit, "pam_deny": classDeny, "pam_rootok": classRootok,
	"pam_timestamp": classTimestamp,
	"pam_unix":      classDecider, "pam_sss": classDecider, "pam_systemd_home": classDecider, "pam_fprintd": classDecider,
	"pam_u2f": classDecider, // classBoth with nouserok or userpresence=0
	"pam_env": classBoth, "pam_faildelay": classBoth, "pam_faillock": classBoth, "pam_usertype": classBoth,
	"pam_localuser": classBoth, "pam_cap": classBoth, "pam_gnome_keyring": classBoth, "pam_kwallet5": classBoth,
	"pam_ecryptfs": classBoth, "pam_succeed_if": classBoth, "pam_wheel": classBoth, "pam_ssh_agent_auth": classBoth,
}

var moduleDirRE = regexp.MustCompile(`^/(usr/)?lib(64|32|x32)?(/[a-z0-9_]+-linux-[a-z0-9_]+)?/security$`)

// systemModuleDir says whether d is a folder the distributions keep PAM
// modules in (a module in another folder may be any program).
func systemModuleDir(d string) bool { return moduleDirRE.MatchString(d) }

func classOf(l PamLine) moduleClass {
	c := moduleClasses[l.Module]
	if l.Module == "pam_u2f" {
		for _, a := range l.Args {
			if a == "nouserok" || a == "userpresence=0" {
				return classBoth
			}
		}
	}
	return c
}

// StackResult is what walking one service found.
type StackResult struct {
	// NoPassword: some path reaches success with no password.
	NoPassword bool
	// Timestamp: a pam_timestamp module is in the stack (reported).
	Timestamp bool
	// Nullok: a pam_unix module takes an empty password.
	Nullok bool
	// U2f: a pam_u2f module is in the stack (its configuration file may
	// change what it asks for).
	U2f bool
	// Unknown is the first module the code does not know, if any.
	Unknown string
}

type outcome struct{ success, tainted bool }

type walker struct {
	service string
	res     *StackResult
}

type wstate struct {
	pc      int
	status  int  // 0 unset, 1 success, 2 failure
	neg     bool // the impression is negative: a bad or die came first (until a reset)
	tainted bool
	// saved[l] is the status and impression at the start of the substack of
	// level l (1 set, 2 failure, 4 negative, 8 recorded), for its `reset`.
	saved [maxPamDepth + 2]uint8
}

// WalkStack walks one service's stack. rootokSucceeds is true for
// polkit-1 (pam_rootok counts as always succeeding there; elsewhere it
// always fails for the member). atInclude says the libpam knows @include.
// A service with no `auth` line at all uses
// the stack of `other`, as Linux-PAM does.
func WalkStack(files PamFiles, service string, rootokSucceeds, atInclude bool) (StackResult, error) {
	b := &pamBudget{atInclude: atInclude}
	lines, err := expand(files, service, false, 0, b)
	if err != nil {
		return StackResult{}, err
	}
	if len(lines) == 0 && service != "other" {
		lines, err = expand(files, "other", false, 0, b)
		if err != nil {
			return StackResult{}, err
		}
	}
	res := StackResult{}
	// Every line is looked at for modules the code does not know, whether
	// or not a path reaches it.
	scanModules(lines, &res)
	if res.Unknown != "" {
		return res, fmt.Errorf("unknown PAM module")
	}
	w := &walker{service: service, res: &res}
	outs, err := w.run(flatten(lines), rootokSucceeds)
	if err != nil {
		return res, err
	}
	for o := range outs {
		if o.success && !o.tainted {
			res.NoPassword = true
		}
	}
	return res, nil
}

// flatLine is a line of the stack with a substack's lines inline: level is
// how many substacks deep it is, end the index just after its block (the
// substack it is in, or the whole stack).
type flatLine struct {
	PamLine
	level  int
	end    int
	subEnd int // for a substack's own line: the index after its lines
}

// flatten puts the lines of every substack inline after the substack's own
// line, which stays as a marker.
func flatten(lines []PamLine) []flatLine {
	var out []flatLine
	var rec func(ls []PamLine, level int)
	rec = func(ls []PamLine, level int) {
		for _, l := range ls {
			out = append(out, flatLine{PamLine: l, level: level})
			if l.Substack {
				first := len(out)
				rec(l.sub, level+1)
				out[first-1].subEnd = len(out)
				for j := first; j < len(out); j++ {
					if out[j].level == level+1 {
						out[j].end = len(out)
					}
				}
			}
		}
	}
	rec(lines, 0)
	for j := range out {
		if out[j].level == 0 {
			out[j].end = len(out)
		}
	}
	return out
}

func scanModules(lines []PamLine, res *StackResult) {
	for _, l := range lines {
		if l.Substack {
			scanModules(l.sub, res)
			continue
		}
		if !strings.HasSuffix(path.Base(l.rawModule), ".so") {
			// A name without ".so" is not one libpam loads as the code
			// reads it: not judged.
			if res.Unknown == "" {
				res.Unknown = l.Module
			}
		}
		if strings.Contains(l.rawModule, "/") && (path.Clean(l.rawModule) != l.rawModule || !systemModuleDir(path.Dir(l.rawModule))) {
			// A module outside the system's module folders is not one the
			// code knows, whatever its name (§11.1).
			if res.Unknown == "" {
				res.Unknown = l.Module
			}
		}
		switch classOf(l) {
		case classUnknown:
			if res.Unknown == "" {
				res.Unknown = l.Module
			}
		case classTimestamp:
			res.Timestamp = true
		}
		if l.Module == "pam_u2f" {
			res.U2f = true
			for _, a := range l.Args {
				if strings.HasPrefix(a, "conf=") && res.Unknown == "" {
					// A configuration file of its own is not read here.
					res.Unknown = l.Module
				}
			}
		}
		if l.Module == "pam_unix" {
			for _, a := range l.Args {
				// Any argument that starts with "null" (nullok, nullok_secure,
				// nullresetok, "[nullok]"...) counts, and so does one that
				// has it after a bracket: not judged by its exact form.
				if strings.HasPrefix(strings.TrimLeft(a, "[("), "null") {
					res.Nullok = true
				}
			}
		}
	}
}

// run walks the flattened lines and returns the set of ways the stack can
// end. A substack's lines are walked against the state of the lines
// before it: its `done` and `die` end only the substack, and its `reset`
// returns to the state at its start (the substack's own line is a marker,
// with no result of its own).
func (w *walker) run(lines []flatLine, rootokSucceeds bool) (map[outcome]bool, error) {
	finals := map[outcome]bool{}
	seen := map[wstate]bool{}
	var step func(s wstate) error
	finish := func(s wstate, forcedFail bool) {
		ok := !forcedFail && s.status == 1
		finals[outcome{success: ok, tainted: s.tainted}] = true
	}
	encode := func(status int, neg bool) uint8 {
		v := uint8(8 | status)
		if neg {
			v |= 4
		}
		return v
	}
	step = func(s wstate) error {
		if s.pc >= len(lines) {
			finish(s, false)
			return nil
		}
		if seen[s] {
			return nil
		}
		seen[s] = true
		l := lines[s.pc]
		if l.Substack {
			ns := s
			ns.pc++
			if l.level+1 < len(ns.saved) {
				ns.saved[l.level+1] = encode(s.status, s.neg)
			}
			return step(ns)
		}
		type modResult struct{ success, ignore, tainted bool }
		var mods []modResult // what the line's module may return
		switch classOf(l.PamLine) {
		case classPermit:
			// Any module may fail to load (not installed: MODULE_UNKNOWN),
			// and then the line's failure actions apply, whatever the
			// type's leading "-" says (it only silences the log).
			mods = []modResult{{success: true}, {success: false}}
		case classDeny:
			mods = []modResult{{success: false}}
		case classRootok:
			mods = []modResult{{success: rootokSucceeds}}
			if rootokSucceeds {
				mods = append(mods, modResult{success: false})
			}
		case classTimestamp:
			mods = []modResult{{success: false}}
		case classDecider:
			mods = []modResult{{success: true, tainted: true}, {success: false}}
			// pam_unix's authentication never returns PAM_IGNORE; the
			// other modules that ask for a factor can (pam_sss with
			// ignore_unknown_user, for one) (chosen; not in the spec).
			if l.Module != "pam_unix" {
				mods = append(mods, modResult{ignore: true})
			}
		case classBoth:
			mods = []modResult{{success: true}, {success: false}, {ignore: true}}
		default:
			if w.res.Unknown == "" {
				w.res.Unknown = l.Module
			}
			return fmt.Errorf("unknown PAM module")
		}
		type next struct {
			a   action
			ok  bool // the module result
			ign bool // the module returned PAM_IGNORE
			t   bool
		}
		var nexts []next
		for _, m := range mods {
			switch {
			case m.ignore:
				nexts = append(nexts, next{l.ign, false, true, m.tainted})
			case m.success:
				nexts = append(nexts, next{l.succ, true, false, m.tainted})
			default:
				for _, a := range l.fail {
					nexts = append(nexts, next{a, false, false, m.tainted})
				}
			}
		}
		for _, n := range nexts {
			ns := s
			ns.pc, ns.tainted = s.pc+1, s.tainted || n.t
			result := 2
			if n.ok {
				result = 1
			}
			okRule := func() int {
				if ns.status == 2 {
					return 2
				}
				return result
			}
			switch n.a.kind {
			case actIgnore:
			case actOK:
				// PAM_IGNORE under ok or done: what the library does with
				// it is not settled here, so the stack is not judged (not
				// checked, chosen; not in the spec).
				if n.ign {
					return errPamIgnore
				}
				ns.status = okRule()
			case actDone:
				if n.ign {
					return errPamIgnore
				}
				ns.status = okRule()
				if !ns.neg {
					if l.level == 0 {
						finish(ns, false)
						continue
					}
					// Only the substack ends.
					ns.pc = l.end
				}
				// Linux-PAM: with a negative impression `done` is only
				// `ok`: the stack goes on, and a later `reset` can still
				// reach success.
			case actBad:
				ns.status, ns.neg = 2, true
			case actDie:
				if l.level == 0 {
					finish(wstate{status: 2, tainted: ns.tainted}, true)
					continue
				}
				ns.status, ns.neg, ns.pc = 2, true, l.end
			case actReset:
				ns.status, ns.neg = 0, false
				if l.level > 0 && l.level < len(ns.saved) && ns.saved[l.level]&8 != 0 {
					v := ns.saved[l.level]
					ns.status, ns.neg = int(v&3), v&4 != 0
				}
			case actJump:
				// Linux-PAM's pam_authenticate leaves the impression and
				// the status as they were and only skips modules; a
				// substack counts as one module however many lines it
				// has. A jump past the end of the stack fails it, as in
				// Linux-PAM; past the end of a substack it is not judged
				// (chosen; not in the spec).
				pos := s.pc + 1
				out := false
				for i := 0; i < n.a.n; i++ {
					if pos >= l.end {
						out = true
						break
					}
					if lines[pos].Substack {
						pos = lines[pos].subEnd
					} else {
						pos++
					}
				}
				if out {
					if l.level == 0 {
						finish(wstate{status: 2, tainted: ns.tainted}, true)
						continue
					}
					return errPamJump
				}
				ns.pc = pos
			}
			if err := step(ns); err != nil {
				return err
			}
		}
		return nil
	}
	if err := step(wstate{}); err != nil {
		return nil, err
	}
	return finals, nil
}

// DebianLibpam says whether an os-release text names Debian or Ubuntu in
// ID: the libpam of those carries Debian's patch for `@include`, which no
// other libpam knows (there the line is one module that always fails). ID
// alone is read (chosen; not in the spec): a distribution that only names
// debian in ID_LIKE may build its own libpam, and is not judged. An
// unreadable or empty text says no.
func DebianLibpam(osRelease string) bool {
	debian := false
	for _, l := range strings.Split(osRelease, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if ok && k == "ID" {
			// The last assignment wins, as when the file is sourced.
			v = strings.Trim(v, "\"'")
			debian = v == "debian" || v == "ubuntu"
		}
	}
	return debian
}
