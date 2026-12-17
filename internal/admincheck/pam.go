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
	Module    string // the module's base name, without ".so"
	Args      []string
	Optional  bool // the type had a leading "-": the module may not be installed
	succ      action
	fail      []action
	sub       []PamLine // a substack's lines, after expansion
	rawModule string
}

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
	"authtok_lock_busy": true, "authtok_disable_aging": true, "try_again": true, "ignore": true,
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
	if n, err := strconv.Atoi(s); err == nil && n >= 0 && n < 1000 {
		return action{kind: actJump, n: n}, nil
	}
	return action{}, errPam
}

// parseControl gives the action for success and the actions a failure
// may take (every value named other than success, and default).
func parseControl(c string) (succ action, fail []action, err error) {
	switch c {
	case "required":
		return action{kind: actOK}, []action{{kind: actBad}}, nil
	case "requisite":
		return action{kind: actOK}, []action{{kind: actDie}}, nil
	case "sufficient":
		return action{kind: actDone}, []action{{kind: actIgnore}}, nil
	case "optional":
		return action{kind: actOK}, []action{{kind: actIgnore}}, nil
	}
	if !strings.HasPrefix(c, "[") || !strings.HasSuffix(c, "]") {
		return action{}, nil, errPam
	}
	def := action{kind: actBad}
	succ = def
	haveSucc := false
	var named []action
	for _, kv := range strings.Fields(c[1 : len(c)-1]) {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return action{}, nil, errPam
		}
		a, err := parseAction(v)
		if err != nil {
			return action{}, nil, err
		}
		switch {
		case k == "default":
			def = a
		case k == "success":
			succ, haveSucc = a, true
		case failureValues[k]:
			named = append(named, a)
		default:
			return action{}, nil, errPam
		}
	}
	if !haveSucc {
		succ = def
	}
	fail = append(named, def)
	return succ, fail, nil
}

// ParsePam reads the `auth` lines of one file.
func ParsePam(text string) ([]PamLine, error) {
	text = strings.ReplaceAll(text, "\\\n", " ")
	var out []PamLine
	for _, raw := range strings.Split(text, "\n") {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if strings.IndexByte(l, 0) >= 0 {
			return nil, errPam
		}
		if rest, ok := strings.CutPrefix(l, "@include"); ok {
			f := strings.Fields(rest)
			if len(f) != 1 {
				return nil, errPam
			}
			out = append(out, PamLine{Include: f[0]})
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
		line := PamLine{Optional: opt}
		switch f[1] {
		case "include", "substack":
			if len(f) != 3 {
				return nil, errPam
			}
			line.Include, line.Substack = f[2], f[1] == "substack"
			// The substack's result is counted as one module's, with the
			// actions of `required` (chosen; not in the spec: the manual
			// says only that it counts as one module).
			line.succ, line.fail, _ = parseControl("required")
		default:
			line.succ, line.fail, err = parseControl(f[1])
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
// /usr/lib/pam.d, else /usr/share/pam.d (§11.1).
type PamFiles func(name string) (text string, found bool, err error)

const maxPamDepth = 8

// expand reads a service's lines with each include inlined (a substack's
// lines kept as a unit).
func expand(files PamFiles, name string, depth int) ([]PamLine, error) {
	if depth > maxPamDepth {
		return nil, fmt.Errorf("PAM includes nest too deep")
	}
	if name == "" || strings.Contains(name, "/") || strings.HasPrefix(name, ".") {
		return nil, errPam
	}
	text, found, err := files(name)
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
	var out []PamLine
	for _, l := range lines {
		if l.Include == "" {
			out = append(out, l)
			continue
		}
		sub, err := expand(files, l.Include, depth+1)
		if err != nil {
			return nil, err
		}
		if l.Substack {
			out = append(out, PamLine{Substack: true, sub: sub, Include: l.Include, succ: l.succ, fail: l.fail})
			continue
		}
		out = append(out, sub...)
	}
	return out, nil
}

var errNoPamFile = errors.New("a PAM file is missing")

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
}

// WalkStack walks one service's stack. rootokSucceeds is true for
// polkit-1 (pam_rootok counts as always succeeding there; elsewhere it
// always fails for the member).
func WalkStack(files PamFiles, service string, rootokSucceeds bool) (StackResult, error) {
	lines, err := expand(files, service, 0)
	if err != nil {
		return StackResult{}, err
	}
	res := StackResult{}
	// Every line is looked at for modules the code does not know, whether
	// or not a path reaches it.
	scanModules(lines, &res)
	if res.Unknown != "" {
		return res, fmt.Errorf("unknown PAM module")
	}
	w := &walker{service: service, res: &res}
	outs, err := w.run(lines, rootokSucceeds, 0)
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

func scanModules(lines []PamLine, res *StackResult) {
	for _, l := range lines {
		if l.Substack {
			scanModules(l.sub, res)
			continue
		}
		if strings.Contains(l.rawModule, "/") && !systemModuleDir(path.Dir(l.rawModule)) {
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
		if l.Module == "pam_unix" {
			for _, a := range l.Args {
				if a == "nullok" || a == "nullok_secure" {
					res.Nullok = true
				}
			}
		}
	}
}

// run walks lines and returns the set of ways the stack can end.
func (w *walker) run(lines []PamLine, rootokSucceeds bool, depth int) (map[outcome]bool, error) {
	if depth > maxPamDepth {
		return nil, errPam
	}
	finals := map[outcome]bool{}
	seen := map[wstate]bool{}
	var step func(s wstate) error
	finish := func(s wstate, forcedFail bool) {
		ok := !forcedFail && s.status == 1
		finals[outcome{success: ok, tainted: s.tainted}] = true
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
		var mods []outcome // what the line's module may return
		if l.Substack {
			sub, err := w.run(l.sub, rootokSucceeds, depth+1)
			if err != nil {
				return err
			}
			for o := range sub {
				mods = append(mods, o)
			}
		} else {
			switch classOf(l) {
			case classPermit:
				mods = []outcome{{success: true}}
			case classDeny:
				mods = []outcome{{success: false}}
			case classRootok:
				mods = []outcome{{success: rootokSucceeds}}
			case classTimestamp:
				mods = []outcome{{success: false}}
			case classDecider:
				mods = []outcome{{success: true, tainted: true}, {success: false}}
			case classBoth:
				mods = []outcome{{success: true}, {success: false}}
			default:
				if w.res.Unknown == "" {
					w.res.Unknown = l.Module
				}
				return fmt.Errorf("unknown PAM module")
			}
		}
		type next struct {
			a  action
			ok bool // the module result
			t  bool
		}
		var nexts []next
		for _, m := range mods {
			if m.success {
				nexts = append(nexts, next{l.succ, true, m.tainted})
			} else {
				for _, a := range l.fail {
					nexts = append(nexts, next{a, false, m.tainted})
				}
			}
		}
		if l.Optional {
			// The module may not be installed: the line is then skipped.
			nexts = append(nexts, next{action{kind: actIgnore}, false, false})
		}
		for _, n := range nexts {
			ns := wstate{pc: s.pc + 1, status: s.status, neg: s.neg, tainted: s.tainted || n.t}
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
				ns.status = okRule()
			case actDone:
				ns.status = okRule()
				if !ns.neg {
					finish(ns, false)
					continue
				}
				// Linux-PAM: with a negative impression `done` is only
				// `ok`: the stack goes on, and a later `reset` can still
				// reach success.
			case actBad:
				ns.status, ns.neg = 2, true
			case actDie:
				finish(wstate{status: 2, tainted: ns.tainted}, true)
				continue
			case actReset:
				ns.status, ns.neg = 0, false
			case actJump:
				// Linux-PAM's pam_authenticate leaves the impression and
				// the status as they were and only skips modules.
				ns.pc += n.a.n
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
