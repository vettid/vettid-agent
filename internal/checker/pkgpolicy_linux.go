//go:build linux

package checker

// The package check's part of the policy check (AGENT-LINUX-RUNTIME §11.4,
// "Which default"): which files it covers, and what each verdict does to the
// policy part of admin.json, and with them whether the part is clear
// (decideClear). The subgid scan's verdict is the base's (PolicyBaseScan),
// kept as it is.

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/readlog"
)

// The codes of the package check (chosen; not in the spec, which gives the
// verdicts and not their codes; each is "<word>:<name>" with the file's own
// name, or the word alone, and never a path or a text from a file).
const (
	// Reasons the member is an administrator: a `.policy` file whose
	// defaults include yes, that no package owns or whose content the
	// package manager reports changed (§11.4: "counts likewise" as a grant).
	CodePkgUnowned = "polkit_unowned"
	CodePkgChanged = "polkit_changed"
	// A file in an actions folder named snap.* that no package owns: snapd
	// wrote it, perhaps, and its exception is not built yet.
	CodePkgSnap = "pkg_snap"
	// Could not check: the file's own word is "pkg_" and its status.
	CodePkgFilePrefix = "pkg_"
	// Reported: an allowed helper program that exists and is not owned and
	// unchanged, so the action it serves is "could not check" for the
	// helper at a run start (it finds no record for it).
	CodePkgHelper = "pkg_helper"
	// The check as a whole not made.
	CodePkgLocked      = "pkg_locked"        // the manager's lock stayed held
	CodePkgNoManager   = "pkg_no_manager"    // none owns polkitd's program
	CodePkgManyManager = "pkg_many_managers" // more than one does
	CodePkgDatabase    = "pkg_database"      // the database can't be read
	CodePkgFolder      = "pkg_actions"       // an actions folder can't be listed
	CodePkgUpdates     = "pkg_updates"       // /var/lib/dpkg/updates is not empty
	CodePkgCanceled    = "pkg_canceled"      // a package read's context ended (the pass's deadline is policycheck:deadline, and decided by the context)
)

// NewPkgChecker is the production package check: dpkg, pacman and rpm.
func NewPkgChecker() *PkgChecker {
	return &PkgChecker{Backends: []PkgBackend{NewDpkg(), NewPacman(), NewRpm()}, Polkitd: PolkitdPrograms}
}

// polkit's own parser (src/polkitbackend/polkitbackendactionpool.c, _start,
// _cdata and _end; read from polkit's source) knows exactly these elements,
// each only under its parent, and skips any other whole, with its content:
//
//	policyconfig: action (one attribute, id), vendor, vendor_url, icon_name
//	              (no attribute)
//	action:       defaults, description, message, vendor, vendor_url,
//	              icon_name (no attribute), annotate (one attribute, key)
//	defaults:     allow_any, allow_inactive, allow_active
//
// It reads each text piece of a default and of an annotate on its own (expat
// delivers a text in pieces, one for each line and around each reference),
// the last valid piece wins, and an empty element changes nothing. This code
// does not emulate that. The rule (chosen; not in the spec) is that a file
// "has a yes" unless every default and annotate text in it is plain:
//
//   - the text of allow_any, allow_inactive, allow_active and annotate is one
//     piece of character data (no child, comment, processing instruction,
//     CDATA, entity or character reference), not empty, equal to its trimmed
//     value, and holds no white space or control byte;
//   - each of the three defaults appears at most once in an action (so each
//     kind sits in one <defaults>);
//
// and, inside <defaults> and its children, inside <annotate>, and for an
// unknown or prefixed element directly in an <action>, there is no comment,
// processing instruction, CDATA, entity or character reference in a text,
// prefixed name or element polkit doesn't know there. Elsewhere (a
// description with an &amp;, a comment between elements) none of this
// counts. A file that can't be parsed, or is not well formed, has a yes.
// internal/checker/testdata/policy_diff holds a script that runs polkit's
// logic over a corpus, and tests (a corpus and a fuzzer) that this never
// says "no" where polkit loads a yes.
const polkitRoot = "^"

var polkitChildren = map[string]map[string]bool{
	polkitRoot:     {"policyconfig": true},
	"policyconfig": {"action": true, "vendor": true, "vendor_url": true, "icon_name": true},
	"action":       {"defaults": true, "description": true, "message": true, "vendor": true, "vendor_url": true, "icon_name": true, "annotate": true},
	"defaults":     {"allow_any": true, "allow_inactive": true, "allow_active": true},
}

// plainPiece: one non-empty piece with no white space or control byte, so
// expat delivers it whole and it equals its trimmed value.
func plainPiece(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

// policyHasYes says whether the `.policy` file's defaults include yes for
// any kind of subject in an action that doesn't refuse whatever its
// defaults (§11.4), by the rule above.
func policyHasYes(content []byte) bool {
	dec := xml.NewDecoder(bytes.NewReader(content))
	dec.Strict = true
	dec.Entity = nil
	type frame struct {
		name string // "?" for an unknown element, else polkit's element name
		raw  xml.Name
	}
	var (
		stack  []frame
		inAct  bool
		cur    *admincheck.Action
		seen   map[string]int // allow_* elements met in this action
		annKey string
		// the leaf (allow_* or annotate) being read: its text pieces and
		// whether anything else is in it
		leaf       string
		leafPieces int
		leafText   string
		yes        bool
	)
	flush := func() {
		if cur != nil && !admincheck.AlwaysRefuses(*cur) &&
			(cur.Any == admincheck.Yes || cur.Inactive == admincheck.Yes || cur.Active == admincheck.Yes) {
			yes = true
		}
		cur = nil
	}
	parent := func() string {
		if len(stack) == 0 {
			return polkitRoot
		}
		return stack[len(stack)-1].name
	}
	// inside says whether a defaults or an annotate is open
	inside := func() bool {
		for _, f := range stack {
			if f.name == "defaults" || f.name == "annotate" {
				return true
			}
		}
		return false
	}
	for {
		off0 := dec.InputOffset()
		tok, err := dec.RawToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return true
		}
		raw := content[off0:dec.InputOffset()]
		switch t := tok.(type) {
		case xml.Comment, xml.ProcInst, xml.Directive:
			if inAct && inside() {
				return true
			}
		case xml.StartElement:
			name := t.Name.Local
			known := t.Name.Space == "" && polkitChildren[parent()][name]
			if known {
				switch {
				case name == "action" && !(len(t.Attr) == 1 && t.Attr[0].Name.Space == "" && t.Attr[0].Name.Local == "id"),
					name == "annotate" && !(len(t.Attr) == 1 && t.Attr[0].Name.Space == "" && t.Attr[0].Name.Local == "key"):
					return true // polkit stops the parser
				case (name == "vendor" || name == "vendor_url" || name == "icon_name") && len(t.Attr) != 0:
					known = false // polkit skips it
				}
			}
			if !known && inAct && (inside() || parent() == "action") {
				return true // unknown or prefixed where it matters
			}
			if leaf != "" { // anything inside a leaf besides its text
				return true
			}
			f := frame{raw: t.Name, name: "?"}
			if known {
				f.name = name
			}
			stack = append(stack, f)
			switch {
			case known && name == "action":
				flush()
				inAct = true
				cur = &admincheck.Action{ID: t.Attr[0].Value}
				seen = map[string]int{}
			case known && name == "annotate":
				annKey = t.Attr[0].Value
				leaf, leafPieces, leafText = "annotate", 0, ""
			case known && (name == "allow_any" || name == "allow_inactive" || name == "allow_active"):
				if seen[name]++; seen[name] > 1 {
					return true // a kind twice in an action
				}
				leaf, leafPieces, leafText = name, 0, ""
			}
		case xml.CharData:
			if inAct && inside() && (bytes.IndexByte(raw, '&') >= 0 || bytes.Contains(raw, []byte("<![CDATA["))) {
				return true
			}
			if leaf != "" {
				leafPieces++
				leafText = string(t)
			}
		case xml.EndElement:
			if len(stack) == 0 || stack[len(stack)-1].raw != t.Name {
				return true // not well formed
			}
			f := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if f.name == leaf && leaf != "" {
				if leafPieces != 1 || !plainPiece(leafText) {
					return true // not plain text
				}
				switch leaf {
				case "annotate":
					switch annKey {
					case "org.freedesktop.policykit.exec.path":
						cur.ExecPath = leafText
					case "org.freedesktop.policykit.exec.argv1":
						cur.ExecArgv1 = leafText
					}
					annKey = ""
				case "allow_any":
					cur.Any = admincheck.Default(leafText)
				case "allow_inactive":
					cur.Inactive = admincheck.Default(leafText)
				default:
					cur.Active = admincheck.Default(leafText)
				}
				leaf = ""
			}
			if f.name == "action" {
				flush()
				inAct = false
			}
		}
	}
	if len(stack) != 0 {
		return true
	}
	flush()
	return yes
}

// actionsDirs are the `actions` folders among the inputs.
func actionsDirs(in Inputs) []string {
	var out []string
	for _, i := range in.Inputs {
		if strings.HasSuffix(i.Label, ".actions") {
			out = append(out, i.Path)
		}
	}
	return out
}

// PackagePolicy is base (PolicyBase) with the package check's part built:
// it checks every `.policy` file of the actions folders (§11.4: those whose
// defaults include yes) and every allowed helper program against the
// package database, records the digests and links of those that pass in
// "files", and says what the rest mean, and whether the part is clear
// (decideClear). A check that can't be made (the lock, the manager, the database)
// adds one code for it and records no files.
//
// This is the package check as one function over a base. Only tests call
// it today: the policy-check oneshot goes through PassEnv (Round and Apply),
// and `install` and the elevated `status` are to call the same code (§11.4),
// so that they judge alike.
func (c *PkgChecker) PackagePolicy(base func(context.Context) AdminPolicy, in Inputs, helpers []string) func(context.Context) AdminPolicy {
	return func(ctx context.Context) AdminPolicy {
		p := base(ctx)
		if ctx.Err() != nil {
			return NotCheckedPolicy(CodePolicyDeadline)
		}
		return c.PackageRound(ctx, in, helpers).Apply(ctx, p)
	}
}

// PkgRound is one reading of the package records: the `.policy` files and
// the helper programs checked against the database, once, for every pairing
// of the pass (§11.4: "the package check is made once for all of them").
// Apply puts its findings on one pairing's part.
type PkgRound struct {
	c         *PkgChecker
	folderErr bool // an actions folder couldn't be listed
	files     []PkgFile
	err       error // the check as a whole not made
	ended     bool  // the context had ended when the round was done
}

// Whole says the check as a whole was not made (the lock, no package manager,
// a database that can't be read): its result is the same for every pairing
// and is recorded at once, with no second round (§11.4).
func (r *PkgRound) Whole() bool { return r.err != nil && !r.ended }

// PackageRound reads the package records for the `.policy` files of the
// actions folders and the helper programs, once.
func (c *PkgChecker) PackageRound(ctx context.Context, in Inputs, helpers []string) *PkgRound {
	r := &PkgRound{c: c}
	ended := func() bool { return ctx.Err() != nil }
	stage := func(s string) {
		if c.stageHook != nil {
			c.stageHook(s)
		}
	}
	var inputs []PkgInput
	// A chain of links is followed only through the actions folders (and the
	// one step in /etc/alternatives): no rules.d folder holds a `.policy`
	// file that polkit reads.
	linkDirs := actionsDirs(in)
	for _, dir := range actionsDirs(in) {
		stage("folder")
		if ended() {
			r.ended = true
			return r
		}
		readlog.Dir(c.real(dir))
		ents, err := os.ReadDir(c.real(dir))
		if err != nil {
			// only a folder that is not there is nothing; one that is a
			// file, or can't be listed, is a doubt (a partial listing
			// is still checked)
			if !errors.Is(err, unix.ENOENT) {
				r.folderErr = true
			}
		}
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".policy") && !e.IsDir() {
				inputs = append(inputs, PkgInput{Path: path.Join(dir, e.Name()), Kind: PkgPolicy, Keep: true, LinkDirs: linkDirs})
			}
		}
	}
	for _, h := range helpers {
		inputs = append(inputs, PkgInput{Path: h, Kind: PkgHelper})
	}
	_, r.files, r.err = c.Check(ctx, inputs)
	stage("checked")
	r.ended = ended()
	return r
}

// Apply is p, the pairing's own parts, with the round's findings: what each
// verdict does to the part. A round or a context that has ended is the
// deadline's result and holds nothing: the context is asked after each step
// and decides, never the codes.
func (r *PkgRound) Apply(ctx context.Context, p AdminPolicy) AdminPolicy {
	c := r.c
	ended := func() bool { return ctx.Err() != nil }
	stage := func(s string) {
		if c.stageHook != nil {
			c.stageHook(s)
		}
	}
	if r.ended || ended() {
		return NotCheckedPolicy(CodePolicyDeadline)
	}
	// The part's detail belongs to one code, and admin.json's format pairs it
	// with either of two (the reach of a rule, the place of a link outside),
	// so a detail is written only together with the code it describes. The
	// rule: the detail is the first code's that has one. A detail that came
	// with the part is the rule-reach one and stands only beside that code (it
	// is dropped otherwise, as the format would pair it with another code);
	// the place of a link outside is written only where that code is not in
	// the part, so a rule-reach code with no detail never carries it.
	reaches := slices.Contains(p.NotChecked, CodePolicyRuleReachesProcess)
	if !reaches {
		p.Detail = ""
	}
	if r.folderErr {
		p.NotChecked = append(p.NotChecked, CodePkgFolder)
	}
	if r.err != nil {
		code := pkgErrCode(r.err)
		p.NotChecked = append(p.NotChecked, code)
		// The lock file of pkg_locked is the detail only where no other
		// code has one: the order of precedence is the rule-reach detail
		// (kept above, with its code), then the place of a link outside
		// (not reached here, the round gave an error), then the lock file.
		// The file is one of PkgLockFiles, else none.
		if code == CodePkgLocked && !reaches {
			p.Detail = PkgLockDetail(pkgLockedFile(r.err))
		}
		return p
	}
	{
		kept := r.files[:0:0]
		for _, f := range r.files {
			switch f.Kind {
			case PkgHelper:
				kept = append(kept, f)
				if f.Status != PkgOK && f.Status != PkgAbsent {
					p.Reported = append(p.Reported, CodePkgHelper+":"+admincheck.Name(path.Base(f.Path)))
				}
				continue
			}
			// A `.policy` file that was read and holds no yes is not
			// checked, wherever its chain leads; one that couldn't be read
			// can't be told, and is. A file outside the watched folders is
			// read for this and gets no record in Files, but its content is
			// in the digest D (the digester follows each link to the file,
			// wherever it is), so a yes written into it later changes D,
			// which the helper compares at each run's start: the skip
			// depends on that.
			if f.Content != nil && !policyHasYes(f.Content) {
				continue
			}
			kept = append(kept, f)
			name := admincheck.Name(path.Base(f.Path))
			switch f.Status {
			case PkgOK, PkgAbsent:
			case PkgUnowned:
				// Until snapd's exception (a file snapd wrote for a snap
				// installed now, §11.4; a later part) is built, such a
				// file is "could not check", not a grant (chosen; not in
				// the spec).
				if strings.HasPrefix(path.Base(f.Path), "snap.") {
					p.NotChecked = append(p.NotChecked, CodePkgSnap+":"+name)
					break
				}
				p.Admin = append(p.Admin, CodePkgUnowned+":"+name)
			case PkgChanged:
				p.Admin = append(p.Admin, CodePkgChanged+":"+name)
			case PkgLinkOutside:
				p.NotChecked = append(p.NotChecked, CodePkgLinkOutside)
				if p.Detail == "" && !reaches { // the first code's detail stands
					p.Detail = SafeDetail(f.Detail)
				}
			default:
				p.NotChecked = append(p.NotChecked, CodePkgFilePrefix+string(f.Status)+":"+name)
			}
		}
		stage("reduced")
		if ended() {
			return NotCheckedPolicy(CodePolicyDeadline)
		}
		p.Files = RecordsOf(kept)
	}
	stage("recorded")
	if ended() {
		return NotCheckedPolicy(CodePolicyDeadline)
	}
	// Admin only where the format can hold it: D with its M (the base
	// sets both and they are kept as they are) and both digests made.
	// The format has an admin result hold reasons and no not-checked
	// code, and a not-checked one hold none of the member's reasons
	// (admincheck's outcome): so an admin result drops the not-checked
	// codes, and where it can't be
	// recorded the reasons are replaced by external:policy_unrecordable
	// and the result stays not checked.
	if len(p.Admin) > 0 {
		if p.D != "" && p.M != "" && p.Subgid != "" && p.Nsswitch != "" {
			p.Result, p.NotChecked, p.Detail = ResultAdmin, nil, ""
		} else {
			p.Admin = nil
			p.NotChecked = append(p.NotChecked, CodePolicyUnrecordable)
		}
		return p
	}
	return decideClear(p)
}

// decideClear is the one place that makes a policy part clear (§11.4). p is
// the part after the package check, with no member's admin reason (Apply
// returns those before it). The part is clear only if every one of these
// holds:
//
//  1. no not-checked code is in it: nothing the base or the package check
//     could not read, and no code of a package check that was not made (the
//     lock, the manager, the database, a folder) or of a file that could not
//     be judged;
//  2. no admin reason is in it;
//  3. the scan of polkit's rules was completed and bound to D and M, both in
//     the part: it was read between two readings of D and M that agreed (the
//     base's scanRulesAround), and its verdict and reason are a pair of the
//     closed list (AdminRules.StandsInClear): "none" (recorded with no
//     reason), "found" with absence_grant or early_return, and "undecided" with
//     a reason about the content of a fully read file. The verdict stands as
//     it is recorded (the run start gives the exact group rule for the last
//     two, §11.4). A scan that was not read, has no digest, whose files
//     changed, that was canceled, never set or failed itself, one with a file
//     or folder it could not read or trust, and a reason not on the list,
//     does not stand;
//  4. no rules file can reach the process: the code
//     CodePolicyRuleReachesProcess, with its detail, is not in the part (the
//     base writes it from the same scan; a file that is untrusted, gone,
//     unreadable or too large is one of them);
//  5. the subgid scan is clean, bound to the subgid and nsswitch digests in
//     the part (the scan is then not undecided or an overlap);
//  6. D, M, the subgid, nsswitch and group sources' digests are all in the
//     part (the format holds an empty digest only in a not-checked part);
//  7. the agent's build is recorded (non-empty, and one the format takes);
//  8. the round it comes from did not end early (Apply returns the
//     deadline's part first). A detail goes only with a not-checked code, so
//     a clear part holds none.
//
// The boot stamps are not decided here: the writer sets them, and a part
// whose stamps could not be made is written not checked with CodePolicyStamp
// (AdminWriter.WritePolicy).
//
// A part that fails any of them is "not checked". If nothing else in it names
// why (condition 1), the first failed condition among 3, 5 and 6 adds its code
// (CodePolicyRules, CodePolicyScan, CodePolicyDigests), so that a part that
// is not clear always has one; the build adds CodePolicyBuild whenever it
// is not recorded. A rules verdict or scan without the digests it is bound
// to is made undecided first. Two checks that both say clear are what
// AgreePolicy compares (and the build with them), and the helper's own hold
// (external:policycheck, run helper) is not decided here. The build is named
// only in the parts that come through here: the parts for the deadline, a
// config that can't be read, a disagreement between rounds or a read that
// changed hold none.
func decideClear(p AdminPolicy) AdminPolicy {
	if len(p.Admin) != 0 { // not reached from Apply, which keeps such a part admin
		p.Result = ResultNotChecked
		return p
	}
	// A verdict is bound to the digests it was read under (the format holds
	// one only beside them), so one without them is undecided.
	if (p.D == "" || p.M == "") && p.Rules.Verdict != RulesUndecided {
		p.Rules = UndecidedRules(RulesReasonNoDigest)
	}
	if (p.Subgid == "" || p.Nsswitch == "") && p.Scan.Verdict != ScanUndecided {
		p.Scan = UndecidedScan(ScanReasonNoDigest)
	}
	reaches := slices.Contains(p.NotChecked, CodePolicyRuleReachesProcess)
	if len(p.NotChecked) == 0 {
		switch {
		case !p.Rules.StandsInClear() || p.D == "" || p.M == "":
			p.NotChecked = append(p.NotChecked, CodePolicyRules)
		case p.Scan.Verdict != ScanClean:
			p.NotChecked = append(p.NotChecked, CodePolicyScan)
		case p.Subgid == "" || p.Nsswitch == "" || p.GroupSrc == "":
			p.NotChecked = append(p.NotChecked, CodePolicyDigests)
		}
	}
	if !validBuild(p.Build) {
		p.Build = "" // a text the format does not take is not written
		p.NotChecked = append(p.NotChecked, CodePolicyBuild)
	}
	if len(p.NotChecked) != 0 || reaches {
		p.Result = ResultNotChecked
		return p
	}
	p.Result, p.Detail = ResultClear, ""
	return p
}

func pkgErrCode(err error) string {
	switch {
	case errors.Is(err, ErrPkgLocked):
		return CodePkgLocked
	case errors.Is(err, ErrPkgUpdates):
		return CodePkgUpdates
	case errors.Is(err, ErrPkgNoManager):
		return CodePkgNoManager
	case errors.Is(err, ErrPkgManyManager):
		return CodePkgManyManager
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return CodePkgCanceled
	}
	var ee *PkgEntryError
	if errors.As(err, &ee) { // a damaged entry of the local database, named
		return CodePkgDatabase + ":" + admincheck.Name(ee.Entry)
	}
	return CodePkgDatabase
}
