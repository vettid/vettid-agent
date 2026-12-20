//go:build linux

package checker

// The package check's part of the policy check (AGENT-LINUX-RUNTIME §11.4,
// "Which default"): which files it covers, and what each verdict does to the
// policy part of admin.json. PackagePolicy lifts only this part of what
// UnbuiltPolicy leaves as external:policycheck; the subgid scan, nsswitch's
// and the member's service-manager subject stay unbuilt, so the code stays
// and the part is never clear.

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path"
	"sort"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/admincheck"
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
	CodePkgCanceled    = "pkg_canceled"      // the wait for the lock was canceled
)

// NewPkgChecker is the production package check: dpkg only until the rpm and
// pacman backends are built.
func NewPkgChecker() *PkgChecker {
	return &PkgChecker{Backends: []PkgBackend{NewDpkg()}, Polkitd: PolkitdPrograms}
}

// HelperPrograms are the allowed helper programs of §11.4: each program on
// the `exec.path` allowlist, each allowed with an action's id, and the
// helpers allowed under a gate (the lists admincheck holds). Sorted.
func HelperPrograms() []string {
	set := map[string]bool{}
	for p := range admincheck.ExecPathAllow {
		set[p] = true
	}
	for _, p := range admincheck.ExecActionPaths() {
		set[p] = true
	}
	for p := range admincheck.ExecPathIf {
		set[p] = true
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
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
// It reads each text piece of a default on its own and the last valid piece
// wins, so a comment, CDATA or an entity inside the text can make polkitd
// read "yes" where one reading of the whole says otherwise; a prefixed
// element is an unknown one to it. This code does not emulate that: it
// refuses what is unusual (below) and counts such a file as having a yes.
// internal/checker/testdata/policy_diff holds a script that runs polkit's
// logic over a corpus, and a test that this never says "no" where it says
// "yes".
var polkitChildren = map[string]map[string]bool{
	"":             {"policyconfig": true},
	"policyconfig": {"action": true, "vendor": true, "vendor_url": true, "icon_name": true},
	"action":       {"defaults": true, "description": true, "message": true, "vendor": true, "vendor_url": true, "icon_name": true, "annotate": true},
	"defaults":     {"allow_any": true, "allow_inactive": true, "allow_active": true},
}

// policyHasYes says whether the `.policy` file's defaults include yes for
// any kind of subject in an action that doesn't refuse whatever its
// defaults (§11.4). It says yes (never less than polkitd) when the file
// can't be parsed, or when an action holds a comment, a processing
// instruction, CDATA, a character or entity reference in a text, a prefixed
// name, an element polkit doesn't know there, or an attribute list other
// than polkit's (chosen; not in the spec): polkitd's reader may take what
// this one does not.
func policyHasYes(content []byte) bool {
	dec := xml.NewDecoder(bytes.NewReader(content))
	dec.Strict = true
	dec.Entity = nil
	type frame struct {
		name string // "" for an unknown element, else polkit's element name
		raw  xml.Name
	}
	var (
		stack  []frame
		inAct  int // depth of the open action, 0 if none
		cur    *admincheck.Action
		annKey string
		text   strings.Builder
		yes    bool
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
			return ""
		}
		return stack[len(stack)-1].name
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
			if inAct > 0 {
				return true
			}
		case xml.StartElement:
			name := t.Name.Local
			known := t.Name.Space == "" && polkitChildren[parent()][name]
			if known {
				switch {
				case name == "action" && !(len(t.Attr) == 1 && t.Attr[0].Name.Space == "" && t.Attr[0].Name.Local == "id"),
					name == "annotate" && !(len(t.Attr) == 1 && t.Attr[0].Name.Space == "" && t.Attr[0].Name.Local == "key"),
					(name == "vendor" || name == "vendor_url" || name == "icon_name") && len(t.Attr) != 0:
					known = false // polkit stops the parser or skips it
					if inAct > 0 || name == "action" {
						return true
					}
				}
			}
			if !known && inAct > 0 {
				return true // an element polkit doesn't know here, or a prefixed one
			}
			f := frame{raw: t.Name}
			if known {
				f.name = name
			}
			stack = append(stack, f)
			text.Reset()
			switch {
			case known && name == "action":
				flush()
				inAct = len(stack)
				cur = &admincheck.Action{}
				cur.ID = t.Attr[0].Value
			case known && name == "annotate":
				annKey = t.Attr[0].Value
			}
		case xml.CharData:
			if inAct > 0 && (bytes.IndexByte(raw, '&') >= 0 || bytes.Contains(raw, []byte("<![CDATA["))) {
				return true
			}
			text.Write(t)
		case xml.EndElement:
			if len(stack) == 0 || stack[len(stack)-1].raw != t.Name {
				return true // not well formed
			}
			f := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			v := strings.TrimSpace(text.String())
			text.Reset()
			switch f.name {
			case "allow_any", "allow_inactive", "allow_active":
				if cur != nil && parent() == "defaults" {
					d := admincheck.Default(v)
					switch f.name {
					case "allow_any":
						cur.Any = d
					case "allow_inactive":
						cur.Inactive = d
					default:
						cur.Active = d
					}
				}
			case "annotate":
				if cur != nil {
					switch annKey {
					case "org.freedesktop.policykit.exec.path":
						cur.ExecPath = v
					case "org.freedesktop.policykit.exec.argv1":
						cur.ExecArgv1 = v
					}
				}
				annKey = ""
			case "action":
				flush()
				inAct = 0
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

// PackagePolicy is base (UnbuiltPolicy) with the package check's part built:
// it checks every `.policy` file of the actions folders (§11.4: those whose
// defaults include yes) and every allowed helper program against the
// package database, records the digests and links of those that pass in
// "files", and says what the rest mean. "external:policycheck" stays in the
// part's not-checked codes, as three parts of the policy check are still not
// built. A check that can't be made (the lock, the manager, the database)
// adds one code for it and records no files.
//
// This is the one code path of the package check: `install`, the elevated
// `status` and the policy-check oneshot all call it (§11.4), so they judge
// alike.
func (c *PkgChecker) PackagePolicy(base func(context.Context) AdminPolicy, in Inputs, helpers []string) func(context.Context) AdminPolicy {
	return func(ctx context.Context) AdminPolicy {
		p := base(ctx)
		var inputs []PkgInput
		for _, dir := range actionsDirs(in) {
			ents, err := os.ReadDir(c.real(dir))
			if err != nil {
				// only a folder that is not there is nothing; one that is a
				// file, or can't be listed, is a doubt (a partial listing
				// is still checked)
				if !errors.Is(err, unix.ENOENT) {
					p.NotChecked = append(p.NotChecked, CodePkgFolder)
				}
			}
			for _, e := range ents {
				if strings.HasSuffix(e.Name(), ".policy") && !e.IsDir() {
					inputs = append(inputs, PkgInput{Path: path.Join(dir, e.Name()), Kind: PkgPolicy, Keep: true})
				}
			}
		}
		for _, h := range helpers {
			inputs = append(inputs, PkgInput{Path: h, Kind: PkgHelper})
		}
		_, files, err := c.Check(ctx, inputs)
		if err != nil {
			p.NotChecked = append(p.NotChecked, pkgErrCode(err))
			return p
		}
		kept := files[:0:0]
		for _, f := range files {
			switch f.Kind {
			case PkgHelper:
				kept = append(kept, f)
				if f.Status != PkgOK && f.Status != PkgAbsent {
					p.Reported = append(p.Reported, CodePkgHelper+":"+admincheck.Name(path.Base(f.Path)))
				}
				continue
			}
			// A `.policy` file that was read and holds no yes is not
			// checked; one that couldn't be read can't be told, and is.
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
			default:
				p.NotChecked = append(p.NotChecked, CodePkgFilePrefix+string(f.Status)+":"+name)
			}
		}
		p.Files = RecordsOf(kept)
		// Admin only where the format can hold it: D with its M (the base
		// sets both and they are kept as they are) and both digests made.
		// The format has an admin result hold reasons and no not-checked
		// code, and a not-checked one hold none of the member's reasons
		// (admincheck's outcome): so an admin result drops the not-checked
		// codes (the unbuilt parts among them), and where it can't be
		// recorded the reasons are replaced by external:policy_unrecordable
		// and the result stays not checked.
		if len(p.Admin) > 0 {
			if p.D != "" && p.M != "" && p.Subgid != "" && p.Nsswitch != "" {
				p.Result, p.NotChecked = ResultAdmin, nil
			} else {
				p.Admin = nil
				p.NotChecked = append(p.NotChecked, CodePolicyUnrecordable)
			}
		}
		return p
	}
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
	return CodePkgDatabase
}
