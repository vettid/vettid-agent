// Package polkitscan reads polkit's JavaScript rules and decides, soundly,
// whether any rule might grant something on the ABSENCE of a group
// (AGENT-LINUX-RUNTIME §11.4: polkit 124 and later judge a bus caller by
// the groups its process holds, so a process holding fewer groups than the
// group database gives can only get more if a rule grants on a group's
// absence).
//
// The answer is one of three: None (no rule grants on absence, proved),
// Found (a rule clearly does), Undecided (the scan can't tell). The scan is
// a closed whitelist, incomplete but sound: whatever it doesn't fully
// understand is Undecided, never None, but for a short table of exact stock
// files, each accepted by the sha256 of its whole content after a reader went
// through it (listed.go). The grammar is in strict.go; the
// folders and the order polkit reads them in are in source.go.
//
// Reasons are fixed codes, never text from a file.
package polkitscan

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

// Verdict is the answer of a scan.
type Verdict string

const (
	// None: no rule grants on a group's absence.
	None Verdict = "none"
	// Found: a rule clearly grants on a group's absence.
	Found Verdict = "found"
	// Undecided: the scan can't tell.
	Undecided Verdict = "undecided"
)

// Reason is a fixed code that says why; it never holds text of a file.
type Reason string

const (
	ReasonClear        Reason = "polkitscan:clear"          // None: every rule is in the whitelist
	ReasonOwnFile      Reason = "polkitscan:own_file"       // None: this tool's own rules file, exactly
	ReasonNotLoaded    Reason = "polkitscan:not_loaded"     // None: polkit reads only names ending in ".rules"
	ReasonAbsence      Reason = "polkitscan:absence_grant"  // Found: YES under a negated group predicate
	ReasonEarlyReturn  Reason = "polkitscan:early_return"   // Found: a non-YES return under a group, then a YES
	ReasonParse        Reason = "polkitscan:parse"          // Undecided: not in the grammar
	ReasonUnterminated Reason = "polkitscan:unterminated"   // Undecided: a string or comment that doesn't end
	ReasonTemplate     Reason = "polkitscan:template"       // Undecided: a template literal
	ReasonRegex        Reason = "polkitscan:regex"          // Undecided: a regular expression (or a division)
	ReasonEscape       Reason = "polkitscan:escape"         // Undecided: an escape in an identifier, or in a group name
	ReasonHTMLComment  Reason = "polkitscan:html_comment"   // Undecided: "<!--" or "-->" outside a string or comment
	ReasonEncoding     Reason = "polkitscan:encoding"       // Undecided: not valid UTF-8 (the engine reads overlong forms as other characters), or a U+2028/9 in a string
	ReasonGone         Reason = "polkitscan:gone"           // Undecided: a listed file gone before it was read (polkitd may still hold its rules)
	ReasonUntrusted    Reason = "polkitscan:untrusted"      // Undecided: a rules file (or a link's target) not owned by root, or writable by group or other
	ReasonUnicode      Reason = "polkitscan:unicode"        // Undecided: a character outside ASCII outside a string or comment
	ReasonUnknownToken Reason = "polkitscan:unknown_token"  // Undecided: a token not in the whitelist
	ReasonUnknownCall  Reason = "polkitscan:unknown_call"   // Undecided: a call that is not a known polkit API
	ReasonEval         Reason = "polkitscan:eval"           // Undecided: eval, Function, or the like
	ReasonAlias        Reason = "polkitscan:alias"          // Undecided: a variable, or the parameter used as a value
	ReasonLoop         Reason = "polkitscan:loop"           // Undecided: a loop
	ReasonHelper       Reason = "polkitscan:helper"         // Undecided: a helper function, or a rule not written as a literal function
	ReasonComputed     Reason = "polkitscan:computed"       // Undecided: a computed property
	ReasonGroupName    Reason = "polkitscan:group_name"     // Undecided: a group name that is not a string literal
	ReasonNegGroup     Reason = "polkitscan:neg_group"      // Undecided: a negated group predicate
	ReasonNonYesGroup  Reason = "polkitscan:nonyes_group"   // Undecided: a non-YES return under a group condition
	ReasonAdminGroup   Reason = "polkitscan:admin_group"    // Undecided: a group predicate in an admin rule
	ReasonReturnLine   Reason = "polkitscan:return_newline" // Undecided: a line break after return
	ReasonDeep         Reason = "polkitscan:deep"           // Undecided: nested too deeply
	ReasonTooLarge     Reason = "polkitscan:too_large"      // Undecided: a file over MaxFileSize, or more than MaxTotal bytes
	ReasonTooMany      Reason = "polkitscan:too_many"       // Undecided: more than MaxFiles files, or a folder with more entries
	ReasonNotRegular   Reason = "polkitscan:not_regular"    // Undecided: a rules file that is not a regular file
	ReasonSymlink      Reason = "polkitscan:symlink"        // Undecided: a link where a folder or file should be
	ReasonRead         Reason = "polkitscan:read"           // Undecided: a folder or file could not be read
	ReasonInternal     Reason = "polkitscan:internal"       // Undecided: the scan itself failed
)

// The bounds: past them the answer is Undecided.
const (
	MaxFileSize = 256 << 10 // bytes of one rules file
	MaxFiles    = 1024      // rules files in all folders
	MaxTotal    = 8 << 20   // bytes of all rules files
	maxDepth    = 64        // nesting of parentheses and blocks
)

// ScanFile judges the text of one rules file. A name that doesn't end in
// ".rules" is a file polkit doesn't read (polkitbackendjsauthority.cpp
// load_scripts tests g_str_has_suffix (name, ".rules")), so it is None.
//
// The answer is the whitelist of strict.go, with two exact recognitions
// before it: this tool's own rules file, and the files of the table in
// listed.go, each by the sha256 of its whole content.
func ScanFile(name string, src []byte) (v Verdict, r Reason) {
	if !strings.HasSuffix(name, ".rules") {
		return None, ReasonNotLoaded
	}
	if len(src) > MaxFileSize {
		return Undecided, ReasonTooLarge
	}
	// This tool's own file (AGENT-LINUX-RUNTIME §11.4), recognized exactly,
	// not by the whitelist: it holds `!/^[0-9]+$/.test(subject.user)`, a
	// negation that is no group predicate, and a regular expression. It
	// names no group.
	if _, err := admincheck.ParseRulesFile(string(src)); err == nil {
		return None, ReasonOwnFile
	}
	if e := listedEntry(src); e != nil {
		return None, ListedReason(e)
	}
	// polkit's duktape backend reads the bytes unchecked, and duktape (built
	// without DUK_USE_STRICT_UTF8_SOURCE, its default) takes a non-shortest
	// form as the character it spells: C0 8A is a line feed, C0 AA C0 AF is
	// "*/", C0 A2 is a quote. Such bytes in a comment or a string could hide
	// code from a tokenizer that sees them as plain text. The own file and the
	// listed ones are valid UTF-8 and were recognized above.
	if !utf8.Valid(src) {
		return Undecided, ReasonEncoding
	}
	defer func() {
		if e := recover(); e != nil {
			v, r = Undecided, ReasonInternal
		}
	}()
	toks, ferr := tokenizeSafe(src)
	if ferr != "" {
		return Undecided, ferr
	}
	return strictScan(toks)
}

func tokenizeSafe(src []byte) (toks []token, r Reason) {
	defer func() {
		if e := recover(); e != nil {
			f, ok := e.(failure)
			if !ok {
				panic(e)
			}
			toks, r = nil, f.r
		}
	}()
	return tokenize(src), ""
}

// ScanRules judges the rules polkitd would read from dirs (DefaultDirs for
// polkitd's own), strictly. Every ".rules" file of every folder is read: as
// polkit's source loads a file of /etc and one of the same name in /usr/share
// both, and orders them (by name, then path), no file shadows another, so
// none is skipped. The order matters only between rules, and the scan
// answers None only when no rule has a group-conditioned result but YES, so
// it holds in any order. Found beats Undecided beats None.
//
// The answer is the AND over every file of every folder: one Undecided file
// makes it Undecided. Its reason, for None, is ReasonClear when every file
// is clear by the whitelist, and the first listed entry's (ListedReason)
// when every file is clear or listed and at least one is listed.
func ScanRules(src Source, dirs []string) (Verdict, Reason) {
	var files []ruleFile
	worst, why, listed := None, ReasonClear, Reason("")
	note := func(v Verdict, r Reason) {
		if v == Found && worst != Found || v == Undecided && worst == None {
			worst, why = v, r
		}
	}
	var folders []Folder
	defer func() {
		for _, f := range folders {
			f.Close()
		}
	}()
	for _, d := range dirs {
		fol, err := src.OpenDir(d)
		var names []string
		if err == nil {
			folders = append(folders, fol)
			names, err = fol.Names()
		}
		switch {
		case err == nil:
		case isErr(err, ErrAbsent):
			continue
		case isErr(err, ErrSymlink):
			return Undecided, ReasonSymlink
		case isErr(err, ErrTooLarge):
			return Undecided, ReasonTooMany
		default:
			return Undecided, ReasonRead
		}
		for _, n := range names {
			if strings.HasSuffix(n, ".rules") {
				files = append(files, ruleFile{d, n, fol})
			}
		}
		if len(files) > MaxFiles {
			return Undecided, ReasonTooMany
		}
	}
	// polkit's order: by file name, then by full path.
	sort.Slice(files, func(i, j int) bool {
		if files[i].name != files[j].name {
			return files[i].name < files[j].name
		}
		return files[i].dir < files[j].dir
	})
	total := 0
	for _, f := range files {
		b, err := f.folder.ReadFile(f.name, MaxFileSize)
		switch {
		case err == nil:
		case isErr(err, ErrAbsent):
			note(Undecided, ReasonGone) // gone since the listing: polkitd may still hold its rules
			continue
		case isErr(err, ErrUntrusted):
			note(Undecided, ReasonUntrusted)
			continue
		case isErr(err, ErrTooLarge):
			note(Undecided, ReasonTooLarge)
			continue
		case isErr(err, ErrNotRegular):
			note(Undecided, ReasonNotRegular)
			continue
		case isErr(err, ErrSymlink):
			note(Undecided, ReasonSymlink)
			continue
		default:
			note(Undecided, ReasonRead)
			continue
		}
		if total += len(b); total > MaxTotal {
			return Undecided, ReasonTooLarge
		}
		v, r := ScanFile(f.name, b)
		if v == None && listed == "" && strings.HasPrefix(string(r), listedPrefix) {
			listed = r
		}
		note(v, r)
	}
	// every folder, those without a .rules name too, must still be what its
	// path names: one swapped since the listing is not what polkitd reads
	for _, f := range folders {
		switch err := f.Check(); {
		case err == nil:
		case isErr(err, ErrSymlink):
			note(Undecided, ReasonSymlink)
		case isErr(err, ErrAbsent):
			note(Undecided, ReasonGone)
		default:
			note(Undecided, ReasonRead)
		}
	}
	if worst == None && listed != "" {
		return None, listed
	}
	return worst, why
}

type ruleFile struct {
	dir, name string
	folder    Folder
}

func (v Verdict) String() string { return string(v) }

// Describe is for tests and logs: the verdict and its code.
func Describe(v Verdict, r Reason) string { return fmt.Sprintf("%s (%s)", v, r) }
