//go:build linux

package checker

// The policy check as far as it is built (AGENT-LINUX-RUNTIME §11.4): the
// digests the helper compares, D of polkit's inputs (AGENT-LINUX-CHECKER
// §5.2) and those of /etc/subgid and nsswitch.conf (§11.5). The package
// check and the allowed helper programs' digests are PackagePolicy's
// (pkgpolicy_linux.go, which wraps this); the subgid scan is
// subgidscan_linux.go's and its verdict is the part's "subgid_scan"; the
// part PolicyBase gives is open: it holds no code for what it did not find
// wrong, and PkgRound.Apply decides whether it is clear (decideClear). The
// member's service-manager subject is the checker oneshot's, not this part's
// (§11.4, "C7h"). PolicyBase alone holds no files.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/polkitscan"
)

// policyClock is the clock of the policy check's bounds (tests count its reads).
var policyClock = Boottime

// Paths of the two files whose digests the policy part records (§11.5).
const (
	SubgidPath   = "/etc/subgid"
	NsswitchPath = "/etc/nsswitch.conf"
)

// absentDigest is the digest recorded for a file that is not there (chosen;
// not in the spec): SHA-256 of a domain-separated input, so a file whose
// content is the word "absent" does not collide with it.
var absentDigest = func() string {
	s := sha256.Sum256([]byte("vettid-agent absent file\x00"))
	return hex.EncodeToString(s[:])
}()

// FileSum is the digest of the file at p, made as D's digester makes its
// entries: the content of a regular file in full (O_NOFOLLOW, O_NONBLOCK),
// and for a link the target string, with the target following as its own
// entry at every hop up to maxHops, so a changed target changes the digest
// (/etc/nsswitch.conf is a link under authselect). absentDigest if there is
// no file. Any other type at the end (a folder, a FIFO), a loop of links, or
// a file that can't be read is an error (errUnread).
func FileSum(p string, now func() int64, bound int64) (string, error) {
	d := &digester{now: now, deadline: now() + bound}
	if err := d.add(p, 0, map[string]bool{}, false); err != nil {
		return "", errUnread
	}
	for _, r := range d.recs {
		switch r.kind {
		case "file", "link", "absent":
		default: // a folder, a FIFO, a loop of links, a swapped file
			return "", errUnread
		}
	}
	if len(d.recs) == 1 && d.recs[0].kind == "absent" {
		return absentDigest, nil
	}
	return sumOf(d.recs, false), nil
}

// FileSumRead is FileSum that also gives the bytes the digest is of: a regular
// file (or the target a link ends at) is read once, hashed and kept as it is
// read, so what the caller parses is what was digested. present is false for
// a file that is not there (the digest is absentDigest and content is nil); a
// file larger than max is an error (errUnread).
func FileSumRead(p string, now func() int64, bound int64, max int) (sum string, content []byte, present bool, err error) {
	d := &digester{now: now, deadline: now() + bound, capture: &bytes.Buffer{}, capMax: max}
	if err := d.add(p, 0, map[string]bool{}, false); err != nil {
		return "", nil, false, errUnread
	}
	for _, r := range d.recs {
		switch r.kind {
		case "file", "link", "absent":
		default:
			return "", nil, false, errUnread
		}
	}
	if len(d.recs) == 1 && d.recs[0].kind == "absent" {
		return absentDigest, nil, false, nil
	}
	last := d.recs[len(d.recs)-1]
	if last.kind == "absent" { // a link to nothing: no file to read
		return sumOf(d.recs, false), nil, false, nil
	}
	if d.capOver {
		return "", nil, false, errUnread
	}
	return sumOf(d.recs, false), append([]byte(nil), d.capture.Bytes()...), true, nil
}

// The codes of a digest of the two files that could not be made: the
// spec's "no_digest_<input>" with the file's label (chosen; not in the
// spec).
const (
	CodeNoSubgid   = CodeNoDigest + "subgid"
	CodeNoNsswitch = CodeNoDigest + "nsswitch"
)

// PolicyBase is the first part of the policy check: it reads D, the scan of
// polkit's rules and D again, and the two digests of the files, and the group
// sources' digest, and answers with the codes of the digest's own failures
// (§3.2's) when one can't be read. What it gives is open: its result is "not
// checked" with no code where nothing was found wrong, which is not a part
// the format can hold. PkgRound.Apply finishes it (the package check, the
// build, and the one place that decides clear, decideClear), so nothing but
// Apply's answer is written.
func PolicyBase(in Inputs, subgid, nsswitch string) func(context.Context) AdminPolicy {
	return PolicyBaseWith(in, subgid, nsswitch, polkitscan.OSSource{})
}

// PolicyBaseWith is PolicyBase with the source of the rules given
// (tests). The verdict of the scan is read between two readings of D, as the
// checker's pass reads it: D hashes the four rules.d folders (InputsUnder
// lists them, Inputs.RulesDirs is the same folders), so a verdict that D
// held still around is a verdict about the content D names. If the two
// readings differ, if either failed, or if the folders are not the four,
// the verdict is "undecided".
func PolicyBaseWith(in Inputs, subgid, nsswitch string, src polkitscan.Source) func(context.Context) AdminPolicy {
	return PolicyBaseScan(in, subgid, nsswitch, src, nil)
}

// fileSumOn is FileSum with a clock of its own on clock; a clock that can't
// be read at the start is an unread file (the caller's own code).
func fileSumOn(clock func() (int64, error), p string) (string, error) {
	now, err := readClock(clock)
	if err != nil {
		return "", errUnread
	}
	return FileSum(p, now, int64(time.Second))
}

// PolicyBaseScan is PolicyBaseWith with the subgid scan (§11.4): the
// scan runs once, on the first call, after the two digests are read, and the
// answer is the part's "subgid_scan" with those digests (the scanner keeps it,
// so the oneshot's second check does not scan again and a digest that changed
// between the two checks makes it undecided). A nil scanner makes no scan: the
// field says so (undecided, not run), as before. An overlap or an undecided
// adds its code to the part's not-checked codes (chosen; not in the spec):
// "subgid_overlap:<group>" with the group's name made safe for a code, or
// "subgid_<word>" of the reason.
func PolicyBaseScan(in Inputs, subgid, nsswitch string, src polkitscan.Source, sc *SubgidScanner) func(context.Context) AdminPolicy {
	return func(ctx context.Context) AdminPolicy {
		if ctx.Err() != nil {
			return NotCheckedPolicy(CodePolicyDeadline)
		}
		p := AdminPolicy{AdminPart: AdminPart{Result: ResultNotChecked},
			Rules: UndecidedRules(RulesReasonNoDigest), Scan: UndecidedScan(ScanReasonUnset)}
		// Each read has a clock of its own, whose deadline is made from a
		// reading taken for that read: a clock that fails after the start
		// ends that read's bound and no other's. A clock that can't be read
		// at the start of the digest is the part's "no clock".
		dnow, err := readClock(policyClock)
		if err != nil {
			p.NotChecked = append(p.NotChecked, CodeNoClock)
			return p
		}
		d, m, err := Digest(in, dnow, int64(time.Second))
		var slow *SlowError
		var unread *UnreadableError
		switch {
		case errors.As(err, &slow):
			p.NotChecked = append(p.NotChecked, CodeSlow+slow.Input)
		case errors.As(err, &unread):
			p.NotChecked = append(p.NotChecked, CodeNoDigest+unread.Input)
		case err != nil:
			p.NotChecked = append(p.NotChecked, CodeNoRecord)
		default:
			p.D, p.M = d, m
			var reach polkitscan.ReachResult
			p.Rules, reach = scanRulesAround(ctx, in, src, d, m, policyClock)
			// A rules file that can reach the process (§11.4, "Rules that
			// reach the process"): its code, with the first file and line as
			// the detail. It is made only from a scan that was completed and
			// read between two readings of D and M that agreed, so it is
			// bound to them as the verdict is.
			if p.Rules.Completed() && !reach.OK {
				p.NotChecked = append(p.NotChecked, CodePolicyRuleReachesProcess)
				p.Detail = ReachDetail(reach.Path, reach.Line)
			}
		}
		if ctx.Err() != nil { // the deadline or a cancel: nothing after it is read
			return NotCheckedPolicy(CodePolicyDeadline)
		}
		if p.Subgid, err = fileSumOn(policyClock, subgid); err != nil {
			p.NotChecked = append(p.NotChecked, CodeNoSubgid)
		}
		if p.Nsswitch, err = fileSumOn(policyClock, nsswitch); err != nil {
			p.NotChecked = append(p.NotChecked, CodeNoNsswitch)
		}
		// The digest of what decides in the group sources (§11.4, "Group
		// sources"), recorded for the run-start comparison, which isn't wired
		// yet. A reading that refuses comes first: it records no digest (a
		// part that says it could not check holds none), so a digest is never
		// kept from a reading the rule did not accept.
		gsr := ReadGroupSources(in.Root, "")
		if !gsr.Refuse {
			p.GroupSrc = gsr.Digest // a refusal is the scan's answer below (not checked)
		}
		if ctx.Err() != nil {
			return NotCheckedPolicy(CodePolicyDeadline)
		}
		if sc != nil {
			p.Scan = sc.VerdictWith(ctx, p.Subgid, p.Nsswitch, gsr)
			if ctx.Err() != nil { // a cut-short scan is the deadline's, whatever it says
				return NotCheckedPolicy(CodePolicyDeadline)
			}
			switch p.Scan.Verdict {
			case ScanOverlap:
				p.NotChecked = append(p.NotChecked, "subgid_overlap:"+admincheck.Name(sc.Group()))
			case ScanUndecided:
				if p.Scan.Reason != ScanReasonNoDigest { // the digest's own code is there
					p.NotChecked = append(p.NotChecked, strings.TrimPrefix(p.Scan.Reason, "external:"))
				}
			}
		}
		return p
	}
}

// scanRulesAround scans the rules after D was read as d and reads D again:
// the verdict stands only if D is d still. It gives the scan's reach result
// beside it (polkitscan.ScanRulesBoth), which is meaningful only when the
// verdict is a completed one (AdminRules.Completed); in every other case it
// is the zero value, which says nothing.
//
// ctx is checked before each folder and each file the scan reads (the source
// is wrapped, as ScanRules takes no context), so a canceled ctx stops the
// scan at the next one and the verdict is undecided.
func scanRulesAround(ctx context.Context, in Inputs, src polkitscan.Source, d, m string, clock func() (int64, error)) (AdminRules, polkitscan.ReachResult) {
	dirs := in.RulesDirs()
	if !standardRulesDirs(dirs) {
		return UndecidedRules(RulesReasonUnset), polkitscan.ReachResult{} // the folders are not the four: nothing was read
	}
	v, r, reach := polkitscan.ScanRulesBoth(ctxSource{ctx, src}, dirs)
	if ctx.Err() != nil {
		return UndecidedRules(RulesReasonCanceled), polkitscan.ReachResult{}
	}
	// D and M both held still: a file written and put back while it was
	// scanned has the same D but not the same M.
	// The second reading has a clock of its own: the first reading's may
	// have failed since, and a failed clock ends a reading's bound. A clock
	// that can't be read is an answer that did not hold still (chosen; not
	// in the spec).
	now, err := readClock(clock)
	if err != nil {
		return UndecidedRules(RulesReasonChanged), polkitscan.ReachResult{}
	}
	again, mAgain, err := Digest(in, now, int64(time.Second))
	if err != nil || again != d || mAgain != m {
		return UndecidedRules(RulesReasonChanged), polkitscan.ReachResult{}
	}
	return RulesFrom(v, r), reach
}

// ctxSource is a polkitscan.Source whose every folder opened and every file
// read first asks ctx, so a scan stops at the next one after ctx ends.
type ctxSource struct {
	ctx context.Context
	src polkitscan.Source
}

func (s ctxSource) OpenDir(dir string) (polkitscan.Folder, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	f, err := s.src.OpenDir(dir)
	if err != nil {
		return nil, err
	}
	return ctxFolder{s.ctx, f}, nil
}

type ctxFolder struct {
	ctx context.Context
	polkitscan.Folder
}

func (f ctxFolder) ReadFile(name string, max int) ([]byte, error) {
	if err := f.ctx.Err(); err != nil {
		return nil, err
	}
	return f.Folder.ReadFile(name, max)
}
