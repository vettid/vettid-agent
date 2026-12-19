//go:build linux

package checker

// The policy check as far as it is built (AGENT-LINUX-RUNTIME §11.4): the
// digests the helper compares, D of polkit's inputs (AGENT-LINUX-CHECKER
// §5.2) and those of /etc/subgid and nsswitch.conf (§11.5). The package
// check and the allowed helper programs' digests are PackagePolicy's
// (pkgpolicy_linux.go, which wraps this); the subgid scan and the member's
// service-manager subject are not built, so the part says "not checked" with
// the spec's code external:policycheck, and (UnbuiltPolicy alone) holds no files.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/polkitscan"
)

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

// FileSum is the SHA-256 of the regular file at p, read in full as the
// digest D reads its files (O_NOFOLLOW, O_NONBLOCK); absentDigest if there
// is none. A link or a file of another type, or one that can't be read, is
// an error (errUnread).
func FileSum(p string, now func() int64, bound int64) (string, error) {
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		if absent(err) {
			return absentDigest, nil
		}
		return "", errUnread
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", errUnread
	}
	d := &digester{now: now, deadline: now() + bound}
	sum, ok, err := d.hashFile(p)
	switch {
	case err != nil, !ok: // !ok: gone or swapped since the lstat, a doubt
		return "", errUnread
	}
	return sum, nil
}

// UnbuiltPolicy is the policy check as built: it reads D, the scan of
// polkit's rules and D again, and the two digests of the files, and answers
// "not checked" with external:policycheck for the rest (and with the codes of
// the digest's own failures, §3.2's, when one can't be read). It is never
// clear.
func UnbuiltPolicy(in Inputs, subgid, nsswitch string) func(context.Context) AdminPolicy {
	return UnbuiltPolicyWith(in, subgid, nsswitch, polkitscan.OSSource{})
}

// UnbuiltPolicyWith is UnbuiltPolicy with the source of the rules given
// (tests). The verdict of the scan is read between two readings of D, as the
// checker's pass reads it: D hashes the four rules.d folders (InputsUnder
// lists them, Inputs.RulesDirs is the same folders), so a verdict that D
// held still around is a verdict about the content D names. If the two
// readings differ, if either failed, or if the folders are not the four,
// the verdict is "undecided".
func UnbuiltPolicyWith(in Inputs, subgid, nsswitch string, src polkitscan.Source) func(context.Context) AdminPolicy {
	return func(context.Context) AdminPolicy {
		p := AdminPolicy{AdminPart: AdminPart{Result: ResultNotChecked, NotChecked: []string{CodePolicyCheck}},
			Rules: UndecidedRules(RulesReasonNoDigest)}
		start, err := Boottime()
		if err != nil {
			p.NotChecked = append(p.NotChecked, CodeNoClock)
			return p
		}
		now := func() int64 {
			if t, err := Boottime(); err == nil {
				return t
			}
			return start + int64(time.Hour) // a clock that failed ends the bound
		}
		d, m, err := Digest(in, now, int64(time.Second))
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
			p.D = d
			p.Rules = scanRulesAround(in, src, d, m, now)
		}
		var fail bool
		if p.Subgid, err = FileSum(subgid, now, int64(time.Second)); err != nil {
			fail = true
		}
		if p.Nsswitch, err = FileSum(nsswitch, now, int64(time.Second)); err != nil {
			fail = true
		}
		if fail {
			p.NotChecked = append(p.NotChecked, CodeNoRecord)
		}
		return p
	}
}

// scanRulesAround scans the rules after D was read as d and reads D again:
// the verdict stands only if D is d still.
func scanRulesAround(in Inputs, src polkitscan.Source, d, m string, now func() int64) AdminRules {
	dirs := in.RulesDirs()
	if !standardRulesDirs(dirs) {
		return RulesFrom(polkitscan.Undecided, polkitscan.ReasonRead)
	}
	v, r := polkitscan.ScanRules(src, dirs)
	// D and M both held still: a file written and put back while it was
	// scanned has the same D but not the same M.
	again, mAgain, err := Digest(in, now, int64(time.Second))
	if err != nil || again != d || mAgain != m {
		return UndecidedRules(RulesReasonChanged)
	}
	return RulesFrom(v, r)
}
