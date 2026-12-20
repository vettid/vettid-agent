package checker

// The member's subordinate group ranges (AGENT-LINUX-RUNTIME §11.4, "Outside
// the first user namespace"): reading /etc/subgid the way newgidmap counts
// its lines, and what the run helper may accept from the scan's verdict. The
// scan itself (getent, the time limit, the digests) is subgidscan_linux.go.

import (
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

// Limits (chosen; not in the spec).
const (
	// MaxSubgid is the most /etc/subgid the check reads: a file past it is
	// "could not check" (a real one is a few lines).
	MaxSubgid = 4 << 20
	// maxGid is the highest gid a range may reach: ids are 32 bits.
	maxGid = 1<<32 - 1
)

// SubRange is one range of the member's /etc/subgid: Count gids from Start.
type SubRange struct {
	Start, Count uint64
}

// Last is the range's last gid; a range of no gids has none.
func (r SubRange) Last() uint64 { return r.Start + r.Count - 1 }

// Has says the range holds gid.
func (r SubRange) Has(gid uint32) bool {
	return r.Count > 0 && uint64(gid) >= r.Start && uint64(gid) <= r.Last()
}

func (r SubRange) String() string { return fmt.Sprintf("%d:%d", r.Start, r.Count) }

// A SubgidError is a /etc/subgid, or the account file that names its
// owners, that can't be used: "could not check polkit" (§11.4). Reason is the
// scan's reason code for it.
type SubgidError struct {
	Reason string
	Msg    string
}

func (e *SubgidError) Error() string { return "subgid: " + e.Msg }

func subgidErr(reason, msg string) error { return &SubgidError{Reason: reason, Msg: msg} }

// plainDecimal parses a number of plain decimal digits: no sign, no space and
// no leading zero (a lone "0" is one). At most ten digits, so it can't
// overflow before the range is checked.
func plainDecimal(s string) (uint64, bool) {
	if s == "" || len(s) > 10 || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(s, 10, 64)
	return v, err == nil
}

// MemberRanges is the member's ranges in the content of /etc/subgid. A line
// is the member's as newgidmap counts it (shadow's is_same_user in
// lib/subordinateio.c): its first field is the member's name, the member's uid
// in decimal, or another account name with the member's uid. Names are looked
// up in the account file only (acc), never in NSS: the builds are static and
// read no NSS source (§1). A blank line and a line that begins with "#" are
// not lines; the others are not the member's unless they match, and are not
// judged. A line of the member's that is not exactly name:start:count with
// plain decimal numbers (no sign, no leading zero), a range that passes the
// highest gid, a NUL byte anywhere in the file (the C readers stop a line at
// it; chosen; not in the spec), or a member the account file does not hold
// once there is a line to judge, is an error (a *SubgidError): "could not
// check polkit". A range of no gids is valid and holds nothing (chosen; not
// in the spec). A member that /etc/passwd does not hold is an error too, once
// there is a line to judge (chosen; not in the spec): whose lines they are
// can't be told, so it fails closed. The ranges come in the order of the file.
func MemberRanges(content []byte, acc *admincheck.Accounts, uid uint32) ([]SubRange, error) {
	if bytes.IndexByte(content, 0) >= 0 {
		return nil, subgidErr(ScanReasonSyntax, "a NUL byte")
	}
	uidStr := strconv.FormatUint(uint64(uid), 10)
	var memberName string
	first := map[string]uint32{} // the uid of the first entry of a name, as getpwnam gives it
	if acc != nil {
		haveMember := false
		for _, u := range acc.Users {
			if _, ok := first[u.Name]; !ok {
				first[u.Name] = u.UID
			}
			if !haveMember && u.UID == uid {
				memberName, haveMember = u.Name, true
			}
		}
		if !haveMember {
			acc = nil
		}
	}
	var out []SubRange
	for _, line := range strings.Split(string(content), "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		if acc == nil {
			// A line to judge and no way to say whose it is.
			return nil, subgidErr(ScanReasonUnread, "the member is not in the account file")
		}
		owner, _, _ := strings.Cut(line, ":")
		if owner == "" {
			continue
		}
		if u, ok := first[owner]; owner != memberName && owner != uidStr && !(ok && u == uid) {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) != 3 {
			return nil, subgidErr(ScanReasonSyntax, "a line of the member's has "+strconv.Itoa(len(f))+" fields")
		}
		start, ok1 := plainDecimal(f[1])
		count, ok2 := plainDecimal(f[2])
		if !ok1 || !ok2 {
			return nil, subgidErr(ScanReasonSyntax, "a number is not plain decimal")
		}
		if count == 0 {
			continue
		}
		if start+count-1 > maxGid {
			return nil, subgidErr(ScanReasonSyntax, "a range passes the highest gid")
		}
		out = append(out, SubRange{Start: start, Count: count})
	}
	return out, nil
}

// MergeRanges is the ranges sorted and joined where they overlap or touch,
// so no gid is looked up twice.
func MergeRanges(in []SubRange) []SubRange {
	rs := append([]SubRange(nil), in...)
	sort.Slice(rs, func(i, j int) bool { return rs[i].Start < rs[j].Start })
	var out []SubRange
	for _, r := range rs {
		if r.Count == 0 {
			continue
		}
		if n := len(out); n > 0 && r.Start <= out[n-1].Last()+1 {
			if last := r.Last(); last > out[n-1].Last() {
				out[n-1].Count = last - out[n-1].Start + 1
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

// FormatRanges is the canonical text of ranges: merged and sorted, each as
// "start:count", joined by commas; "" for none. It is what "subgid_scan"
// records (chosen; not in the spec, which names only the two digests).
func FormatRanges(in []SubRange) string {
	var b strings.Builder
	for i, r := range MergeRanges(in) {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(r.String())
	}
	return b.String()
}

// ParseRanges reads FormatRanges' text and nothing else: ranges of plain
// decimals with a count of at least 1, below the highest gid, sorted, and
// neither overlapping nor touching (so merged). "" is none.
func ParseRanges(s string) ([]SubRange, bool) {
	if s == "" {
		return nil, true
	}
	var out []SubRange
	for _, part := range strings.Split(s, ",") {
		a, b, ok := strings.Cut(part, ":")
		if !ok {
			return nil, false
		}
		start, ok1 := plainDecimal(a)
		count, ok2 := plainDecimal(b)
		if !ok1 || !ok2 || count == 0 || start+count-1 > maxGid {
			return nil, false
		}
		r := SubRange{Start: start, Count: count}
		if n := len(out); n > 0 && r.Start <= out[n-1].Last()+1 {
			return nil, false
		}
		out = append(out, r)
	}
	return out, true
}

// Within says every range of in lies wholly inside one range of of (both
// merged here first).
func Within(in, of []SubRange) bool {
	of = MergeRanges(of)
	for _, r := range MergeRanges(in) {
		ok := false
		for _, o := range of {
			if r.Start >= o.Start && r.Last() <= o.Last() {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// RangeOf is the member's own range (as the file gave it) that holds gid.
func RangeOf(ranges []SubRange, gid uint32) (SubRange, bool) {
	for _, r := range ranges {
		if r.Has(gid) {
			return r, true
		}
	}
	return SubRange{}, false
}

// SubgidAccept is the ranges the run helper accepts as subgids: the gids in
// them count as fewer real groups for a process outside the first user
// namespace. It is set only by DecideSubgid, and the zero value accepts none.
type SubgidAccept []SubRange

// Has says gid is in an accepted range.
func (a SubgidAccept) Has(gid uint32) bool {
	_, ok := RangeOf(a, gid)
	return ok
}

// The helper's codes for the subgid rule at a run start (chosen; not in the
// spec, which gives the effects and not the words): "" is accepted.
const (
	// SubgidNotChecked: a digest changed (or none was recorded), so the
	// scan's verdict is not about the files as they are: "not checked"
	// until the oneshot has scanned again.
	SubgidNotChecked = "subgid_not_checked"
	// SubgidOverlap: a gid of the member's ranges resolves to a group, in
	// the scan or in the local group file: "could not check polkit".
	SubgidOverlap = "subgid_overlap"
	// SubgidUndecided: the scan could not be made or relied on: "could not
	// check polkit".
	SubgidUndecided = "subgid_undecided"
)

// DecideSubgid is what the run helper may accept at a run start (§11.4). It
// is given the policy part of admin.json, the digests of /etc/subgid and
// nsswitch.conf as the helper reads them now, the member's ranges read from
// the file those digests are of (SubgidState), and the local group file's
// entries, which the helper reads anyway. It returns the ranges to accept and
// "", or no ranges, a code and a detail that names the range and the group
// (the detail is for a log or the member's status, never for the file):
//   - a local group inside a range is SubgidOverlap whatever the file says;
//   - a digest that differs from the recorded one, or none recorded, is
//     SubgidNotChecked;
//   - the scan's "overlap" is SubgidOverlap and its "undecided" is
//     SubgidUndecided;
//   - only a "clean" under matching digests accepts the ranges, and only when
//     the current ranges lie within the ones the scan recorded (chosen; not in
//     the spec, which names the two digests only): which lines are the
//     member's also depends on /etc/passwd, which no digest covers (an alias
//     added with the member's uid, a changed uid), so the scanned ranges are
//     recorded with the verdict and a range the scan never saw is
//     SubgidNotChecked.
func DecideSubgid(rec AdminPolicy, subgid, nsswitch string, ranges []SubRange, local []admincheck.Group) (SubgidAccept, string, string) {
	for _, g := range local {
		if r, ok := RangeOf(ranges, g.GID); ok {
			return nil, SubgidOverlap, "range " + r.String() + " holds gid " + strconv.FormatUint(uint64(g.GID), 10) + ", group " + SafeName(g.Name)
		}
	}
	if subgid == "" || nsswitch == "" || rec.Subgid != subgid || rec.Nsswitch != nsswitch {
		return nil, SubgidNotChecked, ""
	}
	switch rec.Scan.Verdict {
	case ScanClean:
		scanned, ok := ParseRanges(rec.Scan.Ranges)
		if !ok || !Within(ranges, scanned) {
			return nil, SubgidNotChecked, ""
		}
		return SubgidAccept(MergeRanges(ranges)), "", ""
	case ScanOverlap:
		return nil, SubgidOverlap, ""
	}
	return nil, SubgidUndecided, ""
}
