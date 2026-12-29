//go:build linux

package checker

// The subgid rule in the groups scan (AGENT-LINUX-RUNTIME §11.4): outside the
// first user namespace a gid inside the member's /etc/subgid ranges is
// accepted as fewer real groups, but only when ProcGroups.Subgid holds the
// ranges, which DecideSubgid gives from a clean scan under matching digests.

import (
	"context"
	"testing"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

func (f *fakeProc) scanSubgid(accept SubgidAccept, subset bool) (string, string) {
	db := func(uint32) (uint32, []uint32, error) { return 1000, []uint32{1000, 4, 27}, nil }
	return (&ProcGroups{GroupsRoot: passRoot(f.t), Proc: f.root, DB: db, statOwner: f.statOwner, fstatOwner: f.fstatOwner, Subgid: accept}).ScanSubset(context.Background(), 1000, subset)
}

const containerMap = "         0       1000          1\n         1     100000      65536\n"

func TestScanAcceptsSubgidsOnlyOutsideTheFirstNamespace(t *testing.T) {
	const m = 1000
	ranges := SubgidAccept{{Start: 100000, Count: 65536}, {Start: 900000, Count: 2}}
	for name, c := range map[string]struct {
		status  string
		outside bool
		with    string // the code with the ranges
		none    string // the code without them
	}{
		"a subgid":                          {statusText("c", 1, m, 1000, 1000, 100005), true, "", CodeGroupsDiffer},
		"the first gid of a range":          {statusText("c", 1, m, 1000, 100000), true, "", CodeGroupsDiffer},
		"the last gid of a range":           {statusText("c", 1, m, 1000, 165535), true, "", CodeGroupsDiffer},
		"the second range":                  {statusText("c", 1, m, 1000, 900001), true, "", CodeGroupsDiffer},
		"the database's groups and subgids": {statusText("c", 1, m, 1000, 1000, 4, 27, 100001, 100002), true, "", CodeGroupsDiffer},
		"a gid before the range":            {statusText("c", 1, m, 1000, 99999), true, CodeGroupsDiffer, CodeGroupsDiffer},
		"a gid after the range":             {statusText("c", 1, m, 1000, 165536), true, CodeGroupsDiffer, CodeGroupsDiffer},
		"between the ranges":                {statusText("c", 1, m, 1000, 900002), true, CodeGroupsDiffer, CodeGroupsDiffer},
		"a subgid and another group":        {statusText("c", 1, m, 1000, 100005, 54321), true, CodeGroupsDiffer, CodeGroupsDiffer},
		"a Gid field in a range":            {statusText("c", 1, m, 100005, 1000), true, CodeGroupsDiffer, CodeGroupsDiffer},
		"a subgid in the first namespace":   {statusText("c", 1, m, 1000, 1000, 100005), false, CodeGroupsDiffer, CodeGroupsDiffer},
		"the empty set":                     {statusText("c", 1, m, 1000), true, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeProc(t)
			f.proc(10, c.status)
			if c.outside {
				f.write("10/task/10/uid_map", containerMap)
			}
			if got, d := f.scanSubgid(ranges, false); got != c.with {
				t.Errorf("with the ranges: %q (%s), want %q", got, d, c.with)
			}
			if got, d := f.scanSubgid(nil, false); got != c.none {
				t.Errorf("without them: %q (%s), want %q", got, d, c.none)
			}
			if got, d := f.scanSubgid(SubgidAccept{}, false); got != c.none {
				t.Errorf("with none: %q (%s), want %q", got, d, c.none)
			}
			if got := f.scan(nil); got != c.none {
				t.Errorf("Scan: %q, want %q", got, c.none)
			}
		})
	}
}

// The subset rule does not widen the subgid rule: a thread in the first
// namespace holding a subgid is refused with both.
func TestScanSubgidAndSubsetRule(t *testing.T) {
	f := newFakeProc(t)
	f.proc(10, statusText("c", 1, 1000, 1000, 1000, 100005))
	ranges := SubgidAccept{{Start: 100000, Count: 10}}
	for _, subset := range []bool{false, true} {
		if got, _ := f.scanSubgid(ranges, subset); got != CodeGroupsDiffer {
			t.Errorf("subset=%v: %q", subset, got)
		}
	}
}

// A root-uid thread is judged as before whatever the ranges.
func TestScanSubgidLeavesRootUidThreadsAlone(t *testing.T) {
	f := newFakeProc(t)
	f.proc(10, "Name:\ta\nPPid:\t1\nUid:\t1000\t0\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nGroups:\t1000 100005\nNSpid:\t1\n")
	f.write("10/task/10/uid_map", containerMap)
	if got, _ := f.scanSubgid(SubgidAccept{{Start: 100000, Count: 10}}, false); got != CodeGroupsDiffer {
		t.Errorf("%q", got)
	}
}

// From the verdict to the scan: the ranges reach it only through DecideSubgid,
// so a changed digest, an overlap and an undecided verdict leave the container
// process refused, and a clean one under matching digests accepts it.
func TestScanSubgidFromTheVerdict(t *testing.T) {
	f := newFakeProc(t)
	f.proc(10, statusText("c", 1, 1000, 1000, 1000, 100005))
	f.write("10/task/10/uid_map", containerMap)
	ranges := []SubRange{{Start: 100000, Count: 65536}}
	clean := AdminPolicy{Subgid: "a", Nsswitch: "b", Scan: AdminScan{Verdict: ScanClean, Ranges: "100000:65536"}}
	for name, c := range map[string]struct {
		rec      AdminPolicy
		sub, nss string
		local    []admincheck.Group
		want     string
	}{
		"clean, matching":         {clean, "a", "b", nil, ""},
		"clean, subgid changed":   {clean, "x", "b", nil, CodeGroupsDiffer},
		"clean, nsswitch changed": {clean, "a", "x", nil, CodeGroupsDiffer},
		"overlap":                 {AdminPolicy{Subgid: "a", Nsswitch: "b", Scan: AdminScan{Verdict: ScanOverlap, Reason: ScanReasonOverlap}}, "a", "b", nil, CodeGroupsDiffer},
		"undecided":               {AdminPolicy{Subgid: "a", Nsswitch: "b", Scan: UndecidedScan(ScanReasonGetent)}, "a", "b", nil, CodeGroupsDiffer},
		"a local group in range":  {clean, "a", "b", []admincheck.Group{{Name: "g", GID: 100007}}, CodeGroupsDiffer},
	} {
		accept, code, _ := DecideSubgid(c.rec, c.sub, c.nss, ranges, c.local)
		// A caller that is told no (code != "") gives the scan no ranges.
		got, _ := f.scanSubgid(accept, false)
		if code != "" && got != CodeGroupsDiffer || got != c.want {
			t.Errorf("%s: %q (decision %q), want %q", name, got, code, c.want)
		}
	}
}
