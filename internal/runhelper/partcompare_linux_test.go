//go:build linux

package runhelper

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/checker"
)

const (
	pcBoot      = "11111111-1111-1111-1111-111111111111"
	pcOtherBoot = "22222222-2222-2222-2222-222222222222"
	pcBuild     = "v0.1.2/0123456789abcdef"
	pcNow       = int64(1_000_000_000_000) // CLOCK_BOOTTIME, ns
)

var (
	pcD   = strings.Repeat("d", 64)
	pcSub = strings.Repeat("a", 64)
	pcNss = strings.Repeat("b", 64)
	pcGrp = strings.Repeat("c", 64)
)

// clearPolicyFor is a clear policy part that matches the fake world's state.
func clearPolicyFor() checker.AdminPolicy {
	return checker.AdminPolicy{
		AdminPart: checker.AdminPart{Result: checker.ResultClear},
		D:         pcD, M: pcD, Subgid: pcSub, Nsswitch: pcNss, GroupSrc: pcGrp,
		Build: pcBuild, BootID: pcBoot, Written: 100,
		Rules: checker.AdminRules{Verdict: checker.RulesNone},
		Scan:  checker.AdminScan{Verdict: checker.ScanClean},
	}
}

func adminBytes(t *testing.T, p checker.AdminPolicy) []byte {
	t.Helper()
	ok := checker.AdminPart{Made: 3, Result: checker.ResultClear}
	f := checker.AdminFile{V: 1, Made: 9, Policy: p, Parts: checker.AdminParts{Groups: ok, Kubernetes: ok, Pam: ok, Snapd: ok, Sudo: ok}}
	f.Result = f.Merge()
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// partWorld is the state the fake reads see. Each read counts, and an event
// registered for the nth read runs right after it, so a pass that finishes
// "between" two reads is an event after the first of them.
type partWorld struct {
	t       *testing.T
	file    []byte
	version int
	fileErr error
	mv      markerView
	boot    string
	bootErr error
	now     int64
	nowErr  error
	sub     checker.SubgidState
	subErr  error
	nss     string
	nssErr  error
	local   []admincheck.Group
	localEr error
	sources checker.GroupSources
	build   string

	reads int
	after map[int]func()

	// onLive is run at the nth call (from 1) of the named live read
	// ("subgid", "nsswitch", "local", "sources"), after the read's answer
	// is taken: the world as it changes during the last live reads.
	onLive map[string]map[int]func()
	live   map[string]int
}

func newPartWorld(t *testing.T) *partWorld {
	return &partWorld{
		t: t, file: adminBytes(t, clearPolicyFor()), version: 1,
		mv:   markerView{rec: checker.PassRecord{BootID: pcBoot, Start: 50, End: 60}},
		boot: pcBoot, now: pcNow,
		sub: checker.SubgidState{Sum: pcSub}, nss: pcNss, sources: checker.GroupSources{Digest: pcGrp},
		build: pcBuild, after: map[int]func(){},
		onLive: map[string]map[int]func(){}, live: map[string]int{},
	}
}

// liveDone counts a live read and runs the event set for it.
func (w *partWorld) liveDone(name string) {
	w.live[name]++
	if f := w.onLive[name][w.live[name]]; f != nil {
		f()
	}
}

// at sets f to run after the nth call of the live read name.
func (w *partWorld) at(name string, n int, f func()) {
	if w.onLive[name] == nil {
		w.onLive[name] = map[int]func(){}
	}
	w.onLive[name][n] = f
}

func (w *partWorld) tick() {
	w.reads++
	if f := w.after[w.reads]; f != nil {
		f()
	}
}

// replace is what a pass does to the part.
func (w *partWorld) replace(b []byte) { w.file = b; w.version++ }

func (w *partWorld) env() *partEnv {
	return &partEnv{
		build: w.build,
		markers: func() markerView {
			v := w.mv
			w.tick()
			return v
		},
		openPart: func() (heldPart, error) {
			if w.fileErr != nil {
				w.tick()
				return heldPart{}, w.fileErr
			}
			data, ver := w.file, w.version
			w.tick()
			return heldPart{data: data, still: func() bool {
				same := w.version == ver
				w.tick()
				return same
			}, close: func() {}}, nil
		},
		boot: func() (string, error) { return w.boot, w.bootErr },
		now:  func() (int64, error) { return w.now, w.nowErr },
		subgid: func() (checker.SubgidState, error) {
			v, err := w.sub, w.subErr
			w.liveDone("subgid")
			return v, err
		},
		nsswitch: func() (string, error) {
			v, err := w.nss, w.nssErr
			w.liveDone("nsswitch")
			return v, err
		},
		local: func() ([]admincheck.Group, error) {
			v, err := w.local, w.localEr
			w.liveDone("local")
			return v, err
		},
		sources: func() checker.GroupSources {
			v := w.sources
			w.liveDone("sources")
			return v
		},
	}
}

func passPart(context.Context) string { return "" }

func mustCode(t *testing.T, w *partWorld, want string) {
	t.Helper()
	if got, _ := w.env().compare(context.Background()); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// A clear part that matches everything gives no difference, keeps the boot it
// was written in, and the stage leaves a clear result clear; the production
// chain still holds it with external:policycheck, after the comparison.
func TestPartCompareClearPassesToTheHold(t *testing.T) {
	w := newPartWorld(t)
	code, kept := w.env().compare(context.Background())
	if code != "" || kept != (partKept{BootID: pcBoot, SameBoot: true, note: noteSettled}) {
		t.Fatalf("%q %+v", code, kept)
	}
	clear := extOf(admincheck.ExternalResult{Reported: []string{"r"}})
	r := withPartCompare(clear, w.env().Compare)(context.Background())
	if len(r.NotChecked) != 0 || len(r.Admin) != 0 || !slices.Equal(r.Reported, []string{"r"}) {
		t.Errorf("the stage alone: %+v", r)
	}
	var seen scanSeen
	r = productionExternal(clear, 1001, fakeScan(&seen, "", ""), w.env().Compare)(fullScan())
	if !slices.Equal(r.NotChecked, []string{CodePolicyCheck}) || seen.calls != 1 {
		t.Errorf("the production chain: %+v", r)
	}
	// A part that differs shows its own code, not the hold's.
	w.build = "other"
	r = productionExternal(clear, 1001, fakeScan(&seen, "", ""), w.env().Compare)(fullScan())
	if !slices.Equal(r.NotChecked, []string{CodePartBuild}) {
		t.Errorf("the production chain with another build: %+v", r)
	}
	// The hold's own tests hold an admin result: the comparison leaves
	// it, and compares nothing.
	calls := 0
	count := func(context.Context) string { calls++; return CodePartMissing }
	for _, in := range []admincheck.ExternalResult{{Admin: []string{"a"}}, {NotChecked: []string{"n"}}} {
		r := withPartCompare(extOf(in), count)(context.Background())
		if calls != 0 || !slices.Equal(r.Admin, in.Admin) || !slices.Equal(r.NotChecked, in.NotChecked) {
			t.Errorf("%+v: %d %+v", in, calls, r)
		}
	}
}

// A part from another boot is not by itself a refusal, and its boot is kept
// (§11.4, "Who asks": no run is refused for being the first after a boot).
func TestPartCompareOtherBootIsKept(t *testing.T) {
	w := newPartWorld(t)
	p := clearPolicyFor()
	p.BootID = pcOtherBoot
	w.file = adminBytes(t, p)
	code, kept := w.env().compare(context.Background())
	if code != "" || kept != (partKept{BootID: pcOtherBoot, SameBoot: false, note: noteSettled}) {
		t.Errorf("%q %+v", code, kept)
	}
	// A boot id that can't be read is refused, never taken for another
	// boot (chosen; not in the spec), and nothing is kept as the same boot.
	w.bootErr = errors.New("no boot id")
	if code, kept := w.env().compare(context.Background()); code != CodePartPending || kept.SameBoot {
		t.Errorf("boot unreadable: %q %+v", code, kept)
	}
	w.bootErr, w.boot = nil, ""
	if code, kept := w.env().compare(context.Background()); code != CodePartPending || kept.SameBoot {
		t.Errorf("boot empty: %q %+v", code, kept)
	}
}

// Each case that makes the part "not checked" has its own code.
func TestPartCompareNotCheckedCodes(t *testing.T) {
	bad := errors.New("unreadable")
	local := []admincheck.Group{{Name: "sub", GID: 100005}}
	cases := []struct {
		name string
		mut  func(w *partWorld)
		want string
	}{
		{"no file", func(w *partWorld) { w.fileErr = errPartMissing }, CodePartMissing},
		{"a file that can't be used", func(w *partWorld) { w.fileErr = errPartUnread }, CodePartUnread},
		{"another error of the open", func(w *partWorld) { w.fileErr = bad }, CodePartUnread},
		{"not the format", func(w *partWorld) { w.file = []byte("{}") }, CodePartUnread},
		{"not canonical", func(w *partWorld) { w.file = append([]byte(" "), w.file...) }, CodePartUnread},
		{"a line added", func(w *partWorld) { w.file = append(slices.Clone(w.file), '\n') }, CodePartUnread},
		{"cut short", func(w *partWorld) { w.file = w.file[:len(w.file)-1] }, CodePartUnread},
		{"not checked itself", func(w *partWorld) {
			w.file = adminBytes(t, checker.NotCheckedPolicy(checker.CodePolicyDeadline))
		}, CodePartNotChecked},
		{"not checked itself, and a marker", func(w *partWorld) {
			w.file = adminBytes(t, checker.NotCheckedPolicy(checker.CodePolicyDeadline))
			w.mv.file = true
		}, CodePartNotChecked},
		{"a pending marker", func(w *partWorld) { w.mv.file = true }, CodePartPending},
		{"an admin part, with no build on either side", func(w *partWorld) {
			p := clearPolicyFor()
			p.Result, p.Admin, p.Build = checker.ResultAdmin, []string{"sudo_nopasswd"}, ""
			w.file = adminBytes(t, p)
			w.build = ""
		}, CodePartNotChecked},
		{"an admin part", func(w *partWorld) {
			p := clearPolicyFor()
			p.Result, p.Admin = checker.ResultAdmin, []string{"sudo_nopasswd"}
			w.file = adminBytes(t, p)
		}, CodePartNotChecked},
		{"another build", func(w *partWorld) { w.build = "v0.1.3/ffff" }, CodePartBuild},
		{"the helper's build not known", func(w *partWorld) { w.build = "" }, CodePartBuild},
		{"subgid differs", func(w *partWorld) { w.sub.Sum = strings.Repeat("e", 64) }, CodePartSubgidNotChecked},
		{"nsswitch differs", func(w *partWorld) { w.nss = strings.Repeat("e", 64) }, CodePartSubgidNotChecked},
		{"nsswitch can't be digested", func(w *partWorld) { w.nss, w.nssErr = "", bad }, CodePartSubgidNotChecked},
		{"subgid can't be read", func(w *partWorld) { w.subErr = bad }, CodePartSubgidUndecided},
		{"/etc/group can't be read", func(w *partWorld) { w.localEr = bad }, CodePartSubgidUndecided},
		{"a local group in the member's range", func(w *partWorld) {
			w.sub.Ranges = []checker.SubRange{{Start: 100000, Count: 10}}
			w.local = local
		}, CodePartSubgidOverlap},
		{"a range the scan never saw", func(w *partWorld) {
			w.sub.Ranges = []checker.SubRange{{Start: 100000, Count: 10}}
		}, CodePartSubgidNotChecked},
		{"the group sources differ", func(w *partWorld) { w.sources.Digest = strings.Repeat("e", 64) }, CodePartGroupSources},
		{"the group sources refuse", func(w *partWorld) { w.sources.Refuse = true }, CodePartGroupSources},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newPartWorld(t)
			c.mut(w)
			mustCode(t, w, c.want)
		})
	}
	// The ranges the scan saw cover the member's: accepted.
	w := newPartWorld(t)
	p := clearPolicyFor()
	p.Scan.Ranges = "100000:10"
	w.file = adminBytes(t, p)
	w.sub.Ranges = []checker.SubRange{{Start: 100002, Count: 3}}
	w.local = []admincheck.Group{{Name: "other", GID: 7}}
	mustCode(t, w, "")
}

// The codes are each their own.
func TestPartCompareCodesAreDistinct(t *testing.T) {
	codes := []string{CodePartMissing, CodePartUnread, CodePartNotChecked, CodePartPending, CodePartBuild,
		CodePartSubgidNotChecked, CodePartSubgidOverlap, CodePartSubgidUndecided, CodePartGroupSources, CodePartView, CodePolicyCheck}
	seen := map[string]bool{}
	for _, c := range codes {
		if seen[c] || !strings.HasPrefix(c, "external:") || len(c) > 64 {
			t.Errorf("%q", c)
		}
		seen[c] = true
	}
}

// The record of the last pass and the marker (§11.4, "The pass's record and
// the pending marker"): a record with no end that is from another boot, or
// older than 720 seconds, is a marker unless the part lifts it; a missing
// record, and one that can't be read, are markers; a young one of this boot
// and an ended one are not.
func TestPartCompareRecordRule(t *testing.T) {
	sec := int64(1_000_000_000)
	unend := func(boot string, start int64) markerView {
		return markerView{rec: checker.PassRecord{BootID: boot, Start: start, End: checker.NoEnd}}
	}
	cases := []struct {
		name     string
		mv       markerView
		partBoot string
		written  int64
		want     string
	}{
		{"ended", markerView{rec: checker.PassRecord{BootID: pcBoot, Start: 1, End: 2}}, pcBoot, 100, ""},
		{"no end, young, this boot", unend(pcBoot, pcNow-100*sec), pcBoot, 100, ""},
		{"no end, just inside 720 s", unend(pcBoot, pcNow-720*sec+1), pcBoot, 100, ""},
		{"no end, older, part older than its start", unend(pcBoot, pcNow-721*sec), pcBoot, 100, CodePartPending},
		{"no end, exactly 720 s", unend(pcBoot, pcNow-720*sec), pcBoot, 100, CodePartPending},
		{"no end, older, lifted by a part written after its start", unend(pcBoot, pcNow-900*sec), pcBoot, pcNow - 800*sec, ""},
		{"no end, older, a part written at its start is not after", unend(pcBoot, pcNow-900*sec), pcBoot, pcNow - 900*sec, CodePartPending},
		{"no end, another boot, not lifted", unend(pcOtherBoot, 5), pcOtherBoot, 100, CodePartPending},
		{"no end, another boot, lifted by a part of this boot", unend(pcOtherBoot, 5), pcBoot, 100, ""},
		{"no end, young but another boot, not lifted", unend(pcOtherBoot, pcNow-10*sec), pcOtherBoot, 100, CodePartPending},
		{"no end, start in the future counts as old", unend(pcBoot, pcNow+10*sec), pcBoot, 100, CodePartPending},
		{"no record", markerView{state: recNone}, pcBoot, 100, CodePartPending},
		{"a record that can't be read", markerView{state: recBad}, pcBoot, 100, CodePartPending},
		{"a marker and an ended record", markerView{file: true, rec: checker.PassRecord{BootID: pcBoot, Start: 1, End: 2}}, pcBoot, 100, CodePartPending},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newPartWorld(t)
			w.mv = c.mv
			p := clearPolicyFor()
			p.BootID, p.Written = c.partBoot, c.written
			w.file = adminBytes(t, p)
			mustCode(t, w, c.want)
		})
	}
	// A clock that can't be read counts every record as long ago.
	w := newPartWorld(t)
	w.mv = unend(pcBoot, pcNow-10*sec)
	mustCode(t, w, "")
	w.nowErr = errors.New("no clock")
	mustCode(t, w, CodePartPending)
}

// The reads of one settled view: the marker, the part, the marker, the part's
// path, and, after the last live read, the marker and the path again; and of
// a view given up after the first four.
const (
	viewReads    = 6
	abortedReads = 4
)

// The view of the marker and the part is one consistent view: a pass that
// finishes between any two of the four reads (the marker, the part, the
// marker again, the part's path) gives one reread and then the new part's
// answer, never "old part, no marker".
func TestPartCompareConsistentView(t *testing.T) {
	newPart := clearPolicyFor()
	newPart.Written = 200
	// The old part is another build's: if it were ever the answer the code
	// would say so.
	oldPart := clearPolicyFor()
	oldPart.Build = "old-build"
	for read, name := range map[int]string{1: "marker to part", 2: "part to marker", 3: "marker to path"} {
		t.Run("a pass finishes, "+name, func(t *testing.T) {
			w := newPartWorld(t)
			w.file = adminBytes(t, oldPart)
			w.mv.file = true // the pass is under way: its marker stands
			w.after[read] = func() { w.mv.file = false; w.replace(adminBytes(t, newPart)) }
			mustCode(t, w, "")
			if w.reads != viewReads+abortedReads {
				t.Errorf("%d reads: the first view was used, or no reread was made", w.reads)
			}
		})
		t.Run("a pass starts, "+name, func(t *testing.T) {
			// The marker appears after the first read: not the same view
			// twice, so the reread, which sees the marker both times.
			w := newPartWorld(t)
			w.after[read] = func() { w.mv.file = true }
			// Whichever read it follows, the marker is there in the reread's
			// view (and after read 3 it is the look after the last live read
			// that sees it), so the answer is the marker's.
			mustCode(t, w, CodePartPending)
			want := viewReads + abortedReads
			if read == 3 {
				want = 2 * viewReads
			}
			if w.reads != want {
				t.Errorf("%d reads, want %d", w.reads, want)
			}
		})
	}
	// The whole pass between the marker and the part (no marker before, none
	// after): the part read is the new one and the view is consistent.
	w := newPartWorld(t)
	w.file = adminBytes(t, oldPart)
	w.after[1] = func() { w.replace(adminBytes(t, newPart)) }
	mustCode(t, w, "")
	// A consistent first view is not read again.
	w = newPartWorld(t)
	mustCode(t, w, "")
	if w.reads != viewReads {
		t.Errorf("%d reads of a consistent view", w.reads)
	}
	// The record changing is a different view too.
	w = newPartWorld(t)
	w.after[1] = func() { w.mv.rec.End = 70 }
	mustCode(t, w, "")
	if w.reads != viewReads+abortedReads {
		t.Errorf("%d reads", w.reads)
	}
}

// A view that is not the same twice is "not checked" with its own code, and
// only one reread is made.
func TestPartCompareInconsistentTwice(t *testing.T) {
	// The marker changes after one of the first two reads of each attempt.
	for _, pair := range [][2]int{{1, 5}, {2, 5}, {1, 6}, {2, 6}} {
		w := newPartWorld(t)
		flip := func() { w.mv.file = !w.mv.file }
		w.after[pair[0]], w.after[pair[1]] = flip, flip
		mustCode(t, w, CodePartView)
		if w.reads != 8 {
			t.Errorf("%v: %d reads", pair, w.reads)
		}
	}
	// The part is replaced between its read and the look at its path, twice.
	w := newPartWorld(t)
	w.after[3] = func() { w.replace(w.file) }
	w.after[7] = func() { w.replace(w.file) }
	mustCode(t, w, CodePartView)
	if w.reads != 8 {
		t.Errorf("%d reads", w.reads)
	}
	// Replaced once, and settled on the reread: no code of its own.
	w = newPartWorld(t)
	w.after[3] = func() { w.replace(w.file) }
	mustCode(t, w, "")
}

// The stage: a context that has ended gives the helper's budget code, and a
// missing comparison is never clear.
func TestWithPartCompareFailsClosed(t *testing.T) {
	clear := extOf(admincheck.ExternalResult{})
	if r := withPartCompare(clear, nil)(context.Background()); !slices.Equal(r.NotChecked, []string{CodePartUnread}) {
		t.Errorf("no comparison: %+v", r)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls := 0
	r := withPartCompare(clear, func(context.Context) string { calls++; return "" })(ctx)
	if !slices.Equal(r.NotChecked, []string{checker.CodeBudget}) || calls != 0 {
		t.Errorf("ended context: %+v (%d)", r, calls)
	}
}

// A pass that finishes during the last live read is not missed: the marker,
// the record and the path are looked at once more after it, and a change
// counts as the one reread. The old part here has the group sources' digest
// of another time, so that an answer made from it would be a refusal, and
// the new part's answer is clear.
func TestPartCompareAPassFinishingDuringTheLastLiveRead(t *testing.T) {
	oldPart := clearPolicyFor()
	oldPart.GroupSrc = strings.Repeat("9", 64)
	finish := func(w *partWorld) func() {
		return func() { w.mv.rec.End = 70; w.replace(adminBytes(t, clearPolicyFor())) }
	}
	for _, name := range []string{"sources", "local"} {
		w := newPartWorld(t)
		w.file = adminBytes(t, oldPart)
		w.at(name, 1, finish(w))
		mustCode(t, w, "")
		if w.reads != 2*viewReads {
			t.Errorf("%s: %d reads", name, w.reads)
		}
	}
	// Only the marker changes: it appears during the last live read, so the
	// reread sees it both times.
	w := newPartWorld(t)
	w.at("sources", 1, func() { w.mv.file = true })
	mustCode(t, w, CodePartPending)
	// Only the record: a pass started and ended.
	w = newPartWorld(t)
	w.at("sources", 1, func() { w.mv.rec.End = 70 })
	mustCode(t, w, "")
	if w.reads != 2*viewReads {
		t.Errorf("%d reads", w.reads)
	}
	// The part is replaced during the last live read and nothing else
	// changes: the path names another file, so the reread.
	w = newPartWorld(t)
	w.at("sources", 1, func() { w.replace(w.file) })
	mustCode(t, w, "")
	if w.reads != 2*viewReads {
		t.Errorf("%d reads", w.reads)
	}
	// A change during the last live read of the reread too: not settled in
	// two views, and there is no third.
	w = newPartWorld(t)
	w.file = adminBytes(t, oldPart)
	w.at("sources", 1, finish(w))
	w.at("sources", 2, func() { w.mv.file = !w.mv.file })
	mustCode(t, w, CodePartView)
	if w.reads != 2*viewReads {
		t.Errorf("%d reads", w.reads)
	}
}

// The comparison looks at the time between its live reads, and a clear answer
// that comes after the time is checker:budget; a difference is still the
// difference.
func TestPartCompareTimeBudget(t *testing.T) {
	for _, name := range []string{"subgid", "nsswitch", "local", "sources"} {
		ctx, cancel := context.WithCancel(context.Background())
		w := newPartWorld(t)
		w.at(name, 1, cancel)
		got, _ := w.env().compare(ctx)
		if got != checker.CodeBudget {
			t.Errorf("time ends during %s: %q", name, got)
		}
		// The reads after it are not made.
		later := map[string][]string{"subgid": {"local", "sources"}, "nsswitch": {"local", "sources"}, "local": {"sources"}}
		for _, l := range later[name] {
			if w.live[l] != 0 {
				t.Errorf("time ends during %s: %s was read", name, l)
			}
		}
		cancel()
	}
	// Ended before the first read, a difference that needs no live read is
	// still its own.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w := newPartWorld(t)
	w.build = "other"
	if got, _ := w.env().compare(ctx); got != CodePartBuild {
		t.Errorf("%q", got)
	}
	// And one found by the last live read keeps its code.
	ctx, cancel = context.WithCancel(context.Background())
	w = newPartWorld(t)
	w.sources.Digest = strings.Repeat("e", 64)
	w.at("sources", 1, cancel)
	if got, _ := w.env().compare(ctx); got != CodePartGroupSources {
		t.Errorf("%q", got)
	}
	cancel()
}

// The scan and the comparison share the time that is left: the comparison's
// context ends where the scan's does, and a comparison that is slower than
// that leaves the result not checked with checker:budget, even if it says
// clear.
func TestStageSharesTheScanTime(t *testing.T) {
	clear := extOf(admincheck.ExternalResult{})
	var seen scanSeen
	var deadline time.Time
	var ok bool
	cmp := func(ctx context.Context) string { deadline, ok = ctx.Deadline(); return "" }
	start := time.Now()
	ctx := withScanLeft(context.Background(), 300*time.Millisecond)
	r := productionExternal(clear, 1001, fakeScan(&seen, "", ""), cmp)(ctx)
	if !ok || deadline.After(start.Add(300*time.Millisecond+50*time.Millisecond)) || deadline.Before(start) {
		t.Errorf("the comparison's deadline %v (ok %v) is not the scan's, %v from the start", deadline, ok, deadline.Sub(start))
	}
	if !slices.Equal(r.NotChecked, []string{CodePolicyCheck}) {
		t.Errorf("%+v", r)
	}
	// A scan that uses most of the time leaves the comparison the rest, and a
	// comparison that runs past it answers budget.
	slowScan := func(ctx context.Context, uid uint32, mp func(context.Context, uint32) (int, error), s uint64) (string, string) {
		time.Sleep(150 * time.Millisecond)
		return "", ""
	}
	var left time.Duration
	cmp = func(ctx context.Context) string {
		d, _ := ctx.Deadline()
		left = time.Until(d)
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
		return ""
	}
	start = time.Now()
	r = withPartCompare(withGroupScan(clear, 1001, slowScan), cmp)(func() context.Context {
		c, _ := withStageEnd(withScanLeft(context.Background(), 300*time.Millisecond))
		return c
	}())
	if !slices.Equal(r.NotChecked, []string{checker.CodeBudget}) || left > 200*time.Millisecond || time.Since(start) > 2*time.Second {
		t.Errorf("%+v: %v left for the comparison after %v", r, left, time.Since(start))
	}
	// The comparison says clear as the time ends: budget.
	ctx, cancel := context.WithCancel(context.Background())
	r = withPartCompare(clear, func(context.Context) string { cancel(); return "" })(ctx)
	if !slices.Equal(r.NotChecked, []string{checker.CodeBudget}) {
		t.Errorf("a late clear: %+v", r)
	}
}
