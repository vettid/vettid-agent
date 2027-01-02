//go:build linux

package checker

// What a pass does about a request folder that its own removal cannot empty
// or that its walk refuses: both start the path unit's next pass at once
// (DirectoryNotEmpty= looks only at the entries, not at the walk), so a pass
// that ends at once after such a finding is started again and again. The pass
// says so in its results, and waits before it ends (chosen; not in the spec,
// which has a request removed or quarantined and says nothing of one that is
// neither, or of a folder the walk refuses: AGENT-LINUX-CHECKER §3.1, §3.3,
// §3.5).

import (
	"path"
	"time"

	"golang.org/x/sys/unix"
)

// CodeReqUnopenable is the not-checked code of a pass whose requests folder
// the walk refuses (a link, another owner, open to others, a folder above it
// refused) or whose entries can't be listed.
const CodeReqUnopenable = "req_unopenable"

// The wait: a pass with such a finding ends no sooner than a minute after
// it began to wait, in steps that look first, so that the starts stay at the
// rate the helpers ask at. Tests (the root tests' units) shorten them.
var (
	ReqWaitTotal = 60 * time.Second
	ReqWaitStep  = time.Second
)

// ProbeReq says what stops the walk to req/ of the folder named by ch, or the
// listing of req/: nil when both are fine. A folder that is not there is
// RefusedMissing, which the path unit takes for empty.
func ProbeReq(ch Chain) *Refusal {
	fd, r := ch.open([]string{ReqName})
	if r != nil {
		return r
	}
	defer unix.Close(fd)
	if _, err := listNamesFn(fd); err != nil {
		rel := append(append([]string{ch.Start}, ch.Rel...), ReqName)
		return &Refusal{Path: path.Join(rel...), Kind: RefusedList, Err: err}
	}
	return nil
}

// Unopenable says whether the refusal is one the pass reports with
// CodeReqUnopenable: any but a folder that is not there.
func (r *Refusal) Unopenable() bool { return r != nil && r.Kind != RefusedMissing }

// Reason is the cause in words, for a log line or the status.
func (r *Refusal) Reason() string {
	switch r.Kind {
	case RefusedMissing:
		return "it is not there"
	case RefusedLink:
		return "it is a link"
	case RefusedNotDir:
		return "it is not a folder"
	case RefusedOwner:
		return "it belongs to another account"
	case RefusedMode:
		return "it is open to its group or to others for writing"
	case RefusedList:
		return "its entries can't be listed"
	}
	return "it can't be opened"
}

// ReqWait is the wait of a pass that found entries of req/ stuck (Stuck: the
// names EmptyPolicyRequests or the pass gave) or req/ itself refused
// (Unopenable). It looks before each step, and ends:
//   - for stuck entries: when a request comes that is not one of them (the
//     next pass, started at once, serves it), and when none of them is left:
//     req/ is then empty, so nothing would start the next pass and the code
//     would stay, and a request is written for the pass to run and clear it;
//   - for a refused req/: when the walk is accepted and the listing works:
//     a folder made again is empty and starts no pass either, so a request is
//     written (a folder that is removed meanwhile is waited for: the fix of a
//     link is to remove it and make the folders again, in two commands);
//   - after Total, and at End.
type ReqWait struct {
	Chain func() Chain
	Stuck []string
	// Unopenable is the wait for a refused req/, not for stuck entries.
	Unopenable bool
	Total      time.Duration
	Step       time.Duration
	// End is the latest end (the unit's limit, less a margin); zero has none.
	End   time.Time
	Now   func() time.Time
	Sleep func(time.Duration)
	// Request writes the request for a new pass.
	Request func(Chain) error
	Logf    func(format string, args ...any)
}

// Run waits.
func (w ReqWait) Run() {
	for waited := time.Duration(0); ; waited += w.Step {
		ch := w.Chain()
		if w.Unopenable {
			r := ProbeReq(ch)
			if r == nil {
				w.request(ch, "the requests folder is accepted again")
				return
			}
			// A folder that is not there is waited for too: the fix of a link
			// is to remove it and make the folders again, in two commands.
		} else {
			if HasOtherRequests(ch, w.Stuck) {
				return
			}
			if !StuckLeft(ch, w.Stuck) {
				w.request(ch, "the stuck entries are gone")
				return
			}
		}
		if waited >= w.Total || (!w.End.IsZero() && !w.Now().Before(w.End)) {
			return
		}
		w.Sleep(w.Step)
	}
}

func (w ReqWait) request(ch Chain, why string) {
	if err := w.Request(ch); err != nil && w.Logf != nil {
		w.Logf("%s, but a request for a new pass could not be written: %v", why, err)
	}
}
