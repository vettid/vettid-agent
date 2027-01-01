//go:build linux

package runhelper

// The helper's side of the checker oneshot (AGENT-LINUX-CHECKER §3.1, §3.3,
// §3.5, §4): at each run start and each proxy opening it writes a request
// of its own, waits for the result made for it, and reads the result only
// if it is what the note says. The helper never uses the bus.

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/checker"
)

const (
	// maxStartRequests and maxCheckRequests are the requests a pairing may
	// have at once: one per run slot and four checks, counted apart so that
	// proxy checks can't starve a run start (§3.5, chosen there).
	maxStartRequests = 2
	maxCheckRequests = 4
	// ResultWait is the helper's wait, on CLOCK_BOOTTIME (§4; 22 s, the
	// owner's choice: the checker's budget of 20 s and two seconds more;
	// raised from 5 s); recheck is the interval it looks again in case an
	// event is lost (§3.3).
	ResultWait = 22 * time.Second
	recheck    = 100 * time.Millisecond
	// timeoutsToHint is the number of timeouts in a row after which the
	// refusal says to run the elevated status (§3.3).
	timeoutsToHint = 3
	// maxCodes bounds the codes taken from one result (chosen; not in the
	// spec).
	maxCodes = 64
)

// checkerClient is the helper's side of one pairing's checker.
type checkerClient struct {
	chain  checker.Chain
	member uint32
	boot   func() (string, error)
	now    func() (int64, error)
	wait   time.Duration

	starts, checks atomic.Int32 // outstanding requests of each kind
	mu             sync.Mutex   // the timeouts file
	// startFault is set when the folders were wrong at the helper's start
	// (§3.3): the helper starts all the same, the log says so, and every
	// result carries the reported code. The helper's checks never set
	// admincheck's Report, so that code is dropped before the connector;
	// showing it in `status` is for the install part's wiring.
	startFault bool
}

func newCheckerClient(name string, member uint32, log *slog.Logger) *checkerClient {
	c := &checkerClient{chain: checker.ProdChain(name), member: member, boot: checker.BootID, now: checker.Boottime, wait: ResultWait}
	if err := c.checkFolders(); err != nil {
		c.startFault = true
		if log != nil {
			log.Warn("the checker's folders are wrong", "code", "checker_folders")
		}
	}
	return c
}

// checkFolders walks the chain to req and res (§3.3, at the helper's start).
func (c *checkerClient) checkFolders() error {
	for _, n := range []string{checker.ReqName, checker.ResName} {
		fd, err := c.chain.Open(n)
		if err != nil {
			return err
		}
		unix.Close(fd)
	}
	return nil
}

// External is admincheck.External for the pairing: one request, its own,
// per call.
func (c *checkerClient) External(ctx context.Context) admincheck.ExternalResult {
	r := c.ask(kindOf(ctx))
	if c.startFault {
		r.Reported = append(r.Reported, checker.CodeNoFolders)
	}
	return r
}

// CodePolicyCheck is the code of the hold of holdPolicyCheck.
const CodePolicyCheck = admincheck.NExternal + ":" + admincheck.NPolicyCheck

// holdPolicyCheck holds the checker's answer (AGENT-LINUX-CHECKER §3.2,
// §3.6): the helper's own build hold, in place until the list in
// AGENT-LINUX-RUNTIME §11.4, "Before `external:policycheck` is lifted", is
// done, whatever admin.json says. Before it goes, these must exist: the
// comparison of D and M and of the allowed helper programs' files (see
// partComparesDAndM), the helper's request for a new pass when the
// comparison finds a difference, the reasons of an admin part, and the
// member's text for each code of the comparison. No result of the checker is
// clear: one that is becomes not checked with external:policycheck (chosen;
// not in the spec). An admin result stays admin, and another not-checked
// result keeps its own codes. The test stand-in (external_runtest_linux.go)
// has no hold.
func holdPolicyCheck(ext admincheck.External) admincheck.External {
	return func(ctx context.Context) admincheck.ExternalResult {
		r := ext(ctx)
		if len(r.Admin) == 0 && len(r.NotChecked) == 0 {
			r.NotChecked = []string{CodePolicyCheck}
		}
		return r
	}
}

func notChecked(code string) admincheck.ExternalResult {
	return admincheck.ExternalResult{NotChecked: []string{code}}
}

func (c *checkerClient) ask(k askKind) admincheck.ExternalResult {
	n, limit := &c.starts, int32(maxStartRequests)
	if k == askCheck {
		n, limit = &c.checks, maxCheckRequests
	}
	if n.Add(1) > limit {
		n.Add(-1)
		return notChecked(checker.CodeBusy) // refused at once, nothing written
	}
	defer n.Add(-1)

	id, err := checker.NewID()
	if err != nil {
		return notChecked(checker.CodeNoRequest)
	}
	boot, err := c.boot()
	if err != nil {
		return notChecked(checker.CodeNoBoot)
	}
	var fds [3]int
	for i, n := range []string{checker.TmpName, checker.ReqName, checker.ResName} {
		fd, err := c.chain.Open(n)
		if err != nil {
			for _, f := range fds[:i] {
				unix.Close(f)
			}
			return notChecked(checker.CodeNoFolders)
		}
		fds[i] = fd
	}
	tmp, req, res := fds[0], fds[1], fds[2]
	defer func() {
		for _, f := range fds {
			unix.Close(f)
		}
	}()
	ino := watchFolder(res)
	if ino >= 0 {
		defer unix.Close(ino)
	}
	start, err := c.now()
	if err != nil {
		return notChecked(checker.CodeNoClock)
	}
	deadline := start + int64(c.wait)
	if err := checker.WriteFileAt(tmp, "req-"+id, req, id, checker.RequestBody(id)); err != nil {
		return notChecked(checker.CodeNoRequest)
	}
	for {
		b, err := checker.ReadFileAt(res, id, checker.MaxResult, c.chain.Owner)
		switch {
		case err == nil:
			// The result is removed whatever it holds.
			_ = unix.Unlinkat(res, id, 0)
			if t, err := c.now(); err != nil {
				return notChecked(checker.CodeNoClock)
			} else if t > deadline {
				break // too late: accepted by nothing (§4)
			}
			out, ok := c.accept(id, boot, b)
			if !ok {
				return notChecked(checker.CodeBadResult)
			}
			c.timeouts(false)
			return out
		case errors.Is(err, unix.ENOENT):
		default:
			_ = unix.Unlinkat(res, id, 0)
			return notChecked(checker.CodeBadResult)
		}
		t, err := c.now()
		if err != nil {
			_ = unix.Unlinkat(req, id, 0)
			return notChecked(checker.CodeNoClock)
		}
		left := deadline - t
		if left <= 0 {
			break
		}
		pause(ino, time.Duration(min(left, int64(recheck))))
	}
	// No result in time: the request is removed if it is still there, and a
	// late result by a later pass's cleanup (§3.3).
	_ = unix.Unlinkat(req, id, 0)
	if c.timeouts(true) >= timeoutsToHint {
		return notChecked(checker.CodeTimeouts)
	}
	return notChecked(checker.CodeTimeout)
}

// accept judges a result's content (§3.3): the id the request's, the uid
// this pairing's member, the boot this boot's.
func (c *checkerClient) accept(id, boot string, b []byte) (admincheck.ExternalResult, bool) {
	r, err := checker.ParseResult(b)
	if err != nil || r.ID != id {
		return admincheck.ExternalResult{}, false
	}
	if r.UID != c.member || r.Boot != boot {
		// A checker that could not read the member or the boot writes uid 0
		// or an empty boot; its not-checked answer, with exactly that one
		// code and nothing else, is passed on as that code. A not-checked
		// answer refuses, so it can't lift anything; a clear or admin that
		// does not match is refused as a bad result (chosen; not in the
		// spec).
		if r.Result == checker.ResultNotChecked && len(r.Reasons) == 0 && len(r.NotChecked) == 1 &&
			(r.NotChecked[0] == checker.CodeNoMember || r.NotChecked[0] == checker.CodeNoBoot) {
			return notChecked(r.NotChecked[0]), true
		}
		return admincheck.ExternalResult{}, false
	}
	switch r.Result {
	case checker.ResultAdmin:
		out := admincheck.ExternalResult{Admin: capCodes(r.Reasons)}
		if len(out.Admin) == 0 {
			out.Admin = []string{checker.CodeNoReason} // never an admin with nothing said
		}
		return out, true
	case checker.ResultNotChecked:
		out := admincheck.ExternalResult{NotChecked: capCodes(r.NotChecked)}
		if len(out.NotChecked) == 1 && (out.NotChecked[0] == checker.CodeGroupsDiffer || out.NotChecked[0] == checker.CodeGroupsSource || out.NotChecked[0] == checker.CodeRuleReachesProcess) {
			// The process, the group source (§11.4 "Group sources"), or the
			// rules file and line is named for the member; what the checker
			// wrote is made safe again here.
			out.Detail = checker.SafeDetail(r.Detail)
		}
		if len(out.NotChecked) == 0 {
			out.NotChecked = []string{checker.CodeNoReason}
		}
		return out, true
	}
	// Clear says nothing else: a clear with reasons is not one the checker
	// writes.
	if len(r.Reasons) != 0 || len(r.NotChecked) != 0 {
		return admincheck.ExternalResult{}, false
	}
	// The user manager the checker read is kept for the helper's own scan of
	// this request, from a clear result only (chosen; not in the spec).
	return admincheck.ExternalResult{ManagerPID: r.ManagerPID, ManagerStart: r.ManagerStart}, true
}

// askKind is what a request is for: a run start (one per slot) or a proxy
// check (§3.5).
type askKind int

const (
	askStart askKind = iota
	askCheck
)

type kindKey struct{}

// withKind marks the context of an External call.
func withKind(ctx context.Context, k askKind) context.Context {
	return context.WithValue(ctx, kindKey{}, k)
}

func kindOf(ctx context.Context) askKind {
	if ctx == nil {
		return askStart
	}
	k, _ := ctx.Value(kindKey{}).(askKind)
	return k
}

func capCodes(l []string) []string {
	if len(l) > maxCodes {
		l = l[:maxCodes]
	}
	return append([]string(nil), l...)
}

// watchFolder is an inotify descriptor watching fd's folder for files moved
// in (IN_MOVED_TO, close-on-exec); -1 if it can't be made, when the
// 100 ms recheck alone is used.
func watchFolder(dirfd int) int {
	ifd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return -1
	}
	// The path is the held descriptor's: the verified folder, not a name.
	if _, err := unix.InotifyAddWatch(ifd, "/proc/self/fd/"+strconv.Itoa(dirfd), unix.IN_MOVED_TO); err != nil {
		unix.Close(ifd)
		return -1
	}
	return ifd
}

// pause waits for an event on the watch or for d.
func pause(ifd int, d time.Duration) {
	if ifd < 0 {
		time.Sleep(d)
		return
	}
	fds := []unix.PollFd{{Fd: int32(ifd), Events: unix.POLLIN}}
	_, _ = unix.Poll(fds, int(d/time.Millisecond)+1)
	if fds[0].Revents&unix.POLLIN != 0 {
		var buf [4096]byte
		_, _ = unix.Read(ifd, buf[:]) // the event itself says nothing: the file is read next
	}
}

type timeoutsRecord = checker.Timeouts

// timeouts counts the timeouts in a row in state/timeouts.json with the
// boot id, so the count holds across connections (§3.3): add true adds one,
// false resets it. It returns the count. Another boot, or a file that can't
// be read, counts as none.
func (c *checkerClient) timeouts(add bool) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	boot, err := c.boot()
	if err != nil {
		return 0
	}
	st, err := c.chain.Open(checker.StateName)
	if err != nil {
		return 0
	}
	defer unix.Close(st)
	count := 0
	if b, err := checker.ReadFileAt(st, checker.TimeoutsFile, checker.MaxRecord, c.chain.Owner); err == nil {
		if r, err := checker.ParseTimeouts(b); err == nil && r.Boot == boot && r.Count > 0 {
			count = r.Count
		}
	}
	if !add && count == 0 {
		return 0 // nothing to reset
	}
	next := 0
	if add {
		next = count + 1
	}
	tmp, err := c.chain.Open(checker.TmpName)
	if err != nil {
		return next
	}
	defer unix.Close(tmp)
	id, err := checker.NewID()
	if err != nil {
		return next
	}
	data, _ := timeoutsRecord{Boot: boot, Count: next}.Marshal()
	_ = checker.WriteFileAt(tmp, "timeouts-"+id, st, checker.TimeoutsFile, data)
	return next
}
