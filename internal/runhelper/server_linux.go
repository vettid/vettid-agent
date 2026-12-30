//go:build linux

package runhelper

// The helper's server (AGENT-LINUX-RUNTIME §6, §7, §9): one connection at
// a time, the connector's uid only, a run per `start` with its own
// goroutine, and the end of every run (kill the cgroup, remove the run's
// folder, clean the slot) whatever way it ended.
//
// Every run ends with an `ended` message, after an `error` if there was
// one, except a `start` refused before any run existed (the error alone).

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/channel"
)

// beforeEnded is a test seam: between a connection's end and the signal
// that tells Serve of it. Atomic, like the seams below.
var beforeEnded atomic.Pointer[func()]

// afterSlotFreed is a test seam: after a connection has given back its
// place and before it closes the socket. afterConnClosed is another: after
// the socket is closed, before serveConn returns. Both are nil outside tests
// (atomic: a connection's teardown can still be running when a test sets the
// next one).
var (
	afterSlotFreed  atomic.Pointer[func()]
	afterConnClosed atomic.Pointer[func()]
)

func runSeam(p *atomic.Pointer[func()]) {
	if f := p.Load(); f != nil {
		(*f)()
	}
}

// afterEndedSent is a test seam: after a run's `ended` is sent, before the
// run's goroutine goes on.
var afterEndedSent = func() {}

// beforeCheckAnswer is a test seam: after a check's result is known, before
// its answer is sent.
var beforeCheckAnswer = func() {}

// Config is what the helper runs on.
type Config struct {
	Name string
	Svc  channel.ServiceConfig
	// RunnerGIDs are the runners' primary gids, slot 1 then 2, read from
	// the account database at the helper's start.
	RunnerGIDs [2]uint32
	Root       *RunRoot
	Cg         *Cgroups
	CgroupRoot string
	// LauncherPath is the program the launcher is started from.
	LauncherPath string
	// MemberHome is the member's home folder from the account database
	// (root's file, never the connector's word): the launcher checks that
	// the runner can't open it (§8, step 2). Empty: the member has none.
	MemberHome string
	// Admin is the member's administrator check (§11.5); AdminChecker.Check is the
	// real one; nil refuses every run (not checked).
	Admin func(memberUID uint32) AdminResult
	// AdminProxy is Admin for a proxy opening (a `check`); nil: Admin.
	// AdminChecker.CheckProxy is the real one (its request counts among the
	// four checks of AGENT-LINUX-CHECKER §3.5, not the two run starts).
	AdminProxy func(memberUID uint32) AdminResult
	// CorePattern reads /proc/sys/kernel/core_pattern.
	CorePattern func() (string, error)
	Cleaners    [2]*Cleaner
	Log         *slog.Logger
	// Hidden checks what the unit hides (AGENT-LINUX-CHECKER §8); nil: no
	// check is made (the helper's tests that are not about it).
	Hidden *HiddenGuard
	// Resolver copies the resolver's two files into the runs' folder before
	// each run starts; nil: none (the helper's tests that are not about it).
	Resolver *ResolverCopy

	// Waits; zero means the default.
	LaunchWait  time.Duration // the launcher's answer (30 s; chosen)
	GoWait      time.Duration // the connector's go or refuse (60 s; chosen)
	CollectWait time.Duration // the connector's `collected` (30 s; chosen)
	RetryEvery  time.Duration // a slot out of use is tried again (30 s; chosen)
}

func (c *Config) defaults() {
	if c.LaunchWait == 0 {
		c.LaunchWait = 30 * time.Second
	}
	if c.GoWait == 0 {
		c.GoWait = 60 * time.Second
	}
	if c.CollectWait == 0 {
		c.CollectWait = 30 * time.Second
	}
	if c.RetryEvery == 0 {
		c.RetryEvery = 30 * time.Second
	}
	if c.Admin == nil {
		// No checker is never "clear".
		c.Admin = func(uint32) AdminResult {
			return AdminResult{Result: AdminNotChecked, Reasons: []string{admincheck.NNoChecker}, Gen: 1}
		}
	}
}

type slotState struct {
	busy    bool
	reasons []string   // not empty: out of use
	dir     *RunDir    // a run's folder that could not be removed
	cg      *RunCgroup // a cgroup that could not be removed
}

// Helper is the helper's state.
type Helper struct {
	cfg Config

	mu    sync.Mutex
	slots [2]slotState
	// holder is the token of the connection that has the helper's one place,
	// 0 when it is free; a connection gives back only its own token, once
	// (see serveConnHolding). holderSeq makes the tokens.
	holder    uint64
	holderSeq uint64

	// What showed through (AGENT-LINUX-CHECKER §8): hid is its code, set
	// once, with hidCh closed at the same time; the runs that were going
	// when it was set are counted in live, which the connection waits for
	// before it closes. settle is the open connection's: told when a request
	// has been answered since (see serveConn). pending counts the requests
	// accepted and not yet answered to the end (a run's `ended`, a check's
	// answer), which the connection waits for as well.
	hid   string
	hidCh chan struct{}
	live  sync.WaitGroup
	// unkillable is set when a run that something showing through ended could
	// not be shown to have ended: the helper then exits with an error, so
	// that the unit's stop kills what the helper could not.
	unkillable atomic.Bool
	settle     chan struct{}
	pending    atomic.Int32
}

// adminMessage is the `admin` message for a result: every result carries
// the number of its checker's one count (the connector orders answers by
// it); a result with none is not trusted as one, and says so.
func adminMessage(run string, res AdminResult) Message {
	if res.Gen == 0 {
		res = AdminResult{Result: AdminNotChecked, Reasons: []string{admincheck.NNoChecker}, Gen: 1}
	}
	return Message{Type: TypeAdmin, Run: run, At: now().UTC().Format(time.RFC3339), Gen: res.Gen, Result: res.Result, Reasons: res.Reasons, Reported: res.Reported, Detail: res.Detail}
}

// logNotChecked puts the codes of a check that could not be completed in the
// helper's journal, so that a refusal can be traced to the step that gave it
// (codes are fixed words, never a rule's or a file's text).
func (h *Helper) logNotChecked(res AdminResult) {
	if res.Result == AdminNotChecked && h.cfg.Log != nil {
		h.cfg.Log.Warn("the administrator check could not be completed", "code", strings.Join(res.Reasons, ","))
	}
}

// New makes a helper. Call StartCleanup before Serve.
func New(cfg Config) *Helper {
	cfg.defaults()
	h := &Helper{cfg: cfg, hidCh: make(chan struct{})}
	if cfg.Hidden != nil {
		cfg.Hidden.Start(h.onHidden)
	}
	return h
}

// Close lets go of the helper's watches.
func (h *Helper) Close() {
	if h.cfg.Hidden != nil {
		h.cfg.Hidden.Close()
	}
}

// onHidden is the guard's word that something shows through (§8): it is
// kept for good, so every later start and proxy opening is refused, and
// the runs going are told by hidCh to end at once.
func (h *Helper) onHidden(code string) {
	h.mu.Lock()
	if h.hid != "" {
		h.mu.Unlock()
		return
	}
	h.hid = code
	close(h.hidCh)
	h.mu.Unlock()
	h.cfg.Log.Warn("a hidden path shows through: runs are refused and the helper will exit", "code", code)
}

// hiddenCode is the code of what showed through, "" if nothing did.
func (h *Helper) hiddenCode() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hid
}

// enter counts a run that has passed its check as going, unless something
// showed through already; the run's end calls h.live.Done. The count and
// the latch are one step, so a run is either refused or one onHidden's
// ending reaches.
func (h *Helper) enter() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hid != "" {
		return false
	}
	h.live.Add(1)
	return true
}

// answered tells the connection that a request has been answered, once
// something showed through.
func (h *Helper) answered() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hid == "" || h.settle == nil {
		return
	}
	select {
	case h.settle <- struct{}{}:
	default:
	}
}

// lastCheckWait is the bound of lastCheck's hidden-path check (the helper's
// 10 s bound, §8); a test build narrows it.
var lastCheckWait = admincheck.Overall

// beforeLastCheck is a test seam, called with the guard just before
// lastCheck's check.
var beforeLastCheck = func(*HiddenGuard) {}

// lastCheck is the hidden-path check once more, just before a run's program
// starts. refuse is false when the check is whole and nothing shows through.
// Otherwise res is the administrator check's answer with the code merged (its
// own number kept), and latched says that something showed through, which is
// told by the guard itself, not by the helper's own flag, set a moment later
// by the guard's callback; the answer is then only "not checked" with the
// code, the administrator check not asked. The hidden-path check has the one
// bound (lastCheckWait); the administrator check that follows a refusal
// that is not a latch is asked without a second hidden-path check, and both
// are counted in the connector's start guard.
func (h *Helper) lastCheck() (res AdminResult, refuse, latched bool) {
	g := h.cfg.Hidden
	if g == nil {
		return res, false, false
	}
	beforeLastCheck(g)
	code := g.Check(time.Now().Add(lastCheckWait))
	latched = g.Latched() != "" || h.hiddenCode() != ""
	if code == "" && !latched {
		return res, false, false
	}
	if latched {
		// The run is ended and its answer is not wanted: the administrator
		// check is not asked, which could take its whole bound.
		if code == "" {
			code = g.Latched()
		}
		if code == "" {
			code = h.hiddenCode()
		}
		return AdminResult{Result: AdminNotChecked, Reasons: []string{code}}, true, true
	}
	res = h.askMerged(false, code)
	return res, true, false
}

// refusalCode is the `error` code of a run refused for its administrator
// check's answer: the service accounts' own admin, or the member's, or a check
// that could not be completed (§11.3, §7).
func refusalCode(res AdminResult) string {
	if res.Result == AdminAdmin && !res.MemberAdmin() {
		return CodeServiceAdmin
	}
	return CodeMemberIsAdmin
}

// copyResolver puts the resolver's files as they are now in the runs' folder:
// before a run start, and before the administrator check, whose own
// programs (sudo looks up this computer's name) read them too. The answer of
// the kept-socket look is the start's (TypeStart), not this one's.
func (h *Helper) copyResolver() {
	if h.cfg.Resolver != nil {
		h.cfg.Resolver.Refresh()
	}
}

// askMerged asks the administrator check and merges code, if any, into its
// answer.
func (h *Helper) askMerged(proxy bool, code string) AdminResult {
	h.copyResolver()
	ask := h.cfg.Admin
	if proxy && h.cfg.AdminProxy != nil {
		ask = h.cfg.AdminProxy
	}
	return h.mergeCode(ask(h.cfg.Svc.MemberUID), code)
}

// mergeCode puts the hidden-path check's refusal into an administrator
// check's answer: a clear becomes "not checked" with the code, the check's
// own number kept, a "not checked" gets the code too, an admin stays one. A
// helper that has latched refuses with its own code whatever code is given.
func (h *Helper) mergeCode(res AdminResult, code string) AdminResult {
	if code == "" {
		code = h.hiddenCode()
	}
	switch {
	case code == "":
	case res.Result == AdminClear:
		res = AdminResult{Result: AdminNotChecked, Reasons: []string{code}, Gen: res.Gen, Reported: res.Reported}
	case res.Result == AdminNotChecked && !contains(res.Reasons, code):
		res.Reasons = append(append([]string(nil), res.Reasons...), code)
	}
	return res
}

// admin is the administrator check of a run start or a proxy opening with
// the hidden-path check before it (§8): a path that shows through, or a
// check that could not be made, refuses as "not checked" with its own
// reason, unless the check itself found the member an administrator.
func (h *Helper) admin(proxy bool) AdminResult {
	// Cost: the copy reads and writes two files of at most 64 KiB each, in
	// about 0.1 ms measured for two files of that size, once per check; a check is asked once per run
	// start or proxy opening on the helper's one connection, and each is
	// bounded by admincheck.Overall (10 s) and the two run slots, so the copy
	// is a tiny part of work the member can already ask for and can't keep
	// the helper busy.
	h.copyResolver()
	// The two are asked at once, so the hidden-path check's wait and
	// judging are counted in the helper's 10 s bound (§8) with the check's
	// own (admincheck.Overall), not after it: with the checker's wait the
	// whole stays within the connector's.
	var found chan string
	if g := h.cfg.Hidden; g != nil {
		found = make(chan string, 1)
		go func() { found <- g.Check(time.Now().Add(admincheck.Overall)) }()
	}
	ask := h.cfg.Admin
	if proxy && h.cfg.AdminProxy != nil {
		ask = h.cfg.AdminProxy
	}
	res := ask(h.cfg.Svc.MemberUID)
	code := ""
	if found != nil {
		code = <-found
	}
	return h.mergeCode(res, code)
}

// StartCleanup is the helper's start (§6): it ends every process of both
// runners and runs the rest of the cleanup before it takes a connection.
// A slot that does not come out clean is out of use.
func (h *Helper) StartCleanup() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range h.slots {
		h.slots[i].reasons = h.cfg.Cleaners[i].Run()
		if len(h.slots[i].reasons) > 0 {
			h.cfg.Log.Warn(fmt.Sprintf("slot %d is out of use", i+1), "code", strings.Join(h.slots[i].reasons, ","))
		}
	}
}

// Clean reports whether both slots are clean.
func (h *Helper) Clean() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.slots[0].reasons) == 0 && len(h.slots[1].reasons) == 0
}

var errUnkillable = errors.New("a run that was to end at once could not be shown to have ended")

// Serve takes connections from l until ctx ends, or until a connection
// has closed and both slots are clean (it then returns nil, so the
// next connection finds a fresh helper; §6). A caller that is not the
// connector's uid, and a second connection while one is open, are closed
// at once.
func (h *Helper) Serve(ctx context.Context, l *net.UnixListener) error {
	go func() {
		<-ctx.Done()
		l.Close()
	}()
	stop := make(chan struct{})
	defer close(stop)
	accepted := make(chan *net.UnixConn)
	acceptErr := make(chan error, 1)
	startAccept := func() {
		go func() {
			for {
				c, err := l.AcceptUnix()
				if err != nil {
					acceptErr <- err
					return
				}
				select {
				case accepted <- c:
				case <-stop:
					c.Close()
					return
				}
			}
		}()
	}
	startAccept()
	ended := make(chan struct{}, 1)
	handle := func(c *net.UnixConn) {
		conn := NewConn(c)
		cred, err := conn.PeerCred()
		if err != nil || cred.Uid != h.cfg.Svc.ConnectorUID {
			conn.Close()
			h.cfg.Log.Warn("a caller that is not the connector was refused")
			return
		}
		h.mu.Lock()
		if h.holder != 0 {
			h.mu.Unlock()
			conn.Close()
			h.cfg.Log.Warn("a second connection was refused")
			return
		}
		h.holderSeq++
		token := h.holderSeq
		h.holder = token
		h.mu.Unlock()
		go func() {
			// The place is given back inside serveConnHolding, before the
			// socket is closed: a connector that sees the close may open
			// its next connection at once.
			h.serveConnHolding(ctx, conn, token)
			runSeam(&beforeEnded)
			ended <- struct{}{}
		}()
	}
	// tryExit is the end of a connection, or of an idle helper that has
	// something to say for it: the helper exits when no connection is open
	// and both slots are clean, or once something has shown through (§8),
	// whether the slots are clean or not (chosen; not in the spec, which says
	// "once both slots are clean"). A helper that stayed would keep the mounts
	// that no longer hide the new file, and every run would end at once. What
	// a failed cleanup leaves is not lost with the helper: a process, a file
	// in a shared folder, a job, a key or a crash report of a runner is found
	// by the next helper's own start (StartCleanup), which marks the slot out
	// of use again; a run's cgroup and its folder in the run root live in the
	// unit and go with it (the unit's cgroup, and the tmpfs of
	// TemporaryFileSystem=), so the next helper starts without them.
	tryExit := func() (done bool, err error) {
		h.mu.Lock()
		busy := h.holder != 0
		h.mu.Unlock()
		if busy || (!h.Clean() && h.hiddenCode() == "" && !h.unkillable.Load()) {
			// A connection was accepted in the meantime: the helper
			// stays for it, and exits at its end.
			return false, nil
		}
		// Done, unless a caller came in at this moment: a connection
		// this process has accepted would be lost with it, so the
		// accepting stops first (a deadline), what it had already
		// accepted is served, and only then does the helper exit;
		// what has not been accepted waits in the socket unit, which
		// starts the helper again for it (chosen; not in the spec).
		_ = l.SetDeadline(time.Now())
		var late []*net.UnixConn
	drain:
		for {
			select {
			case c := <-accepted:
				late = append(late, c)
			case err := <-acceptErr:
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					for _, c := range late {
						c.Close()
					}
					if ctx.Err() != nil {
						return true, nil
					}
					return true, err
				}
				break drain
			}
		}
		if len(late) == 0 {
			l.Close()
			if h.unkillable.Load() {
				return true, errUnkillable
			}
			return true, nil
		}
		_ = l.SetDeadline(time.Time{})
		startAccept()
		for _, c := range late {
			handle(c)
		}
		return false, nil
	}
	// hc is the signal that something showed through, once a connection
	// has been served: a helper that has served none waits for the one
	// that started it, which is answered (as "not checked") and then closed.
	// Exiting before it would only start the helper again for the same
	// caller (chosen; not in the spec).
	var hc <-chan struct{}
	for {
		select {
		case c := <-accepted:
			handle(c)
			hc = h.hidCh
		case <-hc:
			hc = nil
			if done, err := tryExit(); done {
				return err
			}
		case <-ended:
			if done, err := tryExit(); done {
				return err
			}
		case err := <-acceptErr:
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
}

// The bounds of one connection's bookkeeping (chosen; not in the spec): the
// administrator checks asked for and not yet answered, and the finished run
// ids remembered (the ids of runs and checks still going are always kept;
// the ids are 128 bits of randomness, so one that has left the window
// can't come again but by a connector that repeats itself).
const (
	// maxOutstandingChecks is AGENT-LINUX-CHECKER §3.5's four checks at
	// once; the checker's own cap (maxCheckRequests) is the same figure.
	maxOutstandingChecks = 4
	maxRecentRunIDs      = 1024
)

// idSet is a connection's run ids: those going, and a bounded window of
// those finished. It is safe for use from the run goroutines.
type idSet struct {
	mu     sync.Mutex
	m      map[string]bool // true: going; false: finished
	recent []string        // the finished ones, oldest first
	max    int
}

func newIDSet(max int) *idSet { return &idSet{m: map[string]bool{}, max: max} }

// begin records id as going; false if it is already known.
func (s *idSet) begin(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[id]; ok {
		return false
	}
	s.m[id] = true
	return true
}

// state answers, in one locked read, whether id is known (going or in the
// window of the finished) and whether it is going: two reads could see a
// run finish in between.
func (s *idSet) state(id string) (known, going bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	going, known = s.m[id]
	return known, going
}

// finish moves id to the window, and drops the oldest finished ones past
// its size.
func (s *idSet) finish(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.m[id]; !ok || !v {
		return
	}
	s.m[id] = false
	s.recent = append(s.recent, id)
	for len(s.recent) > s.max {
		delete(s.m, s.recent[0])
		s.recent = s.recent[1:]
	}
}

// usedError is the refusal of an id already used on the connection, with
// whether it was going when it was read (the same read that found it used).
type usedError struct {
	err   error
	going bool
}

func (e *usedError) Error() string { return e.err.Error() }
func (e *usedError) Unwrap() error { return e.err }

// afterIDState is called just after a start's or a check's id has been
// looked up (known and going, in one read), replaced by tests: whatever
// happens to the id after it, the refusal goes by that one read.
var afterIDState = func(*idSet, string) {}

// runState is a run the connection holds.
type runState struct {
	slot  int
	run   string
	argv  []string
	env   []string
	cwd   *string
	files []*os.File
	in    chan Message
	// retire forgets the run: it is called by the run's end before `ended`
	// is sent, so a client that has seen `ended` finds the id spent.
	retire func()
}

// serveConn is one connection's life, for a connection that holds no place.
func (h *Helper) serveConn(ctx context.Context, conn *Conn) {
	h.serveConnHolding(ctx, conn, 0)
}

// freeSlot gives back the place of the connection with the token, if it
// still holds it.
func (h *Helper) freeSlot(token uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if token != 0 && h.holder == token {
		h.holder = 0
	}
}

// serveConnHolding is one connection's life. The connection with a token
// holds the helper's place (token 0: none). Whatever way it ends (the
// connector's close, an error, a panic, the cancel of ctx), the deferred
// teardown ends its runs, checks and watcher goroutines, gives the place
// back, and only then closes the socket. The idle-retry goroutine is not
// waited for: a retry can take seconds (a slot's cgroup or keys), and the
// next connection must not be refused for it. A retry still going when the
// place is free touches only the helper's slot state, which retrySlot marks
// busy and changes under h.mu, as it does beside any connection.
func (h *Helper) serveConnHolding(ctx context.Context, conn *Conn, token uint64) {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup // the runs and checks of the connection
	var bg sync.WaitGroup // its other goroutines
	defer func() {
		// The connection closing kills every run of it (§7).
		cancel()
		wg.Wait()
		bg.Wait()
		h.freeSlot(token)
		runSeam(&afterSlotFreed)
		conn.Close()
		runSeam(&afterConnClosed)
	}()
	// A cancel ends a blocked read or send by a deadline; the socket is
	// closed only by the teardown, after the place is given back.
	bg.Add(1)
	go func() {
		defer bg.Done()
		<-ctx.Done()
		_ = conn.SetDeadline(time.Now())
	}()
	// When something shows through (§8) the runs going are ended at once
	// (runOne), and once their `ended` is sent the connection is closed: the
	// helper exits at its end, and the next connection finds a fresh one. A
	// connection that was opened after it showed through is closed only
	// after one request has been answered, as "not checked", since its
	// caller is on its way with one (chosen; not in the spec).
	h.mu.Lock()
	late := h.hid != ""
	settle := make(chan struct{}, 1) // this connection's own: an answer of another one's is not its
	h.settle = settle
	h.mu.Unlock()
	bg.Add(1)
	go func() {
		defer bg.Done()
		select {
		case <-h.hidCh:
		case <-ctx.Done():
			return
		}
		if late {
			select {
			case <-settle:
			case <-ctx.Done():
				return
			}
		}
		// What is still being answered is answered first: a check or a start
		// in its administrator check, as well as the runs going.
		for h.pending.Load() > 0 && ctx.Err() == nil {
			time.Sleep(5 * time.Millisecond)
		}
		h.live.Wait()
		cancel()
	}()
	// A new connection finds out about both slots, and the helper tries
	// the cleanup of one that is out of use again first.
	for i := 1; i <= 2; i++ {
		// A slot whose cgroup could not be emptied, or whose keyrings
		// could not be cleared, is not tried again here: the try waits for
		// the cgroup for up to emptyWait or for the kernel's key cleanup,
		// and the connector waits only so long for these messages. The
		// idle tries below do it.
		h.mu.Lock()
		stuck := contains(h.slots[i-1].reasons, ReasonCgroup) || contains(h.slots[i-1].reasons, ReasonKeys)
		h.mu.Unlock()
		if !stuck {
			h.retrySlot(i)
		}
		h.mu.Lock()
		reasons := append([]string(nil), h.slots[i-1].reasons...)
		h.mu.Unlock()
		clean := len(reasons) == 0
		m := Message{Type: TypeSlot, Slot: i, Clean: &clean}
		if !clean {
			m.Reason = strings.Join(reasons, ",")
		}
		_ = conn.Send(m)
	}
	runs := map[string]*runState{}
	var rmu sync.Mutex // guards runs, which a run's end prunes
	used := newIDSet(maxRecentRunIDs)
	var outstanding atomic.Int32 // administrator checks not yet answered
	// Idle points: a slot that is out of use is tried again every so often
	// while the connection is open, not only at its start and when the
	// other slot's run ends (chosen; not in the spec).
	go func() {
		t := time.NewTicker(h.cfg.RetryEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				h.retrySlot(1)
				if ctx.Err() != nil {
					return
				}
				h.retrySlot(2)
			}
		}
	}()
	for {
		m, files, err := conn.Read()
		if err != nil {
			return
		}
		switch m.Type {
		case TypeStart:
			rs, serr := h.admit(m, files, used)
			if serr != nil {
				closeAll(files)
				var se *StartError
				code := CodeBadRequest
				if errors.As(serr, &se) {
					code = se.Code
				}
				// A start refused before admission has no run to end, but
				// the connector waits for `ended`: it gets one, clean (no
				// slot was touched), unless the id belongs to a run of this
				// connection that is going (chosen; not in the spec). That
				// is decided before the error is sent: what is going could
				// finish in between, and its `ended` would then be sent for
				// it, not for this refusal.
				rid := runIfValid(m.Run)
				var ue *usedError
				endIt := rid != "" && !(errors.As(serr, &ue) && ue.going)
				_ = conn.Send(Message{Type: TypeError, Run: rid, Code: CodeWord(code)})
				if endIt {
					clean := true
					_ = conn.Send(Message{Type: TypeEnded, Run: rid, Clean: &clean})
				}
				continue
			}
			rmu.Lock()
			runs[rs.run] = rs
			rmu.Unlock()
			var once sync.Once
			rs.retire = func() {
				once.Do(func() {
					// The run is over: forget it (only this run's own entry),
					// so a late message for it is answered bad_run and does
					// not pile up behind a reader that is gone; its argv and
					// environment are let go. Then the id is spent, before
					// `ended` is sent.
					rmu.Lock()
					if runs[rs.run] == rs {
						delete(runs, rs.run)
					}
					rs.argv, rs.env, rs.cwd = nil, nil, nil
					rmu.Unlock()
					used.finish(rs.run)
				})
			}
			h.pending.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer h.pending.Add(-1)
				h.runOne(ctx, conn, rs)
				rs.retire()
				rs.files = nil
				// The other slot, if it is out of use, is tried again now.
				h.retrySlot(3 - rs.slot)
			}()
		case TypeCheck:
			closeAll(files)
			// A check refused gets its error and, unless its id is one going,
			// `ended`: the connector waits for the end of what it asked.
			// Whether the id is going is decided before the error is sent,
			// as for a start.
			refuseCheck := func(code string, going bool) {
				rid := runIfValid(m.Run)
				endIt := rid != "" && len(files) == 0 && !going
				_ = conn.Send(Message{Type: TypeError, Run: rid, Code: CodeWord(code)})
				if endIt {
					clean := true
					_ = conn.Send(Message{Type: TypeEnded, Run: rid, Clean: &clean})
				}
			}
			if len(files) > 0 {
				_ = conn.Send(Message{Type: TypeError, Run: runIfValid(m.Run), Code: CodeWord(CodeBadRun)})
				return
			}
			known, going := used.state(m.Run)
			afterIDState(used, m.Run)
			if !ValidRun(m.Run) || known {
				refuseCheck(CodeBadRun, going)
				continue
			}
			if outstanding.Load() >= maxOutstandingChecks {
				refuseCheck(CodeBadRequest, false)
				continue
			}
			used.begin(m.Run)
			outstanding.Add(1)
			h.pending.Add(1)
			wg.Add(1)
			go func(run string) {
				defer wg.Done()
				defer h.pending.Add(-1)
				res := h.admin(true)
				// Finished before the answer is sent, so a check asked
				// for on the answer finds the count and the window as
				// they are.
				used.finish(run)
				// The permit is held until the answer is sent: a client
				// that does not read its answers cannot pile up checks
				// blocked in the send.
				defer outstanding.Add(-1)
				beforeCheckAnswer()
				h.logNotChecked(res)
				_ = conn.Send(adminMessage(run, res))
				h.answered()
			}(m.Run)
		case TypeGo, TypeRefuse, TypeTerminate, TypeCollected:
			if len(files) > 0 {
				closeAll(files)
				_ = conn.Send(Message{Type: TypeError, Code: CodeWord(CodeBadDescriptors)})
				return
			}
			rmu.Lock()
			rs := runs[m.Run]
			delivered := false
			if rs != nil {
				select {
				case rs.in <- m:
					delivered = true
				default:
				}
			}
			rmu.Unlock()
			switch {
			case rs == nil:
				_ = conn.Send(Message{Type: TypeError, Run: runIfValid(m.Run), Code: CodeWord(CodeBadRun)})
			case !delivered:
				_ = conn.Send(Message{Type: TypeError, Run: rs.run, Code: CodeWord(CodeBadRequest)})
				return
			}
		default:
			// A helper's own type, or any other: not for the helper to read.
			closeAll(files)
			_ = conn.Send(Message{Type: TypeError, Code: CodeWord(CodeBadRequest)})
			return
		}
	}
}

// runIfValid is the run id for an error message, or "" if it is not one
// (a bad id is not echoed).
func runIfValid(s string) string {
	if ValidRun(s) {
		return s
	}
	return ""
}

// admit checks a `start` and takes its slot: the fields, the descriptors,
// the run id unused on this connection, the slot free.
func (h *Helper) admit(m Message, files []*os.File, used *idSet) (*runState, error) {
	// The id is looked up once, first: every refusal carries whether it
	// was going, whatever the refusal's reason, so a start that reuses a
	// going id is never given an `ended`.
	known, going := used.state(m.Run)
	afterIDState(used, m.Run)
	refuse := func(err error) error { return &usedError{err: err, going: going} }
	if err := CheckStart(m); err != nil {
		return nil, refuse(err)
	}
	if err := StartSupported(m); err != nil {
		return nil, refuse(err)
	}
	if err := CheckDescriptors(m, files); err != nil {
		return nil, refuse(err)
	}
	if known {
		return nil, refuse(bad(CodeBadRun, "the run id was used"))
	}
	// The resolver's files as they are now, for the run about to start, and
	// the kept sockets, which must be sockets: a refusal here goes the way of
	// every other, so an id that is going is not ended by it.
	if h.cfg.Resolver != nil {
		if code := h.cfg.Resolver.Refresh(); code != "" {
			return nil, refuse(bad(code, "a socket the unit keeps for runs is not as expected"))
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	s := &h.slots[m.Slot-1]
	switch {
	case s.busy:
		return nil, refuse(bad(CodeBadSlot, "the slot is busy"))
	case len(s.reasons) > 0:
		return nil, refuse(bad(CodeSlotOutOfUse, "the slot is out of use"))
	}
	s.busy = true
	used.begin(m.Run)
	return &runState{slot: m.Slot, run: m.Run, argv: m.Argv, env: m.Env, cwd: m.Cwd, files: files, in: make(chan Message, 8)}, nil
}

// retrySlot tries a slot's cleanup again when it is out of use and idle.
// The slot is marked busy for the time, and the helper's lock is not held
// while the cleanup runs (it can wait on the kernel's key GC and on the
// sweeper), so admitting a run on the other slot, a run's end and a new
// connection are not stuck behind it.
func (h *Helper) retrySlot(slot int) {
	h.mu.Lock()
	s := &h.slots[slot-1]
	if s.busy || len(s.reasons) == 0 {
		h.mu.Unlock()
		return
	}
	s.busy = true
	cg, dir := s.cg, s.dir
	h.mu.Unlock()
	reasons, cg, dir := h.finishSlot(slot, cg, dir)
	h.mu.Lock()
	s.reasons, s.cg, s.dir = reasons, cg, dir
	s.busy = false
	h.mu.Unlock()
}

// finishSlot removes what a run left (a cgroup, a run folder) and runs the
// cleaner; it returns the reasons the slot is not clean and what is still
// left to remove. It takes no lock: the caller has the slot marked busy.
func (h *Helper) finishSlot(slot int, cg *RunCgroup, dir *RunDir) ([]string, *RunCgroup, *RunDir) {
	var reasons []string
	if cg != nil {
		if err := cg.Close(); err != nil {
			reasons = append(reasons, ReasonCgroup)
		} else {
			cg = nil
		}
	}
	// Processes first, so nothing still running writes behind the removal.
	if len(reasons) == 0 {
		for _, r := range h.cfg.Cleaners[slot-1].endProcesses() {
			reasons = append(reasons, r)
		}
	}
	if dir != nil {
		if err := dir.Remove(); err != nil {
			reasons = append(reasons, ReasonRunDir)
		} else {
			dir = nil
		}
	}
	for _, r := range h.cfg.Cleaners[slot-1].Run() {
		if !contains(reasons, r) {
			reasons = append(reasons, r)
		}
	}
	return reasons, cg, dir
}
