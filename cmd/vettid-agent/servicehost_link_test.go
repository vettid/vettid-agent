package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
	"github.com/vettid/vettid-agent/internal/pairing/pairtest"
	"github.com/vettid/vettid-agent/internal/state"
)

// keptRuns is an mcp.Runs that keeps what the test says, as toolRuns
// does, and records who asked it.
type keptRuns struct {
	mu      sync.Mutex
	kept    int
	onEmpty func()
	closed  int
	callers []string // callerOf of each Status
	// reqs is the link's request client; gate, if set, holds Close until
	// it is closed.
	reqs *request.Client
	gate chan struct{}
	// host, if set, is the host whose lock Kept must be called under;
	// unlocked counts the calls made without it.
	host     *serviceHost
	unlocked int
}

func (k *keptRuns) Run(context.Context, mcp.RunCall) (*mcp.RunOutcome, error) {
	return nil, errors.New("not here")
}

func (k *keptRuns) Status(ctx context.Context, _ string) (*mcp.RunOutcome, bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.callers = append(k.callers, callerOf(ctx))
	return nil, false, nil
}

func (k *keptRuns) Kept() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.host != nil && k.host.mu.TryLock() {
		k.host.mu.Unlock()
		k.unlocked++
	}
	return k.kept
}

func (k *keptRuns) SetOnEmpty(f func()) {
	k.mu.Lock()
	k.onEmpty = f
	k.mu.Unlock()
}

func (k *keptRuns) Close() {
	k.mu.Lock()
	gate := k.gate
	k.mu.Unlock()
	if gate != nil {
		<-gate
	}
	k.mu.Lock()
	k.closed++
	k.kept = 0
	k.mu.Unlock()
}

// setKept says what the runs keep, as a run kept by a call does (without
// onEmpty).
func (k *keptRuns) setKept(n int) {
	k.mu.Lock()
	k.kept = n
	k.mu.Unlock()
}

// empty drops what is kept, as an expiry does.
func (k *keptRuns) empty() {
	k.mu.Lock()
	k.kept = 0
	f := k.onEmpty
	k.mu.Unlock()
	if f != nil {
		f()
	}
}

func (k *keptRuns) state() (closed int, callers []string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.closed, slices.Clone(k.callers)
}

// linkHost is a paired service host whose links get runs from newRuns;
// made counts the links opened.
type linkHost struct {
	*testHost
	v    *pairtest.Vault
	made int
	runs []*keptRuns
	mu   sync.Mutex
	kept int // what each new link's runs keep
}

// configure, if given, sets up the host before it serves.
func startLinkHost(t *testing.T, kept int, configure ...func(*serviceHost)) *linkHost {
	t.Helper()
	v := newVault(t)
	dir := pairedDir(t, v)
	withTestMCP(t, v, nil)
	pairOptions = nil
	lh := &linkHost{kept: kept, v: v}
	h := &serviceHost{Dir: dir, IdleStop: time.Minute, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Protectors: serviceProtectors(dir),
		resolve:    func(string) state.Protector { return cmdTestProtector{} },
		ToolRuns: func(c *request.Client) mcp.Runs {
			lh.mu.Lock()
			defer lh.mu.Unlock()
			lh.made++
			k := &keptRuns{kept: lh.kept, reqs: c}
			lh.runs = append(lh.runs, k)
			return k
		}}
	for _, f := range configure {
		f(h)
	}
	th := &testHost{h: h, clients: make(chan *hostConn), done: make(chan error, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	th.cancel = cancel
	go func() {
		th.done <- h.Serve(ctx, func(ctx context.Context) (*hostConn, error) {
			select {
			case c := <-th.clients:
				return c, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-th.done:
		case <-time.After(10 * time.Second):
			t.Error("the host did not stop")
		}
	})
	lh.testHost = th
	return lh
}

func (lh *linkHost) links() (int, []*keptRuns) {
	lh.mu.Lock()
	defer lh.mu.Unlock()
	return lh.made, slices.Clone(lh.runs)
}

// msgStatus asks leash.check_status for a run's id.
const msgStatus = `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"leash.check_status","arguments":{"request_id":"01JB2Z6V9K3M4N5P6Q7R8S9REQ"}}}`

// stubAs serves one stub of user: it lists the tools, asks
// leash.check_status once, waits until the runs have been asked, and
// leaves. It returns once the host has closed the stub's connection.
func (lh *linkHost) stubAs(t *testing.T, user string) {
	t.Helper()
	lh.stubOpen(t, user).leave(t)
}

// openStub is a stub served by the host, still attached.
type openStub struct {
	client net.Conn
	closed chan struct{}
	h      *serviceHost
}

// leave closes the stub's end and waits until the host has closed its
// connection.
func (s *openStub) leave(t *testing.T) {
	t.Helper()
	s.client.Close()
	s.ended(t)
}

// ended waits until the host has closed the stub's connection and then
// given its place back: the host closes the connection first, so a next
// stub sent before the place is free would be refused as in use.
func (s *openStub) ended(t *testing.T) {
	t.Helper()
	select {
	case <-s.closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the stub's session did not end")
	}
	waitLink(t, "the stub's place was not given back", func() bool {
		s.h.mu.Lock()
		defer s.h.mu.Unlock()
		return !s.h.mcpActive
	})
}

// stubOpen is stubAs without leaving: the stub stays attached.
func (lh *linkHost) stubOpen(t *testing.T, user string) *openStub {
	t.Helper()
	server, client := net.Pipe()
	closed := make(chan struct{})
	var once sync.Once
	c := &hostConn{rw: server, op: channel.OpMCP, user: user,
		accept: func() error { return nil },
		refuse: func(error) error { once.Do(func() { close(closed) }); return server.Close() },
		close: func() error {
			once.Do(func() { close(closed) })
			return server.Close()
		},
		setDeadline: server.SetDeadline,
	}
	select {
	case lh.clients <- c:
	case <-time.After(5 * time.Second):
		t.Fatal("the host took no client")
	}
	_, before := lh.asked()
	_ = client.SetDeadline(time.Now().Add(20 * time.Second))
	go func() { _, _ = io.WriteString(client, msgInit+"\n"+msgList+"\n"+msgStatus+"\n") }()
	if names := toolNames(t, client); !slices.Contains(names, "leash.run_with_secret") {
		t.Fatalf("not the paired session: tools %v", names)
	}
	go func() { _, _ = io.Copy(io.Discard, client) }()
	deadline := time.Now().Add(10 * time.Second)
	for _, n := lh.asked(); n == before; _, n = lh.asked() {
		if time.Now().After(deadline) {
			t.Fatal("leash.check_status did not reach the runs")
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Cleanup(func() { client.Close() })
	return &openStub{client: client, closed: closed, h: lh.h}
}

// current is the host's link (nil if none).
func (lh *linkHost) current() *hostLink {
	lh.h.mu.Lock()
	defer lh.h.mu.Unlock()
	return lh.h.link
}

// manager is the host's access manager, as the link set it.
func (lh *linkHost) manager() bool {
	lh.h.mu.Lock()
	defer lh.h.mu.Unlock()
	return lh.h.mgr != nil
}

// asked is the callers of every link's runs' Status, and how many.
func (lh *linkHost) asked() ([]string, int) {
	_, runs := lh.links()
	var all []string
	for _, k := range runs {
		_, c := k.state()
		all = append(all, c...)
	}
	return all, len(all)
}

// linkState is whether the host keeps a link, and whether one is attached.
func (lh *linkHost) linkState() (kept, attached bool) {
	lh.h.mu.Lock()
	defer lh.h.mu.Unlock()
	if lh.h.link == nil {
		return false, false
	}
	return true, lh.h.link.attached
}

func waitLink(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

const (
	memberA = "S-1-5-21-1000000001-1000000002-1000000003-1001"
	memberB = "S-1-5-21-1000000001-1000000002-1000000003-1002"
)

// TestHostLinkOutlivesStub: while the runs keep something, the vault link
// outlives the stub that opened it; the next stub is served on the same
// link (its runs are asked with that stub's own token user); once nothing
// is kept and no stub is attached, the link closes and its runs end.
func TestHostLinkOutlivesStub(t *testing.T) {
	lh := startLinkHost(t, 1)
	lh.stubAs(t, memberA)
	if kept, attached := lh.linkState(); !kept || attached {
		t.Fatalf("after the stub left: link kept %v, attached %v", kept, attached)
	}
	made, runs := lh.links()
	if closed, _ := runs[0].state(); made != 1 || closed != 0 {
		t.Fatalf("after the stub left: %d links, runs closed %d times", made, closed)
	}
	// The link's request client gives no run's status: its runs do.
	if !runs[0].reqs.RunsApart() {
		t.Error("the link's request client answers for runs")
	}
	if lh.h.Held() == 0 {
		t.Error("the kept link does not hold the host")
	}
	lh.stubAs(t, memberB)
	made, _ = lh.links()
	if callers, _ := lh.asked(); made != 1 || !slices.Equal(callers, []string{memberA, memberB}) {
		t.Fatalf("links %d, callers %v", made, callers)
	}
	lh.h.mu.Lock()
	rec := lh.h.link.rec
	lh.h.mu.Unlock()
	if !lh.manager() {
		t.Fatal("no access manager while the link is kept")
	}
	runs[0].empty()
	waitLink(t, "the link was not closed once nothing was kept", func() bool { kept, _ := lh.linkState(); return !kept })
	if closed, _ := runs[0].state(); closed != 1 {
		t.Fatalf("runs closed %d times", closed)
	}
	if !allZero(rec.Device) || !allZero(rec.Leash) {
		t.Fatal("the link's record was not cleared when it closed")
	}
	// The link's hold is given back, the access manager dropped, and the
	// request client closed (which zeroes every result it kept).
	waitLink(t, "the link's hold was not given back", func() bool { return lh.h.Held() == 0 })
	if lh.manager() {
		t.Error("the access manager is still set after the link closed")
	}
	if !runs[0].reqs.Closed() {
		t.Error("the request client was not closed with the link")
	}
	// The next stub opens a new link.
	lh.stubAs(t, memberA)
	if made, _ = lh.links(); made != 2 {
		t.Fatalf("links %d, want 2", made)
	}
}

// TestHostLinkClosesWithStub: with nothing kept, the link closes as the
// stub leaves, its runs ended and its record cleared.
func TestHostLinkClosesWithStub(t *testing.T) {
	lh := startLinkHost(t, 0)
	lh.stubAs(t, memberA)
	if kept, _ := lh.linkState(); kept {
		t.Fatal("the link outlived the stub with nothing kept")
	}
	_, runs := lh.links()
	if closed, _ := runs[0].state(); closed != 1 {
		t.Fatalf("runs closed %d times", closed)
	}
}

// TestHostLinkEndsAtForget: an administrator's pair or forget closes the
// kept link first: its runs end (the kept answers are zeroed) before the
// command runs.
func TestHostLinkEndsAtForget(t *testing.T) {
	for _, op := range []channel.Op{channel.OpForget, channel.OpPair} {
		lh := startLinkHost(t, 1)
		lh.stubAs(t, memberA)
		if !lh.h.claimExclusive(context.Background(), op) {
			t.Fatalf("%s: not claimed", op)
		}
		kept, _ := lh.linkState()
		_, runs := lh.links()
		closed, _ := runs[0].state()
		lh.h.releaseExclusive()
		if kept || closed != 1 {
			t.Fatalf("%s: link kept %v, runs closed %d times", op, kept, closed)
		}
	}
}

// TestHostLinkEndsAtStop: the host's stop closes the kept link, its runs
// ended, before Serve returns.
func TestHostLinkEndsAtStop(t *testing.T) {
	lh := startLinkHost(t, 1)
	lh.stubAs(t, memberA)
	lh.cancel()
	if err := lh.waitStopped(t, 10*time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("stopped: %v", err)
	}
	_, runs := lh.links()
	if closed, _ := runs[0].state(); closed != 1 {
		t.Fatalf("runs closed %d times", closed)
	}
	if kept, _ := lh.linkState(); kept {
		t.Fatal("the link is still kept")
	}
}

// TestHostAdminOpsReadNoRun: the administrator's commands (status, live)
// never ask the link's runs: a kept run is read only through a stub's
// leash.check_status.
func TestHostAdminOpsReadNoRun(t *testing.T) {
	lh := startLinkHost(t, 1)
	lh.stubAs(t, memberA)
	_, before := lh.asked()
	for _, op := range []channel.Op{channel.OpStatus, channel.OpLive} {
		fc := lh.connect(t, op)
		if a := fc.waitAnswer(t); a != "accept" {
			t.Fatalf("%s: %s", op, a)
		}
		if err := channel.SendRequest(fc, channel.Request{}); err != nil {
			t.Fatal(err)
		}
		out, code := fc.console(t)
		t.Logf("%s: exit %d, %d bytes", op, code, len(out))
	}
	if callers, n := lh.asked(); n != before {
		t.Fatalf("the runs were asked by an administrator's command: %v", callers)
	}
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// TestHostLinkDropSeesWhatCameMeanwhile: a dropLink(false) that is held
// up before the host's lock (an expiry's, here) decides on what the runs
// keep when it takes the lock: a run kept meanwhile keeps the link.
func TestHostLinkDropSeesWhatCameMeanwhile(t *testing.T) {
	lh := startLinkHost(t, 1)
	lh.stubAs(t, memberA)
	_, runs := lh.links()
	entered, release := make(chan struct{}), make(chan struct{})
	returned := make(chan struct{})
	var once sync.Once
	hl := lh.current()
	lh.h.mu.Lock()
	lh.h.dropLinkHook = func(l *hostLink) {
		if l != hl {
			return
		}
		once.Do(func() {
			close(entered)
			<-release
		})
	}
	lh.h.mu.Unlock()
	runs[0].mu.Lock()
	runs[0].host = lh.h
	runs[0].mu.Unlock()
	go func() {
		runs[0].setKept(0)
		lh.h.dropLink(hl, false)
		close(returned)
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("dropLink did not start")
	}
	runs[0].setKept(1)
	close(release)
	select {
	case <-returned:
	case <-time.After(10 * time.Second):
		t.Fatal("dropLink did not return")
	}
	if kept, _ := lh.linkState(); !kept {
		t.Fatal("the link was closed with a run kept")
	}
	if closed, _ := runs[0].state(); closed != 0 {
		t.Fatalf("runs closed %d times", closed)
	}
	// What the runs keep was read under the host's lock.
	runs[0].mu.Lock()
	unlocked := runs[0].unlocked
	runs[0].mu.Unlock()
	if unlocked != 0 {
		t.Fatalf("Kept read %d times without the host's lock", unlocked)
	}
}

// TestHostLinkDropOnlyItsOwn: a late call to close a link that has
// already closed (its vault connection's watcher, or its expiry) leaves
// the link that replaced it alone.
func TestHostLinkDropOnlyItsOwn(t *testing.T) {
	lh := startLinkHost(t, 1)
	lh.stubAs(t, memberA)
	old := lh.current()
	_, runs := lh.links()
	runs[0].empty()
	waitLink(t, "the first link did not close", func() bool { return lh.current() == nil })
	lh.stubAs(t, memberA)
	now := lh.current()
	if now == nil || now == old {
		t.Fatal("no new link")
	}
	lh.h.dropLink(old, true)
	lh.h.dropLink(old, false)
	_, runs = lh.links()
	if lh.current() != now {
		t.Fatal("the new link was closed by a call for the old one")
	}
	if closed, _ := runs[1].state(); closed != 0 {
		t.Fatalf("the new link's runs closed %d times", closed)
	}
}

// TestHostLinkEndsWithItsConnection: a vault connection that stops (here
// the device is unlinked) closes the kept link: its runs end.
func TestHostLinkEndsWithItsConnection(t *testing.T) {
	lh := startLinkHost(t, 1)
	lh.stubAs(t, memberA)
	if _, err := lh.v.SendEvent("device.unlinked", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	waitLink(t, "the link outlived its vault connection", func() bool { return lh.current() == nil })
	_, runs := lh.links()
	if closed, _ := runs[0].state(); closed != 1 {
		t.Fatalf("runs closed %d times", closed)
	}
}

// TestHostLinkForgetEndsAttachedStub: a forget with a stub attached and a
// run kept ends the stub's session and closes the link before it runs.
func TestHostLinkForgetEndsAttachedStub(t *testing.T) {
	lh := startLinkHost(t, 1)
	s := lh.stubOpen(t, memberA)
	if !lh.h.claimExclusive(context.Background(), channel.OpForget) {
		t.Fatal("not claimed")
	}
	defer lh.h.releaseExclusive()
	s.ended(t)
	_, runs := lh.links()
	if closed, _ := runs[0].state(); lh.current() != nil || closed != 1 {
		t.Fatalf("link %v, runs closed %d times", lh.current(), closed)
	}
}

// TestHostLinkAttachedStubKeepsIt: with a stub attached, nothing kept is
// no reason to close the link; it closes once the stub leaves.
func TestHostLinkAttachedStubKeepsIt(t *testing.T) {
	lh := startLinkHost(t, 1)
	s := lh.stubOpen(t, memberA)
	hl := lh.current()
	_, runs := lh.links()
	runs[0].setKept(0)
	lh.h.dropLink(hl, false)
	if lh.current() != hl {
		t.Fatal("the link was closed with a stub attached")
	}
	s.leave(t)
	waitLink(t, "the link outlived its stub with nothing kept", func() bool { return lh.current() == nil })
}

// TestHostLinkAttachWhileClosing: a stub that comes while the link is
// closing waits for the close and is served on a new link.
func TestHostLinkAttachWhileClosing(t *testing.T) {
	lh := startLinkHost(t, 1)
	lh.stubAs(t, memberA)
	old := lh.current()
	_, runs := lh.links()
	gate := make(chan struct{})
	runs[0].mu.Lock()
	runs[0].gate = gate
	runs[0].mu.Unlock()
	go lh.h.dropLink(old, true)
	waitLink(t, "the link did not start closing", func() bool {
		lh.h.mu.Lock()
		defer lh.h.mu.Unlock()
		return old.closing
	})
	// The close is let go after a while; until then, no new link is
	// opened (the stub below waits for the close).
	madeAtRelease := make(chan int, 1)
	go func() {
		time.Sleep(300 * time.Millisecond)
		made, _ := lh.links()
		madeAtRelease <- made
		close(gate)
	}()
	lh.stubAs(t, memberA)
	if n := <-madeAtRelease; n != 1 {
		t.Fatalf("links %d while the old one closed", n)
	}
	if made, _ := lh.links(); made != 2 || lh.current() == old {
		t.Fatalf("links %d; the old link still current: %v", made, lh.current() == old)
	}
}

// TestHostLinkLateWatcherLeavesReplacement: the watcher of a link whose
// vault connection stopped, if it acts only after that link has closed
// and another has replaced it, closes nothing of the replacement.
func TestHostLinkLateWatcherLeavesReplacement(t *testing.T) {
	lh := startLinkHost(t, 1)
	lh.stubAs(t, memberA)
	old := lh.current()
	entered, release, dropped := make(chan struct{}), make(chan struct{}), make(chan struct{})
	// The watcher is let go however the test ends.
	var releaseOnce sync.Once
	letGo := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(letGo)
	lh.h.mu.Lock()
	lh.h.linkDownHook = func(l *hostLink) {
		if l == old {
			close(entered)
			<-release
		}
	}
	lh.h.linkDroppedHook = func(l *hostLink) {
		if l == old {
			close(dropped)
		}
	}
	lh.h.mu.Unlock()
	// The old link's vault connection stops; its watcher is held.
	old.l.cancel()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the old link's watcher did not see its connection stop")
	}
	// Meanwhile the old link closes, and a stub opens a new one.
	lh.h.dropLink(old, true)
	lh.stubAs(t, memberA)
	now := lh.current()
	if now == nil || now == old {
		t.Fatal("no new link")
	}
	letGo()
	// Once the watcher's drop has returned, nothing of the new link may
	// have been closed by it.
	select {
	case <-dropped:
	case <-time.After(10 * time.Second):
		t.Fatal("the old link's watcher did not return from its drop")
	}
	_, runs := lh.links()
	if lh.current() != now {
		t.Fatal("the late watcher closed the replacement link")
	}
	if closed, _ := runs[1].state(); closed != 0 {
		t.Fatalf("the replacement link's runs closed %d times", closed)
	}
}

// TestHostLinkClosedForAdminMember: a member found to be an
// administrator when a stub comes is refused, and the kept link closes
// with it: no run of theirs goes on.
func TestHostLinkClosedForAdminMember(t *testing.T) {
	for _, tc := range []struct {
		desc string
		// admin says, at its nth read, whether the member is an
		// administrator: at the first, or only at the read again once the
		// session's place is held.
		admin func(n int) bool
	}{
		{"before the claim", func(int) bool { return true }},
		{"after the claim", func(n int) bool { return n >= 2 }},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			var mu sync.Mutex
			reads, aborts := 0, 0
			var closedAtAbort int
			var lh *linkHost
			admin := false
			lh = startLinkHost(t, 1, func(h *serviceHost) {
				h.MemberAdmin = func() bool {
					mu.Lock()
					defer mu.Unlock()
					if !admin {
						return false
					}
					reads++
					return tc.admin(reads)
				}
				h.AbortRuns = func() func() {
					_, runs := lh.links()
					c, _ := runs[0].state()
					mu.Lock()
					aborts++
					closedAtAbort = c
					mu.Unlock()
					return func() {}
				}
			})
			lh.stubAs(t, memberA)
			mu.Lock()
			admin = true
			mu.Unlock()
			fc := lh.connect(t, channel.OpMCP)
			if a := fc.waitAnswer(t); a != channel.ErrMemberIsAdmin.Error() {
				t.Fatalf("the stub: %s, want member_is_admin", a)
			}
			waitLink(t, "the kept link outlived the administrator check", func() bool { return lh.current() == nil })
			_, runs := lh.links()
			if closed, _ := runs[0].state(); closed != 1 {
				t.Fatalf("runs closed %d times", closed)
			}
			mu.Lock()
			defer mu.Unlock()
			if aborts != 1 || closedAtAbort != 0 {
				t.Fatalf("runs aborted %d times, the link's runs closed %d times before", aborts, closedAtAbort)
			}
		})
	}
}

// TestHostAdminSeenEndsAll: told by the channel that the member is an
// administrator (MemberAdminSeen), the host ends the stub's open
// session, ends the member's runs in flight (AbortRuns), and closes the
// kept link; only then is AbortRuns's func called (the runs' lines are
// written after the link is closed and what it kept cleared).
func TestHostAdminSeenEndsAll(t *testing.T) {
	seen := make(chan struct{}, 1)
	var aborts atomic.Int32
	var lh *linkHost
	linkClosed := make(chan [2]int, 1)
	lh = startLinkHost(t, 1, func(h *serviceHost) {
		h.MemberAdminSeen = seen
		h.AbortRuns = func() func() {
			aborts.Add(1)
			return func() {
				_, runs := lh.links()
				c, _ := runs[0].state()
				gone := 0
				if lh.current() == nil {
					gone = 1
				}
				linkClosed <- [2]int{c, gone}
			}
		}
	})
	s := lh.stubOpen(t, memberA)
	seen <- struct{}{}
	s.ended(t)
	waitLink(t, "the kept link outlived the administrator finding", func() bool { return lh.current() == nil })
	if n := aborts.Load(); n != 1 {
		t.Fatalf("runs aborted %d times", n)
	}
	_, runs := lh.links()
	if closed, _ := runs[0].state(); closed != 1 {
		t.Fatalf("runs closed %d times", closed)
	}
	select {
	case got := <-linkClosed:
		if got != [2]int{1, 1} {
			t.Fatalf("at the abort's link-closed call: runs closed %d times, the link dropped %d", got[0], got[1])
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the abort's link-closed func was not called")
	}
}

// The abort's link-closed func is called even when the link's drop
// panics: the runs it ended are not left waiting for it.
func TestHostAdminLinkClosedOnPanic(t *testing.T) {
	called := false
	h := &serviceHost{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	h.link = &hostLink{closed: make(chan struct{})}
	h.dropLinkHook = func(*hostLink) { panic("the drop") }
	h.AbortRuns = func() func() { return func() { called = true } }
	func() {
		defer func() { _ = recover() }()
		h.memberFoundAdmin()
	}()
	if !called {
		t.Fatal("the link-closed func was not called after a panic in the drop")
	}
}
