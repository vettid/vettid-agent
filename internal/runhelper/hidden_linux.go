//go:build linux

package runhelper

// The helper's check of what the unit hides (AGENT-LINUX-CHECKER §8,
// AGENT-LINUX-RUNTIME §6): InaccessiblePaths= puts an empty node over each
// hidden path in the helper's namespace, and a daemon that unlinks its
// socket and binds a new one leaves the new file showing through. So the
// helper records the identity (device and inode) of the empty nodes at its
// start, checks that every hidden path that exists is one of them before
// each run start and each proxy opening, and watches the folders that hold
// them with inotify. A path that shows through, or a socket on neither list
// that would be hidden, latches: the helper then refuses everything as "not
// checked" and ends the runs (server_linux.go).
//
// The unit puts an empty tmpfs over /run/systemd, and binds back, each by
// itself, what runs need (JournalBound: the journal's three sockets, the copy folder shown as
// the resolver's folder, and the resolver's sockets that install kept), and
// the folder of the empty nodes themselves (AGENT-LINUX-RUNTIME §6). So what is
// under /run/systemd and not bound is not there, and "not there" is how it is
// hidden: /run/systemd/private, io.systemd.Manager and userdb are checked to be
// absent (or one of the nodes), and a path the file lists as hidden that shows
// is a path that shows through. The nodes are read at the start from the bound
// folder; with none readable, a hidden path that is there is "not checked"
// (HiddenNodes), as it was.

import (
	"context"
	"encoding/binary"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// The refusal codes of the hidden-path check, in the words of an `admin`
// result's reasons (not-checked results; chosen; not in the spec, which
// leaves the codes to the code PR, §7).
const (
	HiddenShown   = "hidden:showing"      // a hidden path exists and is not an empty node
	HiddenNewSock = "hidden:new_socket"   // a socket on neither list would be hidden
	HiddenWatch   = "hidden:watch"        // the watches could not be kept whole
	HiddenNodes   = "hidden:nodes"        // the empty nodes, or a hidden path, could not be read
	HiddenFile    = "hidden:varlink_file" // varlink.json is there and is not usable
	HiddenNoFile  = "hidden:varlink_none" // varlink.json is not there
	HiddenBudget  = "hidden:budget"       // a socket could not be judged in time
)

// The limits of the walk and of the judging (chosen; not in the spec).
const (
	maxWatchDirs   = 512 // folders under /run/systemd that are watched
	maxRearmRounds = 5   // walks after the first, to find folders made meanwhile
	maxWalkDepth   = 6   // how deep under /run/systemd the walk goes
	judgeParallel  = 8   // GetInfo questions at once
	defaultBudget  = 8 * time.Second
	eventSettle    = 20 * time.Millisecond // events arriving together are one check
)

// maxWalkEntries is the entries looked at in one walk (a variable for the
// tests).
var maxWalkEntries = 200000

// lstat is unix.Lstat; a test replaces it to make a path unreadable.
var lstat = unix.Lstat

const watchMask = unix.IN_CREATE | unix.IN_MOVED_TO | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_ONLYDIR | unix.IN_DONT_FOLLOW

// HiddenConfig is what the guard works on; the zero value of each path is
// the real one.
type HiddenConfig struct {
	Dbus     string // /run/dbus
	Private  string // /run/systemd/private
	Manager  string // /run/systemd/io.systemd.Manager
	Userdb   string // /run/systemd/userdb
	Systemd  string // /run/systemd
	SockNode string // /run/systemd/inaccessible/sock
	DirNode  string // /run/systemd/inaccessible/dir
	// Exempt are the sockets that are not Varlink; Run's four by default.
	Exempt []string

	// File is varlink.json as the helper read it at its start, and State
	// what it found (VarlinkAbsent, which only the runtest build gives,
	// turns the judging of sockets on neither list off; the hidden list is
	// then the two fixed paths; VarlinkMissing refuses, as an absent file does
	// outside the tests).
	File  VarlinkFile
	State VarlinkState

	InfoWait time.Duration // GetInfo's wait; 1 s by default (§8)
	Budget   time.Duration // all the judging of one check; defaultBudget
	Log      *slog.Logger
}

func (c *HiddenConfig) defaults() {
	set := func(p *string, v string) {
		if *p == "" {
			*p = v
		}
	}
	set(&c.Dbus, "/run/dbus")
	set(&c.Systemd, VarlinkSystemd)
	set(&c.Private, path.Join(c.Systemd, "private"))
	set(&c.Manager, path.Join(c.Systemd, "io.systemd.Manager"))
	set(&c.Userdb, path.Join(c.Systemd, "userdb"))
	set(&c.SockNode, path.Join(c.Systemd, "inaccessible/sock"))
	set(&c.DirNode, path.Join(c.Systemd, "inaccessible/dir"))
	if c.Exempt == nil {
		c.Exempt = exemptSockets
	}
	if c.InfoWait == 0 {
		c.InfoWait = infoWait
	}
	if c.Budget == 0 {
		c.Budget = defaultBudget
	}
}

type ident struct{ dev, ino uint64 }

func identOf(st *unix.Stat_t) ident { return ident{uint64(st.Dev), uint64(st.Ino)} }

// HiddenGuard is the check. It is safe for use from several goroutines.
type HiddenGuard struct {
	cfg      HiddenConfig
	onHidden func(code string)

	mu       sync.Mutex // one scan at a time, and the fields below
	nodes    []ident    // the empty nodes' identities
	nodesBad bool       // they could not be read
	hidden   []string   // the paths whose identity is checked
	listed   map[string]bool
	judged   map[string]ident       // sockets on neither list judged and kept
	latched  string                 // the code of what showed through: for good
	latchedA atomic.Pointer[string] // the same, readable without the lock
	whole    bool                   // the watches are whole
	ifd      int
	wds      map[int]string
	ignoring map[int]bool // watches this guard removed itself
	started  bool
	wake     [2]int
	done     chan struct{}

	// addWatch is inotify_add_watch; a test replaces it. overflows counts
	// the queue overflows seen.
	addWatch  func(fd int, path string, mask uint32) (int, error)
	overflows atomic.Int32
	// pollFn and readFn are poll(2) and read(2) on the watches; tests
	// replace them to make the watcher fail.
	pollFn func([]unix.PollFd, int) (int, error)
	readFn func(int, []byte) (int, error)
}

// NewHiddenGuard records the identity of the empty nodes, in the helper's
// own namespace (§8), and makes the lists. It watches and checks nothing
// until Start.
func NewHiddenGuard(cfg HiddenConfig) *HiddenGuard {
	cfg.defaults()
	g := &HiddenGuard{cfg: cfg, ifd: -1, wds: map[int]string{}, ignoring: map[int]bool{}, judged: map[string]ident{}, listed: map[string]bool{}, addWatch: unix.InotifyAddWatch, pollFn: unix.Poll, readFn: unix.Read}
	// A node that can't be read is no refusal until a hidden path exists to
	// compare with it, then "not checked" (chosen; not in the spec). A hidden
	// path that is a link is not an empty node, so it counts as showing
	// through, though a mount made over a link's target would hide the
	// target and leave the link looking like one (chosen; not in the spec:
	// fail closed; install's own lists name no link).
	for _, n := range []string{cfg.SockNode, cfg.DirNode} {
		var st unix.Stat_t
		if err := lstat(n, &st); err != nil {
			g.nodesBad = true
			continue
		}
		g.nodes = append(g.nodes, identOf(&st))
	}
	// The unit's tmpfs over /run/systemd leaves none of the three paths
	// under it there, and the walk below never finds what the tmpfs covers:
	// "absent" is how they are hidden, and anything there, that is not one of
	// the nodes, means the unit is not the one the helper expects (an old
	// unit, with the folder showing) and is a path that shows through. They
	// are listed so that the judging of sockets leaves them alone.
	g.hidden = []string{cfg.Dbus, cfg.Private, cfg.Manager, cfg.Userdb}
	for _, p := range g.hidden {
		g.listed[p] = true
	}
	for _, k := range cfg.File.Kept {
		g.listed[k.Path] = true
	}
	for _, h := range cfg.File.Hidden {
		if !g.listed[h.Path] {
			g.hidden = append(g.hidden, h.Path)
		}
		g.listed[h.Path] = true
	}
	for _, e := range cfg.Exempt {
		g.listed[e] = true
	}
	return g
}

// Start does the first check (a path wrong at the start counts as changed,
// §8), arms the watches and begins to watch. onHidden is called, once and
// not under the guard's lock, when something shows through. The guard is
// not started twice.
func (g *HiddenGuard) Start(onHidden func(code string)) {
	g.mu.Lock()
	if g.started {
		g.mu.Unlock()
		return
	}
	g.started = true
	g.onHidden = onHidden
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err == nil {
		g.wake = p
	} else {
		g.wake = [2]int{-1, -1}
	}
	g.done = make(chan struct{})
	_, fire := g.recheckLocked(true, time.Time{})
	g.mu.Unlock()
	g.fire(fire)
	go g.loop()
}

func (g *HiddenGuard) fire(code string) {
	if code != "" && g.onHidden != nil {
		g.onHidden(code)
	}
}

// Latched is the code of what showed through, "" if nothing did: set before
// the check that found it returns, and before onHidden is called.
func (g *HiddenGuard) Latched() string {
	if p := g.latchedA.Load(); p != nil {
		return *p
	}
	return ""
}

// Close stops the watching and lets go of the descriptors.
func (g *HiddenGuard) Close() {
	g.mu.Lock()
	started, w, done := g.started, g.wake, g.done
	g.mu.Unlock()
	if started && w[1] >= 0 {
		_, _ = unix.Write(w[1], []byte{1})
		<-done
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ifd >= 0 {
		unix.Close(g.ifd)
		g.ifd = -1
	}
	for _, f := range g.wake {
		if f >= 0 {
			unix.Close(f)
		}
	}
	g.wake = [2]int{-1, -1}
}

// Check is the check before a run start or a proxy opening: everything is
// read again. It returns "" if all is well, otherwise the code of why the
// run or proxy is refused as "not checked". What shows through is latched,
// and onHidden is called for it. The wait for a check the watch is making
// and the judging of sockets are both counted in deadline (the helper's
// bound, AGENT-LINUX-CHECKER §8; the zero time: none beyond the judging's
// own budget): when it ends first, the answer is HiddenBudget.
func (g *HiddenGuard) Check(deadline time.Time) string {
	if !g.lockUntil(deadline) {
		return HiddenBudget
	}
	code, fire := g.recheckLocked(!g.whole, deadline)
	g.mu.Unlock()
	g.fire(fire)
	return code
}

// lockUntil takes g.mu, or gives up at deadline.
func (g *HiddenGuard) lockUntil(deadline time.Time) bool {
	for !g.mu.TryLock() {
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(2 * time.Millisecond)
	}
	return true
}

// recheckLocked reads everything again: the watches re-armed when asked
// (or when they are not whole), the hidden paths' identity, and the folder
// for sockets on neither list. It returns the refusal's code and, when this
// check is the one that latched, that code again for onHidden.
func (g *HiddenGuard) recheckLocked(rearm bool, deadline time.Time) (code, fire string) {
	if g.latched != "" {
		return g.latched, ""
	}
	soft := ""
	if rearm || !g.whole {
		if g.rearmLocked() {
			g.whole = true
		} else {
			g.whole = false
			soft = HiddenWatch
		}
	}
	latch := func(c string) (string, string) {
		g.latched = c
		g.latchedA.Store(&c)
		return c, c
	}
	// The hidden paths' identity (§8). Absent is fine; present and not an
	// empty node is a socket showing through.
	for _, p := range g.hidden {
		var st unix.Stat_t
		err := lstat(p, &st)
		switch {
		case errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR):
			continue
		case err != nil || g.nodesBad:
			soft = firstNonEmpty(soft, HiddenNodes)
		case !slices.Contains(g.nodes, identOf(&st)):
			g.warn("a hidden path shows through", "code", HiddenShown)
			return latch(HiddenShown)
		}
	}
	// The judging of sockets on neither list is on only when varlink.json
	// was read and is valid. An absent file is not checked (VarlinkMissing; only
	// the runtest build's seam leaves it off, as VarlinkAbsent), as is one
	// that is there and not usable.
	switch g.cfg.State {
	case VarlinkBad:
		soft = firstNonEmpty(soft, HiddenFile)
	case VarlinkMissing:
		soft = firstNonEmpty(soft, HiddenNoFile)
	case VarlinkValid:
		c, hid := g.judgeLocked(deadline)
		if hid {
			return latch(HiddenNewSock)
		}
		soft = firstNonEmpty(soft, c)
	}
	return soft, ""
}

// gone says that an lstat error is the path not being there; any other is
// a doubt.
func gone(err error) bool {
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (g *HiddenGuard) warn(msg string, args ...any) {
	if g.cfg.Log != nil {
		g.cfg.Log.Warn(msg, args...)
	}
}

// walkSystemd lists the folders and the sockets under /run/systemd, never
// following a link. ok is false when a bound was passed.
func (g *HiddenGuard) walkSystemd() (dirs, socks []string, ok bool) {
	return walkSocketTree(g.cfg.Systemd)
}

// walkSocketTree is walkSystemd for the folder root.
func walkSocketTree(root string) (dirs, socks []string, ok bool) {
	ok = true
	entries := 0
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		des, err := os.ReadDir(dir)
		if err != nil {
			// Gone: nothing to reach through it. Anything else (a folder
			// that can't be read, too many open files) leaves it unseen:
			// not checked.
			if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, unix.ENOTDIR) {
				ok = false
			}
			return
		}
		for _, de := range des {
			entries++
			if entries > maxWalkEntries {
				ok = false
				return
			}
			p := path.Join(dir, de.Name())
			switch de.Type() & fs.ModeType {
			case fs.ModeDir:
				if depth >= maxWalkDepth {
					ok = false
					continue
				}
				dirs = append(dirs, p)
				walk(p, depth+1)
			case fs.ModeSocket:
				socks = append(socks, p)
			}
		}
	}
	var st unix.Stat_t
	switch err := lstat(root, &st); {
	case err == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR:
		dirs = append(dirs, root)
		walk(root, 1)
	case err == nil, errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR):
		// Not there, or not a folder: nothing to reach through it.
	default:
		// Anything else is a doubt: what is in it is unseen.
		ok = false
	}
	return dirs, socks, ok
}

// nearestDir is the folder p if it exists, else the nearest ancestor that
// does.
func nearestDir(p string) string {
	for {
		var st unix.Stat_t
		if unix.Lstat(p, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR {
			return p
		}
		if p == "/" || p == "." {
			return "/"
		}
		p = path.Dir(p)
	}
}

// rearmLocked puts a watch on every folder that holds a hidden path (its
// nearest existing ancestor when it is missing), on /run/systemd and its
// subfolders, and lets go of watches on folders no longer wanted. It says
// whether the watches are whole.
func (g *HiddenGuard) rearmLocked() bool {
	if g.ifd < 0 {
		fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
		if err != nil {
			g.warn("the hidden paths' watch could not be made", "code", HiddenWatch)
			return false
		}
		g.ifd = fd
	}
	whole := true
	next := map[int]string{}
	added := map[string]bool{}
	// Folders made while the watches are being added are found by walking
	// again, until a walk finds nothing new (a folder made inside a new one
	// between the walk and its watch would be missed otherwise); a walk
	// that keeps finding more past the bound is not whole.
	for round := 0; ; round++ {
		dirs, _, ok := g.walkSystemd()
		if !ok {
			whole = false
		}
		if len(dirs) > maxWatchDirs {
			dirs, whole = dirs[:maxWatchDirs], false
		}
		want := map[string]bool{}
		for _, d := range dirs {
			want[d] = true
		}
		for _, h := range g.hidden {
			want[nearestDir(path.Dir(h))] = true
		}
		want[nearestDir(g.cfg.Systemd)] = true
		fresh := false
		for d := range want {
			if added[d] {
				continue
			}
			added[d] = true
			fresh = true
			wd, err := g.addWatch(g.ifd, d, watchMask)
			switch {
			case err == nil:
				next[wd] = d
			case errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR):
				// Gone since it was listed: its parent's watch tells if it
				// comes back.
			default:
				whole = false
			}
		}
		if !fresh {
			break
		}
		if round >= maxRearmRounds {
			whole = false
			break
		}
	}
	for wd := range g.wds {
		if _, keep := next[wd]; !keep {
			_, _ = unix.InotifyRmWatch(g.ifd, uint32(wd))
			g.ignoring[wd] = true
		}
	}
	g.wds = next
	if !whole {
		g.warn("the hidden paths' watches are not whole", "code", HiddenWatch)
	}
	return whole
}

// judgeLocked asks every socket under /run/systemd that is on neither list
// what it serves (§8): GetInfo in at most infoWait, on a socket this
// process opens itself. A socket that serves an interface outside the
// allowed five, or can't answer, would be hidden (hid). A socket kept is
// remembered by its identity and not asked again (chosen; not in the spec,
// which says only that the listed paths are not: without it a socket made
// after install and kept would be asked at every run start and event). One
// that is made again has another identity and is asked again. Paths on the lists are
// never asked; nor is a node that already hides something. code is
// HiddenBudget when the time for all of it ended before every socket was
// judged.
func (g *HiddenGuard) judgeLocked(deadline time.Time) (code string, hid bool) {
	_, socks, ok := g.walkSystemd()
	type cand struct {
		path string
		id   ident
	}
	var cands []cand
	doubt := "" // a socket that could not be looked at: neither judged nor gone
	for _, p := range socks {
		if g.listed[p] {
			continue
		}
		var st unix.Stat_t
		if err := lstat(p, &st); err != nil {
			if !gone(err) {
				doubt = HiddenWatch
			}
			continue
		}
		if st.Mode&unix.S_IFMT != unix.S_IFSOCK {
			continue
		}
		id := identOf(&st)
		if slices.Contains(g.nodes, id) || g.judged[p] == id {
			continue
		}
		cands = append(cands, cand{p, id})
	}
	for p := range g.judged {
		if !slices.Contains(socks, p) {
			delete(g.judged, p) // a socket that is gone is forgotten
		}
	}
	if !ok {
		code = HiddenBudget
	}
	code = firstNonEmpty(code, doubt)
	if len(cands) == 0 {
		return code, false
	}
	budget := g.cfg.Budget
	if !deadline.IsZero() {
		budget = min(budget, time.Until(deadline))
	}
	if budget <= 0 {
		return HiddenBudget, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	type res struct {
		i   int
		ifs []string
		id  ident
		err error
	}
	out := make(chan res, len(cands))
	sem := make(chan struct{}, judgeParallel)
	for i, c := range cands {
		go func() {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			ifs, id, err := varlinkInterfaces(c.path, g.cfg.InfoWait)
			out <- res{i, ifs, id, err}
		}()
	}
	got := 0
	for got < len(cands) {
		select {
		case r := <-out:
			got++
			if r.err != nil || !allAllowed(r.ifs) {
				// A socket that is gone by now (not there to reach) is not
				// a hidden one.
				var st unix.Stat_t
				if r.err != nil {
					if lerr := lstat(cands[r.i].path, &st); lerr != nil {
						if !gone(lerr) {
							code = firstNonEmpty(code, HiddenWatch)
						}
						continue
					}
				}
				g.warn("a socket that is on neither list would be hidden", "code", HiddenNewSock, "path", cands[r.i].path)
				return code, true
			}
			g.judged[cands[r.i].path] = r.id
		case <-ctx.Done():
			return HiddenBudget, false
		}
	}
	return code, false
}

// loop reads the watches' events: any of them, and a lost queue, is a
// reason to arm the watches again and check everything (§8).
func (g *HiddenGuard) loop() {
	defer close(g.done)
	for {
		g.mu.Lock()
		ifd, wake := g.ifd, g.wake[0]
		g.mu.Unlock()
		fds := []unix.PollFd{{Fd: int32(wake), Events: unix.POLLIN}}
		if ifd >= 0 {
			fds = append(fds, unix.PollFd{Fd: int32(ifd), Events: unix.POLLIN})
		}
		// A watch that could not be made is tried again every so often too.
		n, err := g.pollFn(fds, 2000)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if fds[0].Revents != 0 {
			return
		}
		if err != nil || (len(fds) > 1 && fds[1].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0) {
			// The watches are lost for good: nothing would tell of a path
			// made again. The guard latches, so that runs are refused and
			// ended and the next helper is a fresh one.
			g.loseWatch()
			return
		}
		if n == 0 {
			g.mu.Lock()
			whole := g.whole
			g.mu.Unlock()
			if whole {
				continue
			}
		} else {
			time.Sleep(eventSettle)
			relevant, lost := g.drain()
			if lost {
				g.loseWatch()
				return
			}
			if !relevant {
				continue
			}
		}
		g.mu.Lock()
		_, fire := g.recheckLocked(true, time.Time{})
		g.mu.Unlock()
		g.fire(fire)
	}
}

// loseWatch is the end of the watching for want of a working watch: the
// watches are no longer whole, and the guard latches (HiddenWatch), once.
func (g *HiddenGuard) loseWatch() {
	g.mu.Lock()
	g.whole = false
	fire := ""
	if g.latched == "" {
		g.latched, fire = HiddenWatch, HiddenWatch
		c := HiddenWatch
		g.latchedA.Store(&c)
	}
	g.mu.Unlock()
	g.warn("the hidden paths' watch failed", "code", HiddenWatch)
	g.fire(fire)
}

// eventRelevant says whether an event is a reason to check: every one is; a
// test narrows it to prove that the lost queue alone is enough.
var eventRelevant = func(uint32) bool { return true }

// drain reads the queued events and says whether any is a reason to check
// (all are, but the end of a watch this guard removed itself).
func (g *HiddenGuard) drain() (relevant, lost bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ifd < 0 {
		return false, false
	}
	var buf [8192]byte
	for {
		n, err := g.readFn(g.ifd, buf[:])
		if n <= 0 || err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			// An empty queue is EAGAIN; any other failure to read is a
			// watch that no longer works.
			lost = err != nil && !errors.Is(err, unix.EAGAIN)
			break
		}
		for off := 0; off+unix.SizeofInotifyEvent <= n; {
			wd := int(int32(binary.NativeEndian.Uint32(buf[off:])))
			mask := binary.NativeEndian.Uint32(buf[off+4:])
			off += unix.SizeofInotifyEvent + int(binary.NativeEndian.Uint32(buf[off+12:]))
			if mask&unix.IN_Q_OVERFLOW != 0 {
				g.overflows.Add(1)
			}
			if mask&unix.IN_IGNORED != 0 {
				if g.ignoring[wd] {
					delete(g.ignoring, wd)
					continue
				}
				delete(g.wds, wd)
			}
			relevant = relevant || eventRelevant(mask)
		}
	}
	return relevant, lost
}
