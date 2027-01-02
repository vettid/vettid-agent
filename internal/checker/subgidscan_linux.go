//go:build linux

package checker

// The subgid scan (AGENT-LINUX-RUNTIME §11.4): the gids of the member's
// /etc/subgid ranges looked up by key with `getent group`, since a network
// source doesn't list its groups; a range that holds a gid the group database
// resolves is "could not check polkit". Only `install`, the elevated `status`
// and the policy-check oneshot make it, once per check (the oneshot's two
// agreeing checks share one SubgidScanner and so one scan).

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/readlog"
)

// The scan's constants. The batch of 4,096 gids and the two minutes for the
// whole scan are the spec's (the time limit "chosen"); GetentPath is the
// fixed path of the program.
const (
	GetentPath      = "/usr/bin/getent"
	GetentBatch     = 4096
	SubgidScanLimit = 2 * time.Minute
	// maxGetentOut is the most of getent's answer kept: the first line
	// names the group, and any answer is an overlap (chosen; not in the
	// spec).
	maxGetentOut = 1 << 20
)

// GetentFunc runs `getent` with args and gives its standard output (at most
// maxGetentOut of it) and its exit code. An error is a program that could not
// be run to its end (not started, killed by the time limit, ended by a
// signal).
type GetentFunc func(ctx context.Context, args []string) (stdout []byte, code int, err error)

// errGetentStart is a getent that could not be started.
var errGetentStart = errors.New("getent can't be started")

// errGetentStderr is a getent that wrote anything to its standard error.
// glibc's getent prints nothing to stdout for a group it can't print (a name
// or a member list holding ":", "," or a newline) and says so on stderr, with
// exit 2 as for "not found", so any byte of stderr is no answer (chosen; not
// in the spec).
var errGetentStderr = errors.New("getent wrote to its standard error")

// capped keeps at most max bytes and takes every write, so the program never
// blocks on a full pipe.
type capped struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (c *capped) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if room := c.max - c.buf.Len(); room > 0 {
		c.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// RunGetent is the production GetentFunc: the program at path (the fixed
// GetentPath) with a minimal environment (LC_ALL=C, PATH=/usr/bin:/bin: no
// library path, home or locale of the caller's), standard input from
// /dev/null, its own process group ended with it, and a bound by ctx.
func RunGetent(path string) GetentFunc {
	return func(ctx context.Context, args []string) ([]byte, int, error) {
		devnull, err := os.Open(os.DevNull)
		if err != nil {
			return nil, 0, err
		}
		defer devnull.Close()
		cmd := exec.CommandContext(ctx, path, args...)
		cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
		cmd.Stdin = devnull
		out := &capped{max: maxGetentOut}
		errb := &capped{max: 1}
		cmd.Stdout, cmd.Stderr = out, errb
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.WaitDelay = time.Second
		if err := cmd.Start(); err != nil {
			return nil, 0, errGetentStart
		}
		// The whole group is ended before its leader is reaped (so the
		// group id can't have gone to another process): wait for the
		// leader to exit without reaping it, kill the group, then reap.
		pid := cmd.Process.Pid
		exited := make(chan struct{})
		go func() {
			defer close(exited)
			var info unix.Siginfo
			for {
				if err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil); err != unix.EINTR {
					return
				}
			}
		}()
		select {
		case <-exited:
		case <-ctx.Done():
		}
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		<-exited
		werr := cmd.Wait()
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		if errb.buf.Len() > 0 {
			return nil, 0, errGetentStderr
		}
		var ee *exec.ExitError
		switch {
		case werr == nil:
			return out.buf.Bytes(), 0, nil
		case errors.As(werr, &ee) && ee.ExitCode() >= 0:
			return out.buf.Bytes(), ee.ExitCode(), nil
		}
		return nil, 0, werr
	}
}

// SubgidScanner makes the scan for one member and remembers its answer, so
// the two checks of the oneshot's agreement share it. A scanner is made for
// each check of a member (one run of install, status or the oneshot), never
// kept between them.
type SubgidScanner struct {
	UID                      uint32
	Passwd, Subgid, Nsswitch string // the files (production: /etc/passwd, SubgidPath, NsswitchPath)
	// Getent runs getent; nil is RunGetent(GetentPath).
	Getent GetentFunc
	// Limit is the time for the whole scan; 0 is SubgidScanLimit.
	Limit time.Duration
	// GroupsRoot is the folder the group sources are read under ("" is the
	// system's: tests give another).
	GroupsRoot string
	// GroupsUserdb is the folder of systemd's userdb sockets ("" is the real
	// one under GroupsRoot; the run helper gives its view of it,
	// ReadGroupSources).
	GroupsUserdb string

	mu     sync.Mutex
	done   bool
	sub    string // the digests the answer was read under
	nss    string
	gsrc   string // and the group sources' digest the caller read
	res    AdminScan
	detail string
	group  string
}

// NewSubgidScanner is the production scanner of the member with this uid.
func NewSubgidScanner(uid uint32) *SubgidScanner {
	return &SubgidScanner{UID: uid, Passwd: "/etc/passwd", Subgid: SubgidPath, Nsswitch: NsswitchPath}
}

// Detail names the range and the group of an overlap, or the group source
// that refused the scan (§11.4, "Group sources"), and is empty for any
// other answer. It is for a log or the member's status, never for the file
// (a group's name is a file's text).
func (s *SubgidScanner) Detail() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.detail
}

// Group is the group of an overlap, the file's name for it.
func (s *SubgidScanner) Group() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.group
}

// Verdict is the scan's answer, made on the first call and kept: sub and nss
// are the digests of /etc/subgid and nsswitch.conf the caller read before the
// scan. A later call gives the kept answer if it is given the same digests
// and "undecided: changed" if not (the files changed between the checks), so
// a verdict never stands for files it did not read.
//
// The answer is also bound to the group sources (§11.4, "Group sources"):
// Verdict reads them as it is called, and VerdictWith takes the reading the
// caller made, so a call that finds them changed gets "changed" too.
func (s *SubgidScanner) Verdict(ctx context.Context, sub, nss string) AdminScan {
	return s.VerdictWith(ctx, sub, nss, ReadGroupSources(s.GroupsRoot, s.GroupsUserdb))
}

// VerdictWith is Verdict with the group sources the caller read before the
// scan. A refusal in that reading is the answer (undecided, the source in
// Detail) and nothing is kept; otherwise the answer is clean only if the
// caller's digest, the scan's reading before and its reading after all agree,
// so the digest recorded is always the state the scan stood on.
func (s *SubgidScanner) VerdictWith(ctx context.Context, sub, nss string, gs GroupSources) AdminScan {
	s.mu.Lock()
	defer s.mu.Unlock()
	if gs.Refuse {
		s.detail = gs.Detail
		return UndecidedScan(ScanReasonGroupsSource)
	}
	if s.done {
		if sub != s.sub || nss != s.nss || gs.Digest != s.gsrc {
			return UndecidedScan(ScanReasonChanged)
		}
		return s.res
	}
	s.done, s.sub, s.nss, s.gsrc = true, sub, nss, gs.Digest
	s.res = s.scan(ctx, sub, nss, gs.Digest)
	return s.res
}

// subgidClock is the clock of the bounds of the subgid and nsswitch.conf reads
// (tests replace it).
var subgidClock = Boottime

// bootNow is a clock for FileSum and FileSumRead, whose deadline is made from
// its first reading, on the subgid clock (see readClock).
func bootNow() (func() int64, error) { return readClock(subgidClock) }

// readClock is a clock for one bounded read (FileSum, FileSumRead or Digest),
// whose deadline is made from its first reading. A clock that can't be read at
// the start gives an error, so the read is not made and the answer is "not
// checked"; a clock that fails during the read gives the start plus an hour,
// which ends the bound. Each read takes its own, so a failure of one read's
// clock does not set the deadline of another.
func readClock(clock func() (int64, error)) (func() int64, error) {
	start, err := clock()
	if err != nil {
		return nil, err
	}
	first := true
	return func() int64 {
		if first { // the deadline is made from the start that was read
			first = false
			return start
		}
		if t, err := clock(); err == nil {
			return t
		}
		return start + int64(time.Hour) // past the deadline: the bound is over
	}, nil
}

// LoadSubgid reads /etc/subgid once, digests those bytes as FileSum does and
// parses them (the account file is read only when there is a line to judge,
// and a member it does not hold is an error then: chosen; not in the spec).
// A file that is not there is no range; one that exists and can't be read, is
// too large, or has a member's line that is not in the format is a
// *SubgidError. The run helper and the scan both use it, so the ranges it
// accepts or scans are the ones its digest names, with no second read for a
// change to slip between (chosen; not in the spec).
func LoadSubgid(subgid, passwd string, uid uint32) (SubgidState, error) {
	now, err := bootNow()
	if err != nil {
		return SubgidState{}, subgidErr(ScanReasonUnread, "the file can't be read")
	}
	sum, b, _, err := FileSumRead(subgid, now, int64(time.Second), MaxSubgid)
	if err != nil {
		return SubgidState{}, subgidErr(ScanReasonUnread, "the file can't be read")
	}
	hasLine := false
	for _, l := range bytes.Split(b, []byte{'\n'}) {
		if len(l) > 0 && l[0] != '#' {
			hasLine = true
		}
	}
	var acc *admincheck.Accounts
	if hasLine {
		readlog.Accounts(passwd) // name, uid and gid of each line: the accounts the ranges are matched to
		pw, err := ReadRegularBounded(passwd, MaxSubgid)
		if err != nil {
			return SubgidState{}, subgidErr(ScanReasonUnread, "the account file can't be read")
		}
		if acc, err = admincheck.ParseAccounts(string(pw), ""); err != nil {
			return SubgidState{}, subgidErr(ScanReasonUnread, "the account file does not parse")
		}
	}
	r, err := MemberRanges(b, acc, uid)
	if err != nil {
		return SubgidState{}, err
	}
	return SubgidState{Sum: sum, Ranges: r}, nil
}

// scan is scanFiles between two readings of the group sources (§11.4, "Group
// sources"): getent asks every source, so /etc/group must be the only one. A
// source that isn't is undecided (its name goes to Detail), and so is a change
// in them during the scan.
func (s *SubgidScanner) scan(ctx context.Context, sub, nss, gsrc string) AdminScan {
	var res AdminScan
	gs, changed := aroundGroupSources(s.GroupsRoot, s.GroupsUserdb, func() { res = s.scanFiles(ctx, sub, nss) })
	switch {
	case gs.Refuse:
		s.detail = gs.Detail
		return UndecidedScan(ScanReasonGroupsSource)
	case changed || gs.Digest != gsrc:
		return UndecidedScan(ScanReasonChanged)
	}
	return res
}

func (s *SubgidScanner) scanFiles(ctx context.Context, sub, nss string) AdminScan {
	if sub == "" || nss == "" {
		return UndecidedScan(ScanReasonNoDigest)
	}
	limit := s.Limit
	if limit <= 0 {
		limit = SubgidScanLimit
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	st, err := LoadSubgid(s.Subgid, s.Passwd, s.UID)
	if err != nil {
		var se *SubgidError
		if errors.As(err, &se) {
			return UndecidedScan(se.Reason)
		}
		return UndecidedScan(ScanReasonUnread)
	}
	// The ranges scanned are those of the bytes the digest the caller read
	// names: another digest means the file changed in between.
	if st.Sum != sub {
		return UndecidedScan(ScanReasonChanged)
	}
	res := s.lookup(ctx, st.Ranges)
	if res.Verdict == ScanClean {
		// getent reads nsswitch.conf itself, so that digest is made again
		// after the scan; /etc/subgid needs no second look, as the scan is of
		// the bytes its digest was made from.
		now, err := bootNow()
		if err != nil {
			return UndecidedScan(ScanReasonChanged)
		}
		nss2, err := FileSum(s.Nsswitch, now, int64(time.Second))
		if err != nil || nss2 != nss {
			return UndecidedScan(ScanReasonChanged)
		}
		res.Ranges = FormatRanges(st.Ranges)
	}
	return res
}

// endReason is why a scan's context ended: its time limit (the timeout), or
// the caller's own cancellation (its own reason, not a timeout).
func endReason(ctx context.Context, err error) string {
	if errors.Is(ctx.Err(), context.Canceled) || ctx.Err() == nil && errors.Is(err, context.Canceled) {
		return ScanReasonCanceled
	}
	return ScanReasonTimeout
}

// lookup asks getent for every gid of the ranges, GetentBatch keys at a time,
// until one is found or all are answered "not found".
func (s *SubgidScanner) lookup(ctx context.Context, ranges []SubRange) AdminScan {
	run := s.Getent
	if run == nil {
		run = RunGetent(GetentPath)
	}
	merged := MergeRanges(ranges)
	var batch []string
	var batchFirst uint64
	flush := func() (AdminScan, bool) {
		if len(batch) == 0 {
			return AdminScan{}, false
		}
		keys := batch
		batch = nil
		if ctx.Err() != nil {
			return UndecidedScan(endReason(ctx, nil)), true
		}
		out, code, err := run(ctx, append([]string{"group"}, keys...))
		if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return UndecidedScan(endReason(ctx, err)), true
		}
		switch {
		case errors.Is(err, errGetentStart):
			return UndecidedScan(ScanReasonNoGetent), true
		case err != nil:
			return UndecidedScan(ScanReasonGetent), true
		}
		// 0: all found; 2: some not found. Any other exit is not an answer.
		if code != 0 && code != 2 {
			return UndecidedScan(ScanReasonGetent), true
		}
		// Any byte that is not white space, anywhere in the output, is an
		// answer: a group was found. The detail is the first line with one.
		line := ""
		for _, l := range strings.Split(string(out), "\n") {
			if strings.TrimSpace(l) != "" {
				line = l
				break
			}
		}
		if line == "" {
			if code == 0 { // all found, and nothing found
				return UndecidedScan(ScanReasonGetent), true
			}
			return AdminScan{}, false
		}
		s.overlap(ranges, line, batchFirst)
		return AdminScan{Verdict: ScanOverlap, Reason: ScanReasonOverlap}, true
	}
	for _, r := range merged {
		for g := r.Start; g <= r.Last(); g++ {
			if len(batch) == 0 {
				batchFirst = g
			}
			batch = append(batch, strconv.FormatUint(g, 10))
			if len(batch) == GetentBatch {
				if res, stop := flush(); stop {
					return res
				}
			}
		}
	}
	if res, stop := flush(); stop {
		return res
	}
	if ctx.Err() != nil {
		return UndecidedScan(endReason(ctx, nil))
	}
	return AdminScan{Verdict: ScanClean}
}

// overlap names the range and the group of a getent line
// "name:passwd:gid:members" (only the name and the gid are read).
func (s *SubgidScanner) overlap(ranges []SubRange, line string, batchFirst uint64) {
	f := strings.Split(line, ":")
	name := SafeName(f[0])
	gid := batchFirst
	if len(f) > 2 {
		if v, err := strconv.ParseUint(f[2], 10, 32); err == nil {
			gid = v
		}
	}
	rng := "?"
	if r, ok := RangeOf(ranges, uint32(gid)); ok {
		rng = r.String()
	}
	s.detail = "range " + rng + " holds gid " + strconv.FormatUint(gid, 10) + ", group " + name
	s.group = name
}
