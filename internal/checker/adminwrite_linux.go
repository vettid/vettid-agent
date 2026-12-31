//go:build linux

package checker

// The writer of admin.json (AGENT-LINUX-RUNTIME §2, §11.4; the format is
// adminjson.go's). The policy-check oneshot rewrites only the policy part
// of each pairing's admin.json:
//   - it takes the pairing's lock (§2) before it reads and writes, so it and
//     the elevated status never overwrite each other;
//   - it carries every other finding forward from the file already there,
//     and never writes clear for what it didn't check;
//   - it records a result only when two checks a few seconds apart agree;
//     until then it records "not checked".
// The file is root's with the connector's group, mode 0640, in the
// pairing's configuration folder, whose chain of folders is checked as the
// configuration's is (§2); it is written through a file of its own and a
// rename, so a reader never sees half of it.

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/channel"
)

const (
	// AdminName is the file's name in the pairing's configuration folder.
	AdminName    = "admin.json"
	adminTmpName = ".admin.json.tmp"
	// AdminMode is the file's mode (§2).
	AdminMode = 0o640
)

// Between the two checks and the wait for the lock (chosen; not in the spec,
// which says "a few seconds apart" and "takes the pairing's lock").
const (
	AgreeGap  = 3 * time.Second
	LockWait  = 30 * time.Second
	lockRetry = 200 * time.Millisecond
)

// Codes of the policy part when the two checks did not agree (chosen; not
// in the spec, which says only that the result is "not checked" until they
// agree; "external:<what>" is the administrator check's word for a part
// that is not decided here).
const (
	CodePolicyChanged = "external:policy_changed"
	// CodePolicyUnrecordable is a policy the format can't hold (chosen; not
	// in the spec).
	CodePolicyUnrecordable = "external:policy_unrecordable"
	// CodePolicyCheck is the policy check that is not built (the same code
	// as the run helper's hold, AGENT-LINUX-CHECKER §3.2).
	CodePolicyCheck = "external:policycheck"
)

// Codes of the policy check's own, for the policy part's not-checked list
// (chosen; not in the spec).
const (
	// CodePolicyDeadline: the pass ran out of PolicyPassDeadline, or its
	// context was canceled, before it was done.
	CodePolicyDeadline = "policycheck:deadline"
	// CodePolicyReadChanged: what the pass read changed while it ran, and
	// still did after the reruns (RUNTIME §11.4, "Limits of the pass"); its
	// pending marker stays (chosen; not in the spec).
	CodePolicyReadChanged = "policycheck:read_changed"
	// CodePolicyManagerUnbuilt: the member's service-manager subject is not
	// built, so the part can't be clear.
	CodePolicyManagerUnbuilt = "policycheck:manager_unbuilt"
	// CodePolicyConfig: a pairing's service.json can't be read, so what the
	// pairing allows is not known.
	CodePolicyConfig = "policycheck:config"
)

// The time of a pass and of writing "not checked" after it (chosen by the
// owner's lead; not in the spec; AGENT-LINUX-RUNTIME §11.4 erratum).
const (
	// PolicyPassDeadline is the whole pass's time (PassEnv.Run).
	PolicyPassDeadline = 10 * time.Minute
	// PolicyNotCheckedWriteTime is the one absolute end of the pass's late
	// writes of that result (PassEnv's late round).
	PolicyNotCheckedWriteTime = 60 * time.Second
)

// NotCheckedPolicy is the policy part as written when nothing could be
// checked: not checked with the one code, no digests and no files, the scan
// of the rules and the subgid scan undecided. Never clear. For
// CodePolicyDeadline the two reasons are the canceled ones (the scans were cut
// short); for any other code they are the neutral "not read" ones. It drops
// external:policycheck, which is harmless: the result is not clear.
func NotCheckedPolicy(code string) AdminPolicy {
	rules, scan := RulesReasonUnset, ScanReasonUnset
	if code == CodePolicyDeadline {
		rules, scan = RulesReasonCanceled, ScanReasonCanceled
	}
	return AdminPolicy{
		AdminPart: AdminPart{Result: ResultNotChecked, NotChecked: []string{code}},
		Rules:     UndecidedRules(rules), Scan: UndecidedScan(scan),
	}
}

// Pin is a pairing's folder kept open from the pass's listing to its write.
type Pin struct {
	FD int // the folder, opened through the checked chain
	// Check is made under the lock: ErrPairingChanged if the pairing is shown
	// gone (the path is not there, or names another folder), another error if
	// it can't be shown to be the one listed, or is not for the same member.
	Check func() error
}

// ErrPairingChanged is a pairing shown to be removed, or removed and
// installed again (its path is not there, or names another device and
// inode), after the pass listed it: nothing is written and its marker goes
// (§11.4). A member that changed in the same folder is not this (the trace
// stays), and neither is a failure to open or look at the folder.
var ErrPairingChanged = errors.New("the pairing is not the one the pass checked")

// AdminChain is pairing n's configuration folder as production walks it
// (§2: root's, no group or other write, every folder up to /).
func AdminChain(n string) Chain {
	return Chain{Start: "/", Rel: []string{"etc", "vettid-agent", n}}
}

// AdminWriter writes one pairing's admin.json.
type AdminWriter struct {
	Chain Chain                                            // the pairing's configuration folder; Owner owns the file
	GID   func() (uint32, error)                           // the connector's group (vettid-c-<h>)
	Lock  func(ctx context.Context) (func(), error)        // the pairing's lock (§2)
	Now   func() time.Time                                 // the time written as "made", for status only
	Gap   time.Duration                                    // between the two checks
	Wait  func(ctx context.Context, d time.Duration) error // sleeps; tests replace it
	// Boot and BootNow stamp the policy part with the boot's id and the time
	// in CLOCK_BOOTTIME (§11.4); nil, or an error, stamps "" and 0.
	Boot    func() (string, error)
	BootNow func() (int64, error)
	// Pin is the pairing's folder as the pass listed it and kept it open
	// (§11.4): with it the write goes through that descriptor, after Check
	// has said, under the lock, that the folder is still the pairing and
	// member that were checked. Nil: the folder is walked by Chain.
	Pin *Pin
	// Put writes the file (tests replace it to fail a write); nil is
	// WriteOwnedFileAt with sync.
	Put func(tmpfd int, tmpName string, dstfd int, dstName string, data []byte, mode uint32, gid int) error
	// Unlink removes a name (tests replace it for a read-only disk).
	Unlink func(dirfd int, name string) error
	// Logf is told, with a fixed code and never a file's content, when a
	// file that is there can't be carried forward and is replaced (chosen;
	// not in the spec). Nil says nothing.
	Logf func(code string)
}

// The codes Logf gets: the file there was not a file of the right type,
// owner, group and mode, or was not in the format.
const (
	LogFileRefused = "admin_file_refused"
	LogFileFormat  = "admin_file_format"
	LogFileMoved   = "admin_file_moved" // a folder, socket or the like at admin.json was moved aside or removed
)

func (w *AdminWriter) logf(code string) {
	if w.Logf != nil {
		w.Logf(code)
	}
}

// NewAdminWriter is pairing n's writer as production has it: the lock is
// /etc/vettid-agent/<n>/lock, waited for up to LockWait.
func NewAdminWriter(n string, logf func(code string)) (*AdminWriter, error) {
	if !channel.ValidName(n) {
		return nil, errors.New("not a pairing's name")
	}
	if logf == nil {
		return nil, errors.New("no logger")
	}
	return &AdminWriter{
		Logf:  logf,
		Chain: AdminChain(n),
		GID:   func() (uint32, error) { return channel.ConnectorGID(n) },
		Lock:  func(ctx context.Context) (func(), error) { return waitLock(ctx, channel.ConfigDir(n), LockWait) },
		Now:   time.Now,
		Gap:   AgreeGap,
		Wait:  sleepCtx,

		Boot:    BootID,
		BootNow: Boottime,
	}, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// ErrLockWait is a lock that stayed held for the whole wait.
var ErrLockWait = errors.New("the pairing's lock stayed held by another process")

// waitLock takes the lock of the configuration folder dir, trying again
// until wait has passed (the elevated commands refuse at once, as they have
// a person waiting; the oneshot has none).
func waitLock(ctx context.Context, dir string, wait time.Duration) (func(), error) {
	deadline := time.Now().Add(wait)
	for {
		release, err := channel.TakeLock(dir)
		if !errors.Is(err, channel.ErrLockBusy) {
			return release, err
		}
		if time.Now().Add(lockRetry).After(deadline) {
			return nil, ErrLockWait
		}
		if err := sleepCtx(ctx, lockRetry); err != nil {
			return nil, err
		}
	}
}

// Read reads the pairing's admin.json, or says it is absent (found false):
// absent when there is no file, and also when what is there is not a file
// of the right owner, group and mode, or not in the format (a link, a
// device, a file written by hand): such a file is replaced and its findings
// can't be carried forward, so the other parts read "not checked" (chosen;
// not in the spec). An error is a folder that is wrong or a read that
// failed, and nothing is written then.
func (w *AdminWriter) Read() (f AdminFile, found bool, err error) {
	dirfd, err := w.Chain.Open()
	if err != nil {
		return AdminFile{}, false, err
	}
	defer unix.Close(dirfd)
	gid, err := w.GID()
	if err != nil {
		return AdminFile{}, false, err
	}
	return w.readIn(dirfd, gid)
}

// readIn reads the file in the checked folder dirfd, for the group gid
// that the caller looked up once.
func (w *AdminWriter) readIn(dirfd int, gid uint32) (AdminFile, bool, error) {
	b, err := ReadOwnedFileAt(dirfd, AdminName, MaxAdmin, w.Chain.Owner, int64(gid), AdminMode)
	switch {
	case errors.Is(err, unix.ENOENT):
		return AdminFile{}, false, nil
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENXIO), errors.Is(err, ErrFile): // a link, a socket (ENXIO), a device or a file of another kind
		w.logf(LogFileRefused)
		return AdminFile{}, false, nil
	case err != nil:
		return AdminFile{}, false, err
	}
	f, err := ParseAdmin(b)
	if err != nil {
		// An admin.json written before "subgid_scan" was added has no such
		// field and is refused here like any file not in the format: it is
		// replaced and the other parts read "not checked" once. That is
		// intended (chosen; not in the spec): nothing reads admin.json in
		// production yet, and refusing fails closed. "v" is not bumped.
		w.logf(LogFileFormat)
		return AdminFile{}, false, nil
	}
	return f, true, nil
}

// agree says whether two checks gave the same findings and digests (their
// times aside). It compares the detail too: a first look that sees
// pkg_locked on /var/lib/dpkg/lock-frontend and a second that sees only
// /var/lib/dpkg/lock (the first lock was released between them) disagree and
// end as external:policy_changed. The change that wires RecordPolicy must
// decide whether that is wanted or whether the detail of pkg_locked should be
// left out of the comparison.
func agree(a, b AdminPolicy) bool {
	a.Made, b.Made = 0, 0
	return reflect.DeepEqual(a.canonPolicy(), b.canonPolicy())
}

func (p AdminPolicy) canonPolicy() AdminPolicy {
	return AdminFile{Policy: p}.Canon().Policy
}

// AgreedPolicy is a policy part that WritePolicy may record: the product of
// AgreePolicy or of NotCheckedAgreed, and of nothing else (its field is not
// exported). "Agreed" is about the two checks, not about the pass: two checks
// that agree on "not checked" are still not checked, and equal findings are
// not proof that they were read to the end.
type AgreedPolicy struct{ p AdminPolicy }

// Policy is the part the value holds (a copy).
func (a AgreedPolicy) Policy() AdminPolicy { return a.p.canonPolicy() }

// CopyPolicy is p with its lists copied and sorted, so nothing the check
// returned can change under a later comparison. A caller that waits between
// two checks copies the first before the wait.
func CopyPolicy(p AdminPolicy) AdminPolicy { return p.canonPolicy() }

// NotCheckedAgreed is NotCheckedPolicy(code) as a part WritePolicy takes.
func NotCheckedAgreed(code string) AgreedPolicy { return AgreedPolicy{NotCheckedPolicy(code)} }

// CheckedPolicy is the result of one run of a check: the policy part and
// the number of the run that made it. Only RunCheck makes one (its fields
// are not exported), and every run has a number of its own, so AgreePolicy
// can tell two runs from one run given twice (AGENT-LINUX-RUNTIME §11.4: a
// clear needs two checks a few seconds apart; one result handed over twice
// is one check).
type CheckedPolicy struct {
	p   AdminPolicy
	run uint64
}

// checkRuns numbers the runs of RunCheck: 1, 2, ... never 0, so the zero
// CheckedPolicy (no run) agrees with nothing.
var checkRuns atomic.Uint64

// RunCheck runs check once and keeps its result, copied, with the run's
// number.
func RunCheck(ctx context.Context, check func(context.Context) AdminPolicy) CheckedPolicy {
	n := checkRuns.Add(1)
	return CheckedPolicy{p: CopyPolicy(check(ctx)), run: n}
}

// Policy is the part the result holds (a copy).
func (c CheckedPolicy) Policy() AdminPolicy { return c.p.canonPolicy() }

// Result is the part's result.
func (c CheckedPolicy) Result() string { return c.p.Result }

// AgreePolicy compares two results of RunCheck (their times aside) and gives
// the policy to record: b's if they agree (true), and "not checked" with
// CodePolicyChanged and b's digests if they do not (false). The seal enforces
// only that a is an earlier run than b: the same run twice, a later run first,
// or a result that no RunCheck made, is no agreement (false). That the two
// runs were a gap apart, and of the same pairing, is for the caller.
func AgreePolicy(a, b CheckedPolicy) (AgreedPolicy, bool) {
	if a.run != 0 && a.run < b.run && agree(a.p, b.p) {
		return AgreedPolicy{b.p}, true
	}
	return AgreedPolicy{AdminPolicy{
		AdminPart: AdminPart{Result: ResultNotChecked, NotChecked: []string{CodePolicyChanged}},
		D:         b.p.D, M: b.p.M, Subgid: b.p.Subgid, Nsswitch: b.p.Nsswitch, GroupSrc: b.p.GroupSrc, Files: b.p.Files,
		Rules: UndecidedRules(RulesReasonChanged), Scan: UndecidedScan(ScanReasonChanged),
	}}, false
}

// SettledPolicy is one run's result as a part WritePolicy takes, when that
// result is "not checked": such a part is recorded as it is, with no second
// run (§11.4: a round that ends not checked for the package check as a whole
// is recorded at once). A clear or admin result is false here: it needs
// AgreePolicy.
func SettledPolicy(c CheckedPolicy) (AgreedPolicy, bool) {
	if c.run == 0 || c.p.Result != ResultNotChecked {
		return AgreedPolicy{}, false
	}
	return AgreedPolicy{c.p}, true
}

// RecordPolicy runs check, waits Gap, runs it again, and records the
// policy part: the second check's findings if the two agree, and "not
// checked" (CodePolicyChanged, with the second check's digests) if they do
// not (AgreePolicy). It takes the pairing's lock only to read the file
// already there and to write the new one, not across the wait, and it carries
// every other part forward from what it reads under the lock. It returns what
// it wrote.
func (w *AdminWriter) RecordPolicy(ctx context.Context, check func(context.Context) AdminPolicy) (AdminFile, error) {
	// The first check is copied before the wait, so nothing the check
	// returned (its lists) can change under the comparison.
	first := RunCheck(ctx, check)
	if err := w.Wait(ctx, w.Gap); err != nil {
		return AdminFile{}, err
	}
	policy, _ := AgreePolicy(first, RunCheck(ctx, check))
	return w.WritePolicy(ctx, policy)
}

// WritePolicy records p as the pairing's policy part: it takes the pairing's
// lock, reads the file there, carries every other part forward from that
// copy, and writes the file. A verdict is kept only with the digests it was
// read under (else it is undecided). It returns the file it wrote, which
// holds the "unrecordable" fallback if the part could not be recorded as given.
func (w *AdminWriter) WritePolicy(ctx context.Context, p AgreedPolicy) (AdminFile, error) {
	return w.writePolicy(ctx, p.p)
}

func (w *AdminWriter) writePolicy(ctx context.Context, policy AdminPolicy) (AdminFile, error) {
	if (policy.D == "" || policy.M == "") && policy.Rules.Verdict != RulesUndecided {
		// A verdict is recorded only with the digest it was read under.
		policy.Rules = UndecidedRules(RulesReasonNoDigest)
	}
	if (policy.Subgid == "" || policy.Nsswitch == "") && policy.Scan.Verdict != ScanUndecided {
		policy.Scan = UndecidedScan(ScanReasonNoDigest)
	}
	release, err := w.Lock(ctx)
	if err != nil {
		return AdminFile{}, err
	}
	defer release()
	if err := ctx.Err(); err != nil {
		return AdminFile{}, err
	}
	dirfd, closeDir, err := w.openDir()
	if err != nil {
		return AdminFile{}, err
	}
	defer closeDir()
	gid, err := w.GID()
	if err != nil {
		return AdminFile{}, err
	}
	// The file is read here, under the lock and never before it, and the
	// other parts are carried forward from this copy alone.
	prev, found, err := w.readIn(dirfd, gid)
	if err != nil {
		return AdminFile{}, err
	}
	now := w.Now().Unix()
	if now < 0 { // a clock before 1970 still writes the file (made is never negative)
		now = 0
	}
	next := AdminFile{V: 1, Made: now}
	if found {
		next.Parts = prev.Parts // every finding that is not the policy check's
	} else {
		for _, n := range next.Parts.Named() {
			*n.Part = UnbuiltPart(n.Name, now)
		}
	}
	policy.Made = now
	policy = w.stamp(policy, prev.Policy, found)
	next.Policy = policy
	next.Result = next.Canon().Merge()
	data, err := next.Marshal()
	if err != nil {
		// The policy can't be recorded (a path with a control character, too
		// many files, an empty digest on a clear result, a file too large):
		// the old file must not stand as if it were current, so "not
		// checked" with no files and no digests is written instead.
		next.Policy = AdminPolicy{AdminPart: AdminPart{Made: now, Result: ResultNotChecked, NotChecked: []string{CodePolicyUnrecordable}},
			Rules: UndecidedRules(RulesReasonUnrecordable), Scan: UndecidedScan(RulesReasonUnrecordable)}
		next.Policy = w.stamp(next.Policy, prev.Policy, found)
		next.Result = next.Canon().Merge()
		if data, err = next.Marshal(); err != nil {
			return AdminFile{}, err
		}
	}
	if !found {
		if err := w.clearUnusable(dirfd); err != nil {
			return AdminFile{}, err
		}
	}
	put := WriteOwnedFileAt
	if w.Put != nil {
		put = func(tf int, tn string, df int, dn string, d []byte, m uint32, g int, _ bool) error {
			return w.Put(tf, tn, df, dn, d, m, g)
		}
	}
	if err := put(dirfd, adminTmpName, dirfd, AdminName, data, AdminMode, int(gid), true); err != nil {
		return AdminFile{}, err
	}
	return next.Canon(), nil
}

// openDir is the folder to write in: the pinned one, once Check says it is
// still the pairing's (the caller holds the lock), or the walked chain's.
func (w *AdminWriter) openDir() (int, func(), error) {
	if w.Pin != nil {
		if err := w.Pin.Check(); err != nil {
			return -1, nil, err
		}
		return w.Pin.FD, func() {}, nil
	}
	fd, err := w.Chain.Open()
	if err != nil {
		return -1, nil, err
	}
	return fd, func() { unix.Close(fd) }, nil
}

// RemoveFile removes admin.json from the pinned folder, the last resort when
// a result that isn't clear can be neither marked nor written (§11.4): a
// missing file is not an error. It needs no lock: removing a name is atomic,
// and a file that goes reads as "not checked".
func (w *AdminWriter) RemoveFile() error {
	if w.Pin == nil {
		return errors.New("no folder")
	}
	del := func(fd int, name string) error { return unix.Unlinkat(fd, name, 0) }
	if w.Unlink != nil {
		del = w.Unlink
	}
	if err := del(w.Pin.FD, AdminName); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("the unlink failed: %w", err)
	}
	if err := unix.Fsync(w.Pin.FD); err != nil { // the removal is on disk
		return fmt.Errorf("it was unlinked but the folder could not be synced: %w", err)
	}
	return nil
}

// stamp sets the three fields of §11.4 on p, written now over prev: the boot's
// id, the time, and the order: the time itself for a part that isn't
// policycheck:deadline or policycheck:read_changed, and for one that is, the old
// part's order when that part is from this boot, else 0 (a part from another boot is the oldest).
func (w *AdminWriter) stamp(p, prev AdminPolicy, found bool) AdminPolicy {
	p.BootID, p.Written, p.Order = "", 0, 0
	if w.Boot == nil || w.BootNow == nil {
		return p
	}
	id, err := w.Boot()
	if err != nil {
		return p
	}
	t, err := w.BootNow()
	if err != nil || t < 0 {
		return p
	}
	p.BootID, p.Written = id, t
	switch {
	case !slices.Contains(p.NotChecked, CodePolicyDeadline) && !slices.Contains(p.NotChecked, CodePolicyReadChanged):
		p.Order = t
	case found && prev.BootID == id:
		p.Order = prev.Order
	}
	return p
}

// clearUnusable makes room for the new file where a folder, a socket, a FIFO
// or a device stands at admin.json (a rename of a file over a folder fails,
// and the others are not a file to leave in place): a folder is renamed aside
// to admin.json.refused-<id>, anything else is unlinked, relative to the
// checked folder's descriptor, and Logf is told by a fixed code (chosen; not
// in the spec). A regular file or a link is left to the rename, which
// replaces it and never follows it.
func (w *AdminWriter) clearUnusable(dirfd int) error {
	var st unix.Stat_t
	if err := unix.Fstatat(dirfd, AdminName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG, unix.S_IFLNK:
		return nil
	case unix.S_IFDIR:
		id, err := NewID()
		if err != nil {
			return err
		}
		if err := unix.Renameat(dirfd, AdminName, dirfd, AdminName+".refused-"+id); err != nil {
			return err
		}
	default:
		if err := unix.Unlinkat(dirfd, AdminName, 0); err != nil {
			return err
		}
	}
	w.logf(LogFileMoved)
	return nil
}
