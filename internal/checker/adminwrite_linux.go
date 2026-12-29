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
	"reflect"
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
	// PolicyPassDeadline is the whole pass's time (declared only; nothing
	// uses it yet).
	PolicyPassDeadline = 10 * time.Minute
	// PolicyNotCheckedWriteTime is the time of writing that result (declared
	// only; nothing uses it yet).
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
// times aside).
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

// AgreePolicy compares two checks made a few seconds apart (their times
// aside; both are copied first) and gives the policy to record: b if they
// agree (true), and "not checked" with CodePolicyChanged and b's digests if
// they do not (false).
func AgreePolicy(a, b AdminPolicy) (AgreedPolicy, bool) {
	a, b = CopyPolicy(a), CopyPolicy(b)
	if agree(a, b) {
		return AgreedPolicy{b}, true
	}
	return AgreedPolicy{AdminPolicy{
		AdminPart: AdminPart{Result: ResultNotChecked, NotChecked: []string{CodePolicyChanged}},
		D:         b.D, M: b.M, Subgid: b.Subgid, Nsswitch: b.Nsswitch, GroupSrc: b.GroupSrc, Files: b.Files,
		Rules: UndecidedRules(RulesReasonChanged), Scan: UndecidedScan(ScanReasonChanged),
	}}, false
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
	first := CopyPolicy(check(ctx))
	if err := w.Wait(ctx, w.Gap); err != nil {
		return AdminFile{}, err
	}
	policy, _ := AgreePolicy(first, check(ctx))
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
	dirfd, err := w.Chain.Open()
	if err != nil {
		return AdminFile{}, err
	}
	defer unix.Close(dirfd)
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
	if err := WriteOwnedFileAt(dirfd, adminTmpName, dirfd, AdminName, data, AdminMode, int(gid), true); err != nil {
		return AdminFile{}, err
	}
	return next.Canon(), nil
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
