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
	// CodePolicyCheck is the policy check that is not built (the same code
	// as the run helper's hold, AGENT-LINUX-CHECKER §3.2).
	CodePolicyCheck = "external:policycheck"
)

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
}

// NewAdminWriter is pairing n's writer as production has it: the lock is
// /etc/vettid-agent/<n>/lock, waited for up to LockWait.
func NewAdminWriter(n string) *AdminWriter {
	return &AdminWriter{
		Chain: AdminChain(n),
		GID:   func() (uint32, error) { return channel.ConnectorGID(n) },
		Lock:  func(ctx context.Context) (func(), error) { return waitLock(ctx, channel.ConfigDir(n), LockWait) },
		Now:   time.Now,
		Gap:   AgreeGap,
		Wait:  sleepCtx,
	}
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
	return w.readIn(dirfd)
}

func (w *AdminWriter) readIn(dirfd int) (AdminFile, bool, error) {
	gid, err := w.GID()
	if err != nil {
		return AdminFile{}, false, err
	}
	b, err := ReadOwnedFileAt(dirfd, AdminName, MaxAdmin, w.Chain.Owner, int64(gid), AdminMode)
	switch {
	case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ELOOP), errors.Is(err, ErrFile):
		return AdminFile{}, false, nil
	case err != nil:
		return AdminFile{}, false, err
	}
	f, err := ParseAdmin(b)
	if err != nil {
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

// RecordPolicy runs check, waits Gap, runs it again, and records the
// policy part: the second check's findings if the two agree, and "not
// checked" (CodePolicyChanged, with the second check's digests) if they do
// not. It takes the pairing's lock only to read the file already there and
// to write the new one, not across the wait, and it carries every other
// part forward from what it reads under the lock. It returns what it wrote.
func (w *AdminWriter) RecordPolicy(ctx context.Context, check func(context.Context) AdminPolicy) (AdminFile, error) {
	first := check(ctx)
	if err := w.Wait(ctx, w.Gap); err != nil {
		return AdminFile{}, err
	}
	second := check(ctx)
	policy := second
	if !agree(first, second) {
		policy = AdminPolicy{
			AdminPart: AdminPart{Result: ResultNotChecked, NotChecked: []string{CodePolicyChanged}},
			D:         second.D, Subgid: second.Subgid, Nsswitch: second.Nsswitch, Files: second.Files,
		}
	}
	return w.writePolicy(ctx, policy)
}

func (w *AdminWriter) writePolicy(ctx context.Context, policy AdminPolicy) (AdminFile, error) {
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
	prev, found, err := w.readIn(dirfd)
	if err != nil {
		return AdminFile{}, err
	}
	now := w.Now().Unix()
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
		return AdminFile{}, err
	}
	if err := WriteOwnedFileAt(dirfd, adminTmpName, dirfd, AdminName, data, AdminMode, int(gid), true); err != nil {
		return AdminFile{}, err
	}
	return next.Canon(), nil
}
