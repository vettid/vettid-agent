//go:build windows && linkmeasure

package launcher

// Measurement (a) of card #24510 (AGENT-SEPARATE-ACCOUNT 0.1.8 §3 (c)):
// does a handle on a link, opened as the link and never followed, hold it?
// Not for merge: it is built only with the linkmeasure tag, which no other
// build uses, and run by its own workflow on windows-2025.
//
// For each class (file symbolic link, folder symbolic link, junction,
// volume mount point), each hold, each operation and each actor (an
// administrator, the runner, the member), N times: a fresh working folder
// holding only the link, the hold, the operation from another process
// acting as the actor, then the checks after the hold ends (the link
// unchanged, its deletion working again). The holds:
//   - none: the control;
//   - H1: FILE_READ_ATTRIBUTES|SYNCHRONIZE;
//   - HS: the spec's rights, FILE_EXECUTE|FILE_READ_ATTRIBUTES|SYNCHRONIZE|
//     READ_CONTROL, sharing read and write;
//   - H3: HS's rights, sharing read only.
// Each is opened as the launcher opens an entry (relativeOpen: relative to
// the working folder's handle, FILE_OPEN_REPARSE_POINT, backup intent).
//
// Then, with HS: opens relative to the program's copy of the hold
// (FILE_READ_ATTRIBUTES|SYNCHRONIZE, duplicated into the runner's
// process) against the same opens by path; FileAttributeTagInfo and the
// final path through a duplicate, as the service reads them; AccessCheck
// for the runner on the link under the member-folder grant; and the hold
// of a link whose target is missing, or open with no sharing.
//
// Nothing here removes a tree with a recursive delete: a mount point of
// the system volume sits in it, and only safeRemove, which never goes
// into a reparse point, removes what it made.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/runner"
)

const (
	lmFsctlSetReparse    = 0x000900a4
	lmFsctlGetReparse    = 0x000900a8
	lmFsctlDeleteReparse = 0x000900ac
	lmTagMountPoint      = 0xa0000003
	lmTagSymlink         = 0xa000000c
	lmFileDispositionEx  = 21 // FileDispositionInfoEx (Win32 class)
	lmFileRenameEx       = 22 // FileRenameInfoEx (Win32 class)
	lmFileLinkInfoEx     = 72 // FileLinkInformationEx (NT class)
	lmHelperEnv          = "VETTID_LINKMEASURE_HELPER"

	// lmSpecRights is the launcher's open of a link (the spec's rights).
	lmSpecRights = windows.FILE_EXECUTE | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE | windows.READ_CONTROL
	// lmMemberGrant is the runner's grant on a member's folder (read and
	// execute, inherited).
	lmMemberGrant = 0x1200a9
)

// The classes, holds, operations and actors measured.
var (
	lmClasses = []string{"file-symlink", "folder-symlink", "junction", "mount-point"}
	lmHolds   = []string{"none", "H1", "HS", "H3", "HR"}
	// lmMemberHolds are the holds measured on a link the member made.
	lmMemberHolds = []string{"none", "HS", "HR"}
	lmOps         = []string{
		"delete", "delete-posix", "delete-on-close", "disposition-on-close",
		"rename", "rename-posix", "move-out",
		"rename-onto", "rename-onto-posix", "rename-onto-file", "rename-onto-file-posix",
		"link-onto", "link-onto-posix",
		"folder-junction", "reparse-delete-chain",
		"delete-second-link",
		"set-target", "delete-reparse", "set-target-wa", "delete-reparse-wa",
	}
	lmActors = []string{"admin", "runner", "member"}
)

// lmJudged are the operations a hold must refuse. The others are
// recorded: changing the link's target or removing its reparse point
// (with a write-data open, and with FILE_WRITE_ATTRIBUTES|SYNCHRONIZE
// only), and deleting a second hard link of a file link.
var lmJudged = map[string]bool{
	"delete": true, "delete-posix": true, "delete-on-close": true, "disposition-on-close": true,
	"rename": true, "rename-posix": true, "move-out": true,
	"rename-onto": true, "rename-onto-posix": true, "rename-onto-file": true, "rename-onto-file-posix": true,
	"link-onto": true, "link-onto-posix": true,
	"folder-junction": true, "reparse-delete-chain": true,
}

// lmNotApplicable names why a judged operation does not apply to a
// class, keyed by the operation and the control's one outcome (every
// actor, all N): only these count as not applicable; any other control
// that is not done N of N leaves the class unclear.
var lmNotApplicable = map[string]string{
	"disposition-on-close|set-0x9:error-50": "FILE_DISPOSITION_ON_CLOSE cannot be set on a link: ERROR_NOT_SUPPORTED without a hold",
	"rename-onto|access-denied":             "a rename with replace (MoveFileEx) never replaces a folder: access denied without a hold",
	"rename-onto-file|access-denied":        "a rename with replace (MoveFileEx) never replaces a folder: access denied without a hold",
	"rename-onto-posix|not-a-directory":     "an empty folder renamed onto a folder link with POSIX semantics: STATUS_NOT_A_DIRECTORY without a hold",
	"link-onto|access-denied":               "a hard link with replace and without POSIX semantics never replaces a folder: access denied without a hold",
}

// lmRefusal says whether r is the refusal a hold is expected to cause
// for op: a sharing violation or access denied, at the operation or at
// its open (for the junction and the chain: at the delete, and then the
// junction refused because the folder is not empty). Any other outcome
// but done or a delete pending is unclear.
func lmRefusal(op, r string) bool {
	plain := func(x string) bool {
		x = strings.TrimPrefix(x, "open:")
		return x == "sharing-violation" || x == "access-denied"
	}
	switch op {
	case "folder-junction":
		d, j, ok := strings.Cut(strings.TrimPrefix(r, "delete:"), ",junction:")
		return ok && strings.HasPrefix(r, "delete:") && plain(d) && j == "not-empty"
	case "reparse-delete-chain":
		parts := strings.Split(r, ",")
		return len(parts) == 3 && plain(strings.TrimPrefix(parts[1], "2:")) && strings.HasPrefix(parts[1], "2:") && parts[2] == "3:not-empty"
	}
	return plain(r)
}

// lmDeletes are the operations whose "done" while held, with the name
// still there, is a delete pending.
var lmDeletes = map[string]bool{"delete": true, "delete-posix": true, "delete-on-close": true, "disposition-on-close": true}

type lmKey struct{ owner, class, hold, op, actor string }

func TestLinkMeasure(t *testing.T) {
	if os.Getenv(lmHelperEnv) != "" {
		t.Skip("the helper runs TestLinkMeasureHelper only")
	}
	// VETTID_LINKMEASURE_LOCAL=1: a smoke run as this user only, with the
	// classes it can make, to try the probe outside CI. Not a measurement.
	local := os.Getenv("VETTID_LINKMEASURE_LOCAL") == "1"
	if !local {
		requireElevated(t)
	}
	n := 30
	if s := os.Getenv("VETTID_LINKMEASURE_N"); s != "" {
		n, _ = strconv.Atoi(s)
	}
	base := filepath.Join(os.Getenv("SystemDrive")+`\`, "lm-"+randHex(t, 4))
	if err := os.Mkdir(base, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := safeRemove(base); err != nil {
			t.Errorf("removing %s: %v", base, err)
		}
	})

	// The runner and the member: two throwaway local users, the member
	// owning base, both granted full control under it (so a refusal is
	// the hold's, which the control without a hold shows).
	actors := lmActors
	if local {
		actors = []string{"admin"}
	}
	accts := map[string][2]string{} // actor -> name, password
	var runnerSID string
	var runnerTok windows.Token
	for i, actor := range actors[1:] {
		pairing := fmt.Sprintf("lm%d-%s", i, randHex(t, 3))
		acct, pw, err := runner.Create(pairing, 1)
		if err != nil {
			t.Fatalf("runner.Create (%s): %v", actor, err)
		}
		t.Cleanup(func() {
			if err := runner.Remove(pairing, 1); err != nil {
				t.Errorf("runner.Remove (%s): %v", actor, err)
			}
		})
		accts[actor] = [2]string{acct.Name, string(pw)}
		if actor == "runner" {
			runnerSID = acct.SID.String()
			runnerTok = logon(t, acct.Name, pw)
		}
		if out, err := exec.Command("icacls", base, "/grant", acct.Name+":(OI)(CI)F").CombinedOutput(); err != nil {
			t.Fatalf("icacls /grant %s: %v: %s", actor, err, out)
		}
	}
	if !local {
		if out, err := exec.Command("icacls", base, "/setowner", accts["member"][0]).CombinedOutput(); err != nil {
			t.Fatalf("icacls /setowner: %v: %s", err, out)
		}
	}
	helpers := map[string]*lmHelper{}
	for _, actor := range actors {
		helpers[actor] = startHelper(t, actor, accts[actor])
	}
	vol, err := systemVolume()
	if err != nil {
		t.Fatalf("the system volume's name: %v", err)
	}
	t.Logf("mount points mount %s", vol)

	// The classes this run can make (all of them in CI, where a class
	// that can't be made fails the run).
	classes := lmClasses
	if local {
		classes = nil
		for _, class := range lmClasses {
			dir := filepath.Join(base, "try-"+class)
			_, err := makeLink(dir, class, vol, "")
			if rerr := safeRemove(dir); rerr != nil {
				t.Fatalf("removing %s: %v", dir, rerr)
			}
			if err != nil {
				t.Logf("local: %s skipped: %v", class, err)
				continue
			}
			classes = append(classes, class)
		}
	}

	runnerHelper := helpers[actors[len(actors)-1]]
	if !local {
		runnerHelper = helpers["runner"]
	}
	owners := []string{"admin"}
	if !local {
		owners = append(owners, "member")
	}

	iter := 0
	// fresh makes a link in a new folder, by the administrator (this
	// process) or, for owner "member", by the member's own account; nil
	// with the reason when the member cannot make it.
	fresh := func(class, sddl, owner string) (*lmLink, string) {
		iter++
		dir := filepath.Join(base, fmt.Sprintf("i%06d", iter))
		if owner != "member" {
			l, err := makeLink(dir, class, vol, sddl)
			if err != nil {
				t.Fatalf("%s: making the link: %v", class, err)
			}
			return l, ""
		}
		l := lmPaths(dir, class)
		if r := helpers["member"].do(t, "make", l, vol); r != "done" {
			if err := safeRemove(dir); err != nil {
				t.Fatalf("removing %s: %v", dir, err)
			}
			return nil, r
		}
		if err := l.record(); err != nil {
			t.Fatalf("%s: the member's link: %v", class, err)
		}
		return l, ""
	}
	mustFresh := func(class, sddl string) *lmLink {
		l, _ := fresh(class, sddl, "admin")
		return l
	}
	done := func(l *lmLink) {
		if err := safeRemove(l.dir); err != nil {
			t.Fatalf("removing %s: %v", l.dir, err)
		}
	}
	// hold takes hold of l; HR is HS reduced to the program's copy: the
	// launcher's handle duplicated into the runner's process with
	// FILE_READ_ATTRIBUTES|SYNCHRONIZE, then closed, as after the
	// launcher has exited. The returned function ends the hold.
	hold := func(l *lmLink, hold string) (func(), error) {
		h, err := holdLink(l, map[bool]string{true: "HS", false: hold}[hold == "HR"])
		if err != nil {
			return nil, err
		}
		if hold != "HR" {
			return func() { windows.CloseHandle(h) }, nil
		}
		dup, err := runnerHelper.dupInto(h, windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE)
		windows.CloseHandle(h)
		if err != nil {
			return nil, err
		}
		return func() {
			if r := runnerHelper.do(t, "closehandle", l, strconv.FormatUint(uint64(dup), 10)); r != "done" {
				t.Fatalf("closing the program's copy: %s", r)
			}
		}, nil
	}

	// 1. The holds against the operations, for a link made by the
	// administrator and one made by the member.
	results := map[lmKey]map[string]int{}
	after := map[lmKey]map[string]int{}
	owned := map[string]string{} // owner+class -> the links' owner SIDs, or why none was made
	add := func(m map[lmKey]map[string]int, k lmKey, r string) {
		if m[k] == nil {
			m[k] = map[string]int{}
		}
		m[k][r]++
	}
	for _, owner := range owners {
		holds := lmHolds
		if owner == "member" {
			holds = lmMemberHolds
		}
		for _, class := range classes {
			sids := map[string]bool{}
			for _, hd := range holds {
				for _, op := range lmOps {
					for _, actor := range actors {
						k := lmKey{owner, class, hd, op, actor}
						for range n {
							l, why := fresh(class, "", owner)
							if l == nil {
								owned[owner+" "+class] = "not made: " + why
								add(results, k, "not-made")
								continue
							}
							sids[ownerSID(l.path)] = true
							if err := l.prepare(op); err != nil {
								add(results, k, "setup:"+errName(err))
								done(l)
								continue
							}
							var end func()
							if hd != "none" {
								var err error
								if end, err = hold(l, hd); err != nil {
									add(results, k, "hold-failed:"+errName(err))
									done(l)
									continue
								}
							}
							r := helpers[actor].do(t, op, l, "")
							if end != nil && r == "done" && lmDeletes[op] && exists(l.path) {
								r = "delete-pending"
							}
							add(results, k, r)
							if end != nil {
								end()
								add(after, k, l.afterHold())
							}
							done(l)
						}
					}
				}
			}
			if len(sids) > 0 {
				var ss []string
				for sid := range sids {
					ss = append(ss, sid)
				}
				sort.Strings(ss)
				owned[owner+" "+class] = strings.Join(ss, ",")
			}
		}
	}

	// 1b. A runner with only the member-folder grant on the link (its
	// working folder protected: SYSTEM and Administrators full control,
	// the runner 0x1200a9, inherited by the link), without a hold and
	// with HS.
	narrow := map[string]map[string]int{}
	if !local {
		sddl := fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;%#x;;;%s)", lmMemberGrant, runnerSID)
		for _, class := range classes {
			for _, hd := range []string{"none", "HS"} {
				for _, op := range []string{"set-target", "delete-reparse", "set-target-wa", "delete-reparse-wa", "delete", "rename"} {
					key := fmt.Sprintf("%-15s %-4s %s", class, hd, op)
					for range n {
						l := mustFresh(class, sddl)
						var end func()
						if hd != "none" {
							var err error
							if end, err = hold(l, hd); err != nil {
								t.Fatalf("the hold: %v", err)
							}
						}
						r := runnerHelper.do(t, op, l, "")
						if end != nil {
							end()
						}
						if narrow[key] == nil {
							narrow[key] = map[string]int{}
						}
						narrow[key][r+" | after: "+l.afterHold()]++
						done(l)
					}
				}
			}
		}
	}

	// 2. Opens relative to the program's copy, against the same by path.
	relopen := map[string]map[string]int{}
	// 3. What the service reads through a duplicate.
	svcread := map[string]map[string]int{}
	// 4. AccessCheck for the runner under the member-folder grant.
	access := map[string]map[string]int{}
	// 5. Never followed.
	followed := map[string]map[string]int{}
	inc := func(m map[string]map[string]int, k, r string) {
		if m[k] == nil {
			m[k] = map[string]int{}
		}
		m[k][r]++
	}
	for _, class := range classes {
		for range n {
			l := mustFresh(class, "")
			h, err := holdLink(l, "HS")
			if err != nil {
				t.Fatalf("%s: the hold: %v", class, err)
			}
			dup, err := runnerHelper.dupInto(h, windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE)
			if err != nil {
				t.Fatalf("duplicating the hold into the runner's process: %v", err)
			}
			for _, part := range strings.Split(runnerHelper.do(t, "relopen", l, strconv.FormatUint(uint64(dup), 10)+"|"+l.id), ";") {
				name, r, _ := strings.Cut(part, "=")
				inc(relopen, class+" "+name, r)
			}
			for _, part := range lmRelOpens(h, l.path, l.child, "service-hold", l.id) {
				name, r, _ := strings.Cut(part, "=")
				inc(relopen, class+" "+name, r)
			}
			// The service's duplicate.
			var sd windows.Handle
			p := windows.CurrentProcess()
			if err := windows.DuplicateHandle(p, h, p, &sd, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
				t.Fatalf("DuplicateHandle: %v", err)
			}
			tag, err := attributeTag(sd)
			r := "tag-error:" + errName(err)
			if err == nil {
				r = fmt.Sprintf("tag=%#x,reparse-attr=%v", tag.ReparseTag, isLink(tag.FileAttributes))
			}
			inc(svcread, class+" FileAttributeTagInfo", r)
			buf := make([]uint16, 1024)
			fp := "final-path-error"
			if m, err := windows.GetFinalPathNameByHandle(sd, &buf[0], uint32(len(buf)), 0); err != nil {
				fp = "final-path-error:" + errName(err)
			} else if got := strings.TrimPrefix(windows.UTF16ToString(buf[:m]), `\\?\`); strings.EqualFold(got, l.path) {
				fp = "the-link's-own-path"
			} else {
				fp = "another-path"
			}
			inc(svcread, class+" GetFinalPathNameByHandleW", fp)
			windows.CloseHandle(sd)
			windows.CloseHandle(h)
			done(l)

			if runnerTok != 0 {
				l = mustFresh(class, fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;%#x;;;%s)", lmMemberGrant, runnerSID))
				if h, err = holdLink(l, "HS"); err != nil {
					inc(access, class, "hold-failed:"+errName(err))
				} else {
					g, err := programAccess(h, runnerTok)
					switch {
					case err != nil:
						inc(access, class, "error:"+errName(err))
					case g&lmSpecRights == lmSpecRights:
						inc(access, class, fmt.Sprintf("granted=%#x,covers-the-hold", g))
					default:
						inc(access, class, fmt.Sprintf("granted=%#x,lacks=%#x", g, lmSpecRights&^g))
					}
					windows.CloseHandle(h)
				}
				done(l)
			}
		}
		if class == "mount-point" {
			continue // a volume's root can't be missing or locked here
		}
		for _, hold := range []string{"H1", "HS", "H3"} {
			for _, target := range []string{"missing", "locked"} {
				for range n {
					l := mustFresh(class, "")
					var lock windows.Handle
					var before time.Time
					switch target {
					case "missing":
						if err := safeRemove(l.target); err != nil {
							t.Fatalf("removing the target: %v", err)
						}
					case "locked":
						before = lastAccess(l.target)
						if lock, err = lockTarget(l); err != nil {
							t.Fatalf("locking the target: %v", err)
						}
					}
					h, err := holdLink(l, hold)
					r := "opened"
					if err != nil {
						r = "refused:" + errName(err)
					} else {
						windows.CloseHandle(h)
					}
					if lock != 0 {
						windows.CloseHandle(lock)
						if !before.IsZero() && !lastAccess(l.target).Equal(before) {
							r += ",target-accessed"
						}
					}
					inc(followed, class+" "+hold+" target "+target, r)
					done(l)
				}
			}
		}
	}

	t.Log(lmReport(n, owners, classes, actors, results, after, owned, narrow, relopen, svcread, access, followed))
}

// lmReport is the tables and the verdicts.
func lmReport(n int, owners, classes, actors []string, results, after map[lmKey]map[string]int, owned map[string]string, narrow, relopen, svcread, access, followed map[string]map[string]int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\nMEASUREMENT (a), N=%d per cell. Outcomes as counts; actors a=admin r=runner m=member (\"all\" when the same)\n", n)
	fmt.Fprintf(&b, "Holds: H1 = FILE_READ_ATTRIBUTES|SYNCHRONIZE; HS = %#x sharing read and write; H3 = HS sharing read only; HR = HS reduced to the program's copy (FILE_READ_ATTRIBUTES|SYNCHRONIZE in the runner's process), the launcher's handle closed\n", lmSpecRights)
	fmt.Fprintf(&b, "\nLINK OWNERS (the owner SID of each link made, per class)\n")
	for _, owner := range owners {
		for _, class := range classes {
			fmt.Fprintf(&b, "made by %-7s %-15s %s\n", owner, class, owned[owner+" "+class])
		}
	}
	fmt.Fprintf(&b, "\n%-6s %-15s %-4s %-23s %-70s | %s\n", "made", "class", "hold", "operation", "outcome", "after the hold ends")
	for _, owner := range owners {
		holds := lmHolds
		if owner == "member" {
			holds = lmMemberHolds
		}
		for _, class := range classes {
			for _, hold := range holds {
				for _, op := range lmOps {
					var rs, as []string
					for _, actor := range actors {
						k := lmKey{owner, class, hold, op, actor}
						rs = append(rs, counts(results[k]))
						as = append(as, counts(after[k]))
					}
					fmt.Fprintf(&b, "%-6s %-15s %-4s %-23s %-70s | %s\n", owner, class, hold, op, byActor(actors, rs), byActor(actors, as))
				}
			}
		}
	}
	section := func(title string, m map[string]map[string]int) {
		fmt.Fprintf(&b, "\n%s\n", title)
		var ks []string
		for k := range m {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			fmt.Fprintf(&b, "%-58s %s\n", k, counts(m[k]))
		}
	}
	section(fmt.Sprintf("THE RUNNER WITH ONLY THE MEMBER-FOLDER GRANT (%#x) ON THE LINK, as the actor (outcome | after the hold ends)", lmMemberGrant), narrow)
	section("OPENS RELATIVE TO THE PROGRAM'S COPY (FILE_READ_ATTRIBUTES|SYNCHRONIZE, as the runner) and to the service's hold, vs BY PATH (as the runner); hold HS. \"the-link\": the object opened has the link's file id", relopen)
	section("THE SERVICE'S DUPLICATE OF THE HOLD (HS)", svcread)
	section(fmt.Sprintf("ACCESSCHECK FOR THE RUNNER UNDER THE MEMBER-FOLDER GRANT (%#x, inherited); the hold's rights %#x", lmMemberGrant, lmSpecRights), access)
	section("NEVER FOLLOWED: the hold of a link whose target is missing, or open with no sharing", followed)

	// The verdicts. For each judged operation and actor:
	//   - the control (no hold, same owner) done N of N: the operation
	//     applies, and every held try must be the expected refusal
	//     (lmRefusal): a done or a delete pending fails the hold; any other
	//     outcome leaves it unclear. After the hold the link must be
	//     unchanged (data, id, parent, name) and deletable; for the chain,
	//     still there with the same id, parent and name, made ordinary or
	//     not;
	//   - otherwise it is not applicable only with a named reason
	//     (lmNotApplicable), else unclear.
	// And (H1, HS, H3, but the mount point) both targets open N of N.
	fmt.Fprintf(&b, "\nVERDICTS (PASS: every applicable operation refused as expected, N of N, by every actor; FAIL: one done or a delete pending; UNCLEAR: anything else)\n")
	var judged []string
	for _, op := range lmOps {
		if lmJudged[op] {
			judged = append(judged, op)
		}
	}
	for _, owner := range owners {
		holds := lmHolds[1:]
		if owner == "member" {
			holds = lmMemberHolds[1:]
		}
		for _, class := range classes {
			if strings.HasPrefix(owned[owner+" "+class], "not made") {
				fmt.Fprintf(&b, "made by %-7s %-15s no link: %s\n", owner, class, owned[owner+" "+class])
				continue
			}
			na := map[string]string{} // op -> reason
			unclearNA := map[string]string{}
			for _, op := range judged {
				var ctl []string
				one := ""
				for _, actor := range actors {
					c := results[lmKey{owner, class, "none", op, actor}]
					if c["done"] == n {
						continue
					}
					ctl = append(ctl, actor+": "+counts(c))
					if len(c) == 1 {
						for k := range c {
							if one == "" || one == k {
								one = k
							} else {
								one = "mixed"
							}
						}
					} else {
						one = "mixed"
					}
				}
				if len(ctl) == 0 {
					continue
				}
				if reason, ok := lmNotApplicable[op+"|"+one]; ok && len(ctl) == len(actors) {
					na[op] = reason
				} else {
					unclearNA[op] = "control " + strings.Join(ctl, "; ")
				}
			}
			for _, hold := range holds {
				var fails, unclear []string
				for _, op := range judged {
					if _, skip := na[op]; skip {
						continue
					}
					if why, ok := unclearNA[op]; ok {
						unclear = append(unclear, op+": "+why)
						continue
					}
					for _, actor := range actors {
						k := lmKey{owner, class, hold, op, actor}
						c := results[k]
						refused := 0
						for r, m := range c {
							if lmRefusal(op, r) {
								refused += m
							}
						}
						switch {
						case c["done"]+c["delete-pending"] > 0:
							fails = append(fails, fmt.Sprintf("%s by %s: %s", op, actor, counts(c)))
						case refused != n:
							unclear = append(unclear, fmt.Sprintf("%s by %s: %s", op, actor, counts(c)))
						default:
							a := after[k]
							ok := a["unchanged,deleted"] == n
							if op == "reparse-delete-chain" {
								ok = a["unchanged,deleted"]+a["not-a-link,deleted"] == n
							}
							if !ok {
								unclear = append(unclear, fmt.Sprintf("%s by %s, after: %s", op, actor, counts(a)))
							}
						}
					}
				}
				if class != "mount-point" && hold != "HR" && owner == "admin" {
					for _, target := range []string{"missing", "locked"} {
						if c := followed[class+" "+hold+" target "+target]; c["opened"] != n {
							unclear = append(unclear, fmt.Sprintf("target %s: %s", target, counts(c)))
						}
					}
				}
				v := "PASS"
				switch {
				case len(fails) > 0:
					v = fmt.Sprintf("FAIL (%d): %s", len(fails), strings.Join(fails, "; "))
					if len(unclear) > 0 {
						v += fmt.Sprintf(" || UNCLEAR (%d): %s", len(unclear), strings.Join(unclear, "; "))
					}
				case len(unclear) > 0:
					v = fmt.Sprintf("UNCLEAR (%d): %s", len(unclear), strings.Join(unclear, "; "))
				}
				fmt.Fprintf(&b, "made by %-7s %-15s %-4s %s\n", owner, class, hold, v)
			}
			var ops []string
			for op := range na {
				ops = append(ops, op)
			}
			sort.Strings(ops)
			for _, op := range ops {
				fmt.Fprintf(&b, "made by %-7s %-15s not applicable: %s: %s\n", owner, class, op, na[op])
			}
		}
	}
	return b.String()
}

func byActor(actors, rs []string) string {
	same := true
	for _, r := range rs {
		if r != rs[0] {
			same = false
		}
	}
	if same {
		return "all: " + rs[0]
	}
	var parts []string
	for i, r := range rs {
		parts = append(parts, actors[i][:1]+": "+r)
	}
	return strings.Join(parts, " | ")
}

func total(c map[string]int) int {
	s := 0
	for _, v := range c {
		s += v
	}
	return s
}

func prefixed(c map[string]int, p string) int {
	s := 0
	for k, v := range c {
		if strings.HasPrefix(k, p) {
			s += v
		}
	}
	return s
}

func counts(c map[string]int) string {
	if len(c) == 0 {
		return "-"
	}
	var ks []string
	for k := range c {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	var parts []string
	for _, k := range ks {
		parts = append(parts, fmt.Sprintf("%s=%d", k, c[k]))
	}
	return strings.Join(parts, " ")
}

// holdLink opens the link as the launcher opens an entry: relative to the
// working folder's handle, as the link, for backup intent, with hold's
// rights and sharing (never delete).
func holdLink(l *lmLink, hold string) (windows.Handle, error) {
	p, _ := windows.UTF16PtrFromString(l.work)
	folder, err := windows.CreateFile(p, windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, fmt.Errorf("the working folder: %w", err)
	}
	defer windows.CloseHandle(folder)
	rights, share := uint32(lmSpecRights), uint32(folderHoldShare)
	switch hold {
	case "H1":
		rights = windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
	case "H3":
		share = windows.FILE_SHARE_READ
	}
	return relativeOpen(folder, "L", rights, share, 0)
}

// lmLink is one working folder holding only a link, and what it needs.
type lmLink struct {
	class   string
	dir     string // the iteration's folder
	work    string // the working folder
	path    string // the link
	isDir   bool
	target  string // the link's target ("" for a mount point)
	child   string // a name under the target, for the relative opens
	target2 string // another target, for set-target
	jtarget string // an empty folder, for folder-junction
	out     string // a folder outside the working folder
	src     string // what is renamed or linked onto the link's name
	second  string // a second hard link of a file link
	orig    []byte // the link's reparse data as made
	id      string // its file id as made
	fpath   string // its final path as made (parent and name)
}

// lmPaths is the link's paths in dir, nothing made yet.
func lmPaths(dir, class string) *lmLink {
	l := &lmLink{class: class, dir: dir, work: filepath.Join(dir, "work"), out: filepath.Join(dir, "out")}
	l.path = filepath.Join(l.work, "L")
	l.jtarget, l.target2 = filepath.Join(dir, "j"), filepath.Join(dir, "t2")
	switch class {
	case "file-symlink":
		l.target, l.child = filepath.Join(dir, "t", "f.txt"), "x"
	case "folder-symlink", "junction":
		l.isDir, l.target, l.child = true, filepath.Join(dir, "t"), "x"
	case "mount-point":
		l.isDir, l.child = true, "Windows"
	}
	return l
}

// makeLink makes the link and its folders in dir, as the caller acts,
// and records it (record).
func makeLink(dir, class, vol, workSDDL string) (*lmLink, error) {
	l := lmPaths(dir, class)
	if err := l.create(vol, workSDDL); err != nil {
		return nil, err
	}
	return l, l.record()
}

// create makes l's folders, target and link.
func (l *lmLink) create(vol, workSDDL string) error {
	dir, class := l.dir, l.class
	for _, d := range []string{dir, l.out, filepath.Join(dir, "t"), l.target2, l.jtarget} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return err
		}
	}
	if err := mkdirSDDL(l.work, workSDDL); err != nil {
		return fmt.Errorf("the working folder: %w", err)
	}
	switch class {
	case "file-symlink":
		if err := os.WriteFile(l.target, []byte("target"), 0o600); err != nil {
			return err
		}
		if err := os.Symlink(l.target, l.path); err != nil {
			return err
		}
	case "folder-symlink", "junction":
		if err := os.WriteFile(filepath.Join(l.target, "x"), []byte("child"), 0o600); err != nil {
			return err
		}
		if class == "folder-symlink" {
			if err := os.Symlink(l.target, l.path); err != nil {
				return err
			}
			break
		}
		if err := os.Mkdir(l.path, 0o700); err != nil {
			return err
		}
		if err := setReparse(l.path, mountPointData(l.target)); err != nil {
			return fmt.Errorf("the junction: %w", err)
		}
	case "mount-point":
		if err := os.Mkdir(l.path, 0o700); err != nil {
			return err
		}
		p, _ := windows.UTF16PtrFromString(l.path + `\`)
		v, _ := windows.UTF16PtrFromString(vol)
		if err := windows.SetVolumeMountPoint(p, v); err != nil {
			return fmt.Errorf("SetVolumeMountPoint: %w", err)
		}
	}
	return nil
}

// record reads the link as made: its reparse data, file id and final
// path (its parent and name).
func (l *lmLink) record() error {
	var err error
	if l.orig, err = getReparse(l.path); err != nil {
		return fmt.Errorf("reading the link back: %w", err)
	}
	if l.id, l.fpath, err = linkIdentity(l.path); err != nil {
		return fmt.Errorf("the link's identity: %w", err)
	}
	return nil
}

// linkIdentity is the file id and final path of the link itself.
func linkIdentity(path string) (string, string, error) {
	h, err := openForReparse(path, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return "", "", err
	}
	defer windows.CloseHandle(h)
	return handleIdentity(h)
}

func handleIdentity(h windows.Handle) (string, string, error) {
	id, err := fileID(h)
	if err != nil {
		return "", "", err
	}
	buf := make([]uint16, 1024)
	m, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil {
		return "", "", err
	}
	return id, strings.TrimPrefix(windows.UTF16ToString(buf[:m]), `\\?\`), nil
}

// ownerSID is the link's owner.
func ownerSID(path string) string {
	h, err := openForReparse(path, windows.READ_CONTROL)
	if err != nil {
		return "error:" + errName(err)
	}
	defer windows.CloseHandle(h)
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "error:" + errName(err)
	}
	o, _, err := sd.Owner()
	if err != nil {
		return "error:" + errName(err)
	}
	return o.String()
}

// mkdirSDDL makes a folder, with the descriptor sddl if it is given.
func mkdirSDDL(path, sddl string) error {
	if sddl == "" {
		return os.Mkdir(path, 0o700)
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	p, _ := windows.UTF16PtrFromString(path)
	return windows.CreateDirectory(p, &sa)
}

// prepare makes what op needs before the hold: what is renamed or linked
// onto the name (a file; for rename-onto of a folder-like link an empty
// folder), or a second hard link of the link.
func (l *lmLink) prepare(op string) error {
	switch op {
	case "rename-onto", "rename-onto-posix":
		l.src = filepath.Join(l.out, "X")
		if l.isDir {
			return os.Mkdir(l.src, 0o700) // an empty folder
		}
		return os.WriteFile(l.src, []byte("x"), 0o600)
	case "rename-onto-file", "rename-onto-file-posix", "link-onto", "link-onto-posix":
		l.src = filepath.Join(l.out, "X")
		return os.WriteFile(l.src, []byte("x"), 0o600)
	case "delete-second-link":
		l.second = filepath.Join(l.out, "L2")
		s, _ := windows.UTF16PtrFromString(l.second)
		p, _ := windows.UTF16PtrFromString(l.path)
		return windows.CreateHardLink(s, p, 0)
	}
	return nil
}

// afterHold is the check after the hold ended: the link unchanged (its
// reparse data, file id, parent and name as made), then deleted by the
// administrator. An entry made ordinary is "not-a-link", with its id,
// parent and name checked too.
func (l *lmLink) afterHold() string {
	var diffs []string
	d, err := getReparse(l.path)
	switch {
	case errors.Is(err, windows.ERROR_NOT_A_REPARSE_POINT):
		diffs = append(diffs, "not-a-link")
	case err != nil:
		diffs = append(diffs, "gone")
	case string(d) != string(l.orig):
		diffs = append(diffs, "data-changed")
	}
	if err == nil || errors.Is(err, windows.ERROR_NOT_A_REPARSE_POINT) {
		if id, fp, ierr := linkIdentity(l.path); ierr != nil {
			diffs = append(diffs, "identity-error:"+errName(ierr))
		} else {
			if id != l.id {
				diffs = append(diffs, "id-changed")
			}
			if !strings.EqualFold(filepath.Dir(fp), filepath.Dir(l.fpath)) {
				diffs = append(diffs, "parent-changed")
			}
			if !strings.EqualFold(filepath.Base(fp), filepath.Base(l.fpath)) {
				diffs = append(diffs, "name-changed")
			}
		}
	}
	state := "unchanged"
	if len(diffs) > 0 {
		state = strings.Join(diffs, "+")
	}
	if err := deleteLink(l.path, l.isDir); err != nil {
		return state + ",delete-refused:" + errName(err)
	}
	return state + ",deleted"
}

// deleteLink removes the link itself (a mount point unmounted first).
func deleteLink(path string, isDir bool) error {
	p, _ := windows.UTF16PtrFromString(path)
	if isDir {
		if d, err := getReparse(path); err == nil && len(d) >= 4 && binary.LittleEndian.Uint32(d) == lmTagMountPoint && isVolumeMount(d) {
			m, _ := windows.UTF16PtrFromString(path + `\`)
			if err := windows.DeleteVolumeMountPoint(m); err != nil {
				return err
			}
		}
		return windows.RemoveDirectory(p)
	}
	return windows.DeleteFile(p)
}

// isVolumeMount says whether mount-point reparse data names a volume
// (\??\Volume{...}\), not a folder (a junction).
func isVolumeMount(d []byte) bool {
	if len(d) < 16 {
		return false
	}
	off, ln := binary.LittleEndian.Uint16(d[8:]), binary.LittleEndian.Uint16(d[10:])
	if int(16+off+ln) > len(d) {
		return false
	}
	u := make([]uint16, ln/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(d[16+int(off)+2*i:])
	}
	return strings.HasPrefix(windows.UTF16ToString(u), `\??\Volume{`)
}

// exists says whether a name is still there: only "not found" says it
// isn't (a name with a delete pending answers access denied).
func exists(path string) bool {
	p, _ := windows.UTF16PtrFromString(path)
	_, err := windows.GetFileAttributes(p)
	return !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && !errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}

// lockTarget opens the target with no sharing at all.
func lockTarget(l *lmLink) (windows.Handle, error) {
	p, _ := windows.UTF16PtrFromString(l.target)
	rights := uint32(windows.GENERIC_READ)
	if l.isDir {
		rights = windows.FILE_LIST_DIRECTORY
	}
	return windows.CreateFile(p, rights, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
}

func lastAccess(path string) time.Time {
	var d windows.Win32FileAttributeData
	p, _ := windows.UTF16PtrFromString(path)
	if err := windows.GetFileAttributesEx(p, windows.GetFileExInfoStandard, (*byte)(unsafe.Pointer(&d))); err != nil {
		return time.Time{}
	}
	return time.Unix(0, d.LastAccessTime.Nanoseconds())
}

// mountPointData is a junction's reparse data to target.
func mountPointData(target string) []byte {
	subst := utf16Bytes(`\??\` + target)
	pr := utf16Bytes(target)
	var buf []byte
	buf = binary.LittleEndian.AppendUint32(buf, lmTagMountPoint)
	buf = binary.LittleEndian.AppendUint16(buf, uint16(8+len(subst)+2+len(pr)+2))
	buf = binary.LittleEndian.AppendUint16(buf, 0)
	buf = binary.LittleEndian.AppendUint16(buf, 0)                  // substitute offset
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(subst))) // substitute length
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(subst)+2))
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(pr)))
	buf = append(buf, subst...)
	buf = append(buf, 0, 0)
	buf = append(buf, pr...)
	return append(buf, 0, 0)
}

// symlinkData is a symbolic link's reparse data to an absolute target.
func symlinkData(target string) []byte {
	subst := utf16Bytes(`\??\` + target)
	pr := utf16Bytes(target)
	var buf []byte
	buf = binary.LittleEndian.AppendUint32(buf, lmTagSymlink)
	buf = binary.LittleEndian.AppendUint16(buf, uint16(12+len(subst)+len(pr)))
	buf = binary.LittleEndian.AppendUint16(buf, 0)
	buf = binary.LittleEndian.AppendUint16(buf, 0)
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(subst)))
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(subst)))
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(pr)))
	buf = binary.LittleEndian.AppendUint32(buf, 0) // flags: absolute
	buf = append(buf, subst...)
	return append(buf, pr...)
}

func utf16Bytes(s string) []byte {
	u := windows.StringToUTF16(s)
	u = u[:len(u)-1]
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

func openForReparse(path string, rights uint32) (windows.Handle, error) {
	p, _ := windows.UTF16PtrFromString(path)
	return windows.CreateFile(p, rights, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
}

// writeRights is the open for a reparse change: with write data, or
// (the -wa operations) FILE_WRITE_ATTRIBUTES|SYNCHRONIZE only.
func writeRights(attrsOnly bool) uint32 {
	if attrsOnly {
		return windows.FILE_WRITE_ATTRIBUTES | windows.SYNCHRONIZE
	}
	return windows.FILE_WRITE_DATA | windows.FILE_WRITE_ATTRIBUTES
}

func setReparseWith(path string, data []byte, rights uint32) error {
	h, err := openForReparse(path, rights)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer windows.CloseHandle(h)
	var n uint32
	return windows.DeviceIoControl(h, lmFsctlSetReparse, &data[0], uint32(len(data)), nil, 0, &n, nil)
}

func setReparse(path string, data []byte) error {
	return setReparseWith(path, data, writeRights(false))
}

func deleteReparseWith(path string, tag, rights uint32) error {
	h, err := openForReparse(path, rights)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer windows.CloseHandle(h)
	var buf []byte
	buf = binary.LittleEndian.AppendUint32(buf, tag)
	buf = binary.LittleEndian.AppendUint32(buf, 0)
	var n uint32
	return windows.DeviceIoControl(h, lmFsctlDeleteReparse, &buf[0], uint32(len(buf)), nil, 0, &n, nil)
}

func getReparse(path string) ([]byte, error) {
	h, err := openForReparse(path, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	buf := make([]byte, windows.MAXIMUM_REPARSE_DATA_BUFFER_SIZE)
	var n uint32
	if err := windows.DeviceIoControl(h, lmFsctlGetReparse, nil, 0, &buf[0], uint32(len(buf)), &n, nil); err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func systemVolume() (string, error) {
	root, _ := windows.UTF16PtrFromString(os.Getenv("SystemDrive") + `\`)
	buf := make([]uint16, 64)
	if err := windows.GetVolumeNameForVolumeMountPoint(root, &buf[0], uint32(len(buf))); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf), nil
}

// safeRemove removes path and what is under it, never going into a
// reparse point: a link is removed as itself (a mount point unmounted
// first), a folder emptied first.
func safeRemove(path string) error {
	p, _ := windows.UTF16PtrFromString(path)
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return err
	}
	isDir := attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		if isDir {
			m, _ := windows.UTF16PtrFromString(path + `\`)
			_ = windows.DeleteVolumeMountPoint(m) // only a mount point has one
			return windows.RemoveDirectory(p)
		}
		return windows.DeleteFile(p)
	}
	if !isDir {
		return windows.DeleteFile(p)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := safeRemove(filepath.Join(path, e.Name())); err != nil {
			return err
		}
	}
	return windows.RemoveDirectory(p)
}

func errName(err error) string {
	var e windows.Errno
	var nt windows.NTStatus
	switch {
	case errors.As(err, &e):
		switch e {
		case windows.ERROR_SHARING_VIOLATION:
			return "sharing-violation"
		case windows.ERROR_ACCESS_DENIED:
			return "access-denied"
		case windows.ERROR_DIR_NOT_EMPTY:
			return "not-empty"
		case 303: // ERROR_DELETE_PENDING
			return "delete-pending"
		case windows.ERROR_PRIVILEGE_NOT_HELD:
			return "privilege-not-held"
		case windows.ERROR_ALREADY_EXISTS, windows.ERROR_FILE_EXISTS:
			return "exists"
		case windows.ERROR_NOT_A_REPARSE_POINT:
			return "not-a-reparse-point"
		case windows.ERROR_DIRECTORY:
			return "not-a-directory"
		}
		return fmt.Sprintf("error-%d", uint32(e))
	case errors.As(err, &nt):
		switch nt {
		case windows.STATUS_SHARING_VIOLATION:
			return "sharing-violation"
		case windows.STATUS_ACCESS_DENIED:
			return "access-denied"
		case windows.STATUS_DELETE_PENDING:
			return "delete-pending"
		case windows.STATUS_OBJECT_NAME_NOT_FOUND:
			return "not-found"
		case windows.STATUS_NOT_A_DIRECTORY:
			return "not-a-directory"
		case windows.STATUS_OBJECT_NAME_COLLISION:
			return "exists"
		case windows.STATUS_REPARSE_POINT_NOT_RESOLVED:
			return "reparse-point-not-resolved"
		case windows.STATUS_IO_REPARSE_DATA_INVALID:
			return "reparse-data-invalid"
		case windows.STATUS_INVALID_PARAMETER:
			return "invalid-parameter"
		}
		return fmt.Sprintf("status-%#x", uint32(nt))
	case err == nil:
		return "none"
	}
	return "error:" + err.Error()
}

// ---------------------------------------------------------------------
// The helper: this test binary run again, acting as an actor, doing the
// operations the measurement sends it, one per line.

type lmHelper struct {
	cmd  *exec.Cmd
	proc windows.Handle
	in   *bufio.Writer
	out  *bufio.Scanner
}

func startHelper(t *testing.T, actor string, acct [2]string) *lmHelper {
	cmd := exec.Command(os.Args[0], "-test.run=^TestLinkMeasureHelper$", "-test.v=false")
	cmd.Env = append(os.Environ(), lmHelperEnv+"="+actor, "VETTID_LINKMEASURE_USER="+acct[0], "VETTID_LINKMEASURE_PW="+acct[1])
	cmd.Stderr = os.Stderr
	w, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	r, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	proc, err := windows.OpenProcess(windows.PROCESS_DUP_HANDLE, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatalf("OpenProcess: %v", err)
	}
	h := &lmHelper{cmd: cmd, proc: proc, in: bufio.NewWriter(w), out: bufio.NewScanner(r)}
	t.Cleanup(func() {
		w.Close()
		_ = cmd.Wait()
		windows.CloseHandle(proc)
	})
	if got := h.do(t, "ready", nil, ""); got != "ready" {
		t.Fatalf("the %s helper: %s", actor, got)
	}
	return h
}

// dupInto duplicates h into the helper's process with rights, as the
// launcher gives the program its copy.
func (h *lmHelper) dupInto(src windows.Handle, rights uint32) (windows.Handle, error) {
	var dup windows.Handle
	err := windows.DuplicateHandle(windows.CurrentProcess(), src, h.proc, &dup, rights, false, 0)
	return dup, err
}

// do sends one operation and returns its outcome.
func (h *lmHelper) do(t *testing.T, op string, l *lmLink, extra string) string {
	t.Helper()
	fields := []string{op}
	if l != nil {
		fields = append(fields, l.class, l.path, l.work, l.out, l.target2, l.jtarget, strconv.FormatBool(l.isDir), l.src, l.second, l.child, extra)
	}
	fmt.Fprintln(h.in, strings.Join(fields, "\t"))
	if err := h.in.Flush(); err != nil {
		t.Fatalf("the helper: %v", err)
	}
	for h.out.Scan() {
		if r, ok := strings.CutPrefix(h.out.Text(), "R\t"); ok {
			return r
		}
	}
	t.Fatalf("the helper ended: %v", h.out.Err())
	return ""
}

func TestLinkMeasureHelper(t *testing.T) {
	actor := os.Getenv(lmHelperEnv)
	if actor == "" {
		t.Skip("run by TestLinkMeasure only")
	}
	runtime.LockOSThread() // the impersonation is this thread's
	if actor != "admin" {
		tok := logon(t, os.Getenv("VETTID_LINKMEASURE_USER"), []byte(os.Getenv("VETTID_LINKMEASURE_PW")))
		if r, _, e := procImpersonateLoggedOnUser.Call(uintptr(tok)); r == 0 {
			t.Fatalf("ImpersonateLoggedOnUser: %v", e)
		}
	}
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		f := strings.Split(in.Text(), "\t")
		r := "ready"
		if f[0] != "ready" {
			r = lmDo(lmArgs{op: f[0], class: f[1], path: f[2], work: f[3], out: f[4], target2: f[5], jtarget: f[6],
				isDir: f[7] == "true", src: f[8], second: f[9], child: f[10], extra: f[11]})
		}
		fmt.Printf("R\t%s\n", r)
	}
}

type lmArgs struct {
	op, class, path, work, out, target2, jtarget string
	isDir                                        bool
	src, second, child, extra                    string
}

func lmRes(err error) string {
	if err == nil {
		return "done"
	}
	return errName(err)
}

func lmDeleteName(path string, isDir bool) error {
	p, _ := windows.UTF16PtrFromString(path)
	if isDir {
		return windows.RemoveDirectory(p)
	}
	return windows.DeleteFile(p)
}

// lmRenameInfo is FILE_RENAME_INFO / FILE_LINK_INFORMATION_EX: Flags (4,
// then 4 of padding), RootDirectory (8), FileNameLength (4), FileName.
func lmRenameInfo(flags uint32, name string) []byte {
	n := utf16Bytes(name)
	buf := make([]byte, 20+len(n)+2)
	binary.LittleEndian.PutUint32(buf[0:], flags)
	binary.LittleEndian.PutUint32(buf[16:], uint32(len(n)))
	copy(buf[20:], n)
	return buf
}

func lmTag(class string) uint32 {
	if class == "file-symlink" || class == "folder-symlink" {
		return lmTagSymlink
	}
	return lmTagMountPoint
}

// lmDo is one operation, as this process acts.
func lmDo(a lmArgs) string {
	p, _ := windows.UTF16PtrFromString(a.path)
	switch a.op {
	case "delete":
		return lmRes(lmDeleteName(a.path, a.isDir))
	case "delete-posix":
		h, err := openForReparse(a.path, windows.DELETE)
		if err != nil {
			return "open:" + errName(err)
		}
		defer windows.CloseHandle(h)
		flags := uint32(0x1 | 0x2) // FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS
		return lmRes(windows.SetFileInformationByHandle(h, lmFileDispositionEx, (*byte)(unsafe.Pointer(&flags)), 4))
	case "disposition-on-close":
		// FILE_DISPOSITION_ON_CLOSE is taken only on a handle opened for
		// delete on close: open so, clear the state, set it again, close.
		h, err := windows.CreateFile(p, windows.DELETE|windows.SYNCHRONIZE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
			windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_DELETE_ON_CLOSE, 0)
		if err != nil {
			return "open:" + errName(err)
		}
		defer windows.CloseHandle(h)
		for _, flags := range []uint32{0x8, 0x1 | 0x8} { // ON_CLOSE (clear), DELETE|ON_CLOSE (set)
			if err := windows.SetFileInformationByHandle(h, lmFileDispositionEx, (*byte)(unsafe.Pointer(&flags)), 4); err != nil {
				return fmt.Sprintf("set-%#x:%s", flags, errName(err))
			}
		}
		return "done"
	case "delete-on-close":
		h, err := windows.CreateFile(p, windows.DELETE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
			windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_DELETE_ON_CLOSE, 0)
		if err != nil {
			return "open:" + errName(err)
		}
		windows.CloseHandle(h)
		return "done"
	case "rename":
		q, _ := windows.UTF16PtrFromString(filepath.Join(a.work, "L2"))
		return lmRes(windows.MoveFileEx(p, q, 0))
	case "rename-posix":
		h, err := openForReparse(a.path, windows.DELETE)
		if err != nil {
			return "open:" + errName(err)
		}
		defer windows.CloseHandle(h)
		buf := lmRenameInfo(0x2, filepath.Join(a.work, "L2")) // FILE_RENAME_FLAG_POSIX_SEMANTICS
		return lmRes(windows.SetFileInformationByHandle(h, lmFileRenameEx, &buf[0], uint32(len(buf))))
	case "move-out":
		q, _ := windows.UTF16PtrFromString(filepath.Join(a.out, "L"))
		return lmRes(windows.MoveFileEx(p, q, 0))
	case "rename-onto", "rename-onto-file":
		s, _ := windows.UTF16PtrFromString(a.src)
		return lmRes(windows.MoveFileEx(s, p, windows.MOVEFILE_REPLACE_EXISTING))
	case "rename-onto-posix", "rename-onto-file-posix":
		h, err := openForReparse(a.src, windows.DELETE)
		if err != nil {
			return "open-source:" + errName(err)
		}
		defer windows.CloseHandle(h)
		buf := lmRenameInfo(0x1|0x2, a.path) // REPLACE_IF_EXISTS | POSIX_SEMANTICS
		return lmRes(windows.SetFileInformationByHandle(h, lmFileRenameEx, &buf[0], uint32(len(buf))))
	case "link-onto", "link-onto-posix":
		h, err := openForReparse(a.src, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE)
		if err != nil {
			return "open-source:" + errName(err)
		}
		defer windows.CloseHandle(h)
		flags := uint32(0x1) // FILE_LINK_REPLACE_IF_EXISTS
		if a.op == "link-onto-posix" {
			flags |= 0x2 // FILE_LINK_POSIX_SEMANTICS
		}
		buf := lmRenameInfo(flags, `\??\`+a.path)
		var iosb windows.IO_STATUS_BLOCK
		return lmRes(windows.NtSetInformationFile(h, &iosb, &buf[0], uint32(len(buf)), lmFileLinkInfoEx))
	case "delete-second-link":
		return lmRes(lmDeleteName(a.second, false))
	case "folder-junction":
		derr := lmDeleteName(a.path, a.isDir)
		if err := setReparse(a.work, mountPointData(a.jtarget)); err != nil {
			return "delete:" + lmRes(derr) + ",junction:" + errName(err)
		}
		return "done"
	case "reparse-delete-chain":
		// The reparse point removed, then the name deleted, then the
		// working folder made a junction: "done" only if the last is.
		e1 := deleteReparseWith(a.path, lmTag(a.class), writeRights(false))
		e2 := lmDeleteName(a.path, a.isDir)
		if e3 := setReparse(a.work, mountPointData(a.jtarget)); e3 != nil {
			return "1:" + lmRes(e1) + ",2:" + lmRes(e2) + ",3:" + errName(e3)
		}
		return "done"
	case "set-target", "set-target-wa":
		data := mountPointData(a.target2)
		if lmTag(a.class) == lmTagSymlink {
			data = symlinkData(a.target2)
		}
		return lmRes(setReparseWith(a.path, data, writeRights(a.op == "set-target-wa")))
	case "delete-reparse", "delete-reparse-wa":
		return lmRes(deleteReparseWith(a.path, lmTag(a.class), writeRights(a.op == "delete-reparse-wa")))
	case "relopen":
		hs, id, _ := strings.Cut(a.extra, "|")
		v, _ := strconv.ParseUint(hs, 10, 64)
		root := windows.Handle(v)
		defer windows.CloseHandle(root)
		return strings.Join(lmRelOpens(root, a.path, a.child, "program", id), ";")
	case "closehandle":
		v, _ := strconv.ParseUint(a.extra, 10, 64)
		return lmRes(windows.CloseHandle(windows.Handle(v)))
	case "make":
		// The link made by this process's account (the member's).
		return lmRes(lmPaths(filepath.Dir(a.work), a.class).create(a.extra, ""))
	}
	return "unknown-op"
}

// lmRelOpens tries each open relative to root (whose name is path) and
// the same by path: a child's name and the empty name, with and without
// FILE_OPEN_REPARSE_POINT, for FILE_GENERIC_READ and for
// FILE_READ_ATTRIBUTES|SYNCHRONIZE.
func lmRelOpens(root windows.Handle, path, child, who, linkID string) []string {
	var parts []string
	for _, name := range []string{"", child} {
		for _, rp := range []bool{true, false} {
			for _, rights := range []uint32{windows.FILE_GENERIC_READ, windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE} {
				label := "empty-name"
				if name != "" {
					label = "child-name"
				}
				if rp {
					label += ",open-reparse-point"
				}
				if rights == windows.FILE_GENERIC_READ {
					label += ",FILE_GENERIC_READ"
				} else {
					label += ",READ_ATTRIBUTES"
				}
				parts = append(parts, fmt.Sprintf("%s relative(%s)=%s", label, who, lmRelOpen(root, name, rp, rights, linkID)))
				if who == "program" {
					parts = append(parts, fmt.Sprintf("%s by-path=%s", label, lmPathOpen(filepath.Join(path, name), rp, rights, linkID)))
				}
			}
		}
	}
	return parts
}

// lmRelOpen opens name relative to root, with or without
// FILE_OPEN_REPARSE_POINT.
func lmRelOpen(root windows.Handle, name string, rp bool, rights uint32, linkID string) string {
	n, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return errName(err)
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: root, ObjectName: n}
	oa.Length = uint32(unsafe.Sizeof(oa))
	opts := uint32(windows.FILE_OPEN_FOR_BACKUP_INTENT | windows.FILE_SYNCHRONOUS_IO_NONALERT)
	if rp {
		opts |= windows.FILE_OPEN_REPARSE_POINT
	}
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	if err := windows.NtCreateFile(&h, rights, &oa, &iosb, nil, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, opts, 0, 0); err != nil {
		return errName(err)
	}
	defer windows.CloseHandle(h)
	return "opened:" + whichObject(h, linkID)
}

func lmPathOpen(path string, rp bool, rights uint32, linkID string) string {
	p, _ := windows.UTF16PtrFromString(path)
	flags := uint32(windows.FILE_FLAG_BACKUP_SEMANTICS)
	if rp {
		flags |= windows.FILE_FLAG_OPEN_REPARSE_POINT
	}
	h, err := windows.CreateFile(p, rights, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return errName(err)
	}
	defer windows.CloseHandle(h)
	return "opened:" + whichObject(h, linkID)
}

// whichObject says whether h is the link itself (its file id).
func whichObject(h windows.Handle, linkID string) string {
	id, err := fileID(h)
	switch {
	case err != nil:
		return "id-error"
	case id == linkID:
		return "the-link"
	}
	return "another-object"
}
