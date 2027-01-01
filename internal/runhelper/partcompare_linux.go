//go:build linux

package runhelper

// The run-start comparison of the policy part (AGENT-LINUX-RUNTIME §11.4,
// "What is compared at a run's start", C7h point 2, the first part): the
// helper reads the last administrator check, /etc/vettid-agent/<n>/admin.json,
// and compares what is cheap to compare with the present state. A difference
// makes the part "not checked", each with a code of its own, and the answer
// stays clear only if nothing differs. What is not compared yet (a later
// part): D and M, and the allowed helper programs' files. The part's boot_id
// is read and kept (partKept): it decides later whether M is compared, and a
// part from another boot is not refused for that ("Who asks": no run is
// refused for being the first after a boot).
//
// The comparison comes before the build hold (holdPolicyCheck), so each
// mismatch has its own code while external:policycheck stays (chosen; not in
// the spec). It runs in the same places as the helper's own scan: at a run
// start, a proxy's opening and a check.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/checker"
)

// The codes of the comparison, all "external:<word>" like the hold's
// (chosen; not in the spec, which has the part "not checked" and no word for
// each case).
const (
	// CodePartMissing: there is no admin.json (a pairing no pass has
	// written for yet).
	CodePartMissing = admincheck.NExternal + ":part_missing"
	// CodePartUnread: the file can't be used: its folder chain is wrong, it
	// is not a regular file of the right owner, group and mode, it can't be
	// read, or it is not the canonical bytes of the format.
	CodePartUnread = admincheck.NExternal + ":part_unread"
	// CodePartNotChecked: the policy part is not clear itself: not checked
	// (whatever its own codes), or admin, which a later part of C7h turns
	// into the member's reasons; until then it fails closed here (chosen;
	// not in the spec).
	CodePartNotChecked = admincheck.NExternal + ":part_not_checked"
	// CodePartPending: a pending marker stands for the pairing, or the
	// pass's record does not let the part count (PartCounts), or the boot
	// or the clock needed to tell could not be read.
	CodePartPending = admincheck.NExternal + ":part_pending"
	// CodePartBuild: the part was written by another build of the agent, or
	// the helper's own build is not known.
	CodePartBuild = admincheck.NExternal + ":part_build"
	// CodePartSubgidNotChecked: the digest of /etc/subgid or of
	// nsswitch.conf differs from the part's (or the member's ranges are not
	// within what the scan saw): not checked until the oneshot has scanned
	// again (checker.SubgidNotChecked).
	CodePartSubgidNotChecked = admincheck.NExternal + ":part_" + checker.SubgidNotChecked
	// CodePartSubgidOverlap: a gid of the member's subgid ranges is in the
	// local /etc/group, or the part's scan found an overlap
	// (checker.SubgidOverlap; "could not check polkit", §11.4).
	CodePartSubgidOverlap = admincheck.NExternal + ":part_" + checker.SubgidOverlap
	// CodePartSubgidUndecided: /etc/subgid or /etc/group could not be read
	// as needed, or the part's scan did not decide (checker.SubgidUndecided).
	CodePartSubgidUndecided = admincheck.NExternal + ":part_" + checker.SubgidUndecided
	// CodePartGroupSources: the group sources' digest differs from the
	// part's, or the sources can't be read as the rule needs (§11.4, "Group
	// sources").
	CodePartGroupSources = admincheck.NExternal + ":part_groupsrc"
	// CodePartView: the marker and the part were not seen together twice
	// (a pass finished in between, both times).
	CodePartView = admincheck.NExternal + ":part_view"
)

// maxViewAttempts is the reads of the marker and the part that one
// comparison makes at most: the first, and one reread (chosen; not in the
// spec).
const maxViewAttempts = 2

// recState is the state of the record of the last pass as read.
type recState uint8

const (
	recOK   recState = iota // read
	recNone                 // not there
	recBad                  // any other error
)

// markerView is what one reading of the pending marker and the pass's
// record saw. It is comparable: two readings that agree are equal.
type markerView struct {
	file  bool // pending-<n> is there, or could not be told
	rec   checker.PassRecord
	state recState
}

func (v markerView) recErr() error {
	switch v.state {
	case recNone:
		return checker.ErrNoRecord
	case recBad:
		return errors.New("the record of the last pass can't be read")
	}
	return nil
}

// heldPart is admin.json as read through one descriptor that is still open:
// still says whether the path names the file that was read.
type heldPart struct {
	data  []byte
	still func() bool
	close func()
}

var (
	errPartMissing = errors.New("no admin.json")
	errPartUnread  = errors.New("admin.json can't be used")
)

// partKept is what the comparison keeps of the part for the later parts of
// C7h: the boot the part was written in, and whether it is this boot.
type partKept struct {
	BootID   string
	SameBoot bool
}

// partEnv is what the comparison reads, as small functions so that a test
// replaces each (the file system and the clock).
type partEnv struct {
	build    string
	markers  func() markerView
	openPart func() (heldPart, error) // errPartMissing, or any other error for unusable
	boot     func() (string, error)
	now      func() (int64, error) // CLOCK_BOOTTIME, nanoseconds
	subgid   func() (checker.SubgidState, error)
	nsswitch func() (string, error)
	local    func() ([]admincheck.Group, error)
	sources  func() checker.GroupSources
}

// consistentView reads the marker, then the part, then the marker again and
// the part's path against the descriptor it read. The two markers must be
// equal and the path must still name the file read: a marker that appeared
// or went, or a part replaced, in between gives one reread, and a second
// time "not checked" with CodePartView. So a pass that finishes in between
// never gives "old part, no marker" (§11.4: the pass removes its marker only
// after its write). A part that is missing or unusable is its own answer at
// once: the file is replaced by rename, so there is no older or partial one
// to fall back to.
func (e *partEnv) consistentView() (data []byte, v markerView, code string) {
	for i := 0; i < maxViewAttempts; i++ {
		m1 := e.markers()
		h, err := e.openPart()
		if err != nil {
			if errors.Is(err, errPartMissing) {
				return nil, markerView{}, CodePartMissing
			}
			return nil, markerView{}, CodePartUnread
		}
		m2 := e.markers()
		same := h.still()
		h.close()
		if m1 == m2 && same {
			return h.data, m1, ""
		}
	}
	return nil, markerView{}, CodePartView
}

// compare judges the policy part against the present state. It returns ""
// when nothing differs (the part is clear, stands, and matches), or
// the code of the first difference, in this order (chosen; not in the spec):
// the file, the part's own result, the marker, the build, subgid and
// nsswitch.conf, the group sources.
//
// An admin result of the part is not turned into reasons here (the act on
// the part's result is a later part of C7h): it is not clear, so it is
// CodePartNotChecked, and the run is refused either way.
func (e *partEnv) compare() (string, partKept) {
	data, mv, code := e.consistentView()
	if code != "" {
		return code, partKept{}
	}
	f, err := checker.ParseAdmin(data)
	if err != nil {
		return CodePartUnread, partKept{}
	}
	p := f.Policy
	boot, berr := e.boot()
	kept := partKept{BootID: p.BootID, SameBoot: berr == nil && boot != "" && p.BootID == boot}
	if p.Result != checker.ResultClear {
		return CodePartNotChecked, kept
	}
	// A boot that can't be read counts as "" (nothing lifts); a clock that
	// can't be read counts as before every record's start (nothing is fresh).
	now, nerr := e.now()
	if nerr != nil {
		now = -1
	}
	if berr != nil {
		boot = ""
	}
	if !checker.PartCounts(mv.rec, mv.recErr(), mv.file, p, boot, now) {
		return CodePartPending, kept
	}
	if e.build == "" || p.Build != e.build {
		return CodePartBuild, kept
	}
	state, lerr := e.subgid()
	nss, nerr := e.nsswitch()
	if nerr != nil {
		nss = "" // no digest: SubgidNotChecked
	}
	local, gerr := e.local()
	if _, c, _ := checker.DecideSubgidFrom(p, state, lerr, nss, local, gerr); c != "" {
		switch c {
		case checker.SubgidOverlap:
			return CodePartSubgidOverlap, kept
		case checker.SubgidUndecided:
			return CodePartSubgidUndecided, kept
		}
		return CodePartSubgidNotChecked, kept
	}
	if gs := e.sources(); gs.Refuse || p.GroupSrc == "" || gs.Digest != p.GroupSrc {
		return CodePartGroupSources, kept
	}
	return "", kept
}

// partCompare is the comparison as the stage calls it: "" for no difference,
// or the code of the first.
type partCompare func(ctx context.Context) string

// Compare is e's comparison as a partCompare. The part's kept stamp is not
// used yet.
func (e *partEnv) Compare(context.Context) string {
	code, _ := e.compare()
	return code
}

// withPartCompare makes the comparison the decision on a clear result of ext
// (the checker's, after the helper's own scan): the result stays clear only
// if the part stands and matches. Otherwise it is not checked with the
// comparison's code. An admin or not-checked result is not touched, and
// compares nothing (chosen; not in the spec: the comparison can only turn
// clear into not checked). A missing comparison fails closed.
func withPartCompare(ext admincheck.External, cmp partCompare) admincheck.External {
	return func(ctx context.Context) admincheck.ExternalResult {
		if ctx == nil {
			ctx = context.Background()
		}
		r := ext(ctx)
		if len(r.Admin) != 0 || len(r.NotChecked) != 0 {
			return r
		}
		switch {
		case cmp == nil:
			r.NotChecked = []string{CodePartUnread}
		case ctx.Err() != nil:
			r.NotChecked = []string{checker.CodeBudget}
		default:
			if code := cmp(ctx); code != "" {
				r.NotChecked = []string{code}
			}
		}
		return r
	}
}

// ownBuild is the agent's own build, as the policy part records it
// (buildString of the command, which the helper's package can't see):
// set once by the command before the helper starts. "" is no known build,
// which no clear part matches.
var ownBuild string

// SetOwnBuild gives the helper the agent's own build.
func SetOwnBuild(b string) { ownBuild = b }

// partPaths is where the production comparison reads; a test gives its own.
type partPaths struct {
	Admin  checker.Chain // the pairing's configuration folder
	State  checker.Chain // /var/lib/vettid-policycheck
	GID    func() (uint32, error)
	Root   string // "" is the system's; the files below /etc are read under it
	Userdb string // systemd's userdb folder, as the group scan reads it
}

const maxGroupFile = checker.MaxSubgid

// newPartEnv is the comparison of pairing name (its member is uid member)
// on the system.
func newPartEnv(name string, member uint32, build string, pp partPaths) *partEnv {
	state := &checker.PassState{Chain: pp.State}
	clock := func() int64 {
		if t, err := checker.Boottime(); err == nil {
			return t
		}
		return 1 << 62 // no clock: every bound is over
	}
	return &partEnv{
		build: build,
		markers: func() markerView {
			v := markerView{file: state.HasMarker(name)}
			switch rec, err := state.ReadRecord(); {
			case err == nil:
				v.rec = rec
			case errors.Is(err, checker.ErrNoRecord):
				v.state = recNone
			default:
				v.state = recBad
			}
			return v
		},
		openPart: func() (heldPart, error) {
			gid, err := pp.GID()
			if err != nil {
				return heldPart{}, fmt.Errorf("%w: %w", errPartUnread, err)
			}
			dirfd, err := pp.Admin.Open()
			if err != nil {
				return heldPart{}, fmt.Errorf("%w: %w", errPartUnread, err)
			}
			h, err := checker.ReadOwnedFileHeld(dirfd, checker.AdminName, checker.MaxAdmin, pp.Admin.Owner, int64(gid), checker.AdminMode)
			if err != nil {
				unix.Close(dirfd)
				if errors.Is(err, unix.ENOENT) {
					return heldPart{}, errPartMissing
				}
				return heldPart{}, fmt.Errorf("%w: %w", errPartUnread, err)
			}
			return heldPart{
				data: h.Data,
				// The path is walked again from the top: the file, and the
				// folders that lead to it, are the ones that were read.
				still: func() bool {
					fd, err := pp.Admin.Open()
					if err != nil {
						return false
					}
					defer unix.Close(fd)
					return h.StillAt(fd, checker.AdminName) && sameFolder(dirfd, fd)
				},
				close: func() { h.Close(); unix.Close(dirfd) },
			}, nil
		},
		boot: checker.BootID,
		now:  checker.Boottime,
		subgid: func() (checker.SubgidState, error) {
			return checker.LoadSubgid(pp.Root+checker.SubgidPath, pp.Root+"/etc/passwd", member)
		},
		nsswitch: func() (string, error) {
			return checker.FileSum(pp.Root+checker.NsswitchPath, clock, int64(time.Second))
		},
		local: func() ([]admincheck.Group, error) {
			f, err := os.Open(pp.Root + "/etc/group")
			if err != nil {
				return nil, err
			}
			defer f.Close()
			b, err := io.ReadAll(io.LimitReader(f, maxGroupFile+1))
			if err != nil || len(b) > maxGroupFile {
				return nil, errors.New("/etc/group can't be read")
			}
			acc, err := admincheck.ParseAccounts("", string(b))
			if err != nil {
				return nil, err
			}
			return acc.Groups, nil
		},
		sources: func() checker.GroupSources { return checker.ReadGroupSources(pp.Root, pp.Userdb) },
	}
}

// sameFolder says two descriptors are the same folder.
func sameFolder(a, b int) bool {
	var x, y unix.Stat_t
	return unix.Fstat(a, &x) == nil && unix.Fstat(b, &y) == nil && x.Dev == y.Dev && x.Ino == y.Ino
}

// prodPartPaths is where the helper of pairing name reads in production.
func prodPartPaths(name string) partPaths {
	userdb := ViewUserdb(name)
	if groupsUserdb != "" {
		userdb = groupsUserdb
	}
	return partPaths{
		Admin:  checker.AdminChain(name),
		State:  checker.StateChain(),
		GID:    func() (uint32, error) { return channel.ConnectorGID(name) },
		Root:   groupsRoot,
		Userdb: userdb,
	}
}

// partCompareFor is the helper's comparison for pairing name; a test
// replaces it.
var partCompareFor = func(name string, member uint32) partCompare {
	return newPartEnv(name, member, ownBuild, prodPartPaths(name)).Compare
}
