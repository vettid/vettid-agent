//go:build windows

package share

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The rights of the entries a share writes (AGENT-PLAN A5.5a).
const (
	// ReadMask is read and execute: the runners' entry of a read-only
	// share, and the OWNER RIGHTS entry's.
	ReadMask = 0x1200A9
	// WriteMask is modify: the runners' entry of a share with --write.
	WriteMask = 0x1301BF
	// DenyMask is the read-only share's deny entry for the runners:
	// FILE_ADD_FILE (FILE_WRITE_DATA on a file), FILE_ADD_SUBDIRECTORY
	// (FILE_APPEND_DATA), FILE_WRITE_EA, FILE_DELETE_CHILD,
	// FILE_WRITE_ATTRIBUTES, DELETE, WRITE_DAC and WRITE_OWNER.
	DenyMask = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000
	// MemberMask is full control (GENERIC_ALL): the member's entry, for
	// what is inside the folder only (inherit-only), mapped to
	// FILE_ALL_ACCESS as it is inherited.
	MemberMask = 0x10000000
)

// ACE flags: object and container inherit, and inherit-only.
const (
	oiciFlags   = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
	oiciioFlags = oiciFlags | windows.INHERIT_ONLY_ACE
)

// fileTraverse is FILE_TRAVERSE.
const fileTraverse = 0x20

// ownerRightsSID is OWNER RIGHTS (S-1-3-4).
const ownerRightsSID = "S-1-3-4"

// Folder is a folder held open for a share: not a link, on a fixed local
// drive that keeps access lists, its final path read through the handle.
// It is held without delete sharing, so neither it nor a folder above it
// can be renamed or swapped while it is open: the access list is written
// to the folder that was checked.
type Folder struct {
	h windows.Handle
	// Path is the folder's final path (a drive path), as the handle reads
	// it.
	Path string
	// until, when set (SetDeadline), stops a walk that passes it.
	until time.Time
	// ID is the folder's identity on its volume (FolderID), as the handle
	// reads it.
	ID string
}

// SetDeadline makes Apply and Remove stop with ErrOutOfTime once t has
// passed, leaving what they had not reached as it was.
func (f *Folder) SetDeadline(t time.Time) { f.until = t }

// Close lets the folder go. Its handle is closed once: a later call does
// nothing, so it never closes a handle Windows has since given the same
// number to.
func (f *Folder) Close() error {
	h := f.h
	if h == 0 {
		return nil
	}
	f.h = 0
	return windows.CloseHandle(h)
}

// Refusals of a folder.
var (
	ErrNotDrivePath = errors.New("it is not a folder's full path on a drive (such as C:\\Projects\\app)")
	ErrDriveRoot    = errors.New("it is a drive's root; share a folder on it instead")
	ErrLink         = errors.New("it is a link or another reparse point (a junction, a symbolic link, a mount point or a cloud folder); share the folder it leads to instead")
	ErrNotFolder    = errors.New("it is not a folder")
	ErrNetwork      = errors.New("it is on a network or redirected path, which runs would reach as the computer's account")
	ErrNotFixed     = errors.New("it is not on a fixed local drive")
	ErrNoACLs       = errors.New("its drive does not keep access lists (it is not NTFS or ReFS)")
)

// PathError: the folder's final path is not the path asked for (a folder
// above it is a link, a drive letter is substituted, or a short name was
// given). Final is the path to ask for instead.
type PathError struct{ Asked, Final string }

func (e *PathError) Error() string {
	return fmt.Sprintf("its real path is %s; share it by that path", e.Final)
}

// RunnerOwnedError: the folder itself is owned by one of the pairing's
// run accounts.
type RunnerOwnedError struct{ Folder string }

// OtherMemberError: another pairing shares the folder for another member
// (chosen; not in the spec): its member entry would stay once this
// share is removed, so the two are refused together.
type OtherMemberError struct{ Folder string }

func (e *OtherMemberError) Error() string {
	return fmt.Sprintf("%s is shared with another member's pairing; remove that share first, then run this command again (share --remove for this pairing clears this unfinished one)", e.Folder)
}

func (e *RunnerOwnedError) Error() string {
	return fmt.Sprintf("%s is owned by one of this pairing's run accounts, so a run could change its access whatever share writes; make yourself its owner, or replace the folder with one you make, then run the command again", e.Folder)
}

// ConnectorError: the folder is, holds, or is inside one of the
// connector's own folders.
type ConnectorError struct{ Folder string }

func (e *ConnectorError) Error() string {
	return fmt.Sprintf("it is, holds or is inside the connector's own folder %s", e.Folder)
}

// Hold opens path, never following a link, and checks it: a folder (not a
// link), its final path equal to path, not a drive's root, on a fixed
// local drive that keeps access lists, and not one of own (the
// connector's folders, as final paths), a folder above one, or a folder
// inside one. Every check is made on the held handle. It is opened with
// the backup and restore privileges on, as the walk's opens are, so that
// a folder whose list gives Administrators no WRITE_DAC can be shared
// (chosen; not in the spec).
func Hold(path string, own []string) (*Folder, error) {
	if !drivePath(path) {
		return nil, ErrNotDrivePath
	}
	if len(path) == 3 {
		return nil, ErrDriveRoot
	}
	if _, err := windows.UTF16PtrFromString(path); err != nil {
		return nil, ErrNotDrivePath
	}
	// FILE_TRAVERSE makes the open one sharing is checked against: a
	// handle with only attribute and security rights doesn't keep the
	// folder from being renamed (measured).
	// Opened as walk's opens are (ntOpen): never through a link, and
	// never waiting on another handle's oplock. A failure's status is
	// given as its Windows error.
	var h windows.Handle
	var oerr error
	err := withPrivileges(func(windows.Token) error {
		h, oerr = ntOpen(0, `\??\`+path, windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE|fileTraverse, 0)
		return oerr
	})
	if err != nil {
		if h != 0 {
			// Opened, but the thread's return to itself failed.
			windows.CloseHandle(h)
		}
		// The open's status as its Windows error; a failed revert,
		// joined to it, is kept.
		var st windows.NTStatus
		if oerr != nil && errors.As(oerr, &st) {
			err = errors.Join(append([]error{st.Errno()}, others(err, oerr)...)...)
		}
		return nil, fmt.Errorf("it can't be opened: %w", err)
	}
	f := &Folder{h: h}
	if err := f.check(path, own); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return f, nil
}

// check is Hold's checks on the open handle.
func (f *Folder) check(path string, own []string) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(f.h, &info); err != nil {
		return fmt.Errorf("it can't be read: %w", err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return ErrLink
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return ErrNotFolder
	}
	final, err := finalPath(f.h)
	if err != nil {
		return err
	}
	if !drivePath(final) {
		return ErrNotDrivePath
	}
	if len(final) == 3 {
		return ErrDriveRoot
	}
	if !strings.EqualFold(final, path) {
		return &PathError{Asked: path, Final: final}
	}
	root, _ := windows.UTF16PtrFromString(final[:3])
	if t := windows.GetDriveType(root); t != windows.DRIVE_FIXED {
		if t == windows.DRIVE_REMOTE {
			return ErrNetwork
		}
		return ErrNotFixed
	}
	var flags uint32
	if err := windows.GetVolumeInformationByHandle(f.h, nil, 0, nil, nil, &flags, nil, 0); err != nil {
		return fmt.Errorf("its drive can't be read: %w", err)
	}
	if flags&windows.FILE_PERSISTENT_ACLS == 0 {
		return ErrNoACLs
	}
	for _, o := range own {
		if within(final, o) || within(o, final) {
			return &ConnectorError{Folder: o}
		}
	}
	f.Path = final
	f.ID = FolderID(info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow)
	return nil
}

// drivePath reports whether p is a clean full path on a drive: "X:\"
// alone, or "X:\" and names separated by single backslashes, with no
// trailing one, no "." or ".." name, no forward slash, and no colon but
// the drive's (a name with one names a stream, not a folder).
func drivePath(p string) bool {
	if len(p) < 3 || p[1] != ':' || p[2] != '\\' {
		return false
	}
	c := p[0] | 0x20
	if c < 'a' || c > 'z' {
		return false
	}
	if len(p) == 3 {
		return true
	}
	if strings.ContainsRune(p, '/') || strings.ContainsRune(p[2:], ':') || filepath.Clean(p) != p {
		return false
	}
	for _, n := range strings.Split(p[3:], `\`) {
		if n == "" || n == "." || n == ".." {
			return false
		}
	}
	return true
}

// within reports whether p is dir or a path inside it (no regard to case).
func within(p, dir string) bool {
	if strings.EqualFold(p, dir) {
		return true
	}
	d := strings.TrimSuffix(dir, `\`) + `\`
	return len(p) > len(d) && strings.EqualFold(p[:len(d)], d)
}

// finalPath reads the handle's final path as a drive path: the `\\?\`
// prefix taken off; a UNC path (`\\?\UNC\...`) is ErrNetwork.
func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, 512)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0 /* FILE_NAME_NORMALIZED|VOLUME_NAME_DOS */)
		if err != nil {
			if errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
				// A volume with no drive letter.
				return "", ErrNotDrivePath
			}
			return "", fmt.Errorf("its real path can't be read: %w", err)
		}
		if int(n) < len(buf) {
			buf = buf[:n]
			break
		}
		if n > 32768 {
			return "", errors.New("its real path is too long")
		}
		buf = make([]uint16, n+1)
	}
	s := windows.UTF16ToString(buf)
	if strings.HasPrefix(s, `\\?\UNC\`) {
		return "", ErrNetwork
	}
	s, ok := strings.CutPrefix(s, `\\?\`)
	if !ok {
		return "", fmt.Errorf("its real path %q is not of a known form", s)
	}
	return s, nil
}

// Accounts are the SIDs a share's entries are for.
type Accounts struct {
	// Runners: for a removal (Remove, Entries) one may be nil, a run
	// account whose SID is not known: its entries are left as they are,
	// never guessed.
	Runners [2]*windows.SID
	Member  *windows.SID
}

// ParseAccounts parses the service's plan: two runner SIDs and the
// member's, all different.
func ParseAccounts(runners []string, member string) (Accounts, error) {
	var a Accounts
	if len(runners) != 2 {
		return a, errors.New("the service named other than two runner accounts")
	}
	for i, s := range runners {
		sid, err := windows.StringToSid(s)
		if err != nil {
			return a, fmt.Errorf("the service named a runner account that is not a SID: %w", err)
		}
		a.Runners[i] = sid
	}
	m, err := windows.StringToSid(member)
	if err != nil {
		return a, fmt.Errorf("the service named a member that is not a SID: %w", err)
	}
	a.Member = m
	if a.Runners[0].Equals(a.Runners[1]) || m.Equals(a.Runners[0]) || m.Equals(a.Runners[1]) {
		return a, errors.New("the service named the same account twice")
	}
	return a, nil
}

func (a Accounts) runner(s *windows.SID) bool {
	for _, r := range a.Runners {
		if r != nil && s.Equals(r) {
			return true
		}
	}
	return false
}

// someRunner is a runner SID given: the first one not nil.
func (a Accounts) someRunner() *windows.SID {
	if a.Runners[0] != nil {
		return a.Runners[0]
	}
	return a.Runners[1]
}

// Apply writes the share's entries to the folder's list through the held
// handle, then carries the list down to everything inside (walk). Every
// other entry of the folder's list, and its protection, are kept; the
// list is built here, entry by entry, never merged with other entries
// (deny entries first, then the explicit entries already there, then
// the allow entries, then the inherited ones), and read back. First the
// runners' explicit entries and an earlier share's member and OWNER
// RIGHTS entries are taken out (dropShare), then:
//   - write: an allow entry for each runner, modify, inherited by files
//     and folders;
//   - read-only: an allow entry for each runner, read and execute; a deny
//     entry for each runner (DenyMask); all inherited by files and
//     folders; and OWNER RIGHTS read and execute, so a runner that owns a
//     file can't rewrite its list, as two entries: one for the folder
//     only and one inherit-only;
//   - an inherit-only entry giving the member full control (GENERIC_ALL)
//     of what is inside.
//
// The member's and OWNER RIGHTS entries have forms Windows' permission
// editor does not write (chosen; not in the spec), so an entry an
// administrator set by hand is not taken for one: it stays through
// shares and a removal. (Windows keeps one of two entries byte for byte
// the same, so an entry the same as the share's could not be told from
// it.)
//
// A read-only share gives back what runners own inside (walk).
func (f *Folder) Apply(a Accounts, write bool) (WalkResult, error) {
	var deny, allow [][]byte
	for _, r := range a.Runners {
		if write {
			allow = append(allow, newACE(false, oiciFlags, WriteMask, r))
		} else {
			allow = append(allow, newACE(false, oiciFlags, ReadMask, r))
			deny = append(deny, newACE(true, oiciFlags, DenyMask, r))
		}
	}
	if !write {
		or, _ := windows.StringToSid(ownerRightsSID)
		allow = append(allow, newACE(false, 0, ReadMask, or), newACE(false, oiciioFlags, ReadMask, or))
	}
	allow = append(allow, newACE(false, oiciioFlags, MemberMask, a.Member))
	return f.rewrite(a, deny, allow, !write, !write, Want(write), true, true)
}

// Remove takes the share's entries out of the folder's list, keeping
// every other entry and its protection, reads it back, and carries it
// down to everything inside, giving back what runners own (walk).
func (f *Folder) Remove(a Accounts) (WalkResult, error) {
	return f.rewrite(a, nil, nil, true, false, Found{}, false, false)
}

// rewrite writes the folder's list with the share's entries replaced by
// deny and allow, checks it reads back as written and holds the share's
// entries as want, and walks what is inside. With markAI the list is
// marked auto-inherited (SE_DACL_AUTO_INHERITED), as a share writes it
// (chosen; not in the spec): Windows marks the entries a new file or
// folder inherits as inherited only where its folder's list is so
// marked (measured: a folder made by a program with a list of its own is
// not), and an entry copied without the mark would stay as the new
// item's own when the share changes (a read-only share's deny entries,
// after a switch to --write). Otherwise the mark is kept as it was.
//
// A share (apply) is refused, before anything is written, where another
// pairing shares the folder for another member (OtherMemberError); a
// removal never is.
func (f *Folder) rewrite(a Accounts, deny, allow [][]byte, giveBack, readOnly bool, want Found, markAI, apply bool) (WalkResult, error) {
	var res WalkResult
	err := withPrivileges(func(tok windows.Token) error {
		sd, es, prot, err := f.list()
		if err != nil {
			return err
		}
		// A folder a run account owns (made by a run, at the path, under
		// --write) stays its own whatever the list says: refused before
		// anything is written, in every mode (chosen; not in the spec).
		if o, _, err := sd.Owner(); err != nil || o == nil {
			return errors.New("its owner can't be read")
		} else if a.runner(o) {
			return &RunnerOwnedError{Folder: f.Path}
		}
		kept, other, err := dropShare(es, a)
		if err != nil {
			return err
		}
		if apply && other {
			for _, e := range es {
				if !e.inherited() && membersEntry(e, e.sid) && !e.sid.Equals(a.Member) && memberKind(e.sid) {
					return &OtherMemberError{Folder: f.Path}
				}
			}
		}
		var explicit, inherited [][]byte
		for _, e := range kept {
			if e.inherited() {
				inherited = append(inherited, e.raw)
			} else {
				explicit = append(explicit, e.raw)
			}
		}
		entries := append(append(append(append([][]byte{}, deny...), explicit...), allow...), inherited...)
		acl, err := buildACL(entries)
		if err != nil {
			return err
		}
		ai := markAI || autoInherited(sd)
		if err := writeList(f.h, acl, prot, ai); err != nil {
			return fmt.Errorf("writing its access list: %w", err)
		}
		owner, _, err := sd.Owner()
		if err != nil {
			return err
		}
		if err := readBack(f.h, owner, acl, prot, ai); err != nil {
			return err
		}
		got, err := f.Entries(a)
		if err != nil {
			return err
		}
		if !got.holds(want) {
			return fmt.Errorf("its access list, read back, holds the share's entries as %s, not as %s", got, want)
		}
		top, err := readSD(f.h)
		if err != nil {
			return fmt.Errorf("reading its access list: %w", err)
		}
		res, err = walk(f.h, top, a, giveBack, readOnly, tok, f.until)
		return err
	})
	return res, err
}

// Found is what a folder's explicit entries for a share are.
type Found struct {
	// Runners counts the explicit entries for the runners; ReadRunners and
	// WriteRunners those of exactly the share's read and modify allow
	// entries, DenyRunners the deny entries of exactly DenyMask.
	Runners, ReadRunners, WriteRunners, DenyRunners int
	// OwnerRights: both of the share's OWNER RIGHTS entries are there;
	// Member: the share's member entry is.
	OwnerRights, Member bool
}

func (f Found) String() string {
	return fmt.Sprintf("%d runner entries (%d read, %d modify, %d deny), OWNER RIGHTS %v, member %v",
		f.Runners, f.ReadRunners, f.WriteRunners, f.DenyRunners, f.OwnerRights, f.Member)
}

// holds reports whether f, read back, is what want asks for: this
// pairing's runner entries exactly, and the member and OWNER RIGHTS
// entries where want needs them (another pairing's share may keep them
// where it doesn't).
func (f Found) holds(want Found) bool {
	return f.Runners == want.Runners && f.ReadRunners == want.ReadRunners && f.WriteRunners == want.WriteRunners &&
		f.DenyRunners == want.DenyRunners && (f.OwnerRights || !want.OwnerRights) && (f.Member || !want.Member)
}

// Want is what Apply leaves.
func Want(write bool) Found {
	if write {
		return Found{Runners: 2, WriteRunners: 2, Member: true}
	}
	return Found{Runners: 4, ReadRunners: 2, DenyRunners: 2, OwnerRights: true, Member: true}
}

// Entries reads the folder's explicit share entries.
func (f *Folder) Entries(a Accounts) (Found, error) {
	_, es, _, err := f.list()
	if err != nil {
		return Found{}, err
	}
	var got Found
	var owners [2]bool
	for _, e := range es {
		if e.inherited() {
			continue
		}
		switch {
		case a.runner(e.sid):
			got.Runners++
			switch {
			case e.typ == 0 && e.flags == oiciFlags && e.mask == ReadMask:
				got.ReadRunners++
			case e.typ == 0 && e.flags == oiciFlags && e.mask == WriteMask:
				got.WriteRunners++
			case e.typ == 1 && e.flags == oiciFlags && e.mask == DenyMask:
				got.DenyRunners++
			}
		case ownersEntry(e):
			owners[e.flags&1] = true // the folder's (0), the inherit-only (1)
		case membersEntry(e, a.Member):
			got.Member = true
		}
	}
	got.OwnerRights = owners[0] && owners[1]
	return got, nil
}

// ownersEntry reports whether e is exactly one of the share's two OWNER
// RIGHTS entries.
func ownersEntry(e ace) bool {
	return e.typ == 0 && (e.flags == 0 || e.flags == oiciioFlags) && e.mask == ReadMask && e.sid.String() == ownerRightsSID
}

// membersEntry reports whether e is exactly the share's member entry.
func membersEntry(e ace, member *windows.SID) bool {
	return e.typ == 0 && e.flags == oiciioFlags && e.mask == MemberMask && e.sid.Equals(member)
}

// list reads the folder's security descriptor, its entries and whether
// it is protected. A NULL list is refused.
func (f *Folder) list() (*windows.SECURITY_DESCRIPTOR, []ace, bool, error) {
	sd, err := readSD(f.h)
	if err != nil {
		return nil, nil, false, fmt.Errorf("reading its access list: %w", err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return nil, nil, false, fmt.Errorf("reading its access list: %w", err)
	}
	if acl == nil {
		return nil, nil, false, errors.New("its access list is NULL (anyone may do anything), so it is not changed")
	}
	es, err := aces(acl)
	if err != nil {
		return nil, nil, false, err
	}
	prot, err := protected(sd)
	return sd, es, prot, err
}

// dropShare is es without a share's entries: every explicit entry for a
// runner, of any kind, and the share's own member and OWNER RIGHTS
// entries. Another pairing may share the folder too, with the same member
// and OWNER RIGHTS entries: the member's is kept while another pairing's
// run account has an explicit entry, and the OWNER RIGHTS entries while
// one has a deny entry (its share is read-only). Another pairing's run
// account is a local account named as run accounts are (otherRunner), not
// any account with an entry of the same form.
//
// It also says whether another pairing shares the folder. A lookup that
// fails is an error, so nothing is written on a guess.
func dropShare(es []ace, a Accounts) ([]ace, bool, error) {
	otherShare, otherReadOnly := false, false
	for _, e := range es {
		if e.inherited() || a.runner(e.sid) {
			continue
		}
		other, err := otherRunner(e.sid, a)
		if err != nil {
			return nil, false, fmt.Errorf("whether %s is another pairing's run account can't be told: %w", e.sid, err)
		}
		if !other {
			continue
		}
		otherShare = true
		if denyKind(e.typ) {
			otherReadOnly = true
		}
	}
	out := es[:0:0]
	for _, e := range es {
		if !e.inherited() && (a.runner(e.sid) || (membersEntry(e, a.Member) && !otherShare) || (ownersEntry(e) && !otherReadOnly)) {
			continue
		}
		out = append(out, e)
	}
	return out, otherShare, nil
}

// otherRunner reports whether sid is a local account named as a
// pairing's run account is (runner.Name: vtdr-<8 hexadecimal digits>-<slot>):
// only a SID of this computer's accounts (the same machine part as a's
// runners) is looked up, so an offline domain can't stop a share; for
// those, no such account is no, and any other failure is an error. A
// variable for tests.
var otherRunner = func(sid *windows.SID, a Accounts) (bool, error) {
	if r := a.someRunner(); r == nil || !sameMachine(sid, r) {
		return false, nil
	}
	acct, _, use, err := sid.LookupAccount("")
	if errors.Is(err, windows.ERROR_NONE_MAPPED) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return use == windows.SidTypeUser && runnerName.MatchString(acct), nil
}

// memberKind says whether s can be a member's: an account of a computer
// or a domain (S-1-5-21-...) or a Microsoft Entra account (S-1-12-1-...).
// Windows' own entries (Administrators, SYSTEM, CREATOR OWNER) can have a
// member entry's form where inheritance was turned off with its entries
// kept, and are not another member.
func memberKind(s *windows.SID) bool {
	str := s.String()
	return strings.HasPrefix(str, "S-1-5-21-") || strings.HasPrefix(str, "S-1-12-1-")
}

// sameMachine says whether s and r have the same authority and the same
// subauthorities but the last (the account's own).
func sameMachine(s, r *windows.SID) bool {
	n := s.SubAuthorityCount()
	if n < 2 || n != r.SubAuthorityCount() || s.IdentifierAuthority() != r.IdentifierAuthority() {
		return false
	}
	for i := uint32(0); i < uint32(n)-1; i++ {
		if s.SubAuthority(i) != r.SubAuthority(i) {
			return false
		}
	}
	return true
}

// runnerName is the form of a run account's name.
var runnerName = regexp.MustCompile(`^vtdr-[0-9a-f]{8}-[12]$`)

// writeBits are the rights that let a runner change what is in a folder or
// its list: FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_WRITE_EA,
// FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, DELETE, WRITE_DAC, WRITE_OWNER,
// GENERIC_ALL and GENERIC_WRITE.
const writeBits = DenyMask | 0x10000000 | 0x40000000

// runnerGroups are the groups a runner's batch logon holds (a standard
// local account: Everyone, Users, Authenticated Users, BATCH, This
// Organization, Local account, LOCAL, CONSOLE LOGON, NTLM
// Authentication), and OWNER RIGHTS, which reaches a runner on what it
// owns.
var runnerGroups = []string{"S-1-1-0", "S-1-5-32-545", "S-1-5-11", "S-1-5-3", "S-1-5-15", "S-1-5-113",
	"S-1-2-0", "S-1-2-1", "S-1-5-64-10", ownerRightsSID}

// OtherWrite lists the folder's allow entries of any kind (plain, object,
// conditional), other than the share's, that give the runners a right to
// change what is in it or its list, explicit or inherited, each as
// "<account> (inherited|explicit)". A read-only share's deny entries
// stop those rights on everything that inherits them; the list says what
// would reach the runners without them.
func (f *Folder) OtherWrite(a Accounts) ([]string, error) {
	_, es, _, err := f.list()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range es {
		if !allowKind(e.typ) || e.mask&writeBits == 0 {
			continue
		}
		inherited := e.inherited()
		if !inherited && (a.runner(e.sid) || ownersEntry(e) || membersEntry(e, a.Member)) {
			continue
		}
		reach := a.runner(e.sid)
		for _, g := range runnerGroups {
			if e.sid.String() == g {
				reach = true
			}
		}
		if !reach {
			continue
		}
		how := "explicit"
		if inherited {
			how = "inherited"
		}
		out = append(out, fmt.Sprintf("%s (%s)", accountName(e.sid), how))
	}
	return out, nil
}

// accountName is sid's account as "DOMAIN\name", or the SID.
func accountName(sid *windows.SID) string {
	acct, dom, _, err := sid.LookupAccount("")
	if err != nil || acct == "" {
		return sid.String()
	}
	if dom == "" {
		return acct
	}
	return dom + `\` + acct
}

// withPrivileges runs fn on one locked thread impersonating this process,
// with the backup and restore privileges enabled on that thread's token
// where the token holds them (the process token is not changed), and
// reverts before it returns. Without them (not an administrator's
// elevated token) the walk can change only what the caller may change,
// and stops at the first entry it can't: never more access, only a share
// left unfinished. fn runs on a goroutine of withPrivileges' own: if the
// thread can't be reverted, it is left locked, so the runtime ends it
// with that goroutine, no other goroutine runs impersonating, and the
// error is returned to the caller, whose own thread never impersonated.
func withPrivileges(fn func(tok windows.Token) error) error {
	// On a goroutine of its own, so that a thread left impersonating (its
	// revert failed) ends with that goroutine and never carries on the
	// caller's work, which goes on without the privileges and is told.
	return onOwnGoroutine(func() error { return onPrivilegedThread(fn) })
}

// onPrivilegedThread is withPrivileges' work, on the calling goroutine.
func onPrivilegedThread(fn func(tok windows.Token) error) (err error) {
	runtime.LockOSThread()
	if err := windows.ImpersonateSelf(windows.SecurityImpersonation); err != nil {
		runtime.UnlockOSThread()
		return fmt.Errorf("impersonating itself: %w", err)
	}
	defer func() {
		// A failed revert is an error: the share is then not confirmed.
		if rerr := revertToSelf(); rerr != nil {
			err = errors.Join(err, fmt.Errorf("its thread could not stop using the backup and restore privileges: %w", rerr))
			return
		}
		runtime.UnlockOSThread()
	}()
	var tok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, true, &tok); err != nil {
		return fmt.Errorf("its thread's token: %w", err)
	}
	defer tok.Close()
	for _, name := range []string{"SeBackupPrivilege", "SeRestorePrivilege"} {
		var luid windows.LUID
		p, _ := windows.UTF16PtrFromString(name)
		if err := windows.LookupPrivilegeValue(nil, p, &luid); err != nil {
			return err
		}
		tp := windows.Tokenprivileges{PrivilegeCount: 1}
		tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
		// Without the privilege it succeeds and says so only in the last
		// error (ERROR_NOT_ALL_ASSIGNED): then it goes on without it.
		if r, _, e := procAdjustPrivileges.Call(uintptr(tok), 0, uintptr(unsafe.Pointer(&tp)), 0, 0, 0); r == 0 {
			return fmt.Errorf("the privilege %s: %v", name, e)
		}
	}
	return fn(tok)
}

var procAdjustPrivileges = windows.NewLazySystemDLL("advapi32.dll").NewProc("AdjustTokenPrivileges")

// others is the errors joined in err other than e (err itself when it
// joins none).
func others(err, e error) []error {
	j, ok := err.(interface{ Unwrap() []error })
	if !ok {
		if err == e {
			return nil
		}
		return []error{err}
	}
	var out []error
	for _, x := range j.Unwrap() {
		if x != e {
			out = append(out, x)
		}
	}
	return out
}

// revertToSelf is windows.RevertToSelf; a test seam.
var revertToSelf = windows.RevertToSelf

// CheckFolder is the service's check of a share request's folder, by its
// form only (the service never opens it; the elevated client checks the
// folder itself through the handle it holds): a clean full path on a
// drive, not a drive's root, and not one of own, a folder above one or a
// folder inside one.
func CheckFolder(path string, own []string) error {
	if !drivePath(path) {
		return ErrNotDrivePath
	}
	if len(path) == 3 {
		return ErrDriveRoot
	}
	for _, o := range own {
		if within(path, o) || within(o, path) {
			return &ConnectorError{Folder: o}
		}
	}
	return nil
}
