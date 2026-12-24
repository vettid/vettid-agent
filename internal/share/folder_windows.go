//go:build windows

package share

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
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
	// MemberMask is full control: the member's entry, for what is inside
	// the folder only (inherit-only).
	MemberMask = 0x1F01FF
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
}

// Close lets the folder go.
func (f *Folder) Close() error { return windows.CloseHandle(f.h) }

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
// inside one. Every check is made on the held handle.
func Hold(path string, own []string) (*Folder, error) {
	if !drivePath(path) {
		return nil, ErrNotDrivePath
	}
	if len(path) == 3 {
		return nil, ErrDriveRoot
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, ErrNotDrivePath
	}
	// FILE_TRAVERSE makes the open one sharing is checked against: a
	// handle with only attribute and security rights doesn't keep the
	// folder from being renamed (measured).
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE|fileTraverse,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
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
	return nil
}

// drivePath reports whether p is a clean full path on a drive: "X:\"
// alone, or "X:\" and names separated by single backslashes, with no
// trailing one, no "." or ".." name, no forward slash.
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
	if strings.ContainsRune(p, '/') || filepath.Clean(p) != p {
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
	return s.Equals(a.Runners[0]) || s.Equals(a.Runners[1])
}

// Apply writes the share's entries to the folder's access list, through
// the held handle, keeping every other entry and the list's protection:
// first every entry for the runners and the share's other entries of an
// earlier share are taken out, then
//   - write: an allow entry for each runner, modify, inherited by files
//     and folders;
//   - read-only: an allow entry for each runner, read and execute; a deny
//     entry for each runner (DenyMask); and an OWNER RIGHTS allow entry,
//     read and execute, so a runner that owns a file from an earlier share
//     with --write can't rewrite its list; all inherited by files and
//     folders;
//   - an inherit-only entry giving the member full control of what is
//     inside.
//
// Windows carries the inheritable entries to what is already inside (not
// through a link inside: measured). It then reads the list back and
// checks the entries are there.
func (f *Folder) Apply(a Accounts, write bool) error {
	sd, acl, err := f.list()
	if err != nil {
		return err
	}
	if err := dropShare(acl, a); err != nil {
		return err
	}
	var e []windows.EXPLICIT_ACCESS
	add := func(sid *windows.SID, mask uint32, mode windows.ACCESS_MODE, inh uint32) {
		e = append(e, windows.EXPLICIT_ACCESS{AccessPermissions: windows.ACCESS_MASK(mask), AccessMode: mode, Inheritance: inh,
			Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_UNKNOWN, TrusteeValue: windows.TrusteeValueFromSID(sid)}})
	}
	inh := uint32(windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
	for _, r := range a.Runners {
		if write {
			add(r, WriteMask, windows.GRANT_ACCESS, inh)
		} else {
			add(r, ReadMask, windows.GRANT_ACCESS, inh)
			add(r, DenyMask, windows.DENY_ACCESS, inh)
		}
	}
	if !write {
		or, _ := windows.StringToSid(ownerRightsSID)
		add(or, ReadMask, windows.GRANT_ACCESS, inh)
	}
	add(a.Member, MemberMask, windows.GRANT_ACCESS, inh|windows.INHERIT_ONLY)
	nacl, err := windows.ACLFromEntries(e, acl)
	if err != nil {
		return fmt.Errorf("making its access list: %w", err)
	}
	if err := setList(f.h, sd, nacl); err != nil {
		return fmt.Errorf("writing its access list: %w", err)
	}
	got, err := f.Entries(a)
	if err != nil {
		return err
	}
	if want := Want(write); got != want {
		return fmt.Errorf("its access list, read back, holds the share's entries as %s, not as %s", got, want)
	}
	return nil
}

// Remove takes the share's entries out of the folder's access list,
// keeping every other entry and its protection, and checks they are gone.
func (f *Folder) Remove(a Accounts) error {
	sd, acl, err := f.list()
	if err != nil {
		return err
	}
	if err := dropShare(acl, a); err != nil {
		return err
	}
	if err := setList(f.h, sd, acl); err != nil {
		return fmt.Errorf("writing its access list: %w", err)
	}
	got, err := f.Entries(a)
	if err != nil {
		return err
	}
	if got != (Found{}) {
		return fmt.Errorf("its access list, read back, still holds share entries (%s)", got)
	}
	return nil
}

// Found is what a folder's explicit entries for a share are.
type Found struct {
	// Runners counts the explicit entries for the runners; ReadRunners and
	// WriteRunners those of exactly the share's read and modify allow
	// entries, DenyRunners the deny entries of exactly DenyMask.
	Runners, ReadRunners, WriteRunners, DenyRunners int
	// OwnerRights and Member: the share's OWNER RIGHTS and member entries
	// are there, exactly.
	OwnerRights, Member bool
}

func (f Found) String() string {
	return fmt.Sprintf("%d runner entries (%d read, %d modify, %d deny), OWNER RIGHTS %v, member %v",
		f.Runners, f.ReadRunners, f.WriteRunners, f.DenyRunners, f.OwnerRights, f.Member)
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
	_, acl, err := f.list()
	if err != nil {
		return Found{}, err
	}
	var got Found
	err = eachACE(acl, func(i int, ace *windows.ACCESS_ALLOWED_ACE, sid *windows.SID) (bool, error) {
		if ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
			return false, nil
		}
		allow := ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE
		deny := ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE
		m := uint32(ace.Mask)
		switch {
		case a.runner(sid):
			got.Runners++
			switch {
			case allow && ace.Header.AceFlags == oiciFlags && m == ReadMask:
				got.ReadRunners++
			case allow && ace.Header.AceFlags == oiciFlags && m == WriteMask:
				got.WriteRunners++
			case deny && ace.Header.AceFlags == oiciFlags && m == DenyMask:
				got.DenyRunners++
			}
		case ownersEntry(ace, sid):
			got.OwnerRights = true
		case membersEntry(ace, sid, a.Member):
			got.Member = true
		}
		return false, nil
	})
	return got, err
}

// ownersEntry reports whether ace is the share's OWNER RIGHTS entry.
func ownersEntry(ace *windows.ACCESS_ALLOWED_ACE, sid *windows.SID) bool {
	return ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE && ace.Header.AceFlags == oiciFlags &&
		uint32(ace.Mask) == ReadMask && sid.String() == ownerRightsSID
}

// membersEntry reports whether ace is the share's member entry.
func membersEntry(ace *windows.ACCESS_ALLOWED_ACE, sid, member *windows.SID) bool {
	return ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE && ace.Header.AceFlags == oiciioFlags &&
		uint32(ace.Mask) == MemberMask && sid.Equals(member)
}

// list reads the folder's security descriptor and a list it may change.
func (f *Folder) list() (*windows.SECURITY_DESCRIPTOR, *windows.ACL, error) {
	sd, err := windows.GetSecurityInfo(f.h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, nil, fmt.Errorf("reading its access list: %w", err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return nil, nil, fmt.Errorf("reading its access list: %w", err)
	}
	if acl == nil {
		return nil, nil, errors.New("its access list is NULL (anyone may do anything), so it is not changed")
	}
	return sd, acl, nil
}

var procDeleteAce = windows.NewLazySystemDLL("advapi32.dll").NewProc("DeleteAce")

// dropShare deletes from acl, in place, every explicit entry for a runner
// and the share's exact OWNER RIGHTS and member entries.
func dropShare(acl *windows.ACL, a Accounts) error {
	return eachACE(acl, func(i int, ace *windows.ACCESS_ALLOWED_ACE, sid *windows.SID) (bool, error) {
		if ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
			return false, nil
		}
		if !a.runner(sid) && !ownersEntry(ace, sid) && !membersEntry(ace, sid, a.Member) {
			return false, nil
		}
		if r, _, e := procDeleteAce.Call(uintptr(unsafe.Pointer(acl)), uintptr(i)); r == 0 {
			return false, fmt.Errorf("deleting an entry of its access list: %w", e)
		}
		return true, nil
	})
}

// eachACE calls fn for each allow or deny entry of the plain layout in
// acl, last first (so fn may delete the entry it is given, and say so).
// An entry of another layout is passed over: a share writes none.
func eachACE(acl *windows.ACL, fn func(i int, ace *windows.ACCESS_ALLOWED_ACE, sid *windows.SID) (bool, error)) error {
	for i := int(acl.AceCount) - 1; i >= 0; i-- {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, uint32(i), &ace); err != nil {
			return fmt.Errorf("reading its access list: %w", err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE && ace.Header.AceType != windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if _, err := fn(i, ace, (*windows.SID)(unsafe.Pointer(&ace.SidStart))); err != nil {
			return err
		}
	}
	return nil
}

// setList writes acl as h's list, keeping its protection.
func setList(h windows.Handle, sd *windows.SECURITY_DESCRIPTOR, acl *windows.ACL) error {
	ctl, _, err := sd.Control()
	if err != nil {
		return err
	}
	prot := windows.SECURITY_INFORMATION(windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if ctl&windows.SE_DACL_PROTECTED != 0 {
		prot = windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|prot, nil, nil, acl, nil)
}

// writeBits are the rights that let a runner change what is in a folder or
// its list: FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_WRITE_EA,
// FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, DELETE, WRITE_DAC, WRITE_OWNER,
// GENERIC_ALL and GENERIC_WRITE.
const writeBits = DenyMask | 0x10000000 | 0x40000000

// runnerGroups are the groups a runner's batch logon holds (a standard
// local account: Everyone, Users, Authenticated Users, BATCH, This
// Organization, Local account), and OWNER RIGHTS, which reaches a runner
// on what it owns.
var runnerGroups = []string{"S-1-1-0", "S-1-5-32-545", "S-1-5-11", "S-1-5-3", "S-1-5-15", "S-1-5-113", ownerRightsSID}

// OtherWrite lists the folder's allow entries, other than the share's, that
// give the runners a right to change what is in it or its list, explicit or
// inherited, each as "<account> (inherited|explicit)". A read-only share's
// deny entries stop those rights on everything that inherits them; the
// list says what would reach the runners without them.
func (f *Folder) OtherWrite(a Accounts) ([]string, error) {
	_, acl, err := f.list()
	if err != nil {
		return nil, err
	}
	var out []string
	err = eachACE(acl, func(i int, ace *windows.ACCESS_ALLOWED_ACE, sid *windows.SID) (bool, error) {
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || uint32(ace.Mask)&writeBits == 0 {
			return false, nil
		}
		inherited := ace.Header.AceFlags&windows.INHERITED_ACE != 0
		if !inherited && (a.runner(sid) || ownersEntry(ace, sid) || membersEntry(ace, sid, a.Member)) {
			return false, nil
		}
		reach := a.runner(sid)
		for _, g := range runnerGroups {
			if sid.String() == g {
				reach = true
			}
		}
		if !reach {
			return false, nil
		}
		how := "explicit"
		if inherited {
			how = "inherited"
		}
		out = append(out, fmt.Sprintf("%s (%s)", accountName(sid), how))
		return false, nil
	})
	// eachACE goes last first; the list reads first first.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, err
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
// only (the process token is not changed), and reverts before it
// returns. It refuses to run fn if either can't be enabled.
func withPrivileges(fn func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.ImpersonateSelf(windows.SecurityImpersonation); err != nil {
		return fmt.Errorf("impersonating itself: %w", err)
	}
	defer windows.RevertToSelf()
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
		// It succeeds without the privilege, and says so only in the last
		// error.
		r, _, e := procAdjustPrivileges.Call(uintptr(tok), 0, uintptr(unsafe.Pointer(&tp)), 0, 0, 0)
		if r == 0 || errors.Is(e, windows.ERROR_NOT_ALL_ASSIGNED) {
			return fmt.Errorf("the privilege %s: %v", name, e)
		}
	}
	return fn()
}

var procAdjustPrivileges = windows.NewLazySystemDLL("advapi32.dll").NewProc("AdjustTokenPrivileges")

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
