//go:build windows

package run

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/channel"
)

var procAccessCheck = windows.NewLazySystemDLL("advapi32.dll").NewProc("AccessCheck")

// genericMapping is Windows' GENERIC_MAPPING.
type genericMapping struct {
	GenericRead, GenericWrite, GenericExecute, GenericAll uint32
}

// The rights over a program or a folder that let their holder change which
// program a name in it finds (AGENT-PLAN §4.9): admincheck's ChangeRights
// for the object itself, ReplaceRights for a folder above it. Among the
// first are FILE_WRITE_ATTRIBUTES, with which a link can be set on the file
// where the user may make links, and FILE_WRITE_EA, its extended
// attributes. (chosen; not in the spec)
const (
	maximumAllowed = 0x02000000
	dirRights      = admincheck.ChangeRights
	parentRights   = admincheck.ReplaceRights
)

// writable reports whether the connector's own user (its token, with its
// groups) holds a right over dir that lets it change what dir holds: as the
// directory itself (parent false) or as one of a --run-path's parents.
func writable(dir string, parent bool) (bool, error) {
	if err := serviceTokenGuard(); err != nil {
		return false, err
	}
	if err := plainEntry(dir); err != nil {
		return false, err
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, fmt.Errorf("its access can't be read: %w", err)
	}
	return changes(sd, parent)
}

// serviceTokenGuard refuses the token check (writable), every resolved
// program, pinned or not (checked), and every batch run (batchMayRun) when
// this process runs as a service SID (NT SERVICE\..., S-1-5-80-...)
// without the separate-account rules: that token is the service's, not the
// member's, so it would pass folders the member can change. A service that
// forgot UseServiceRules fails closed instead.
func serviceTokenGuard() error {
	if serviceRules.Load() {
		return nil
	}
	sid, err := processUser()
	if err != nil {
		return fmt.Errorf("can't be checked: the connector's account can't be read: %w", err)
	}
	if strings.HasPrefix(sid, "S-1-5-80-") {
		return fmt.Errorf("can't be checked: the connector runs as a service without the separate-account rules")
	}
	return nil
}

// maxFolderEntries bounds the entries folderEntries checks in a program's
// folder; a folder holding more is refused rather than checked in part.
// (chosen; not in the spec) A variable for its test.
var maxFolderEntries = 20000

// folderEntries checks every file and link directly in a program's folder
// (the owner's a, Ground Control #21653: every file): no link or other
// reparse point, and owned and changeable only by Administrators, SYSTEM,
// TrustedInstaller or the accounts admincheck.BesideProgram adds (the
// owner's a, Ground Control #21737). Plain subfolders are skipped, not
// walked. In the system directory itself the files beside the program are
// not checked (the owner's a, Ground Control #21760).
func folderEntries(dir string) error {
	// A program in the system directory itself: the other files beside it
	// are Windows', and some can't even be read by a standard user or the
	// service (the owner's a, Ground Control #21760). The program, the
	// directory and the folders above are still checked strictly.
	sys, err := isSystemDir(dir)
	if err != nil {
		return fmt.Errorf("the program's folder %s can't be checked: %w", dir, err)
	}
	if sys {
		return nil
	}
	f, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("the program's folder %s can't be listed: %w", dir, err)
	}
	entries, err := f.ReadDir(maxFolderEntries + 1)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("the program's folder %s can't be listed: %w", dir, err)
	}
	if len(entries) > maxFolderEntries {
		return fmt.Errorf("the program's folder %s holds more than %d entries, too many to check; put the program in a folder of its own", dir, maxFolderEntries)
	}
	// A file beside the program may also be owned or changeable by LOCAL
	// SERVICE, NETWORK SERVICE or a single Windows service other than this
	// connector's own and any pairing's connector service (the owner's a,
	// Ground Control #21737; the lead's ruling, #21816).
	own, err := processUser()
	if err != nil {
		return fmt.Errorf("the program's folder %s can't be checked: the connector's account can't be read: %w", dir, err)
	}
	beside := admincheck.BesideProgram(refusedServices(own))
	for _, e := range entries {
		// A link of any kind (a file or folder symbolic link, a junction)
		// is checked, and refused, as a file; a plain folder is skipped.
		if e.IsDir() && e.Type()&fs.ModeSymlink == 0 && e.Type()&fs.ModeIrregular == 0 {
			continue
		}
		p := filepath.Join(dir, e.Name())
		if err := adminOnlyCheck(p, false, beside); err != nil {
			return fmt.Errorf("%s, beside the program, %w; every file in the program's folder must be one only an administrator can change", p, err)
		}
	}
	return nil
}

// installEntries is the strict check of the files and links directly in
// the folder a program is installed in (AdminOnlyFolders): every one must
// be a plain entry only Administrators, SYSTEM or TrustedInstaller can
// change, with no other account allowed (no admincheck.BesideProgram) and
// no system-directory exception, unlike folderEntries. Plain subfolders
// are skipped, not walked.
func installEntries(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("the folder %s can't be listed: %w", dir, err)
	}
	entries, err := f.ReadDir(maxFolderEntries + 1)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("the folder %s can't be listed: %w", dir, err)
	}
	if len(entries) > maxFolderEntries {
		return fmt.Errorf("the folder %s holds more than %d entries, too many to check", dir, maxFolderEntries)
	}
	for _, e := range entries {
		if e.IsDir() && e.Type()&fs.ModeSymlink == 0 && e.Type()&fs.ModeIrregular == 0 {
			continue
		}
		p := filepath.Join(dir, e.Name())
		if err := adminOnlyCheck(p, false, nil); err != nil {
			return fmt.Errorf("%s, in the folder, %w; every file in it must be one only an administrator can change", p, err)
		}
	}
	return nil
}

// refusedServices is the service SIDs refused beside a program: own (the
// connector's account) and the SID of every installed service named
// vettid-agent-* (channel.ServiceName), another pairing's connector. A SID
// can't be turned back into a name, so the installed names are read and
// each one's SID computed. The names come from the registry's service keys
// (serviceNames), not the service manager's listing, which leaves out a
// service whose access list doesn't let the caller query it (the lead's
// ruling, Ground Control #21838). If they can't be read it returns nil,
// and every service SID is refused (fail closed). It is built again for
// every check, never cached.
func refusedServices(own string) map[string]bool {
	names, err := serviceNames()
	if err != nil {
		return nil
	}
	refused := map[string]bool{own: true}
	prefix := channel.ServiceName("")
	for _, n := range names {
		if len(n) >= len(prefix) && strings.EqualFold(n[:len(prefix)], prefix) {
			refused[channel.ServiceSID(n)] = true
		}
	}
	return refused
}

// serviceNames is the names of the installed Windows services; replaced by
// tests.
var serviceNames = registryServiceNames

// registryServiceNames is the subkey names of
// HKLM\SYSTEM\CurrentControlSet\Services, the key every installed service
// has, opened only to enumerate them (a standard user may). Any error is
// returned as one. A key removed during the enumeration can shift the
// indexes so that another is skipped without an error, so the names are
// read twice and must be the same set both times, or it is an error.
func registryServiceNames() ([]string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services`, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	first, err := k.ReadSubKeyNames(0)
	if err != nil {
		return nil, err
	}
	second, err := k.ReadSubKeyNames(0)
	if err != nil {
		return nil, err
	}
	if !sameNames(first, second) {
		return nil, errors.New("the service keys changed while they were read")
	}
	return first, nil
}

// sameNames reports whether a and b hold the same names, ignoring order
// and case.
func sameNames(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[string]int, len(a))
	for _, n := range a {
		seen[strings.ToUpper(n)]++
	}
	for _, n := range b {
		u := strings.ToUpper(n)
		if seen[u] == 0 {
			return false
		}
		seen[u]--
	}
	return true
}

// systemDirectory is GetSystemDirectory, replaced by tests.
var systemDirectory = windows.GetSystemDirectory

// isSystemDir reports whether dir is the system directory itself: the
// same 128-bit file identity (FILE_ID_INFO: volume serial number and file
// ID) and the same final path (GetFinalPathNameByHandle, compared without
// case), both through handles opened on the entries themselves, so a
// subfolder, SysWOW64, or a junction to it never matches. The system
// directory's path comes from GetSystemDirectory, never from a typed path.
func isSystemDir(dir string) (bool, error) {
	sys, err := systemDirectory()
	if err != nil || sys == "" {
		return false, fmt.Errorf("the system directory can't be found")
	}
	a, err := dirIdentity(dir)
	if err != nil {
		return false, err
	}
	b, err := dirIdentity(sys)
	if err != nil {
		return false, err
	}
	return a.id == b.id && strings.EqualFold(a.path, b.path), nil
}

// dirID is a directory's identity and final path.
type dirID struct {
	id   fileIDInfo
	path string
}

// dirIdentity is a directory's identity, through a handle on the entry
// itself (a link or junction is not followed, and is refused).
func dirIdentity(dir string) (dirID, error) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return dirID{}, fmt.Errorf("is not a valid path")
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return dirID{}, fmt.Errorf("can't be opened: %w", err)
	}
	defer windows.CloseHandle(h)
	id, attrs, err := identityOf(h)
	if err != nil {
		return dirID{}, fmt.Errorf("can't be read: %w", err)
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return dirID{}, fmt.Errorf("is a junction, link or other reparse point")
	}
	if !id.has128 {
		return dirID{}, fmt.Errorf("its file identity can't be read")
	}
	final, err := finalPath(h)
	if err != nil {
		return dirID{}, fmt.Errorf("its final path can't be read: %w", err)
	}
	return dirID{fileIDInfo{id.vol128, id.id128}, final}, nil
}

// finalPath is GetFinalPathNameByHandle's normalized path, with the
// volume's DOS name (FILE_NAME_NORMALIZED and VOLUME_NAME_DOS, both 0).
func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		if n < uint32(len(buf)) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n)
	}
}

// processUser is this process's user SID, replaced by tests of the guard.
var processUser = func() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// UseServiceRules puts this package in the separate-account mode's rules
// (serviceRules): the connector service calls it at start, before it
// checks any --run-path or starts any run. There is no way back.
func UseServiceRules() { serviceRules.Store(true) }

// ErrUnchecked marks a folder the walk could not read (opened, its
// attributes, its access, its drive): not found unsafe, only not checked.
// Its text is not added to the error's.
var ErrUnchecked = errors.New("could not be read")

// unchecked is err, marked ErrUnchecked.
type unchecked struct{ error }

func (u unchecked) Unwrap() []error { return []error{u.error, ErrUnchecked} }

// adminOnlyLevel is the separate-account rule for one level of a walk
// (unchangeable): a plain entry (plainEntry) that no one but
// Administrators, SYSTEM or TrustedInstaller can change, judged on its
// security descriptor (admincheck.AdminOnly). The file or folder itself
// is checked for any change (dirRights), a folder above it only for what
// replaces it (parentRights), as AGENT-PLAN §4.9 says.
func adminOnlyLevel(dir string, parent bool) error {
	return adminOnlyCheck(dir, parent, nil)
}

// adminOnlyCheck is adminOnlyLevel with more accounts allowed (nil: none).
func adminOnlyCheck(dir string, parent bool, extra func(*windows.SID) bool) error {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return fmt.Errorf("is not a valid path")
	}
	// One handle, opened on the entry itself (a link is not followed), for
	// the attributes and the descriptor both: the two describe the same
	// object, whatever is renamed into the path meanwhile.
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return unchecked{fmt.Errorf("can't be checked: %w", err)}
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return unchecked{fmt.Errorf("can't be checked: %w", err)}
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("is a junction, link or other reparse point (a OneDrive or deduplicated folder, for example); use a plain local directory")
	}
	if filepath.Dir(dir) == dir {
		if err := fixedLocalDrive(dir); err != nil {
			return err
		}
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return unchecked{fmt.Errorf("its access can't be read: %w", err)}
	}
	want := uint32(dirRights)
	if parent {
		want = parentRights
	}
	return admincheck.AdminOnlyAllowing(sd, want, extra)
}

// dirAttribute reports whether a folder listing's entry, itself and not
// what a link names, has the directory attribute: a folder, a junction
// or a folder link does. It is read from the listing (the find data Go
// keeps for Info), so the entry is never opened.
func dirAttribute(e fs.DirEntry) (bool, error) {
	fi, err := e.Info()
	if err != nil {
		return false, err
	}
	a, ok := fi.Sys().(*syscall.Win32FileAttributeData)
	if !ok {
		return false, fmt.Errorf("%s: no attributes in the listing", e.Name())
	}
	return a.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0, nil
}

// plainEntry refuses a junction or other reparse point outright: links
// were resolved before this, but junctions aren't (Go 1.23+), and the
// security read of writable would describe its target, which its owner
// can change later. At the root it refuses a drive that is not a fixed
// local disk (fixedLocalDrive).
func plainEntry(dir string) error {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return fmt.Errorf("is not a valid path")
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return fmt.Errorf("can't be checked: %w", err)
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("is a junction, link or other reparse point (a OneDrive or deduplicated folder, for example); use a plain local directory")
	}
	if filepath.Dir(dir) == dir {
		if err := fixedLocalDrive(dir); err != nil {
			return err
		}
	}
	return nil
}

// plainPath applies plainEntry to a resolved program and every folder
// above it: the rules a pinned program still gets (ResolvePinned).
func plainPath(real string) error {
	for p := real; ; p = filepath.Dir(p) {
		if err := plainEntry(p); err != nil {
			return fmt.Errorf("%s %w", p, err)
		}
		if filepath.Dir(p) == p {
			return nil
		}
	}
}

// samePath compares two resolved paths exactly. Resolved paths carry the
// case the disk holds, so the same file gives the same string; a
// comparison without case would also equate characters Windows' own file
// names keep apart (EqualFold folds the Kelvin sign into k, for example).
func samePath(a, b string) bool { return a == b }

// changes reports whether the current user holds, over an object of sd, a
// right that changes it: any of dirRights, or for a folder above the
// checked ones (parent) any of parentRights.
func changes(sd *windows.SECURITY_DESCRIPTOR, parent bool) (bool, error) {
	granted, err := maxAllowed(sd)
	if err != nil {
		return false, err
	}
	want := uint32(dirRights)
	if parent {
		want = parentRights
	}
	return granted&want != 0, nil
}

// maxAllowed is what the current user may do with an object of sd,
// owner's implicit rights included (AccessCheck with MAXIMUM_ALLOWED and
// an impersonation token of this process).
func maxAllowed(sd *windows.SECURITY_DESCRIPTOR) (uint32, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.ImpersonateSelf(windows.SecurityImpersonation); err != nil {
		return 0, fmt.Errorf("access check: %w", err)
	}
	defer windows.RevertToSelf()
	thread, err := windows.GetCurrentThread()
	if err != nil {
		return 0, fmt.Errorf("access check: %w", err)
	}
	var tok windows.Token
	if err := windows.OpenThreadToken(thread, windows.TOKEN_QUERY, true, &tok); err != nil {
		return 0, fmt.Errorf("access check: %w", err)
	}
	defer tok.Close()
	// The file object's GENERIC_MAPPING (FILE_GENERIC_READ, _WRITE,
	// _EXECUTE and FILE_ALL_ACCESS).
	mapping := genericMapping{0x120089, 0x120116, 0x1200a0, 0x1f01ff}
	var privs [16]uint32 // a PRIVILEGE_SET with room to spare, aligned
	privLen := uint32(len(privs) * 4)
	var granted uint32
	var status int32
	r, _, e := procAccessCheck.Call(
		uintptr(unsafe.Pointer(sd)), uintptr(tok), maximumAllowed,
		uintptr(unsafe.Pointer(&mapping)), uintptr(unsafe.Pointer(&privs[0])),
		uintptr(unsafe.Pointer(&privLen)), uintptr(unsafe.Pointer(&granted)),
		uintptr(unsafe.Pointer(&status)))
	if r == 0 {
		return 0, fmt.Errorf("access check: %w", e)
	}
	if status == 0 {
		return 0, nil
	}
	return granted, nil
}

// fixedLocalDrive refuses a drive that is not a fixed local disk (a network,
// removable or optical drive, a RAM disk), and a drive letter mapped to a
// folder (subst, or DefineDosDevice in the user's own session), which its
// user can point elsewhere after the check. DefineDosDevice refuses a
// standard user's redefinition of an existing letter such as C:
// (TestDriveLetterCantBeRedefined) and allows new ones, which this
// refuses. That test does not cover other ways of redirecting a name in
// the user's own DosDevices folder (a symbolic link object made directly),
// which this check would not see after it ran. (chosen; not in the spec)
func fixedLocalDrive(root string) error {
	p, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return fmt.Errorf("is not a valid path")
	}
	if t := windows.GetDriveType(p); t != windows.DRIVE_FIXED {
		return fmt.Errorf("is not on a fixed local drive; use a folder on a local disk")
	}
	vol := filepath.VolumeName(root)
	name, err := windows.UTF16PtrFromString(vol)
	if err != nil || len(vol) != 2 || vol[1] != ':' {
		return fmt.Errorf("is not on a plain drive letter (such as C:); use a folder on a local disk")
	}
	buf := make([]uint16, 1024)
	n, err := windows.QueryDosDevice(name, &buf[0], uint32(len(buf)))
	if err != nil {
		return unchecked{fmt.Errorf("its drive can't be checked: %w", err)}
	}
	// The first target is what the letter maps to: a device for a disk,
	// \??\<path> for a letter mapped to a folder.
	// A disk is \Device\<name> alone; a raw target with a path after
	// the device's name maps the letter to a folder just as subst does.
	target := windows.UTF16ToString(buf[:n])
	rest, ok := strings.CutPrefix(target, `\Device\`)
	if !ok || rest == "" || strings.Contains(rest, `\`) {
		return fmt.Errorf("is on a drive letter mapped to a folder (subst); use the folder's own path on a local disk")
	}
	return nil
}
