package runfolders

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/launcher"
)

// The run folders, by their names under the slot's folder (the layout is
// chosen here; the spec names the folders, not where they sit). Each is
// made by the service with its own protected list, so each has its own
// entry on the folder itself.
const (
	Work         = "work"
	In           = `work\in`
	Out          = `work\out`
	Tmp          = "tmp"
	Home         = "home"
	AppData      = "appdata"
	LocalAppData = "localappdata"
	Secret       = "secret"
	Key          = "key"
	// Git and WorkTmp are a git transfer's folders (ForGit): its
	// repository, working folder and home, and its temporary files.
	Git     = `work\git`
	WorkTmp = `work\tmp`
)

// gitFolders are ForGit's run folders, granted with what is inside them
// at every grant (each command of a transfer is a run of its own, with
// a logon SID of its own, in one lease).
var gitFolders = []string{Git, WorkTmp}

// runFolders get RunList at step 5; In gets InList and Secret keeps
// BaseList until the secret's grant. Parents come before children.
var (
	made       = []string{Work, In, Out, Tmp, Home, AppData, LocalAppData, Secret}
	runFolders = []string{Work, Out, Tmp, Home, AppData, LocalAppData}
)

// maxDepth bounds how deep the walks below go: deeper is refused (a
// grant) or left behind (a removal), never followed further.
const maxDepth = 256

// maxEntries bounds how many entries a grant lists in work\in or secret
// (chosen; not in the spec); past it the grant is refused.
const maxEntries = 4096

// fileAddFile is FILE_ADD_FILE.
const fileAddFile = 0x2

// Slot is one slot's folder, which holds the run folders of the slot's
// current run. It is held open while the Slot is.
type Slot struct {
	path    string
	root    windows.Handle
	service string
	// KeyFound, if set, is called when a removal of key/ has found it a
	// link or replaced (found is ErrKeyWasLink, ErrKeyChanged or both),
	// before key/ is deleted: what was found is kept first, so a crash
	// or a restart between the two never loses it. If KeyFound fails,
	// key/ is not deleted and the removal fails with that error and
	// found.
	KeyFound func(found error) error
}

// OpenSlot opens the slot's folder at path, a clean absolute path on a
// local drive (X:\...), making it if it is missing, owned by the service
// SID with BaseList. The folder itself is opened with NtCreateFile,
// never following a link, without backup intent; it must be a folder,
// not a link, owned by the service, with exactly BaseList, and it is
// checked before anything is made below it. Its parents are the
// service's state folder, administrator-only, and are taken as they are.
func OpenSlot(path, service string) (*Slot, error) {
	if !launcher.ValidSID(service) {
		return nil, fmt.Errorf("the service SID %q is not a SID", service)
	}
	h, err := openOwned(path, service, "the slot's folder")
	if err != nil {
		return nil, err
	}
	return &Slot{path: path, root: h, service: service}, nil
}

// openOwned opens the folder at path (what names it in errors), making
// it if it is missing, owned by service with BaseList, as OpenSlot says.
func openOwned(path, service, what string) (windows.Handle, error) {
	return openOwnedList(path, service, BaseList(service), what)
}

// openOwnedList is openOwned with the folder's list given (list, SDDL).
func openOwnedList(path, service, list, what string) (windows.Handle, error) {
	if !cleanDrivePath(path) {
		return 0, fmt.Errorf("%s %q is not a clean absolute path on a drive", what, path)
	}
	sd, err := createSD(service, list)
	if err != nil {
		return 0, err
	}
	// Shared for reading and writing, not for deleting: the folder cannot
	// be renamed or removed while it is open.
	h, err := ntCreate(0, `\??\`+path, windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN_IF, windows.FILE_DIRECTORY_FILE, sd)
	if err != nil {
		return 0, fmt.Errorf("opening %s: %w", what, err)
	}
	if err := checkOwnedList(h, service, list); err != nil {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("%s: %w", what, err)
	}
	return h, nil
}

// cleanDrivePath says whether path is a clean absolute path on a drive
// (X:\...).
func cleanDrivePath(path string) bool {
	return len(path) >= 4 && path[1] == ':' && path[2] == '\\' && filepath.Clean(path) == path &&
		(path[0] >= 'A' && path[0] <= 'Z' || path[0] >= 'a' && path[0] <= 'z')
}

// checkOwnedList checks that h is a folder, not a link, owned by
// service, with exactly list (SDDL).
func checkOwnedList(h windows.Handle, service, list string) error {
	if err := isFolder(h); err != nil {
		return err
	}
	if err := checkOwner(h, service); err != nil {
		return err
	}
	return checkList(h, list)
}

// Path is the slot's folder.
func (s *Slot) Path() string { return s.path }

// Close releases the slot's folder.
func (s *Slot) Close() error {
	if s.root == 0 {
		return nil
	}
	err := windows.CloseHandle(s.root)
	s.root = 0
	return err
}

// Run is one run's folders in a slot, from Prepare to the slot's Clear.
// It implements the run folders' side of runstart's start.
type Run struct {
	slot    *Slot
	key     bool
	git     bool // ForGit: Git and WorkTmp are run folders, granted with what is inside them
	keyName string
	secret  string
	// secretID is the secret file's identity, read at its write.
	secretID fileIdentity
}

// Prepare makes the run's folders in the slot, each owned by the service
// with BaseList; key/ is made later, at the run's grant, when key is
// true (the runner-owned key file). The slot's folder must be empty and
// every folder new: anything already there fails Prepare, and the slot
// stays out of use until Clear has removed it. A failed Prepare may leave folders
// behind; the caller runs Clear.
func (s *Slot) Prepare(key bool) (*Run, error) {
	one := 1
	if names, err := listNames(s.root, &one); err != nil || len(names) > 0 {
		return nil, errors.Join(errors.New("the slot's folder is not empty"), err)
	}
	r := &Run{slot: s, key: key}
	if key {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		r.keyName = hex.EncodeToString(b)
	}
	for _, name := range made {
		h, err := s.makeFolder(name, BaseList(s.service))
		if err != nil {
			return nil, fmt.Errorf("making %s: %w", name, err)
		}
		windows.CloseHandle(h)
	}
	return r, nil
}

// makeFolder makes name under the slot's folder, never following a
// link, owned by the service with the list sddl, and checks both through
// the handle it returns (with WRITE_DAC and READ_CONTROL).
func (s *Slot) makeFolder(name, sddl string) (windows.Handle, error) {
	sd, err := createSD(s.service, sddl)
	if err != nil {
		return 0, err
	}
	h, err := openRel(s.root, name, windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_CREATE, windows.FILE_DIRECTORY_FILE, sd)
	if err != nil {
		return 0, err
	}
	if err := isFolder(h); err != nil {
		windows.CloseHandle(h)
		return 0, err
	}
	if err := checkOwner(h, s.service); err != nil {
		windows.CloseHandle(h)
		return 0, err
	}
	if err := checkList(h, sddl); err != nil {
		windows.CloseHandle(h)
		return 0, err
	}
	return h, nil
}

// ForGit makes a git transfer's folders, Git and WorkTmp, owned by the
// service with BaseList, as Prepare makes the others; from then on each
// GrantRun gives them RunList for its logon SID and sets what is already
// inside them to what they hand down, through no-follow handles: links,
// junctions, hard links and anything not a plain file or folder are
// refused, and so is more than maxEntries entries in either (the
// grant fails, so the command does not start and the transfer ends).
// What an earlier command of the transfer wrote is so given to the next
// command's logon SID and taken from the earlier one's. It is called
// once, before the first grant.
func (r *Run) ForGit() error {
	if r.git {
		return errors.New("the git folders are already made")
	}
	for _, name := range gitFolders {
		h, err := r.slot.makeFolder(name, BaseList(r.slot.service))
		if err != nil {
			return fmt.Errorf("making %s: %w", name, err)
		}
		windows.CloseHandle(h)
	}
	r.git = true
	return nil
}

// Path is the full path of one of the run's folders (Work, In, …).
func (r *Run) Path(name string) string { return filepath.Join(r.slot.path, name) }

// KeyPath is the runner-owned key file's full path, a random name in
// key/, for the launcher's command line; "" when the run does not take
// that way.
func (r *Run) KeyPath() string {
	if !r.key {
		return ""
	}
	return filepath.Join(r.slot.path, Key, r.keyName)
}

// validFileName: a plain file name the service writes in secret/.
func validFileName(n string) bool {
	if n == "" || len(n) > 64 || n == "." || n == ".." || strings.HasSuffix(n, ".") {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		switch {
		case c >= '0' && c <= '9', c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c == '_', c == '-', c == '.':
		default:
			return false
		}
	}
	base, _, _ := strings.Cut(strings.ToUpper(n), ".")
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return false
	}
	if len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '0' && base[3] <= '9' {
		return false
	}
	return true
}

// WriteSecret writes a file secret's value in secret/ as name, which must
// be new, before the run starts; it returns the file's full path. The
// file inherits BaseList's entries; the logon SID gets read on it only
// at GrantSecret. A failed write removes the file.
func (r *Run) WriteSecret(name string, value []byte) (string, error) {
	if !validFileName(name) {
		return "", fmt.Errorf("the secret's file name %q is not a plain name", name)
	}
	if r.secret != "" {
		return "", errors.New("the secret's file is already written")
	}
	dir, err := r.open(Secret, fileAddFile|windows.SYNCHRONIZE)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(dir)
	f, err := ntCreate(dir, name, windows.FILE_WRITE_DATA|windows.FILE_READ_ATTRIBUTES|windows.DELETE|windows.SYNCHRONIZE, 0, windows.FILE_CREATE,
		windows.FILE_NON_DIRECTORY_FILE, nil)
	if err != nil {
		return "", fmt.Errorf("making the secret's file: %w", err)
	}
	defer windows.CloseHandle(f)
	for rest := value; len(rest) > 0; {
		var n uint32
		chunk := rest
		if len(chunk) > 1<<20 {
			chunk = chunk[:1<<20]
		}
		if err := windows.WriteFile(f, chunk, &n, nil); err != nil || n == 0 {
			derr := deleteHandle(f)
			return "", errors.Join(fmt.Errorf("writing the secret's file: %v (%d written)", err, n), derr)
		}
		rest = rest[n:]
	}
	id, err := identityOf(f)
	if err != nil {
		derr := deleteHandle(f)
		return "", errors.Join(err, derr)
	}
	r.secret, r.secretID = name, id
	return filepath.Join(r.slot.path, Secret, name), nil
}

// RemoveSecret overwrites and deletes the secret's file WriteSecret
// made, for a run that will not start: opened through secret/'s
// no-follow handle, checked to be the file written (its identity),
// overwritten (overwriteOpen), deleted, and its absence read back. When
// it cannot be opened for writing (a reader that does not share write,
// say), it is opened to delete only, checked again, and deleted unwiped.
// A failed overwrite still deletes it, and is returned. With no file
// written it does nothing. A file left (an error) is removed by Clear at
// the slot's tidy.
func (r *Run) RemoveSecret() error {
	if r.secret == "" {
		return nil
	}
	h, err := r.open(Secret, windows.FILE_LIST_DIRECTORY)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_DELETE
	var werr error
	f, err := ntCreate(h, r.secret, windows.DELETE|windows.FILE_WRITE_DATA|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		share, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE, nil)
	wipe := err == nil
	if err != nil {
		werr = fmt.Errorf("opening the secret's file to overwrite it: %w", err)
		f, err = ntCreate(h, r.secret, windows.DELETE|windows.FILE_READ_ATTRIBUTES,
			share, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE, nil)
	}
	if err != nil {
		return errors.Join(werr, fmt.Errorf("opening the secret's file: %w", err))
	}
	id, err := identityOf(f)
	if err != nil || id != r.secretID {
		windows.CloseHandle(f)
		return errors.Join(werr, errors.New("the secret's file is not the one written"), err)
	}
	if wipe {
		werr = overwriteOpen(f)
	} else if _, perr := entryCheck(f); isHardLink(perr) {
		werr = errors.Join(werr, errHardLinked(perr))
	}
	err = deleteHandle(f)
	windows.CloseHandle(f)
	if err != nil {
		return errors.Join(werr, fmt.Errorf("the secret's file: %w", err))
	}
	if err := confirmGone(h, r.secret); err != nil {
		return errors.Join(werr, fmt.Errorf("the secret's file: %w", err))
	}
	r.secret, r.secretID = "", fileIdentity{}
	return werr
}

// open opens one of the run's folders under the slot's folder, never
// following a link, and checks it is a folder and not a link.
func (r *Run) open(name string, rights uint32) (windows.Handle, error) {
	h, err := openRel(r.slot.root, name, rights|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
	if err != nil {
		return 0, fmt.Errorf("opening %s: %w", name, err)
	}
	if err := isFolder(h); err != nil {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	return h, nil
}

// setFolder sets one of the run's folders' list to sddl through a
// no-follow handle and reads it back through the same handle; with
// inside, it also sets what is already inside the folder to the entries
// it inherits from sddl (work\in's inputs, secret/'s file).
func (r *Run) setFolder(name, sddl string, inside bool) error {
	h, err := r.open(name, windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_LIST_DIRECTORY)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if err := setList(h, sddl); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if inside {
		n := maxEntries
		if err := setInside(h, sddl, 1, &n); err != nil {
			return fmt.Errorf("inside %s: %w", name, err)
		}
	}
	return nil
}

// setInside sets every entry inside the folder h to what it inherits
// from the folder's list parent, never following a link: a link inside,
// a file with more than one name (a hard link) or anything that is not a
// plain file or folder is refused. budget bounds how many entries are
// listed in all.
func setInside(h windows.Handle, parent string, depth int, budget *int) error {
	if depth > maxDepth {
		return errors.New("too deep")
	}
	names, err := listNames(h, budget)
	if err != nil {
		return err
	}
	fileList, err := inherited(parent, false)
	if err != nil {
		return err
	}
	dirList, err := inherited(parent, true)
	if err != nil {
		return err
	}
	for _, name := range names {
		c, err := ntCreate(h, name, windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN, 0, nil)
		if err != nil {
			return fmt.Errorf("opening an entry: %w", err)
		}
		dir, err := plainEntry(c)
		switch {
		case err != nil:
		case dir:
			if err = setList(c, dirList); err == nil {
				// What is inside inherits from the subfolder's own list,
				// which inherits the same entries.
				err = setInsideOf(c, parent, depth+1, budget)
			}
		default:
			err = setList(c, fileList)
		}
		windows.CloseHandle(c)
		if err != nil {
			return err
		}
	}
	return nil
}

// setInsideOf lists the subfolder c (opened without FILE_LIST_DIRECTORY)
// through a second no-follow handle and sets what is inside it.
func setInsideOf(c windows.Handle, parent string, depth int, budget *int) error {
	l, err := ntCreate(c, "", windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
	if err != nil {
		return fmt.Errorf("opening a subfolder to list it: %w", err)
	}
	defer windows.CloseHandle(l)
	return setInside(l, parent, depth, budget)
}

// GrantRun is step 5's grant of the run folders to the run's logon SID:
// RunList on each run folder, InList on work\in and what is already in
// it, RunList on a git transfer's folders and what is inside them
// (ForGit), and, for the runner-owned key file, key/ made with KeyList.
// secret/ is not granted here. A failure here is undone by Revoke, which
// runstart calls on every refused run.
func (r *Run) GrantRun(logon string) error {
	if !launcher.ValidLogonSID(logon) {
		return fmt.Errorf("%q is not a logon SID", logon)
	}
	svc := r.slot.service
	for _, name := range runFolders {
		if err := r.setFolder(name, RunList(svc, logon), false); err != nil {
			return err
		}
	}
	if err := r.setFolder(In, InList(svc, logon), true); err != nil {
		return err
	}
	if r.git {
		// runstart grants only once the lease's previous run is ended and
		// its job confirmed empty (runslots.Lease.EndOne before Arm): no
		// earlier command can still write while this walks.
		for _, name := range gitFolders {
			if err := r.setFolder(name, RunList(svc, logon), true); err != nil {
				return err
			}
		}
	}
	if r.key {
		h, err := r.slot.makeFolder(Key, KeyList(svc, logon))
		if err != nil {
			return fmt.Errorf("making key: %w", err)
		}
		windows.CloseHandle(h)
	}
	return nil
}

// RemoveKeyEntry is the key/ entry removal, right after the
// launcher-gone check: through one no-follow handle it checks key/ is a
// folder and not a link, sets its list to BaseList (without the logon
// SID's entry) and reads it back.
func (r *Run) RemoveKeyEntry(logon string) error {
	if !r.key {
		return errors.New("the run does not take the key file's way")
	}
	return r.setFolder(Key, BaseList(r.slot.service), false)
}

// GrantSecret is the file secret's grant, the last step before the
// program's resume: secret/ and its file get the logon SID's read. The
// file must have been written by WriteSecret, and be the only entry.
func (r *Run) GrantSecret(logon string) error {
	if !launcher.ValidLogonSID(logon) {
		return fmt.Errorf("%q is not a logon SID", logon)
	}
	if r.secret == "" {
		return errors.New("no secret file was written")
	}
	h, err := r.open(Secret, windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_LIST_DIRECTORY)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	// Through the held handle: secret/ holds exactly one entry, the file
	// WriteSecret made (the same identity), a plain file with one name.
	two := 2
	names, err := listNames(h, &two)
	if err != nil || len(names) != 1 || names[0] != r.secret {
		return errors.Join(errors.New("secret does not hold only the secret's file"), err)
	}
	f, err := ntCreate(h, r.secret, windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE, nil)
	if err != nil {
		return fmt.Errorf("opening the secret's file: %w", err)
	}
	defer windows.CloseHandle(f)
	if dir, err := plainEntry(f); err != nil || dir {
		return errors.Join(errors.New("the secret's file is not a plain file"), err)
	}
	if id, err := identityOf(f); err != nil || id != r.secretID {
		return errors.Join(errors.New("the secret's file is not the one written"), err)
	}
	sddl := SecretGranted(r.slot.service, logon)
	if err := setList(h, sddl); err != nil {
		return fmt.Errorf("secret: %w", err)
	}
	fileList, err := inherited(sddl, false)
	if err != nil {
		return err
	}
	if err := setList(f, fileList); err != nil {
		return fmt.Errorf("the secret's file: %w", err)
	}
	return nil
}

// Revoke sets every run folder, and what is in work\in, secret/ and a
// git transfer's folders, back to BaseList's entries, for a refused run
// (runstart calls it whatever GrantRun did). key/ is set back if it is
// there; its removal is Clear's. Every folder is tried; the errors are
// joined.
func (r *Run) Revoke(string) error {
	base := BaseList(r.slot.service)
	var errs []error
	for _, name := range runFolders {
		if err := r.setFolder(name, base, false); err != nil {
			errs = append(errs, err)
		}
	}
	inside := []string{In, Secret}
	if r.git {
		inside = append(inside, gitFolders...)
	}
	for _, name := range inside {
		if err := r.setFolder(name, base, true); err != nil {
			errs = append(errs, err)
		}
	}
	if r.key {
		err := r.setFolder(Key, base, false)
		if err != nil && !errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// createSD is a self-relative security descriptor owned by owner with the
// list sddl, for a creation.
func createSD(owner, sddl string) (*windows.SECURITY_DESCRIPTOR, error) {
	sd, err := windows.SecurityDescriptorFromString("O:" + owner + sddl)
	if err != nil {
		return nil, fmt.Errorf("the list %s: %w", sddl, err)
	}
	return sd, nil
}

// setList sets the object's list to sddl through its handle, without the
// system's propagation to what is inside (each object is set by the
// walks above, through no-follow handles), and reads it back.
func setList(h windows.Handle, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("the list %s: %w", sddl, err)
	}
	if err := windows.SetKernelObjectSecurity(h, windows.DACL_SECURITY_INFORMATION, sd); err != nil {
		return fmt.Errorf("setting the list: %w", err)
	}
	return checkList(h, sddl)
}

// checkList reads the object's list through its handle and compares it,
// in normal form, with sddl.
func checkList(h windows.Handle, sddl string) error {
	got, err := readList(h)
	if err != nil {
		return err
	}
	want, err := launcher.NormalList(sddl)
	if err != nil {
		return fmt.Errorf("the list %s: %w", sddl, err)
	}
	if !launcher.SameList(got, want) {
		return fmt.Errorf("the list reads back as %s", got)
	}
	return nil
}

// readList is the object's list in normal form.
func readList(h windows.Handle) (string, error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "", fmt.Errorf("reading the list: %w", err)
	}
	s := sd.String()
	if s == "" {
		return "", errors.New("the list could not be read as SDDL")
	}
	return launcher.NormalList(s)
}

// checkOwner checks the object's owner is the SID owner.
func checkOwner(h windows.Handle, owner string) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("reading the owner: %w", err)
	}
	o, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("reading the owner: %w", err)
	}
	if o == nil || o.String() != owner {
		return fmt.Errorf("owned by %v, not the service", o)
	}
	return nil
}

// attributes are the object's file attributes, read through its handle.
func attributes(h windows.Handle) (uint32, error) {
	var bi struct {
		CreationTime, LastAccessTime, LastWriteTime, ChangeTime int64
		FileAttributes                                          uint32
		_                                                       uint32
	}
	if err := windows.GetFileInformationByHandleEx(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&bi)), uint32(unsafe.Sizeof(bi))); err != nil {
		return 0, fmt.Errorf("reading the attributes: %w", err)
	}
	return bi.FileAttributes, nil
}

// isFolder checks that the handle is a folder and not a reparse point.
func isFolder(h windows.Handle) error {
	a, err := attributes(h)
	if err != nil {
		return err
	}
	if a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("it is a link (a reparse point)")
	}
	if a&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("it is not a folder")
	}
	return nil
}

// openRel opens or makes name, one part or parts joined by `\`, under
// the folder handle root one part at a time: each part before the last
// is opened never following a link and checked to be a folder, not a
// link, before the next is opened relative to it.
func openRel(root windows.Handle, name string, rights, share, disposition, opts uint32, sd *windows.SECURITY_DESCRIPTOR) (windows.Handle, error) {
	parts := strings.Split(name, `\`)
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return 0, fmt.Errorf("%q is not a plain relative name", name)
		}
	}
	dir := root
	defer func() {
		if dir != root {
			windows.CloseHandle(dir)
		}
	}()
	for i, p := range parts[:len(parts)-1] {
		h, err := ntCreate(dir, p, windows.FILE_TRAVERSE|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
		if err != nil {
			return 0, err
		}
		if dir != root {
			windows.CloseHandle(dir)
		}
		dir = h
		if err := isFolder(h); err != nil {
			return 0, fmt.Errorf("%s: %w", strings.Join(parts[:i+1], `\`), err)
		}
	}
	return ntCreate(dir, parts[len(parts)-1], rights, share, disposition, opts, sd)
}

// fileStandardInfo is FILE_STANDARD_INFO.
type fileStandardInfo struct {
	AllocationSize, EndOfFile int64
	NumberOfLinks             uint32
	DeletePending, Directory  byte
	_                         [2]byte
}

// plainEntry reports whether the entry open as h is a folder; it refuses
// a link (a reparse point), a file with more than one name (a hard link)
// and anything that is neither a plain file nor a folder.
func plainEntry(h windows.Handle) (dir bool, err error) {
	attrs, err := attributes(h)
	if err != nil {
		return false, err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false, notPlainError("an entry is a link")
	}
	if attrs&windows.FILE_ATTRIBUTE_DEVICE != 0 {
		return false, notPlainError("an entry is a device")
	}
	var si fileStandardInfo
	if err := windows.GetFileInformationByHandleEx(h, windows.FileStandardInfo, (*byte)(unsafe.Pointer(&si)), uint32(unsafe.Sizeof(si))); err != nil {
		return false, fmt.Errorf("reading an entry's links: %w", err)
	}
	dir = attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	if (si.Directory != 0) != dir {
		return false, errors.New("an entry's kind reads two ways")
	}
	if !dir && si.NumberOfLinks != 1 {
		return false, hardLinkError(si.NumberOfLinks)
	}
	return dir, nil
}

// notPlainError is plainEntry's answer for an entry it read and found
// not plain (a link, a device, a file with more than one name), as
// against a read that failed.
type notPlainError string

func (e notPlainError) Error() string { return string(e) }

// hardLinkError is plainEntry's answer for a file with more than one
// name (a hard link): the number of names.
type hardLinkError uint32

func (e hardLinkError) Error() string {
	return fmt.Sprintf("a file has %d names (a hard link)", uint32(e))
}

// isNotPlain says err is plainEntry's finding that the entry is not
// plain, not a failed read.
func isNotPlain(err error) bool {
	var e notPlainError
	var l hardLinkError
	return errors.As(err, &e) || errors.As(err, &l)
}

// isHardLink says err is plainEntry's finding that the entry is a file
// with more than one name.
func isHardLink(err error) bool {
	var l hardLinkError
	return errors.As(err, &l)
}

// ntCreate opens or makes name relative to the folder handle root (the
// folder itself when name is ""), never following a link
// (FILE_OPEN_REPARSE_POINT), with sd for a creation; with SYNCHRONIZE in
// rights the handle does synchronous I/O.
func ntCreate(root windows.Handle, name string, rights, share, disposition, opts uint32, sd *windows.SECURITY_DESCRIPTOR) (windows.Handle, error) {
	n, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: root, ObjectName: n, SecurityDescriptor: sd}
	oa.Length = uint32(unsafe.Sizeof(oa))
	// No FILE_OPEN_FOR_BACKUP_INTENT: a caller holding the backup or
	// restore privilege enabled would pass every list with it. What the
	// service reaches is what the lists grant it.
	opts |= windows.FILE_OPEN_REPARSE_POINT
	if rights&windows.SYNCHRONIZE != 0 {
		// Synchronous I/O needs SYNCHRONIZE; the opens that delete or
		// confirm a delete ask without it, which an object whose own list
		// names nobody does not grant (its parent's delete right does
		// the delete).
		opts |= windows.FILE_SYNCHRONOUS_IO_NONALERT
	}
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	if err := windows.NtCreateFile(&h, rights, &oa, &iosb, nil, windows.FILE_ATTRIBUTE_NORMAL, share, disposition, opts, 0, 0); err != nil {
		return 0, err
	}
	return h, nil
}

// errTooMany: a listing found more entries than its budget.
var errTooMany = errors.New("more entries than allowed")

// listNames reads the names in the folder h (opened with
// FILE_LIST_DIRECTORY), but "." and "..", taking one from budget for
// each; past the budget it stops with errTooMany, and returns the names
// it read up to then.
func listNames(h windows.Handle, budget *int) ([]string, error) {
	var names []string
	buf := make([]uint64, 8192) // 64 KiB, 8-byte aligned
	b := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), 8*len(buf))
	for class := uint32(windows.FileFullDirectoryRestartInfo); ; class = windows.FileFullDirectoryInfo {
		err := windows.GetFileInformationByHandleEx(h, class, &b[0], uint32(len(b)))
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			return names, nil
		}
		if err != nil {
			return nil, fmt.Errorf("listing a folder: %w", err)
		}
		for off := 0; ; {
			// FILE_FULL_DIR_INFO: NextEntryOffset (0), FileNameLength
			// (60), FileName (68).
			next := *(*uint32)(unsafe.Pointer(&b[off]))
			n := *(*uint32)(unsafe.Pointer(&b[off+60]))
			name := windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&b[off+68])), n/2))
			if name != "." && name != ".." {
				if *budget--; *budget < 0 {
					return names, errTooMany
				}
				names = append(names, name)
			}
			if next == 0 {
				break
			}
			off += int(next)
		}
	}
}
