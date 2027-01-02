//go:build windows

package runner

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// runnerRights is every account right a runner must hold, and the only
// ones (AGENT-SEPARATE-ACCOUNT §3): the batch sign-in right, through
// which the service's LogonUser starts a run, and the denies of console
// (the owner's a on Ground Control #22440), RDP and network sign-in.
// Sorted. Unexported, so nothing can change it.
var runnerRights = []string{
	"SeBatchLogonRight",
	"SeDenyInteractiveLogonRight",
	"SeDenyNetworkLogonRight",
	"SeDenyRemoteInteractiveLogonRight",
}

// userListKey holds the accounts hidden from the sign-in screen.
const userListKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList`

const (
	ufScript           = 0x0001
	ufAccountDisable   = 0x0002
	ufLockout          = 0x0010 // can be cleared, never set
	ufDontExpirePasswd = 0x10000
	userPrivUser       = 1
	nerrGroupExists    = 2223 // NERR_GroupExists: a global group has the name
	nerrUserExists     = 2224
	// NetUserAdd also answers with Windows errors for a name already
	// taken: a local group (alias) has it (ERROR_ALIAS_EXISTS, measured
	// on windows-2025: 1379), or a user or global group (1316, 1318).
	errorUserExists    = 1316
	errorGroupExists   = 1318
	errorAliasExists   = 1379
	nerrUserNotFound   = 2221
	nerrPasswordPolicy = 2245 // NERR_PasswordTooShort: the password does not meet the policy

	policyLookupNames   = 0x00000800
	policyViewLocal     = 0x00000001
	statusNoMoreEntries = 0x8000001A
	policyCreateAccount = 0x00000010

	statusObjectNameNotFound = 0xC0000034

	lgIncludeIndirect = 1

	// OSVERSIONINFOEX.wProductType: only these two are allowed.
	verNTWorkstation      = 1
	verNTDomainController = 2
	verNTServer           = 3
)

// ErrDomainController is returned on a domain controller, and on any
// computer whose product type is not a workstation or a server (a failed
// read included); the error wrapping it says which. On a domain
// controller the account calls act on the domain's directory, so a
// runner would be a domain account valid on every computer of the
// domain, and two domain controllers with the same pairing name would
// share one. Runners are not supported there.
var ErrDomainController = errors.New("runner accounts are supported only on a workstation or a member or standalone server")

// productType reads this computer's product type; a variable so the
// domain-controller gate can be tested.
var productType = func() byte { return windows.RtlGetVersion().ProductType }

// refuseDomainController allows only a workstation or a member or
// standalone server. A domain controller (2), and any other value (a
// version read that failed leaves 0), is refused.
func refuseDomainController() error {
	switch pt := productType(); pt {
	case verNTWorkstation, verNTServer:
		return nil
	case verNTDomainController:
		return fmt.Errorf("%w (this computer is a domain controller)", ErrDomainController)
	default:
		return fmt.Errorf("%w (this computer's product type is %d)", ErrDomainController, pt)
	}
}

// enabledFlags are an account's flags with it enabled and unlocked.
func enabledFlags(f uint32) uint32 { return f &^ (ufAccountDisable | ufLockout) }

// disabledFlags are an account's flags with it disabled. The lockout
// flag is cleared, never set (NetUserSetInfo refuses to set it).
func disabledFlags(f uint32) uint32 { return (f | ufAccountDisable) &^ ufLockout }

var (
	modnetapi32                  = windows.NewLazySystemDLL("netapi32.dll")
	procNetUserAdd               = modnetapi32.NewProc("NetUserAdd")
	procNetUserDel               = modnetapi32.NewProc("NetUserDel")
	procNetUserGetInfo           = modnetapi32.NewProc("NetUserGetInfo")
	procNetUserSetInfo           = modnetapi32.NewProc("NetUserSetInfo")
	procNetUserGetLocalGroups    = modnetapi32.NewProc("NetUserGetLocalGroups")
	procNetAPIBufferFree         = modnetapi32.NewProc("NetApiBufferFree")
	modadvapi32                  = windows.NewLazySystemDLL("advapi32.dll")
	procLsaOpenPolicy            = modadvapi32.NewProc("LsaOpenPolicy")
	procLsaClose                 = modadvapi32.NewProc("LsaClose")
	procLsaFreeMemory            = modadvapi32.NewProc("LsaFreeMemory")
	procLsaAddAccountRights      = modadvapi32.NewProc("LsaAddAccountRights")
	procLsaRemoveAccountRights   = modadvapi32.NewProc("LsaRemoveAccountRights")
	procLsaEnumAccountRights     = modadvapi32.NewProc("LsaEnumerateAccountRights")
	procLsaEnumAccountsWithRight = modadvapi32.NewProc("LsaEnumerateAccountsWithUserRight")
)

// userInfo1 is USER_INFO_1.
type userInfo1 struct {
	name, password *uint16
	passwordAge    uint32
	priv           uint32
	homeDir        *uint16
	comment        *uint16
	flags          uint32
	scriptPath     *uint16
}

// userInfo23 is USER_INFO_23: a local account's flags and SID, read from
// the local account database only (never a domain or a group).
type userInfo23 struct {
	name, fullName, comment *uint16
	flags                   uint32
	sid                     *windows.SID
}

// userInfo1008 is USER_INFO_1008, the flags alone.
type userInfo1008 struct {
	flags uint32
}

// lsaUnicode is LSA_UNICODE_STRING.
type lsaUnicode struct {
	Length, MaximumLength uint16
	Buffer                *uint16
}

// Account is a runner account that exists.
type Account struct {
	Name string
	SID  *windows.SID
}

// Create makes pairing n's runner in slot: a standard local user whose
// password never expires, hidden from the sign-in screen, holding exactly
// the runner rights. It is made disabled and enabled only after it reads
// back as specified. It returns the account and its password, a random
// one that meets the computer's password policy; the caller wipes it
// after use.
//
// An existing local user or group of that name is never adopted
// (ErrExists), and Create then removes nothing: Remove is never called
// after ErrExists, nor for a name taken by a hash collision, since the
// account there is not one this package made. On any other failure what
// Create made is removed, and if that removal fails too, both errors
// are returned.
func Create(n string, slot int) (*Account, []byte, error) {
	name, err := Name(n, slot)
	if err != nil {
		return nil, nil, err
	}
	if err := refuseDomainController(); err != nil {
		return nil, nil, err
	}
	pw, err := newPassword()
	if err != nil {
		return nil, nil, err
	}
	if err := netUserAdd(name, pw); err != nil {
		wipe(pw)
		return nil, nil, err
	}
	// The SID it was made with, read at once. Nothing more is done to an
	// account whose SID can't be read: it is left, disabled as made, and
	// reported. Otherwise every later step, and the removal of a
	// half-made one, is bound to that SID.
	made, there, serr := localUser(name)
	if serr != nil || !there {
		wipe(pw)
		why := "its name no longer finds a local user"
		if serr != nil {
			why = serr.Error()
		}
		return nil, nil, &HalfMadeError{Err: fmt.Errorf("runner %s was made, but its SID could not be read (%s)", name, why), Name: name,
			Remove: errors.New("it is not removed, since which account has its name is not known; it is left disabled")}
	}
	acct, err := setUp(name, made)
	if err != nil {
		wipe(pw)
		deleted, rerr := removeByName(name, made.sid)
		if rerr != nil {
			return nil, nil, &HalfMadeError{Err: err, Name: name, Remove: rerr}
		}
		if deleted != nil {
			if e := removeAllRights(deleted); e != nil {
				return nil, nil, &HalfMadeError{Err: err, Name: name, Deleted: true,
					Remove: fmt.Errorf("it is deleted, but its rights could not all be taken off its SID %s: %w", deleted, e)}
			}
		}
		return nil, nil, err
	}
	return acct, pw, nil
}

// stillMade checks that name is still the local user made with sid,
// before and after each step setUp makes by name.
func stillMade(name string, sid *windows.SID) error {
	info, found, err := localUser(name)
	switch {
	case err != nil:
		return fmt.Errorf("runner %s could not be read again: %w", name, err)
	case !found:
		return fmt.Errorf("runner %s is no longer there", name)
	case !info.sid.Equals(sid):
		return fmt.Errorf("runner %s is no longer the account made (its SID changed from %s to %s)", name, sid, info.sid)
	}
	return nil
}

// setUp gives a new, disabled account its rights and hides it, reads it
// back, enables it, and reads it back again.
func setUp(name string, info localUserInfo) (*Account, error) {
	if err := addRights(info.sid, runnerRights); err != nil {
		return nil, err
	}
	if err := stillMade(name, info.sid); err != nil {
		return nil, err
	}
	if err := hide(name); err != nil {
		return nil, err
	}
	r, err := Check(name)
	if err != nil {
		return nil, err
	}
	// The read-back was by name: it read the account made only if the
	// name still has its SID now.
	if err := stillMade(name, info.sid); err != nil {
		return nil, err
	}
	if !r.Disabled {
		return nil, fmt.Errorf("runner %s was enabled before its read-back", name)
	}
	r.Disabled = false
	if p := r.Problems(); len(p) > 0 {
		return nil, fmt.Errorf("runner %s read back wrong: %v", name, p)
	}
	if err := stillMade(name, info.sid); err != nil {
		return nil, err
	}
	if err := setFlags(name, enabledFlags(info.flags)); err != nil {
		return nil, err
	}
	r, err = Check(name)
	if err == nil && len(r.Problems()) > 0 {
		err = fmt.Errorf("runner %s read back wrong after it was enabled: %v", name, r.Problems())
	}
	if err == nil {
		err = stillMade(name, info.sid)
	}
	if err != nil {
		// Disabled again before anything else, so a failed cleanup
		// never leaves it enabled; by name, so only while the name still
		// has its SID.
		if serr := stillMade(name, info.sid); serr != nil {
			return nil, errors.Join(err, fmt.Errorf("runner %s is not disabled again: %w", name, serr))
		}
		if derr := setFlags(name, disabledFlags(info.flags)); derr != nil {
			return nil, errors.Join(err, fmt.Errorf("disabling runner %s again: %w", name, derr))
		}
		return nil, err
	}
	return &Account{Name: name, SID: info.sid}, nil
}

// Remove removes pairing n's runner in slot: it disables the account,
// then removes its entry in the sign-in screen's hidden list, the
// account, and then its account rights, by its SID. A runner that is not
// there is not an error. Only a local user is touched: a local group or a domain account
// of that name is left alone.
//
// For callers: call Remove only for a runner this install made.
// Never call it after Create returned ErrExists, nor for a name that a
// hash collision gave to an account this install did not make: that
// account is not this package's to remove.
//
// The account is disabled first and its rights go last, after it is
// deleted, so a failure part way leaves a disabled account with every
// denied sign-in (never an enabled one without its denies); a failure
// after the delete leaves rights on a SID that names no account, which
// RemoveAllRights takes off.
func Remove(n string, slot int) error {
	name, err := Name(n, slot)
	if err != nil {
		return err
	}
	if err := refuseDomainController(); err != nil {
		return err
	}
	deleted, err := removeByName(name, nil)
	if err != nil || deleted == nil {
		return err
	}
	if err := removeAllRights(deleted); err != nil {
		return fmt.Errorf("runner %s is deleted, but its rights could not all be taken off its SID %s: %w", name, deleted, err)
	}
	return nil
}

// RemoveMade is Remove for the account Create made, by the SID Create
// returned, without the rights: it removes the runner only while its
// name has that SID, checked before each change and again just before
// the account is deleted. One under another SID is left as it is, with
// an error (ErrNotMade); a name that is gone takes only the hidden
// list's entry off. The caller looks the SID up after it, and takes the
// rights off with RemoveAllRights only if it names no account: an
// account renamed meanwhile keeps them.
func RemoveMade(n string, slot int, sid *windows.SID) error {
	if sid == nil || !sid.IsValid() {
		return fmt.Errorf("%w: no SID to remove it by", ErrNotMade)
	}
	name, err := Name(n, slot)
	if err != nil {
		return err
	}
	if err := refuseDomainController(); err != nil {
		return err
	}
	_, err = removeByName(name, sid)
	return err
}

// HalfMadeError is Create's failure after it made the account, when its
// own removal of that half-made account failed too: Err is why Create
// failed, Remove why the account is left (disabled, as Remove leaves it),
// or, with Deleted, why rights are left on the SID of the account it
// deleted.
type HalfMadeError struct {
	Err     error
	Name    string
	Remove  error
	Deleted bool
}

func (e *HalfMadeError) Error() string {
	return fmt.Sprintf("%v; removing the half-made runner %s: %v", e.Err, e.Name, e.Remove)
}

func (e *HalfMadeError) Unwrap() []error { return []error{e.Err, e.Remove} }

// ErrNotMade: the runner's name has another SID than the account Create
// made, so it is not this install's to remove; it is left as it is.
var ErrNotMade = errors.New("the account under the runner's name is not the one made")

// removeByName removes the runner name, without its rights; with made,
// only while the name has that SID. It returns the SID of the account it
// deleted, or nil when the name was gone.
func removeByName(name string, made *windows.SID) (*windows.SID, error) {
	same := func(info localUserInfo, found bool) error {
		if made != nil && found && !info.sid.Equals(made) {
			return fmt.Errorf("%w: %s has the SID %s, not %s; it is left as it is", ErrNotMade, name, info.sid, made)
		}
		return nil
	}
	info, found, err := localUser(name)
	if err != nil {
		return nil, fmt.Errorf("removing runner %s: %w", name, err)
	}
	if err := same(info, found); err != nil {
		return nil, err
	}
	if found {
		if err := setFlags(name, disabledFlags(info.flags)); err != nil {
			return nil, fmt.Errorf("removing runner %s: disabling it first (nothing else changed): %w", name, err)
		}
	}
	if err := unhide(name); err != nil {
		if found {
			return nil, fmt.Errorf("%w (the account remains, disabled)", err)
		}
		return nil, err
	}
	if found {
		// Checked again just before it is deleted, which goes by name.
		if made != nil {
			again, there, err := localUser(name)
			if err != nil {
				return nil, fmt.Errorf("removing runner %s: %w (the account remains, disabled)", name, err)
			}
			if err := same(again, there); err != nil {
				return nil, err
			}
			if !there {
				return nil, nil
			}
		}
		if err := netUserDel(name); err != nil {
			return nil, fmt.Errorf("%w (the account remains, disabled, with its rights)", err)
		}
		// Its rights go after it, by its SID (the caller's): an account
		// that stays keeps its denied sign-ins.
		return info.sid, nil
	}
	return nil, nil
}

// Report is what Check read about a runner account.
type Report struct {
	Name                 string
	Exists               bool
	PasswordNeverExpires bool
	Disabled             bool
	Hidden               bool
	Rights               []string // sorted
	Administrator        bool     // a member of Administrators, directly or not
}

// Problems lists how r differs from a runner as specified; none means it
// is as specified.
func (r Report) Problems() []string {
	if !r.Exists {
		return []string{"the account does not exist"}
	}
	var p []string
	if !r.PasswordNeverExpires {
		p = append(p, "its password expires")
	}
	if r.Disabled {
		p = append(p, "it is disabled")
	}
	if !r.Hidden {
		p = append(p, "it is shown on the sign-in screen")
	}
	if r.Administrator {
		p = append(p, "it is an administrator")
	}
	if !slices.Equal(r.Rights, runnerRights) {
		p = append(p, fmt.Sprintf("its account rights are %v, not %v", r.Rights, runnerRights))
	}
	return p
}

// Check reads back runner account name, a local user only. It needs an
// administrator: the service cannot read account rights
// (AGENT-SEPARATE-ACCOUNT §3).
func Check(name string) (Report, error) {
	r := Report{Name: name}
	if err := refuseDomainController(); err != nil {
		return r, err
	}
	info, found, err := localUser(name)
	if err != nil || !found {
		return r, err
	}
	r.Exists = true
	r.PasswordNeverExpires = info.flags&ufDontExpirePasswd != 0
	r.Disabled = info.flags&ufAccountDisable != 0
	if r.Hidden, err = hidden(name); err != nil {
		return r, err
	}
	if r.Rights, err = rights(info.sid); err != nil {
		return r, err
	}
	sort.Strings(r.Rights)
	if r.Administrator, err = IsAdministrator(name); err != nil {
		return r, err
	}
	return r, nil
}

// passwordClasses are the character classes of a runner's password: one
// of each meets Windows' complexity rule, which asks for three of the
// four. 32 characters meet a policy minimum of up to 32 (the setting
// goes to 14, or to 128 with the relaxed limit); a longer minimum fails
// NetUserAdd, and the runner is not made.
var passwordClasses = []string{
	"ABCDEFGHJKLMNPQRSTUVWXYZ",
	"abcdefghijkmnopqrstuvwxyz",
	"23456789",
	"!#%+-=?@^_~",
}

const passwordLength = 32

// newPassword is a random password of passwordLength characters, at least
// one from each class, the rest from all of them, in random order.
func newPassword() ([]byte, error) {
	all := ""
	for _, c := range passwordClasses {
		all += c
	}
	pw := make([]byte, passwordLength)
	for i := range pw {
		set := all
		if i < len(passwordClasses) {
			set = passwordClasses[i]
		}
		k, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			wipe(pw)
			return nil, fmt.Errorf("random password: %w", err)
		}
		pw[i] = set[k.Int64()]
	}
	if err := shuffle(pw); err != nil {
		wipe(pw)
		return nil, err
	}
	return pw, nil
}

// shuffle is a Fisher-Yates shuffle with crypto/rand.
func shuffle(b []byte) error {
	for i := len(b) - 1; i > 0; i-- {
		k, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return fmt.Errorf("random password: %w", err)
		}
		j := int(k.Int64())
		b[i], b[j] = b[j], b[i]
	}
	return nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func wipe16(b []uint16) {
	for i := range b {
		b[i] = 0
	}
}

// utf16Password converts an ASCII password to a NUL-terminated UTF-16
// buffer, without a string (so the caller can wipe it).
func utf16Password(pw []byte) []uint16 {
	u := make([]uint16, len(pw)+1)
	for i, c := range pw {
		u[i] = uint16(c)
	}
	return u
}

// netUserAdd makes the account disabled, with no comment (a comment
// would be new text members see; none is approved).
func netUserAdd(name string, pw []byte) error {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	p := utf16Password(pw)
	defer wipe16(p)
	info := userInfo1{name: n, password: &p[0], priv: userPrivUser, flags: ufScript | ufDontExpirePasswd | ufAccountDisable}
	var parm uint32
	r, _, _ := procNetUserAdd.Call(0, 1, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&parm)))
	switch uint32(r) {
	case 0:
		return nil
	case nerrUserExists, nerrGroupExists, errorUserExists, errorGroupExists, errorAliasExists:
		return fmt.Errorf("%s: %w", name, ErrExists)
	case nerrPasswordPolicy:
		return fmt.Errorf("making runner %s: the computer's password policy refused a random %d-character password (NERR %d)", name, passwordLength, r)
	default:
		return fmt.Errorf("making runner %s: NetUserAdd: %w (parameter %d)", name, windows.Errno(r), parm)
	}
}

func netUserDel(name string) error {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	r, _, _ := procNetUserDel.Call(0, uintptr(unsafe.Pointer(n)))
	if uint32(r) != 0 && uint32(r) != nerrUserNotFound {
		return fmt.Errorf("removing runner %s: NetUserDel: %w", name, windows.Errno(r))
	}
	return nil
}

// localUserInfo is what localUser reads.
type localUserInfo struct {
	flags uint32
	sid   *windows.SID
}

// localUser reads name from this computer's local account database: a
// local user only, never a group or a domain account of that name.
func localUser(name string) (localUserInfo, bool, error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return localUserInfo{}, false, err
	}
	var buf *userInfo23
	r, _, _ := procNetUserGetInfo.Call(0, uintptr(unsafe.Pointer(n)), 23, uintptr(unsafe.Pointer(&buf)))
	if uint32(r) == nerrUserNotFound {
		return localUserInfo{}, false, nil
	}
	if uint32(r) != 0 {
		return localUserInfo{}, false, fmt.Errorf("reading local user %s: NetUserGetInfo: %w", name, windows.Errno(r))
	}
	defer procNetAPIBufferFree.Call(uintptr(unsafe.Pointer(buf)))
	if buf.sid == nil || !buf.sid.IsValid() {
		return localUserInfo{}, false, fmt.Errorf("reading local user %s: no SID", name)
	}
	sid, err := buf.sid.Copy()
	if err != nil {
		return localUserInfo{}, false, err
	}
	return localUserInfo{flags: buf.flags, sid: sid}, true, nil
}

// LocalSID is the SID of pairing n's runner in slot, read from this
// computer's local account database only (NetUserGetInfo level 23): a
// group, or a domain account of the same name, is never taken for it.
// ok is false when there is no such local user. On a domain controller,
// whose accounts are the domain's, it is refused (ErrDomainController),
// as Create is.
func LocalSID(n string, slot int) (sid *windows.SID, ok bool, err error) {
	if err := refuseDomainController(); err != nil {
		return nil, false, err
	}
	name, err := Name(n, slot)
	if err != nil {
		return nil, false, err
	}
	u, ok, err := localUser(name)
	if err != nil || !ok {
		return nil, ok, err
	}
	return u.sid, true, nil
}

// setFlags sets the account's USER_INFO_1008 flags (enabling or
// disabling it).
func setFlags(name string, flags uint32) error {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	info := userInfo1008{flags: flags}
	var parm uint32
	r, _, _ := procNetUserSetInfo.Call(0, uintptr(unsafe.Pointer(n)), 1008, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&parm)))
	if uint32(r) != 0 {
		return fmt.Errorf("setting runner %s's flags: NetUserSetInfo: %w", name, windows.Errno(r))
	}
	return nil
}

// IsAdministrator reports whether name is in Administrators, directly or
// through another group, by the group's SID (its name is localized). The
// installer uses it for the member (internal/install).
func IsAdministrator(name string) (bool, error) {
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false, err
	}
	groups, err := LocalGroups(name)
	if err != nil {
		return false, err
	}
	for _, sid := range groups {
		if sid.Equals(admins) {
			return true, nil
		}
	}
	return false, nil
}

// LocalGroups is the SIDs of the local groups name is in, directly or
// through another group. Any error is returned, never a partial list.
func LocalGroups(name string) ([]*windows.SID, error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	var buf *uint16 // LOCALGROUP_USERS_INFO_0: one *uint16 each
	var read, total uint32
	r, _, _ := procNetUserGetLocalGroups.Call(0, uintptr(unsafe.Pointer(n)), 0, lgIncludeIndirect,
		uintptr(unsafe.Pointer(&buf)), 0xFFFFFFFF, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)))
	if uint32(r) != 0 {
		return nil, fmt.Errorf("reading %s's groups: NetUserGetLocalGroups: %w", name, windows.Errno(r))
	}
	if buf == nil {
		return nil, nil
	}
	defer procNetAPIBufferFree.Call(uintptr(unsafe.Pointer(buf)))
	if read != total {
		return nil, fmt.Errorf("reading %s's groups: %d of %d read", name, read, total)
	}
	var out []*windows.SID
	for _, g := range unsafe.Slice((**uint16)(unsafe.Pointer(buf)), read) {
		sid, _, _, err := windows.LookupSID("", windows.UTF16PtrToString(g))
		if err != nil {
			return nil, fmt.Errorf("looking up group %s: %w", windows.UTF16PtrToString(g), err)
		}
		out = append(out, sid)
	}
	return out, nil
}

// RefuseDomainController is refuseDomainController, for the installer's
// member check: a domain controller has no local accounts of its own, so
// no member can be a local standard account there.
func RefuseDomainController() error { return refuseDomainController() }

// Rights is the account rights and privileges the LSA policy gives sid
// itself (not through its groups); none when it has no LSA account.
func Rights(sid *windows.SID) ([]string, error) { return rights(sid) }

// AddRights grants sid the named account rights or privileges through
// the LSA policy, for the installer's grant to a service's account. A
// failure before any right was written (the policy could not be opened)
// is ErrRightsNotWritten; any other may have written some.
func AddRights(sid *windows.SID, names []string) error { return addRights(sid, names) }

// ErrRightsNotWritten: AddRights failed before it wrote any right.
var ErrRightsNotWritten = errors.New("no right was written")

// RemoveAllRights removes every account right sid holds through the LSA
// policy, and its LSA account object; none held is not an error.
func RemoveAllRights(sid *windows.SID) error { return removeAllRights(sid) }

// RemoveRights removes the named account rights from sid through the LSA
// policy, and no other; a right sid doesn't hold is not an error.
func RemoveRights(sid *windows.SID, names []string) error { return removeRights(sid, names) }
func hide(name string) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, userListKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("hiding runner %s: %w", name, err)
	}
	defer k.Close()
	if err := k.SetDWordValue(name, 0); err != nil {
		return fmt.Errorf("hiding runner %s: %w", name, err)
	}
	return nil
}

func unhide(name string) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, userListKey, registry.SET_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("unhiding runner %s: %w", name, err)
	}
	defer k.Close()
	if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return fmt.Errorf("unhiding runner %s: %w", name, err)
	}
	return nil
}

// Hidden reports whether name is on the sign-in screen's list of hidden
// accounts.
func Hidden(name string) (bool, error) { return hidden(name) }

func hidden(name string) (bool, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, userListKey, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return v == 0, nil
}

// lsaPolicy opens the local LSA policy with access.
func lsaPolicy(access uint32) (uintptr, error) {
	var attrs [12]uintptr // LSA_OBJECT_ATTRIBUTES, zeroed
	var policy uintptr
	if st, _, _ := procLsaOpenPolicy.Call(0, uintptr(unsafe.Pointer(&attrs[0])), uintptr(access), uintptr(unsafe.Pointer(&policy))); uint32(st) != 0 {
		return 0, fmt.Errorf("LsaOpenPolicy: NTSTATUS %#x", uint32(st))
	}
	return policy, nil
}

func addRights(sid *windows.SID, names []string) error {
	list := make([]lsaUnicode, 0, len(names))
	for _, right := range names {
		u, err := windows.UTF16FromString(right)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrRightsNotWritten, err)
		}
		list = append(list, lsaUnicode{Length: uint16(2 * (len(u) - 1)), MaximumLength: uint16(2 * len(u)), Buffer: &u[0]})
	}
	policy, err := lsaPolicy(policyLookupNames | policyCreateAccount)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRightsNotWritten, err)
	}
	defer procLsaClose.Call(policy)
	for i := range list {
		if st, _, _ := procLsaAddAccountRights.Call(policy, uintptr(unsafe.Pointer(sid)), uintptr(unsafe.Pointer(&list[i])), 1); uint32(st) != 0 {
			return fmt.Errorf("granting %s: NTSTATUS %#x", names[i], uint32(st))
		}
	}
	return nil
}

// removeAllRights removes every account right sid holds, and its LSA
// account object.
func removeAllRights(sid *windows.SID) error {
	policy, err := lsaPolicy(policyLookupNames)
	if err != nil {
		return err
	}
	defer procLsaClose.Call(policy)
	st, _, _ := procLsaRemoveAccountRights.Call(policy, uintptr(unsafe.Pointer(sid)), 1, 0, 0)
	if uint32(st) != 0 && uint32(st) != statusObjectNameNotFound {
		return fmt.Errorf("removing account rights: NTSTATUS %#x", uint32(st))
	}
	return nil
}

// removeRights removes the named rights from sid, one call for all of
// them (LsaRemoveAccountRights with AllRights false).
func removeRights(sid *windows.SID, names []string) error {
	policy, err := lsaPolicy(policyLookupNames)
	if err != nil {
		return err
	}
	defer procLsaClose.Call(policy)
	list := make([]lsaUnicode, 0, len(names))
	for _, right := range names {
		u, err := windows.UTF16FromString(right)
		if err != nil {
			return err
		}
		list = append(list, lsaUnicode{Length: uint16(2 * (len(u) - 1)), MaximumLength: uint16(2 * len(u)), Buffer: &u[0]})
	}
	if len(list) == 0 {
		return nil
	}
	st, _, _ := procLsaRemoveAccountRights.Call(policy, uintptr(unsafe.Pointer(sid)), 0, uintptr(unsafe.Pointer(&list[0])), uintptr(len(list)))
	if uint32(st) != 0 && uint32(st) != statusObjectNameNotFound {
		return fmt.Errorf("removing %s: NTSTATUS %#x", strings.Join(names, ", "), uint32(st))
	}
	return nil
}

func rights(sid *windows.SID) ([]string, error) {
	policy, err := lsaPolicy(policyLookupNames)
	if err != nil {
		return nil, err
	}
	defer procLsaClose.Call(policy)
	var list *lsaUnicode
	var n uint32
	st, _, _ := procLsaEnumAccountRights.Call(policy, uintptr(unsafe.Pointer(sid)), uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&n)))
	if uint32(st) == statusObjectNameNotFound {
		return nil, nil
	}
	if uint32(st) != 0 {
		return nil, fmt.Errorf("reading account rights: NTSTATUS %#x", uint32(st))
	}
	defer procLsaFreeMemory.Call(uintptr(unsafe.Pointer(list)))
	var out []string
	for _, s := range unsafe.Slice(list, n) {
		out = append(out, windows.UTF16ToString(unsafe.Slice(s.Buffer, s.Length/2)))
	}
	return out, nil
}

// SetNewPassword gives pairing n's runner in slot, the local user with
// SID sid, a new random password and returns it; the caller wipes it
// after use. The account is changed only while its name has that SID:
// checked before the change and again after it (an account found
// changed after it is reported, its new password not returned).
func SetNewPassword(n string, slot int, sid *windows.SID) ([]byte, error) {
	name, err := Name(n, slot)
	if err != nil {
		return nil, err
	}
	if err := refuseDomainController(); err != nil {
		return nil, err
	}
	if err := stillMade(name, sid); err != nil {
		return nil, err
	}
	pw, err := newPassword()
	if err != nil {
		return nil, err
	}
	if err := netUserSetPassword(name, pw); err != nil {
		wipe(pw)
		return nil, err
	}
	if err := stillMade(name, sid); err != nil {
		wipe(pw)
		return nil, fmt.Errorf("after its password was set: %w", err)
	}
	return pw, nil
}

// netUserSetPassword sets the account's password (USER_INFO_1003).
func netUserSetPassword(name string, pw []byte) error {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	p := utf16Password(pw)
	defer wipe16(p)
	info := struct{ password *uint16 }{&p[0]}
	var parm uint32
	r, _, _ := procNetUserSetInfo.Call(0, uintptr(unsafe.Pointer(n)), 1003, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&parm)))
	switch uint32(r) {
	case 0:
		return nil
	case nerrPasswordPolicy:
		return fmt.Errorf("setting runner %s's password: the computer's password policy refused a random %d-character password (NERR %d)", name, passwordLength, r)
	}
	return fmt.Errorf("setting runner %s's password: NetUserSetInfo: %w", name, windows.Errno(r))
}

// RightHolders is the SIDs the LSA policy gives the named right or
// privilege directly; none is not an error.
func RightHolders(right string) ([]*windows.SID, error) {
	u, err := windows.UTF16FromString(right)
	if err != nil {
		return nil, err
	}
	name := lsaUnicode{Length: uint16(2 * (len(u) - 1)), MaximumLength: uint16(2 * len(u)), Buffer: &u[0]}
	policy, err := lsaPolicy(policyLookupNames | policyViewLocal)
	if err != nil {
		return nil, err
	}
	defer procLsaClose.Call(policy)
	var list *windows.SID // LSA_ENUMERATION_INFORMATION: one PSID each
	var n uint32
	st, _, _ := procLsaEnumAccountsWithRight.Call(policy, uintptr(unsafe.Pointer(&name)), uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&n)))
	if uint32(st) == statusNoMoreEntries {
		return nil, nil
	}
	if uint32(st) != 0 {
		return nil, fmt.Errorf("reading the holders of %s: NTSTATUS %#x", right, uint32(st))
	}
	defer procLsaFreeMemory.Call(uintptr(unsafe.Pointer(list)))
	var out []*windows.SID
	for _, p := range unsafe.Slice((**windows.SID)(unsafe.Pointer(list)), n) {
		c, err := p.Copy()
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// userInfo24 is USER_INFO_24.
type userInfo24 struct {
	internetIdentity int32
	flags            uint32
	providerName     *uint16
	principalName    *uint16
	sid              *windows.SID
}

// MicrosoftAccountLinked reports whether the local user of that name is
// linked to a Microsoft account (NetUserGetInfo level 24). Only that flag
// is read: for a user that isn't linked, Windows says the other fields
// are to be ignored, its SID too; the caller ties the name to the SID.
// The account's address is never read.
func MicrosoftAccountLinked(user string) (bool, error) {
	n, err := windows.UTF16PtrFromString(user)
	if err != nil {
		return false, err
	}
	var buf *userInfo24
	r, _, _ := procNetUserGetInfo.Call(0, uintptr(unsafe.Pointer(n)), 24, uintptr(unsafe.Pointer(&buf)))
	if r != 0 {
		return false, fmt.Errorf("reading a local user: NetUserGetInfo: %w", windows.Errno(r))
	}
	defer procNetAPIBufferFree.Call(uintptr(unsafe.Pointer(buf)))
	return buf.internetIdentity != 0, nil
}
