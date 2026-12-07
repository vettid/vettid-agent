//go:build windows

package runner

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// The account rights a runner holds (AGENT-SEPARATE-ACCOUNT §3): the
// batch sign-in right, through which the service's LogonUser starts a
// run, and the denies of console (the owner's a on Ground Control
// #22440), RDP and network sign-in.
const (
	rightBatch      = "SeBatchLogonRight"
	rightDenyLocal  = "SeDenyInteractiveLogonRight"
	rightDenyRemote = "SeDenyRemoteInteractiveLogonRight"
	rightDenyNet    = "SeDenyNetworkLogonRight"
)

// Rights is every account right a runner must hold, and the only ones.
var Rights = []string{rightBatch, rightDenyLocal, rightDenyNet, rightDenyRemote}

// userListKey holds the accounts hidden from the sign-in screen.
const userListKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList`

const (
	ufScript           = 0x0001
	ufDontExpirePasswd = 0x10000
	userPrivUser       = 1
	nerrUserExists     = 2224
	nerrUserNotFound   = 2221
	nerrPasswordPolicy = 2245 // NERR_PasswordTooShort: the password does not meet the policy

	policyLookupNames   = 0x00000800
	policyCreateAccount = 0x00000010

	statusObjectNameNotFound = 0xC0000034

	lgIncludeIndirect = 1
)

var (
	modnetapi32                = windows.NewLazySystemDLL("netapi32.dll")
	procNetUserAdd             = modnetapi32.NewProc("NetUserAdd")
	procNetUserDel             = modnetapi32.NewProc("NetUserDel")
	procNetUserGetInfo         = modnetapi32.NewProc("NetUserGetInfo")
	procNetUserGetLocalGroups  = modnetapi32.NewProc("NetUserGetLocalGroups")
	procNetAPIBufferFree       = modnetapi32.NewProc("NetApiBufferFree")
	modadvapi32                = windows.NewLazySystemDLL("advapi32.dll")
	procLsaOpenPolicy          = modadvapi32.NewProc("LsaOpenPolicy")
	procLsaClose               = modadvapi32.NewProc("LsaClose")
	procLsaFreeMemory          = modadvapi32.NewProc("LsaFreeMemory")
	procLsaAddAccountRights    = modadvapi32.NewProc("LsaAddAccountRights")
	procLsaRemoveAccountRights = modadvapi32.NewProc("LsaRemoveAccountRights")
	procLsaEnumAccountRights   = modadvapi32.NewProc("LsaEnumerateAccountRights")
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
// Rights. It returns the account and its password, a random one that
// meets the computer's password policy; the caller wipes it after use.
// An existing account of that name is never adopted (ErrExists). On any
// failure whatever was made is removed, and if that removal fails too,
// both errors are returned.
func Create(n string, slot int) (*Account, []byte, error) {
	name, err := Name(n, slot)
	if err != nil {
		return nil, nil, err
	}
	pw, err := newPassword()
	if err != nil {
		return nil, nil, err
	}
	if err := netUserAdd(name, pw, fmt.Sprintf("VettID agent runner %d", slot)); err != nil {
		wipe(pw)
		return nil, nil, err
	}
	acct, err := setUp(name)
	if err != nil {
		wipe(pw)
		if rerr := removeByName(name); rerr != nil {
			return nil, nil, errors.Join(err, fmt.Errorf("removing the half-made runner %s: %w", name, rerr))
		}
		return nil, nil, err
	}
	return acct, pw, nil
}

// setUp gives a new account its rights and hides it, then reads back
// that it is as specified.
func setUp(name string) (*Account, error) {
	sid, _, _, err := windows.LookupSID("", name)
	if err != nil {
		return nil, fmt.Errorf("looking up %s: %w", name, err)
	}
	if err := addRights(sid, Rights); err != nil {
		return nil, err
	}
	if err := hide(name); err != nil {
		return nil, err
	}
	r, err := Check(name)
	if err != nil {
		return nil, err
	}
	if p := r.Problems(); len(p) > 0 {
		return nil, fmt.Errorf("runner %s read back wrong: %v", name, p)
	}
	return &Account{Name: name, SID: sid}, nil
}

// Remove removes pairing n's runner in slot: its account rights, its
// entry in the sign-in screen's hidden list and the account. A runner
// that is not there is not an error.
func Remove(n string, slot int) error {
	name, err := Name(n, slot)
	if err != nil {
		return err
	}
	return removeByName(name)
}

func removeByName(name string) error {
	var errs []error
	sid, _, _, err := windows.LookupSID("", name)
	switch {
	case err == nil:
		if err := removeAllRights(sid); err != nil {
			errs = append(errs, err)
		}
	case errors.Is(err, windows.ERROR_NONE_MAPPED):
	default:
		errs = append(errs, fmt.Errorf("looking up %s: %w", name, err))
	}
	if err := unhide(name); err != nil {
		errs = append(errs, err)
	}
	if err := netUserDel(name); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Report is what Check read about a runner account.
type Report struct {
	Name                 string
	Exists               bool
	PasswordNeverExpires bool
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
	if !r.Hidden {
		p = append(p, "it is shown on the sign-in screen")
	}
	if r.Administrator {
		p = append(p, "it is an administrator")
	}
	want := append([]string(nil), Rights...)
	sort.Strings(want)
	if fmt.Sprint(r.Rights) != fmt.Sprint(want) {
		p = append(p, fmt.Sprintf("its account rights are %v, not %v", r.Rights, want))
	}
	return p
}

// Check reads back runner account name. It needs an administrator: the
// service cannot read account rights (AGENT-SEPARATE-ACCOUNT §3).
func Check(name string) (Report, error) {
	r := Report{Name: name}
	flags, err := netUserFlags(name)
	if errors.Is(err, windows.Errno(nerrUserNotFound)) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	r.Exists = true
	r.PasswordNeverExpires = flags&ufDontExpirePasswd != 0
	if r.Hidden, err = hidden(name); err != nil {
		return r, err
	}
	sid, _, _, err := windows.LookupSID("", name)
	if err != nil {
		return r, fmt.Errorf("looking up %s: %w", name, err)
	}
	if r.Rights, err = rights(sid); err != nil {
		return r, err
	}
	sort.Strings(r.Rights)
	if r.Administrator, err = isAdministrator(name); err != nil {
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
	for i := len(pw) - 1; i > 0; i-- {
		k, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			wipe(pw)
			return nil, fmt.Errorf("random password: %w", err)
		}
		j := int(k.Int64())
		pw[i], pw[j] = pw[j], pw[i]
	}
	return pw, nil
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

func netUserAdd(name string, pw []byte, comment string) error {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	c, err := windows.UTF16PtrFromString(comment)
	if err != nil {
		return err
	}
	p := utf16Password(pw)
	defer wipe16(p)
	info := userInfo1{name: n, password: &p[0], priv: userPrivUser, comment: c, flags: ufScript | ufDontExpirePasswd}
	var parm uint32
	r, _, _ := procNetUserAdd.Call(0, 1, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&parm)))
	switch r {
	case 0:
		return nil
	case nerrUserExists:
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
	if r != 0 && r != nerrUserNotFound {
		return fmt.Errorf("removing runner %s: NetUserDel: %w", name, windows.Errno(r))
	}
	return nil
}

func netUserFlags(name string) (uint32, error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	var buf *userInfo1
	r, _, _ := procNetUserGetInfo.Call(0, uintptr(unsafe.Pointer(n)), 1, uintptr(unsafe.Pointer(&buf)))
	if r != 0 {
		return 0, windows.Errno(r)
	}
	defer procNetAPIBufferFree.Call(uintptr(unsafe.Pointer(buf)))
	return buf.flags, nil
}

// isAdministrator reports whether name is in Administrators, directly or
// through another group, by the group's SID (its name is localized).
func isAdministrator(name string) (bool, error) {
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false, err
	}
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false, err
	}
	var buf *uint16 // LOCALGROUP_USERS_INFO_0: one *uint16 each
	var read, total uint32
	r, _, _ := procNetUserGetLocalGroups.Call(0, uintptr(unsafe.Pointer(n)), 0, lgIncludeIndirect,
		uintptr(unsafe.Pointer(&buf)), 0xFFFFFFFF, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)))
	if r != 0 {
		return false, fmt.Errorf("reading %s's groups: NetUserGetLocalGroups: %w", name, windows.Errno(r))
	}
	if buf == nil {
		return false, nil
	}
	defer procNetAPIBufferFree.Call(uintptr(unsafe.Pointer(buf)))
	if read != total {
		return false, fmt.Errorf("reading %s's groups: %d of %d read", name, read, total)
	}
	for _, g := range unsafe.Slice((**uint16)(unsafe.Pointer(buf)), read) {
		sid, _, _, err := windows.LookupSID("", windows.UTF16PtrToString(g))
		if err != nil {
			return false, fmt.Errorf("looking up group %s: %w", windows.UTF16PtrToString(g), err)
		}
		if sid.Equals(admins) {
			return true, nil
		}
	}
	return false, nil
}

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
	if st, _, _ := procLsaOpenPolicy.Call(0, uintptr(unsafe.Pointer(&attrs[0])), uintptr(access), uintptr(unsafe.Pointer(&policy))); st != 0 {
		return 0, fmt.Errorf("LsaOpenPolicy: NTSTATUS %#x", st)
	}
	return policy, nil
}

func addRights(sid *windows.SID, names []string) error {
	policy, err := lsaPolicy(policyLookupNames | policyCreateAccount)
	if err != nil {
		return err
	}
	defer procLsaClose.Call(policy)
	for _, right := range names {
		u, err := windows.UTF16FromString(right)
		if err != nil {
			return err
		}
		s := lsaUnicode{Length: uint16(2 * (len(u) - 1)), MaximumLength: uint16(2 * len(u)), Buffer: &u[0]}
		if st, _, _ := procLsaAddAccountRights.Call(policy, uintptr(unsafe.Pointer(sid)), uintptr(unsafe.Pointer(&s)), 1); st != 0 {
			return fmt.Errorf("granting %s: NTSTATUS %#x", right, st)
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
	if st != 0 && st != statusObjectNameNotFound {
		return fmt.Errorf("removing account rights: NTSTATUS %#x", st)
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
	if st == statusObjectNameNotFound {
		return nil, nil
	}
	if st != 0 {
		return nil, fmt.Errorf("reading account rights: NTSTATUS %#x", st)
	}
	defer procLsaFreeMemory.Call(uintptr(unsafe.Pointer(list)))
	var out []string
	for _, s := range unsafe.Slice(list, n) {
		out = append(out, windows.UTF16ToString(unsafe.Slice(s.Buffer, s.Length/2)))
	}
	return out, nil
}
