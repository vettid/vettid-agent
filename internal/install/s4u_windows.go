//go:build windows

package install

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The member's own token, for a domain account: its groups and
// privileges come from the domain, which a lookup on this computer does
// not see. The check service (MemberCheckCode), running as SYSTEM, asks
// Windows for it by an S4U logon, which needs no password:
// LsaConnectUntrusted, then LsaLogonUser of type Network. Without the Act
// as part of the operating system privilege the token is an
// identification token: it can be read, not used. An Entra ID account is
// refused before any logon (ErrEntraID).
//
// What such a token does not show (chosen; not in the spec): it is a
// network logon's, so the groups only an interactive or batch sign-in
// adds are missing, and are checked by implicitGroups instead; groups
// that depend on how the account signed in (smart card policies,
// authentication mechanism assurance) are not in it, and are not checked.

var (
	modsecur32                         = windows.NewLazySystemDLL("secur32.dll")
	procLsaConnectUntrusted            = modsecur32.NewProc("LsaConnectUntrusted")
	procLsaLookupAuthenticationPackage = modsecur32.NewProc("LsaLookupAuthenticationPackage")
	procLsaLogonUser                   = modsecur32.NewProc("LsaLogonUser")
	procLsaFreeReturnBuffer            = modsecur32.NewProc("LsaFreeReturnBuffer")
	procLsaDeregisterLogonProcess      = modsecur32.NewProc("LsaDeregisterLogonProcess")
	procLsaNtStatusToWinError          = modadvapi32.NewProc("LsaNtStatusToWinError")
	procAllocateLocallyUniqueId        = modadvapi32.NewProc("AllocateLocallyUniqueId")
	procLookupPrivilegeNameW           = modadvapi32.NewProc("LookupPrivilegeNameW")
)

// accountKind is where an account lives, by its SID.
type accountKind int

const (
	kindLocal  accountKind = iota // this computer's (S-1-5-21-<computer>-<rid>)
	kindDomain                    // a domain's (S-1-5-21-<domain>-<rid>)
	kindEntra                     // Entra ID's (S-1-12-1-...): refused, never logged on
)

func (k accountKind) String() string {
	switch k {
	case kindLocal:
		return "a local account"
	case kindDomain:
		return "a domain account"
	case kindEntra:
		return "an Entra ID account"
	}
	return "an account"
}

// The S4U logon: the authentication package and its message for each
// kind. MSV1_0_S4U_LOGON and KERB_S4U_LOGON have the same layout: a
// message type, flags, then the user's name and its domain or realm.
const (
	msv1_0PackageName = "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0"
	kerberosName      = "Kerberos"
	msV1_0S4ULogon    = 12 // MSV1_0_LOGON_SUBMIT_TYPE
	kerbS4ULogon      = 12 // KERB_LOGON_SUBMIT_TYPE
	logonTypeNetwork  = 3  // SECURITY_LOGON_TYPE
)

// tokenFacts is what the check reads from a member's token.
type tokenFacts struct {
	User       *windows.SID
	Groups     []tokenGroup
	Privileges []string // by name: SeDebugPrivilege...
}

// tokenGroup is one of a token's groups and its attributes
// (SE_GROUP_ENABLED, SE_GROUP_USE_FOR_DENY_ONLY...).
type tokenGroup struct {
	SID        *windows.SID
	Attributes uint32
}

// memberToken builds the token of account name (DOMAIN\user) by an S4U
// logon and reads it. A test seam; the real call outside tests.
var memberToken = s4uTokenFacts

type lsaString struct {
	Length, MaximumLength uint16
	Buffer                *byte
}

type s4uLogon struct {
	MessageType uint32
	Flags       uint32
	User        windows.NTUnicodeString
	Domain      windows.NTUnicodeString
}

type tokenSource struct {
	SourceName       [8]byte
	SourceIdentifier windows.LUID
}

type quotaLimits struct {
	PagedPoolLimit, NonPagedPoolLimit, MinimumWorkingSetSize, MaximumWorkingSetSize, PagefileLimit uintptr
	TimeLimit                                                                                      int64
}

func newLSAString(s string) (lsaString, []byte) {
	b := append([]byte(s), 0)
	return lsaString{Length: uint16(len(s)), MaximumLength: uint16(len(b)), Buffer: &b[0]}, b
}

// ntError is an NTSTATUS as a Windows error.
func ntError(st uint32) error {
	e, _, _ := procLsaNtStatusToWinError.Call(uintptr(st))
	return windows.Errno(uint32(e))
}

// errMessageNotFound is LsaNtStatusToWinError's answer for an NTSTATUS
// it has no Windows error for (ERROR_MR_MID_NOT_FOUND).
const errMessageNotFound = 317

// logonError is a refused S4U logon: its status, and its substatus (the
// account restriction it was refused for: disabled, locked out...) when
// it has one that maps to a Windows error. It unwraps to the status.
type logonError struct {
	pkg    string
	status windows.Errno
	sub    windows.Errno // 0: none, or none that maps
	rawSub uint32        // the substatus as given, when it doesn't map
}

func newLogonError(pkg string, status, subStatus uint32) logonError {
	e := logonError{pkg: pkg, status: ntError(status).(windows.Errno)}
	if subStatus != 0 {
		if sub := ntError(subStatus).(windows.Errno); sub != 0 && sub != errMessageNotFound {
			e.sub = sub
		} else {
			e.rawSub = subStatus
		}
	}
	return e
}

func (e logonError) Error() string {
	switch {
	case e.sub != 0:
		return fmt.Sprintf("the S4U logon (%s): %v (%v)", e.pkg, e.status, e.sub)
	case e.rawSub != 0:
		return fmt.Sprintf("the S4U logon (%s): %v (substatus NTSTATUS %#x)", e.pkg, e.status, e.rawSub)
	}
	return fmt.Sprintf("the S4U logon (%s): %v", e.pkg, e.status)
}

func (e logonError) Unwrap() error { return e.status }

// ntStatus is a call's NTSTATUS: its low 32 bits; the rest of the
// register is not part of it.
func ntStatus(r uintptr) uint32 { return uint32(r) }

// s4uTokenFacts logs name on by S4U and reads the token; any failure is an
// error naming the step and Windows' reason. The token is closed before
// it returns.
func s4uTokenFacts(name string, kind accountKind) (tokenFacts, error) {
	domain, user, ok := strings.Cut(name, `\`)
	if !ok || domain == "" || user == "" {
		return tokenFacts{}, fmt.Errorf("the name %q is not DOMAIN\\user", name)
	}
	pkgName, msg := kerberosName, uint32(kerbS4ULogon)
	switch kind {
	case kindLocal:
		pkgName, msg = msv1_0PackageName, msV1_0S4ULogon
	case kindDomain:
	default:
		return tokenFacts{}, fmt.Errorf("no S4U logon for %s", kind)
	}

	var lsa uintptr
	if r, _, _ := procLsaConnectUntrusted.Call(uintptr(unsafe.Pointer(&lsa))); ntStatus(r) != 0 {
		return tokenFacts{}, fmt.Errorf("connecting to the LSA: %w", ntError(ntStatus(r)))
	}
	defer procLsaDeregisterLogonProcess.Call(lsa)

	pkgStr, pkgBuf := newLSAString(pkgName)
	var pkg uint32
	r, _, _ := procLsaLookupAuthenticationPackage.Call(lsa, uintptr(unsafe.Pointer(&pkgStr)), uintptr(unsafe.Pointer(&pkg)))
	st := ntStatus(r)
	runtime.KeepAlive(pkgBuf)
	if st != 0 {
		return tokenFacts{}, fmt.Errorf("finding the %s package: %w", pkgName, ntError(st))
	}

	// The message and its two strings in one buffer: LsaLogonUser copies
	// the buffer, and pointers into it are relocated with it.
	u, err := windows.UTF16FromString(user)
	if err != nil {
		return tokenFacts{}, err
	}
	d, err := windows.UTF16FromString(domain)
	if err != nil {
		return tokenFacts{}, err
	}
	u, d = u[:len(u)-1], d[:len(d)-1]
	head := unsafe.Sizeof(s4uLogon{})
	buf := make([]uint64, (int(head)+2*(len(u)+len(d))+7)/8)
	base := unsafe.Pointer(&buf[0])
	logon := (*s4uLogon)(base)
	logon.MessageType = msg
	uDst := unsafe.Slice((*uint16)(unsafe.Add(base, head)), len(u))
	copy(uDst, u)
	dDst := unsafe.Slice((*uint16)(unsafe.Add(base, head+uintptr(2*len(u)))), len(d))
	copy(dDst, d)
	logon.User = windows.NTUnicodeString{Length: uint16(2 * len(u)), MaximumLength: uint16(2 * len(u))}
	if len(u) > 0 {
		logon.User.Buffer = &uDst[0]
	}
	logon.Domain = windows.NTUnicodeString{Length: uint16(2 * len(d)), MaximumLength: uint16(2 * len(d))}
	if len(d) > 0 {
		logon.Domain.Buffer = &dDst[0]
	}

	origin, originBuf := newLSAString("VettID agent installer")
	var src tokenSource
	copy(src.SourceName[:], "VettID")
	if r, _, e := procAllocateLocallyUniqueId.Call(uintptr(unsafe.Pointer(&src.SourceIdentifier))); r == 0 {
		return tokenFacts{}, fmt.Errorf("AllocateLocallyUniqueId: %w", e)
	}
	var (
		profile    uintptr
		profileLen uint32
		logonID    windows.LUID
		token      windows.Token
		quotas     quotaLimits
		subStatus  uint32 // NTSTATUS
	)
	r, _, _ = procLsaLogonUser.Call(lsa, uintptr(unsafe.Pointer(&origin)), logonTypeNetwork, uintptr(pkg),
		uintptr(base), uintptr(len(buf)*8), 0, uintptr(unsafe.Pointer(&src)),
		uintptr(unsafe.Pointer(&profile)), uintptr(unsafe.Pointer(&profileLen)), uintptr(unsafe.Pointer(&logonID)),
		uintptr(unsafe.Pointer(&token)), uintptr(unsafe.Pointer(&quotas)), uintptr(unsafe.Pointer(&subStatus)))
	st = ntStatus(r)
	runtime.KeepAlive(buf)
	runtime.KeepAlive(originBuf)
	if profile != 0 {
		procLsaFreeReturnBuffer.Call(profile)
	}
	if st != 0 {
		return tokenFacts{}, newLogonError(pkgName, st, subStatus)
	}
	defer token.Close()
	return readToken(token)
}

// readToken reads a token's user, groups and privileges.
func readToken(t windows.Token) (tokenFacts, error) {
	tu, err := t.GetTokenUser()
	if err != nil {
		return tokenFacts{}, fmt.Errorf("reading the token's user: %w", err)
	}
	user, err := tu.User.Sid.Copy()
	if err != nil {
		return tokenFacts{}, err
	}
	tg, err := t.GetTokenGroups()
	if err != nil {
		return tokenFacts{}, fmt.Errorf("reading the token's groups: %w", err)
	}
	f := tokenFacts{User: user}
	for _, g := range tg.AllGroups() {
		s, err := g.Sid.Copy()
		if err != nil {
			return tokenFacts{}, err
		}
		f.Groups = append(f.Groups, tokenGroup{SID: s, Attributes: g.Attributes})
	}
	var n uint32
	err = windows.GetTokenInformation(t, windows.TokenPrivileges, nil, 0, &n)
	if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		return tokenFacts{}, fmt.Errorf("sizing the token's privileges: %w", err)
	}
	b := make([]uint64, (n+7)/8)
	if err := windows.GetTokenInformation(t, windows.TokenPrivileges, (*byte)(unsafe.Pointer(&b[0])), uint32(len(b)*8), &n); err != nil {
		return tokenFacts{}, fmt.Errorf("reading the token's privileges: %w", err)
	}
	tp := (*windows.Tokenprivileges)(unsafe.Pointer(&b[0]))
	for _, p := range tp.AllPrivileges() {
		name, err := privilegeName(p.Luid)
		if err != nil {
			return tokenFacts{}, fmt.Errorf("naming a privilege of the token: %w", err)
		}
		f.Privileges = append(f.Privileges, name)
	}
	return f, nil
}

// privilegeName is a privilege's name (SeDebugPrivilege...) by its LUID.
func privilegeName(l windows.LUID) (string, error) {
	n := uint32(64)
	for {
		b := make([]uint16, n)
		r, _, e := procLookupPrivilegeNameW.Call(0, uintptr(unsafe.Pointer(&l)), uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)))
		if r != 0 {
			return windows.UTF16ToString(b[:n]), nil
		}
		if !errors.Is(e, windows.ERROR_INSUFFICIENT_BUFFER) {
			return "", e
		}
		n++ // n is the length without the null
	}
}
