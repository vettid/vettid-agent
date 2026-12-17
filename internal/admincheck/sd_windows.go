//go:build windows

package admincheck

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TrustedInstallerSID is NT SERVICE\TrustedInstaller (the service SID of
// the name, channel.ServiceSID("TrustedInstaller"); a test holds the two
// equal). Program Files and System32 belong to it.
const TrustedInstallerSID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// The generic rights of a file object, mapped as Windows maps them
// (FILE_GENERIC_READ, _WRITE, _EXECUTE and FILE_ALL_ACCESS), so that an
// entry granting GENERIC_ALL counts as the rights it gives.
const (
	fileGenericRead    = 0x120089
	fileGenericWrite   = 0x120116
	fileGenericExecute = 0x1200a0
	fileAllAccess      = 0x1f01ff
	genericBits        = windows.GENERIC_READ | windows.GENERIC_WRITE | windows.GENERIC_EXECUTE | windows.GENERIC_ALL
)

// The rights of the walk in internal/run (AGENT-PLAN §4.9): ChangeRights
// over a program, its own folder or a --run-path folder (any change: add
// a file or folder, delete or rename an entry, the extended attributes or
// attributes, delete it, change its access or owner; for a file, 0x2 and
// 0x4 are FILE_WRITE_DATA and FILE_APPEND_DATA), ReplaceRights over a
// folder above them (what replaces it: delete it or an entry, change its
// access or owner; not adding a folder, which every user may do in C:\).
const (
	ChangeRights  = 0x2 | 0x4 | 0x40 | 0x10 | 0x100 | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER
	ReplaceRights = 0x40 | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER
)

// mapGeneric replaces a mask's generic bits with the file rights they
// stand for.
func mapGeneric(m uint32) uint32 {
	if m&windows.GENERIC_READ != 0 {
		m |= fileGenericRead
	}
	if m&windows.GENERIC_WRITE != 0 {
		m |= fileGenericWrite
	}
	if m&windows.GENERIC_EXECUTE != 0 {
		m |= fileGenericExecute
	}
	if m&windows.GENERIC_ALL != 0 {
		m |= fileAllAccess
	}
	return m &^ genericBits
}

// administrator reports whether sid is one of the accounts the rule
// allows to change what a run starts: Administrators, SYSTEM or
// TrustedInstaller. The connector's own service SID is not one of them.
func administrator(sid *windows.SID) bool {
	return sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) || sid.IsWellKnown(windows.WinLocalSystemSid) ||
		sid.String() == TrustedInstallerSID
}

// AdminOnly is the separate-account mode's check of a file or folder that
// a run's program comes from (AGENT-PLAN §4.9; AGENT-SEPARATE-ACCOUNT §3,
// "The operator's flags"). It reads the security descriptor only, never a
// token, so it gives the same answer for the member, the runner accounts,
// the connector's service and an administrator. It refuses when:
//   - an effective access entry (not inherit-only) grants any of rights to
//     a SID other than Administrators, SYSTEM or TrustedInstaller (the
//     service's own SID included), the generic rights mapped first;
//   - the owner is not Administrators, SYSTEM or TrustedInstaller (the
//     owner's a, Ground Control #21653: no OWNER RIGHTS exception, since a
//     member could own a locked folder and still plant a file in it);
//   - the access list is missing (anyone may change the object), can't be
//     read, or holds an entry of a type this check doesn't know.
//
// Deny entries only take rights away, so they are skipped: what is left
// is never more than the allow entries give. An OWNER RIGHTS or CREATOR
// OWNER entry that grants a change is refused even on an object owned by
// an administrator: stricter than needed, and safe.
func AdminOnly(sd *windows.SECURITY_DESCRIPTOR, rights uint32) error {
	return AdminOnlyAllowing(sd, rights, nil)
}

// BesideProgram is the accounts, beyond Administrators, SYSTEM and
// TrustedInstaller, that may own or change a file beside a run's program
// (the owner's a, Ground Control #21737; some of System32's files belong to
// them): LOCAL SERVICE, NETWORK SERVICE, and the SID of one Windows service
// (NT SERVICE\<name>: S-1-5-80 and exactly five more sub-authorities)
// that is not in refused. The caller puts in refused the connector's own
// service SID and every other pairing's connector service's
// (vettid-agent-*); a nil refused (their names couldn't be read)
// refuses every service SID. ALL SERVICES (S-1-5-80-0) is refused: every
// service holds it. None of the accepted ones is the member or a runner,
// and the agent can't act as one. Any other SID, a user or a group, or
// one this doesn't recognize, is not allowed.
func BesideProgram(refused map[string]bool) func(*windows.SID) bool {
	return func(s *windows.SID) bool {
		if s.IsWellKnown(windows.WinLocalServiceSid) || s.IsWellKnown(windows.WinNetworkServiceSid) {
			return true
		}
		return refused != nil && perServiceSID(s) && !refused[s.String()]
	}
}

// perServiceSID reports whether s has a single service's shape: authority
// 5 (NT AUTHORITY), six sub-authorities, the first 80.
func perServiceSID(s *windows.SID) bool {
	return s.IdentifierAuthority() == windows.SECURITY_NT_AUTHORITY && s.SubAuthorityCount() == 6 &&
		s.SubAuthority(0) == 80
}

// ErrUnreadable: a security descriptor's owner or access list could not
// be read, so it was not checked (not found to give rights it shouldn't).
var ErrUnreadable = errors.New("could not be read")

// unreadable is an ErrUnreadable with its own text.
type unreadable string

func (u unreadable) Error() string { return string(u) }

func (u unreadable) Is(target error) bool { return target == ErrUnreadable }

// AdminOnlyAllowing is AdminOnly with more accounts allowed (nil: none):
// allowed may own the object and may hold change rights in its entries.
func AdminOnlyAllowing(sd *windows.SECURITY_DESCRIPTOR, rights uint32, allowed func(*windows.SID) bool) error {
	ok := func(s *windows.SID) bool { return administrator(s) || allowed != nil && allowed(s) }
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return unreadable("has no owner that can be read")
	}
	// No access list present (DACL reports it as not found) or a NULL one
	// gives everyone every right: unsafe, and known to be.
	acl, _, err := sd.DACL()
	if err != nil && !errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
		return unreadable("its access list can't be read: " + err.Error())
	}
	if acl == nil {
		return errors.New("has no access list (anyone may change it)")
	}
	if !ok(owner) {
		return fmt.Errorf("is owned by %s, not by Administrators, SYSTEM or TrustedInstaller", owner)
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return unreadable("its access list can't be read: " + err.Error())
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return fmt.Errorf("has an access entry of type %d, which this check doesn't know", ace.Header.AceType)
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		mask := mapGeneric(uint32(ace.Mask))
		if mask&rights == 0 || ok(sid) {
			continue
		}
		return fmt.Errorf("can be changed by %s (access %#x)", sid, mask&rights)
	}
	return nil
}

// The rights over a folder that would let their holder change it or what
// is in it, and the one of them a pairing's service holds on the agent
// folder (winnt.h).
const (
	FolderChangeRights    = 0x2 | FolderAddSubdirectory | 0x10 | 0x40 | 0x100 | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER
	FolderAddSubdirectory = 0x4
)

// SharedFolder checks the security descriptor of a folder that VettID
// shares among its pairings (%ProgramData%\VettID and its agent folder):
// no one but Administrators, SYSTEM and TrustedInstaller may change it,
// and it is owned by one of those. In the agent folder (agent), any single
// service's account (each pairing's service makes its state folder
// there) may also hold FILE_ADD_SUBDIRECTORY, on that folder only and
// nothing more. A descriptor that can't be read is ErrUnreadable.
func SharedFolder(sd *windows.SECURITY_DESCRIPTOR, agent bool) error {
	if !agent {
		return AdminOnly(sd, FolderChangeRights)
	}
	if err := AdminOnly(sd, FolderChangeRights&^FolderAddSubdirectory); err != nil {
		return err
	}
	if err := AdminOnlyAllowing(sd, FolderAddSubdirectory, SingleService); err != nil {
		return err
	}
	// A service's entry applies to the agent folder only: one that is
	// inherited by what is made in it would give that service rights in
	// other pairings' state folders and configuration files.
	acl, _, err := sd.DACL()
	if err != nil && !errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
		return unreadable("its access list can't be read: " + err.Error())
	}
	if acl == nil {
		return errors.New("has no access list (anyone may change it)")
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return unreadable("its access list can't be read: " + err.Error())
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if SingleService(sid) && ace.Header.AceFlags&(windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE|windows.INHERIT_ONLY_ACE) != 0 {
			return fmt.Errorf("gives the service account %s rights that are inherited", sid)
		}
	}
	return nil
}

// SingleService reports whether s is one Windows service's own account
// (NT SERVICE\<name>: S-1-5-80 and exactly five more sub-authorities).
// ALL SERVICES (S-1-5-80-0) has another shape and is not one.
func SingleService(s *windows.SID) bool {
	return s.IdentifierAuthority() == windows.SECURITY_NT_AUTHORITY && s.SubAuthorityCount() == 6 && s.SubAuthority(0) == 80
}
