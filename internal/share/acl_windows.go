//go:build windows

package share

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ace is one entry of an access list, as its bytes.
type ace struct {
	typ, flags byte
	mask       uint32
	sid        *windows.SID // inside raw
	raw        []byte
}

func (e ace) inherited() bool { return e.flags&windows.INHERITED_ACE != 0 }

// Entry kinds of an access list (winnt.h): allow and deny, plain, object
// (5, 6), callback (9, 10) and callback object (11, 12). A callback entry
// carries a condition, which access checks evaluate.
func allowKind(t byte) bool { return t == 0 || t == 5 || t == 9 || t == 11 }
func denyKind(t byte) bool  { return t == 1 || t == 6 || t == 10 || t == 12 }
func objectKind(t byte) bool {
	return t == 5 || t == 6 || t == 11 || t == 12
}

// errUnknownEntry: an access list holds an entry of a kind not known
// here, which an access check might honor; the list is not changed.
var errUnknownEntry = errors.New("its access list holds an entry of a kind this program does not know, so it is not changed")

// aces reads acl's entries. Every entry must be an allow or a deny entry
// of a kind above, with its SID inside it.
func aces(acl *windows.ACL) ([]ace, error) {
	if acl == nil {
		return nil, errors.New("a NULL access list")
	}
	size := aclSize(acl)
	b := unsafe.Slice((*byte)(unsafe.Pointer(acl)), size)
	out := make([]ace, 0, acl.AceCount)
	off := 8
	for i := 0; i < int(acl.AceCount); i++ {
		if off+8 > size {
			return nil, errors.New("its access list is malformed")
		}
		n := int(binary.LittleEndian.Uint16(b[off+2:]))
		if n < 8 || off+n > size {
			return nil, errors.New("its access list is malformed")
		}
		raw := b[off : off+n]
		e := ace{typ: raw[0], flags: raw[1], mask: binary.LittleEndian.Uint32(raw[4:]), raw: raw}
		if !allowKind(e.typ) && !denyKind(e.typ) {
			return nil, errUnknownEntry
		}
		s := 8
		if objectKind(e.typ) {
			if n < 12 {
				return nil, errors.New("its access list is malformed")
			}
			of := binary.LittleEndian.Uint32(raw[8:])
			s = 12
			if of&1 != 0 {
				s += 16
			}
			if of&2 != 0 {
				s += 16
			}
		}
		if s+8 > n || s+8+4*int(raw[s+1]) > n {
			return nil, errors.New("its access list is malformed")
		}
		e.sid = (*windows.SID)(unsafe.Pointer(&raw[s]))
		out = append(out, e)
		off += n
	}
	return out, nil
}

// newACE is a plain allow or deny entry.
func newACE(deny bool, flags byte, mask uint32, sid *windows.SID) []byte {
	sl := int(windows.GetLengthSid(sid))
	b := make([]byte, 8+sl)
	if deny {
		b[0] = 1
	}
	b[1] = flags
	binary.LittleEndian.PutUint16(b[2:], uint16(len(b)))
	binary.LittleEndian.PutUint32(b[4:], mask)
	copy(b[8:], unsafe.Slice((*byte)(unsafe.Pointer(sid)), sl))
	return b
}

// buildACL makes an access list of the entries, in their order, but an
// entry byte for byte the same as one before it, which Windows would drop
// as it stores the list.
func buildACL(all [][]byte) (*windows.ACL, error) {
	var entries [][]byte
next:
	for _, e := range all {
		for _, k := range entries {
			if bytes.Equal(k, e) {
				continue next
			}
		}
		entries = append(entries, e)
	}
	size, rev := 8, byte(2)
	for _, e := range entries {
		size += len(e)
		if objectKind(e[0]) {
			rev = 4
		}
	}
	if size > 0xFFFF {
		return nil, errors.New("its access list would be too long")
	}
	buf := make([]uint64, (size+7)/8)
	b := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), size)
	b[0] = rev
	binary.LittleEndian.PutUint16(b[2:], uint16(size))
	binary.LittleEndian.PutUint16(b[4:], uint16(len(entries)))
	off := 8
	for _, e := range entries {
		off += copy(b[off:], e)
	}
	return (*windows.ACL)(unsafe.Pointer(&b[0])), nil
}

// aclBytes is acl's bytes (nil for a NULL list).
func aclBytes(acl *windows.ACL) []byte {
	if acl == nil {
		return nil
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(acl)), aclSize(acl))
}

// aclSize is the AclSize field of acl's header (bytes 2 and 3).
func aclSize(acl *windows.ACL) int {
	return int(binary.LittleEndian.Uint16(unsafe.Slice((*byte)(unsafe.Pointer(acl)), 4)[2:]))
}

// readSD reads the owner, group and list of the object open as h, as
// stored (GetKernelObjectSecurity). Not GetSecurityInfo: for a list
// without SE_DACL_AUTO_INHERITED it looks the object's folder up by path
// and converts the list (measured: given a handle opened relative to its
// folder, it returned the inherited entries as explicit ones, protected).
func readSD(h windows.Handle) (*windows.SECURITY_DESCRIPTOR, error) {
	const info = windows.OWNER_SECURITY_INFORMATION | windows.GROUP_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION
	n := uint32(1024)
	for {
		buf := make([]uint64, (n+7)/8)
		r, _, e := procGetKernelObjectSecurity.Call(uintptr(h), info, uintptr(unsafe.Pointer(&buf[0])), uintptr(n), uintptr(unsafe.Pointer(&n)))
		if r != 0 {
			return (*windows.SECURITY_DESCRIPTOR)(unsafe.Pointer(&buf[0])), nil
		}
		if !errors.Is(e, windows.ERROR_INSUFFICIENT_BUFFER) || n > 1<<20 {
			return nil, e
		}
	}
}

var procGetKernelObjectSecurity = windows.NewLazySystemDLL("advapi32.dll").NewProc("GetKernelObjectSecurity")

// protected reports whether sd's list inherits nothing.
func protected(sd *windows.SECURITY_DESCRIPTOR) (bool, error) {
	ctl, _, err := sd.Control()
	return ctl&windows.SE_DACL_PROTECTED != 0, err
}

// writeList writes acl as the list of the object open as h, through the
// handle only: Windows does not carry it to anything inside (that is
// the walk's work). prot keeps the list from inheriting; ai marks it as
// kept by inheritance (SE_DACL_AUTO_INHERITED, which Windows keeps only
// when asked to with SE_DACL_AUTO_INHERIT_REQ; measured: the list is
// stored as given either way).
func writeList(h windows.Handle, acl *windows.ACL, prot, ai bool) error {
	return writeSecurity(h, nil, acl, prot, ai)
}

// writeSecurity is writeList that also makes owner, when not nil, the
// object's owner, in the same call (measured: one SetKernelObjectSecurity
// call with both sets the owner, the list and its marks as asked), so no
// stop between the two can leave a new owner over an old list.
func writeSecurity(h windows.Handle, owner *windows.SID, acl *windows.ACL, prot, ai bool) error {
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return err
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if owner != nil {
		if err := sd.SetOwner(owner, false); err != nil {
			return err
		}
		info |= windows.OWNER_SECURITY_INFORMATION
	}
	if err := sd.SetDACL(acl, true, false); err != nil {
		return err
	}
	var bits windows.SECURITY_DESCRIPTOR_CONTROL
	if ai {
		bits |= windows.SE_DACL_AUTO_INHERITED | windows.SE_DACL_AUTO_INHERIT_REQ
	}
	if prot {
		bits |= windows.SE_DACL_PROTECTED
	}
	if err := sd.SetControl(windows.SE_DACL_PROTECTED|windows.SE_DACL_AUTO_INHERITED|windows.SE_DACL_AUTO_INHERIT_REQ, bits); err != nil {
		return err
	}
	return windows.SetKernelObjectSecurity(h, info, sd)
}

// autoInherited reports whether sd's list is marked SE_DACL_AUTO_INHERITED.
func autoInherited(sd *windows.SECURITY_DESCRIPTOR) bool {
	ctl, _, err := sd.Control()
	return err == nil && ctl&windows.SE_DACL_AUTO_INHERITED != 0
}

// canonical is acl as Windows stores it: an entry byte for byte the same
// as one before it is dropped (measured: Windows drops it).
func canonical(acl *windows.ACL) (*windows.ACL, error) {
	es, err := aces(acl)
	if err != nil {
		return nil, err
	}
	raw := make([][]byte, len(es))
	for i, e := range es {
		raw[i] = e.raw
	}
	return buildACL(raw)
}

// genericMapping is GENERIC_MAPPING.
type genericMapping struct{ GenericRead, GenericWrite, GenericExecute, GenericAll uint32 }

// fileMapping is the generic rights of a file (FILE_GENERIC_READ,
// FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS).
var fileMapping = genericMapping{GenericRead: 0x120089, GenericWrite: 0x120116, GenericExecute: 0x1200A0, GenericAll: 0x1F01FF}

var (
	procCreatePrivate  = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreatePrivateObjectSecurityEx")
	procDestroyPrivate = windows.NewLazySystemDLL("advapi32.dll").NewProc("DestroyPrivateObjectSecurity")
)

// SEF flags of CreatePrivateObjectSecurityEx.
const (
	sefDACLAutoInherit     = 0x01
	sefAvoidPrivilegeCheck = 0x08
	sefAvoidOwnerCheck     = 0x10
	sefDefaultGroupParent  = 0x40
)

// inherit is the security descriptor an object gets from its folder's,
// parent, keeping the explicit entries of creator's list (its inherited
// entries are dropped) and, unless creator's list is protected, adding
// what parent's inheritable entries give it: Windows' own rule, as it
// carries entries down a tree. The result is freed with freeSD.
func inherit(parent, creator *windows.SECURITY_DESCRIPTOR, folder bool, tok windows.Token) (*windows.SECURITY_DESCRIPTOR, error) {
	var out *windows.SECURITY_DESCRIPTOR
	isFolder := 0
	if folder {
		isFolder = 1
	}
	r, _, e := procCreatePrivate.Call(uintptr(unsafe.Pointer(parent)), uintptr(unsafe.Pointer(creator)),
		uintptr(unsafe.Pointer(&out)), 0, uintptr(isFolder),
		sefDACLAutoInherit|sefAvoidPrivilegeCheck|sefAvoidOwnerCheck|sefDefaultGroupParent,
		uintptr(tok), uintptr(unsafe.Pointer(&fileMapping)))
	if r == 0 {
		return nil, fmt.Errorf("working out its inherited entries: %w", e)
	}
	return out, nil
}

func freeSD(sd *windows.SECURITY_DESCRIPTOR) {
	procDestroyPrivate.Call(uintptr(unsafe.Pointer(&sd)))
}
