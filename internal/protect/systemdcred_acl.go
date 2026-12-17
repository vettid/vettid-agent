//go:build !windows

package protect

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// The POSIX ACL of the credentials folder and file, as systemd makes it for
// a service run as an account: the owner (root) and the service's own uid
// as the one named user, nothing for the group or others:
//
//	user::r-x  user:<uid>:r-x  group::---  mask::r-x  other::---   (folder)
//	user::r--  user:<uid>:r--  group::---  mask::r--  other::---   (file)
//
// Only that is accepted, so a grant to another account (a named user or any
// named group) is refused. The mode's group bits show the mask, which the
// mode check already bounds.

// The ACL xattr's layout (linux/posix_acl_xattr.h): a 4-byte version, 2,
// then 8-byte entries of tag, permission and id, little-endian.
const (
	aclVersion = 2
	aclUserObj = 0x01
	aclUser    = 0x02
	aclGroupOb = 0x04
	aclGroup   = 0x08
	aclMask    = 0x10
	aclOther   = 0x20

	aclRead  = 4
	aclWrite = 2
	aclExec  = 1
)

// checkCredACL checks the blob of system.posix_acl_access: for a folder the
// permissions allowed are read and execute, for the file read only.
func checkCredACL(blob []byte, folder bool, self uint32) error {
	if len(blob) < 4 || (len(blob)-4)%8 != 0 || binary.LittleEndian.Uint32(blob) != aclVersion {
		return errors.New("its ACL is not one this program reads")
	}
	allowed := uint16(aclRead)
	if folder {
		allowed |= aclExec
	}
	var userObj, namedSelf, groupObj, mask, other int
	for b := blob[4:]; len(b) > 0; b = b[8:] {
		tag, perm, id := binary.LittleEndian.Uint16(b), binary.LittleEndian.Uint16(b[2:]), binary.LittleEndian.Uint32(b[4:])
		if perm&^uint16(aclRead|aclWrite|aclExec) != 0 {
			return errors.New("its ACL has a permission this program does not know")
		}
		switch tag {
		case aclUserObj:
			userObj++
			if perm&^allowed != 0 {
				return errors.New("its ACL gives its owner more than read")
			}
		case aclUser:
			if id != self || perm&^allowed != 0 {
				return fmt.Errorf("its ACL gives another account access (uid %d)", id)
			}
			namedSelf++
		case aclGroupOb:
			groupObj++
			if perm != 0 {
				return errors.New("its ACL gives its group access")
			}
		case aclMask:
			mask++
			if perm&^allowed != 0 {
				return errors.New("its ACL's mask allows more than read")
			}
		case aclOther:
			other++
			if perm != 0 {
				return errors.New("its ACL gives others access")
			}
		case aclGroup:
			return errors.New("its ACL gives a named group access")
		default:
			return errors.New("its ACL has an entry this program does not know")
		}
	}
	if userObj != 1 || namedSelf > 1 || groupObj != 1 || mask != 1 || other != 1 {
		return errors.New("its ACL is not the one systemd makes")
	}
	return nil
}
