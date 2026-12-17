package admincheck

import "encoding/binary"

// POSIX access lists (the system.posix_acl_access attribute): a file or
// folder that has one is judged by it, not only by its mode bits, for
// every input and every folder on the way to it (§11.1, "an input the
// checks read that the member can change").

const (
	aclUserObj  = 0x01
	aclUser     = 0x02
	aclGroupObj = 0x04
	aclGroup    = 0x08
	aclMask     = 0x10
	aclOther    = 0x20
	aclWrite    = 2
)

// aclMayWrite says whether the access list in raw (the attribute's bytes)
// can give the subject write access on a file owned by owner:group. An
// entry that applies counts whichever of the owner, the named users and
// the groups it is (the union, which is never less than what the kernel
// grants); a list that does not parse is an error, so the caller says it
// could not check.
func aclMayWrite(s Subject, owner, group uint32, raw string) (bool, error) {
	b := []byte(raw)
	if len(b) < 4 || binary.LittleEndian.Uint32(b) != 2 || (len(b)-4)%8 != 0 {
		return false, errUnclassified
	}
	type ent struct {
		tag, perm uint16
		id        uint32
	}
	var es []ent
	mask := uint16(7)
	for i := 4; i < len(b); i += 8 {
		e := ent{binary.LittleEndian.Uint16(b[i:]), binary.LittleEndian.Uint16(b[i+2:]), binary.LittleEndian.Uint32(b[i+4:])}
		switch e.tag {
		case aclUserObj, aclUser, aclGroupObj, aclGroup, aclOther:
		case aclMask:
			mask = e.perm
			continue
		default:
			return false, errUnclassified
		}
		es = append(es, e)
	}
	for _, e := range es {
		switch e.tag {
		case aclUserObj:
			if s.User.UID == owner && e.perm&aclWrite != 0 {
				return true, nil
			}
		case aclUser:
			if s.User.UID == e.id && e.perm&mask&aclWrite != 0 {
				return true, nil
			}
		case aclGroupObj:
			if s.InGID(group) && e.perm&mask&aclWrite != 0 {
				return true, nil
			}
		case aclGroup:
			if s.InGID(e.id) && e.perm&mask&aclWrite != 0 {
				return true, nil
			}
		case aclOther:
			if e.perm&aclWrite != 0 {
				return true, nil
			}
		}
	}
	return false, nil
}
