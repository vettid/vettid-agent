//go:build !windows

package protect

import (
	"encoding/binary"
	"errors"
	"os"
	"strings"
	"testing"
)

type aclEnt struct {
	tag, perm uint16
	id        uint32
}

func aclBlob(version uint32, ents ...aclEnt) []byte {
	b := binary.LittleEndian.AppendUint32(nil, version)
	for _, e := range ents {
		b = binary.LittleEndian.AppendUint16(b, e.tag)
		b = binary.LittleEndian.AppendUint16(b, e.perm)
		b = binary.LittleEndian.AppendUint32(b, e.id)
	}
	return b
}

const none = 0xffffffff // the id of an entry that has none

// systemd's own ACLs, as measured: user::r-x user:<uid>:r-x group::---
// mask::r-x other::--- for the folder, and r-- for the file.
func systemdACL(self uint32, perm uint16) []aclEnt {
	return []aclEnt{{aclUserObj, perm, none}, {aclUser, perm, self}, {aclGroupOb, 0, none}, {aclMask, perm, none}, {aclOther, 0, none}}
}

func TestCheckCredACL(t *testing.T) {
	const self = 999
	rx, r := uint16(aclRead|aclExec), uint16(aclRead)
	tests := []struct {
		name   string
		blob   []byte
		folder bool
		want   string // "" accepted
	}{
		{"systemd's folder", aclBlob(2, systemdACL(self, rx)...), true, ""},
		{"systemd's file", aclBlob(2, systemdACL(self, r)...), false, ""},
		{"a mask of read only on the folder", aclBlob(2, []aclEnt{{aclUserObj, rx, none}, {aclUser, r, self}, {aclGroupOb, 0, none}, {aclMask, r, none}, {aclOther, 0, none}}...), true, ""},
		{"no named user", aclBlob(2, []aclEnt{{aclUserObj, r, none}, {aclGroupOb, 0, none}, {aclMask, r, none}, {aclOther, 0, none}}...), false, ""},
		{"another named user", aclBlob(2, append(systemdACL(self, r), aclEnt{aclUser, r, 1000})...), false, "another account"},
		{"another named user only", aclBlob(2, []aclEnt{{aclUserObj, r, none}, {aclUser, r, 1000}, {aclGroupOb, 0, none}, {aclMask, r, none}, {aclOther, 0, none}}...), false, "another account"},
		{"root as the named user is another account", aclBlob(2, []aclEnt{{aclUserObj, r, none}, {aclUser, r, 0}, {aclGroupOb, 0, none}, {aclMask, r, none}, {aclOther, 0, none}}...), false, "another account"},
		{"a named group", aclBlob(2, append(systemdACL(self, r), aclEnt{aclGroup, r, 5})...), false, "named group"},
		{"the group can read", aclBlob(2, []aclEnt{{aclUserObj, r, none}, {aclUser, r, self}, {aclGroupOb, r, none}, {aclMask, r, none}, {aclOther, 0, none}}...), false, "its group"},
		{"others can read", aclBlob(2, []aclEnt{{aclUserObj, r, none}, {aclUser, r, self}, {aclGroupOb, 0, none}, {aclMask, r, none}, {aclOther, r, none}}...), false, "others"},
		{"the named user can write", aclBlob(2, []aclEnt{{aclUserObj, r, none}, {aclUser, r | aclWrite, self}, {aclGroupOb, 0, none}, {aclMask, r | aclWrite, none}, {aclOther, 0, none}}...), false, "another account"},
		{"the mask can write", aclBlob(2, []aclEnt{{aclUserObj, r, none}, {aclUser, r, self}, {aclGroupOb, 0, none}, {aclMask, r | aclWrite, none}, {aclOther, 0, none}}...), false, "mask"},
		{"the owner can write", aclBlob(2, []aclEnt{{aclUserObj, r | aclWrite, none}, {aclUser, r, self}, {aclGroupOb, 0, none}, {aclMask, r, none}, {aclOther, 0, none}}...), false, "owner"},
		{"the file may not execute", aclBlob(2, systemdACL(self, rx)...), false, "owner"},
		{"no mask", aclBlob(2, []aclEnt{{aclUserObj, r, none}, {aclUser, r, self}, {aclGroupOb, 0, none}, {aclOther, 0, none}}...), false, "not the one systemd makes"},
		{"two masks", aclBlob(2, append(systemdACL(self, r), aclEnt{aclMask, r, none})...), false, "not the one systemd makes"},
		{"the same user twice", aclBlob(2, append(systemdACL(self, r), aclEnt{aclUser, r, self})...), false, "not the one systemd makes"},
		{"an unknown tag", aclBlob(2, append(systemdACL(self, r), aclEnt{0x40, 0, 0})...), false, "does not know"},
		{"an unknown permission bit", aclBlob(2, []aclEnt{{aclUserObj, 8, none}, {aclGroupOb, 0, none}, {aclMask, r, none}, {aclOther, 0, none}}...), false, "does not know"},
		{"another version", aclBlob(3, systemdACL(self, r)...), false, "not one this program reads"},
		{"a cut-short entry", append(aclBlob(2, systemdACL(self, r)...), 1, 2, 3), false, "not one this program reads"},
		{"empty", nil, false, "not one this program reads"},
	}
	for _, c := range tests {
		t.Run(c.name, func(t *testing.T) {
			err := checkCredACL(c.blob, c.folder, self)
			switch {
			case c.want == "" && err != nil:
				t.Errorf("refused: %v", err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Errorf("error %v, want %q", err, c.want)
			}
		})
	}
}

// Through the protector: an ACL on the folder or the file is read from the
// open descriptor, and only systemd's grant is accepted.
func TestSystemdCredReadsTheACLs(t *testing.T) {
	self := uint32(os.Getuid())
	rx, r := uint16(aclRead|aclExec), uint16(aclRead)
	dir := credDir(t, "work", credKey(3))
	// A rig that answers by whether the descriptor is a folder.
	acl := func(folder, file []byte, err error) func(int) ([]byte, error) {
		return func(fd int) ([]byte, error) {
			var st struct{ dir bool }
			if fi, e := os.Stat("/dev/fd/" + itoa(fd)); e == nil {
				st.dir = fi.IsDir()
			}
			if err != nil {
				return nil, err
			}
			if st.dir {
				return folder, nil
			}
			return file, nil
		}
	}
	good, goodF := aclBlob(2, systemdACL(self, rx)...), aclBlob(2, systemdACL(self, r)...)
	other := aclBlob(2, append(systemdACL(self, r), aclEnt{aclUser, r, self + 1})...)
	cases := []struct {
		name    string
		acl     func(int) ([]byte, error)
		ok      bool
		rootOwn bool // the ACL needs root as the owner; a test as another user is refused for that
	}{
		{"none", acl(nil, nil, nil), true, false},
		{"systemd's grant", acl(good, goodF, nil), true, true},
		{"another user on the file", acl(nil, other, nil), false, true},
		{"another user on the folder", acl(aclBlob(2, append(systemdACL(self, rx), aclEnt{aclUser, rx, self + 1})...), nil, nil), false, true},
		{"unreadable", acl(nil, nil, errors.New("EIO")), false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := credProtector("work", dir)
			p.acl = c.acl
			k, err := p.Unwrap(nil)
			// Not root, the test's own files have a non-root owner, and any
			// ACL is refused for that.
			wantOK := c.ok && (!c.rootOwn || os.Getuid() == 0)
			if wantOK != (err == nil) {
				t.Fatalf("ok=%v err=%v", wantOK, err)
			}
			if err != nil && !errors.Is(err, ErrCredentialUnsafe) {
				t.Errorf("not the unsafe class: %v", err)
			}
			clear(k)
		})
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}
