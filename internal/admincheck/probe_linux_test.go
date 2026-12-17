//go:build linux

package admincheck

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestModeAllows(t *testing.T) {
	s := Subject{User: User{UID: 1001, GID: 1001}, GIDs: []uint32{1001, 50}}
	dir := func(mode uint32) FileInfo { return FileInfo{UID: 0, GID: 0, Mode: mode} }
	for name, c := range map[string]struct {
		chain []FileInfo
		want  uint32
		ok    bool
	}{
		"others read":                               {[]FileInfo{dir(0o755), {UID: 0, Mode: 0o644}}, 4, true},
		"others can't write":                        {[]FileInfo{dir(0o755), {UID: 0, Mode: 0o644}}, 2, false},
		"a folder that can't be searched":           {[]FileInfo{dir(0o700), {UID: 0, Mode: 0o666}}, 4, false},
		"the owner's bits":                          {[]FileInfo{dir(0o755), {UID: 1001, Mode: 0o600}}, 4, true},
		"the owner is not helped by the group bits": {[]FileInfo{dir(0o755), {UID: 1001, GID: 50, Mode: 0o060}}, 4, false},
		"the group's bits":                          {[]FileInfo{dir(0o755), {UID: 0, GID: 50, Mode: 0o640}}, 4, true},
		"a group the member is not in":              {[]FileInfo{dir(0o755), {UID: 0, GID: 77, Mode: 0o640}}, 4, false},
		"a socket write":                            {[]FileInfo{dir(0o755), {UID: 0, GID: 50, Mode: 0o660}}, 2, true},
	} {
		if got := modeAllows(s, c.chain, c.want); got != c.ok {
			t.Errorf("%s: %v, want %v", name, got, c.ok)
		}
	}
}

// A denial that the owner, mode and access list would make is "no"; one
// they would not make (another layer's), or one on a file with an access
// list, is "could not check".
func TestProbeStatusDenialVersusMode(t *testing.T) {
	s := Subject{User: User{UID: 1001, GID: 1001}, GIDs: []uint32{1001}}
	denied := []FileInfo{{UID: 0, Mode: 0o755}, {UID: 0, Mode: 0o600}}
	allowed := []FileInfo{{UID: 0, Mode: 0o755}, {UID: 0, Mode: 0o644}}
	for name, c := range map[string]struct {
		err    error
		socket bool
		acl    bool
		chain  []FileInfo
		want   ProbeStatus
	}{
		"opened":                           {nil, false, false, allowed, ProbeReached},
		"refused":                          {unix.ECONNREFUSED, true, false, allowed, ProbeNo},
		"not there":                        {unix.ENOENT, false, false, allowed, ProbeNo},
		"not a folder":                     {unix.ENOTDIR, false, false, allowed, ProbeNo},
		"denied, the mode says so":         {unix.EACCES, false, false, denied, ProbeNo},
		"denied by another layer":          {unix.EACCES, false, false, allowed, ProbeCouldNot},
		"not permitted, another layer":     {unix.EPERM, false, false, allowed, ProbeCouldNot},
		"denied with an access list":       {unix.EACCES, false, true, denied, ProbeCouldNot},
		"a socket denied by its mode":      {unix.EACCES, true, false, []FileInfo{{UID: 0, Mode: 0o755}, {UID: 0, Mode: 0o644}}, ProbeNo},
		"a socket denied by another layer": {unix.EACCES, true, false, []FileInfo{{UID: 0, Mode: 0o755}, {UID: 0, Mode: 0o666}}, ProbeCouldNot},
		"another error":                    {unix.EIO, false, false, allowed, ProbeCouldNot},
	} {
		if got := probeStatus(c.err, c.socket, c.acl, s, c.chain); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
