//go:build windows

package taskdeny

import "golang.org/x/sys/windows"

// Access is a run account's access check, the one its deny entries are
// checked with: Authz for a client context of its SID, its local groups
// and a batch logon's groups. The service also asks it whether a run
// account can already read a folder's attributes (git transfers'
// folders above a run, runfolders.StatRight).
type Access struct{ a *runnerAccess }

// NewAccess is sid's access check. The caller closes it.
func NewAccess(sid *windows.SID) (*Access, error) {
	a, err := newRunnerAccess(sid)
	if err != nil {
		return nil, err
	}
	return &Access{a: a}, nil
}

// Granted is the most the run account may do to an object with sd (its
// owner, group and list).
func (x *Access) Granted(sd *windows.SECURITY_DESCRIPTOR) (uint32, error) { return x.a.granted(sd) }

// Close frees the check.
func (x *Access) Close() { x.a.close() }
