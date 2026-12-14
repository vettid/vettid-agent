//go:build windows

package taskdeny

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modAuthz           = windows.NewLazySystemDLL("authz.dll")
	procInitRM         = modAuthz.NewProc("AuthzInitializeResourceManager")
	procInitFromSid    = modAuthz.NewProc("AuthzInitializeContextFromSid")
	procInitFromToken  = modAuthz.NewProc("AuthzInitializeContextFromToken")
	procAddSids        = modAuthz.NewProc("AuthzAddSidsToContext")
	procAccessCheck    = modAuthz.NewProc("AuthzAccessCheck")
	procFreeContext    = modAuthz.NewProc("AuthzFreeContext")
	procFreeRM         = modAuthz.NewProc("AuthzFreeResourceManager")
	maximumAllowed     = uint32(0x02000000)
	authzRMFlagNoAudit = uintptr(0x1)
)

// batchSIDs are the groups a run's batch logon adds to the runner's own
// and its local groups' (which Authz finds itself): BATCH, LOCAL and
// This Organization.
var batchSIDs = []string{"S-1-5-3", "S-1-2-0", "S-1-5-15"}

type authzRequest struct {
	DesiredAccess        uint32
	PrincipalSelfSid     *windows.SID
	ObjectTypeList       uintptr
	ObjectTypeListLength uint32
	OptionalArguments    uintptr
}

type authzReply struct {
	ResultListLength      uint32
	GrantedAccessMask     *uint32
	SaclEvaluationResults *uint32
	Error                 *uint32
}

// runnerAccess answers what a run account may do to a file or folder:
// Authz's access check for a client context of its SID, its local
// groups and the batch logon's groups.
type runnerAccess struct{ rm, ctx uintptr }

// newAccess is the run account's access check: from tok, its own batch
// logon token, when given (every group Windows gave that logon);
// otherwise from its SID (newRunnerAccess).
func newAccess(sid *windows.SID, tok windows.Token) (*runnerAccess, error) {
	if tok == 0 {
		return newRunnerAccess(sid)
	}
	var rm uintptr
	if r, _, e := procInitRM.Call(authzRMFlagNoAudit, 0, 0, 0, 0, uintptr(unsafe.Pointer(&rm))); r == 0 {
		return nil, fmt.Errorf("the access check (AuthzInitializeResourceManager): %w", e)
	}
	args := []uintptr{0, uintptr(tok), rm, 0, 0}
	if unsafe.Sizeof(uintptr(0)) == 4 {
		args = append(args, 0)
	}
	var ctx uintptr
	args = append(args, 0, uintptr(unsafe.Pointer(&ctx)))
	if r, _, e := procInitFromToken.Call(args...); r == 0 {
		procFreeRM.Call(rm)
		return nil, fmt.Errorf("the run account %s's access check from its logon (AuthzInitializeContextFromToken): %w", sid, e)
	}
	return &runnerAccess{rm: rm, ctx: ctx}, nil
}

func newRunnerAccess(sid *windows.SID) (*runnerAccess, error) {
	var rm uintptr
	if r, _, e := procInitRM.Call(authzRMFlagNoAudit, 0, 0, 0, 0, uintptr(unsafe.Pointer(&rm))); r == 0 {
		return nil, fmt.Errorf("the access check (AuthzInitializeResourceManager): %w", e)
	}
	var base uintptr
	args := []uintptr{0, uintptr(unsafe.Pointer(sid)), rm, 0}
	// The LUID, by value and zero: one register on 64-bit Windows, two
	// on 32-bit.
	args = append(args, 0)
	if unsafe.Sizeof(uintptr(0)) == 4 {
		args = append(args, 0)
	}
	args = append(args, 0, uintptr(unsafe.Pointer(&base)))
	if r, _, e := procInitFromSid.Call(args...); r == 0 {
		procFreeRM.Call(rm)
		return nil, fmt.Errorf("the run account %s's access check (AuthzInitializeContextFromSid): %w", sid, e)
	}
	attrs := make([]windows.SIDAndAttributes, len(batchSIDs))
	for i, s := range batchSIDs {
		g, err := windows.StringToSid(s)
		if err != nil {
			procFreeContext.Call(base)
			procFreeRM.Call(rm)
			return nil, err
		}
		attrs[i] = windows.SIDAndAttributes{Sid: g, Attributes: windows.SE_GROUP_ENABLED | windows.SE_GROUP_ENABLED_BY_DEFAULT | windows.SE_GROUP_MANDATORY}
	}
	var ctx uintptr
	r, _, e := procAddSids.Call(base, uintptr(unsafe.Pointer(&attrs[0])), uintptr(len(attrs)), 0, 0, uintptr(unsafe.Pointer(&ctx)))
	procFreeContext.Call(base)
	if r == 0 {
		procFreeRM.Call(rm)
		return nil, fmt.Errorf("the run account %s's access check (AuthzAddSidsToContext): %w", sid, e)
	}
	return &runnerAccess{rm: rm, ctx: ctx}, nil
}

func (a *runnerAccess) close() {
	procFreeContext.Call(a.ctx)
	procFreeRM.Call(a.rm)
}

// granted is the most the run account may do to an object with sd.
func (a *runnerAccess) granted(sd *windows.SECURITY_DESCRIPTOR) (uint32, error) {
	req := authzRequest{DesiredAccess: maximumAllowed}
	var granted, sacl, code uint32
	reply := authzReply{ResultListLength: 1, GrantedAccessMask: &granted, SaclEvaluationResults: &sacl, Error: &code}
	if r, _, e := procAccessCheck.Call(0, a.ctx, uintptr(unsafe.Pointer(&req)), 0, uintptr(unsafe.Pointer(sd)), 0, 0, uintptr(unsafe.Pointer(&reply)), 0); r == 0 {
		return 0, fmt.Errorf("AuthzAccessCheck: %w", e)
	}
	return granted, nil
}

// canChange says whether the run account could change path (any of
// ItemMask), by its list as read now.
func (a *runnerAccess) canChange(path string) (bool, error) {
	h, err := open(path, false)
	if err != nil {
		return false, fmt.Errorf("opening it: %w", err)
	}
	defer windows.CloseHandle(h)
	return a.canChangeH(h)
}

// canChangeH is canChange for an open handle.
func (a *runnerAccess) canChangeH(h windows.Handle) (bool, error) {
	sd, err := readHandle(h)
	if err != nil {
		return false, err
	}
	g, err := a.granted(sd)
	if err != nil {
		return false, err
	}
	return g&ItemMask != 0, nil
}
