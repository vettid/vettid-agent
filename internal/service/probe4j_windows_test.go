//go:build windows

package service

// AGENT-PLAN §6 A3.10c, round 5e, item 1: the launcher is gone before the
// program's resume.
//
//   - s2: the design. The launcher exits; the service reads its exit code
//     and creation time, closes every handle it holds to the launcher's
//     process and thread, and checks the launcher is gone (its pid no
//     longer opens, or opens a process with another creation time). Only
//     then is the program resumed; otherwise the run fails closed.
//   - s3: the same, with a test hook that keeps one duplicate of the
//     launcher's process handle open: the run must refuse to resume the
//     program. Once the hook's handle is closed, the check runs again.
//   - Who else holds the launcher: the administrator (this test, with
//     SeDebugPrivilege) lists every handle in the system
//     (NtQuerySystemInformation, SystemExtendedHandleInformation) to the
//     launcher's process and first-thread objects, found through the
//     service's own handles, before the service closes them and after.
//     The service also reads its handles' object counts (NtQueryObject):
//     a pointer count above the handle count is a reference held other
//     than by a handle (a job, the kernel).

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// p4LyGoneByTime is the design's check: the launcher (pid, created at
// created, its GetProcessTimes creation time as Filetime.Nanoseconds) is gone
// when its pid no longer opens, or opens a process created at another
// time. Anything else, a refused open included, counts as not gone.
func p4LyGoneByTime(pid uint32, created int64) (bool, string) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err == windows.ERROR_INVALID_PARAMETER {
		return true, "gone (no process with that pid)"
	}
	if err != nil {
		return false, "not shown gone: " + err.Error()
	}
	defer windows.CloseHandle(h)
	var ct, et, kt, ut windows.Filetime
	if err := windows.GetProcessTimes(h, &ct, &et, &kt, &ut); err != nil {
		return false, "not shown gone: GetProcessTimes: " + err.Error()
	}
	if ct.Nanoseconds() != created {
		return true, "gone (the pid is another process's: its creation time differs)"
	}
	return false, "still there (the same creation time)"
}

// p4ObjCounts reads a handle's object's handle and pointer counts.
func p4ObjCounts(h windows.Handle) string {
	var b struct {
		Attributes, GrantedAccess, HandleCount, PointerCount uint32
		Rest                                                 [10]uint32
	}
	if st, _, _ := procNtQueryObject.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&b)), unsafe.Sizeof(b), 0); st != 0 {
		return fmt.Sprintf("NtQueryObject: NTSTATUS %#x", uint32(st))
	}
	return fmt.Sprintf("handles %d, pointers %d", b.HandleCount, b.PointerCount)
}

// p4LySweepReq asks the administrator who holds handles to the objects
// behind the service's handles (Handles, in process SvcPID) or, once they
// are closed, to the objects found before (Objects).
type p4LySweepReq struct {
	Label   string   `json:"label"`
	SvcPID  uint32   `json:"service_pid"`
	Handles []uint64 `json:"handles,omitempty"`
	Objects []uint64 `json:"objects,omitempty"`
	Types   []uint16 `json:"types,omitempty"` // with Objects: an address freed and reused by another type does not match
}

// p4LySweepAns is the administrator's answer.
type p4LySweepAns struct {
	Objects []uint64 `json:"objects"` // in the order of Handles, 0 when not found
	Types   []uint16 `json:"types"`   // their object type indexes
	Holders []string `json:"holders"`
	Total   int      `json:"handles_in_system"`
	Err     string   `json:"error,omitempty"`
}

func p4LySweepPaths(ready, tag, label string) (string, string) {
	base := filepath.Join(filepath.Dir(ready), "launcher-sweep-"+tag+"-"+label)
	return base + ".req.json", base + ".ans.json"
}

// p4LySweep is the service's side: it writes the request and waits for
// the answer (up to a minute).
func p4LySweep(e p4LxSvcEnv, label string, handles []windows.Handle, objects []uint64, types []uint16) p4LySweepAns {
	if e.c.Ready == "" {
		return p4LySweepAns{Err: "no administrator configured"}
	}
	req := p4LySweepReq{Label: label, SvcPID: windows.GetCurrentProcessId(), Objects: objects, Types: types}
	for _, h := range handles {
		req.Handles = append(req.Handles, uint64(h))
	}
	reqPath, ansPath := p4LySweepPaths(e.c.Ready, e.c.Tag, label)
	if err := writeJSON(reqPath, req); err != nil {
		return p4LySweepAns{Err: "request: " + err.Error()}
	}
	e.folder(reqPath)
	e.folder(ansPath)
	a, ok := p4LxWait(ansPath, time.Minute, func(a p4LySweepAns) bool { return a.Total > 0 || a.Err != "" })
	if !ok {
		return p4LySweepAns{Err: "no answer in 1m"}
	}
	return a
}

// p4HandleEntry is SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX.
type p4HandleEntry struct {
	Object                uintptr
	UniqueProcessID       uintptr
	HandleValue           uintptr
	GrantedAccess         uint32
	CreatorBackTraceIndex uint16
	ObjectTypeIndex       uint16
	HandleAttributes      uint32
	Reserved              uint32
}

// p4SystemHandles lists every handle in the system
// (SystemExtendedHandleInformation, 64). Object addresses are filled in
// only for a caller with SeDebugPrivilege enabled.
func p4SystemHandles() ([]p4HandleEntry, error) {
	size := uint32(4 << 20)
	for range 8 {
		buf := make([]byte, size)
		var need uint32
		err := windows.NtQuerySystemInformation(64, unsafe.Pointer(&buf[0]), size, &need)
		if err == windows.STATUS_INFO_LENGTH_MISMATCH {
			size = max(size*2, need+1<<20)
			continue
		}
		if err != nil {
			return nil, err
		}
		n := *(*uintptr)(unsafe.Pointer(&buf[0]))
		hdr := 2 * unsafe.Sizeof(uintptr(0))
		if uintptr(len(buf)) < hdr+n*unsafe.Sizeof(p4HandleEntry{}) {
			return nil, fmt.Errorf("%d handles do not fit the %d bytes returned", n, len(buf))
		}
		out := make([]p4HandleEntry, n)
		copy(out, unsafe.Slice((*p4HandleEntry)(unsafe.Pointer(&buf[hdr])), n))
		return out, nil
	}
	return nil, fmt.Errorf("the handle table kept growing")
}

// p4AdminSweep answers one request (the administrator's side, with
// SeDebugPrivilege already enabled by the caller).
func p4AdminSweep(req p4LySweepReq) p4LySweepAns {
	all, err := p4SystemHandles()
	if err != nil {
		return p4LySweepAns{Err: "NtQuerySystemInformation: " + err.Error()}
	}
	a := p4LySweepAns{Total: len(all)}
	type obj struct {
		what string
		typ  uint16
	}
	want := map[uintptr]obj{}
	for i, o := range req.Objects {
		if o != 0 && i < len(req.Types) {
			want[uintptr(o)] = obj{fmt.Sprintf("object %d (found before)", i), req.Types[i]}
		}
	}
	a.Objects, a.Types = make([]uint64, len(req.Handles)), make([]uint16, len(req.Handles))
	var errs []string
	for i, h := range req.Handles {
		found := false
		for _, en := range all {
			if en.UniqueProcessID == uintptr(req.SvcPID) && en.HandleValue == uintptr(h) {
				found = true
				if en.Object == 0 {
					errs = append(errs, "object addresses are not given (SeDebugPrivilege not in effect?)")
				}
				a.Objects[i], a.Types[i] = uint64(en.Object), en.ObjectTypeIndex
				want[en.Object] = obj{fmt.Sprintf("object %d (the service's handle %#x)", i, h), en.ObjectTypeIndex}
				break
			}
		}
		if !found {
			errs = append(errs, fmt.Sprintf("the service's handle %#x is not in the list", h))
		}
	}
	a.Err = strings.Join(errs, "; ")
	names := map[uint32]string{}
	if snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0); err == nil {
		var e windows.ProcessEntry32
		e.Size = uint32(unsafe.Sizeof(e))
		for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
			names[e.ProcessID] = windows.UTF16ToString(e.ExeFile[:])
		}
		windows.CloseHandle(snap)
	}
	for _, en := range all {
		o, ok := want[en.Object]
		if !ok || en.Object == 0 || en.ObjectTypeIndex != o.typ {
			continue
		}
		which := o.what
		pid := uint32(en.UniqueProcessID)
		who := names[pid]
		if pid == req.SvcPID {
			who += ", the service"
		}
		a.Holders = append(a.Holders, fmt.Sprintf("%s: pid %d (%s) handle %#x access %#x type %d", which, pid, who, en.HandleValue, en.GrantedAccess, en.ObjectTypeIndex))
	}
	sort.Strings(a.Holders)
	return a
}

// p4AdminSweeper answers the service's sweep requests until stop is
// closed; done is closed when it has returned. It turns SeDebugPrivilege
// on for each answer and off again.
func p4AdminSweeper(ready, tag, svcSID string, stop <-chan struct{}) (done <-chan struct{}) {
	d := make(chan struct{})
	go func() {
		defer close(d)
		answered := map[string]bool{}
		for {
			select {
			case <-stop:
				return
			case <-time.After(200 * time.Millisecond):
			}
			reqs, _ := filepath.Glob(filepath.Join(filepath.Dir(ready), "launcher-sweep-"+tag+"-*.req.json"))
			for _, rp := range reqs {
				if answered[rp] {
					continue
				}
				var req p4LySweepReq
				if bb, err := os.ReadFile(rp); err != nil || json.Unmarshal(bb, &req) != nil {
					continue
				}
				answered[rp] = true
				var a p4LySweepAns
				var tok windows.Token
				if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
					a.Err = "OpenProcessToken: " + err.Error()
				} else if err := setPrivilege(tok, "SeDebugPrivilege", true); err != nil {
					a.Err = "SeDebugPrivilege: " + err.Error()
					tok.Close()
				} else {
					a = p4AdminSweep(req)
					_ = setPrivilege(tok, "SeDebugPrivilege", false)
					tok.Close()
				}
				if a.Total == 0 && a.Err == "" {
					a.Err = "no handles listed"
				}
				bb, _ := json.Marshal(a)
				_, ansPath := p4LySweepPaths(ready, tag, req.Label)
				_ = p4LxWriteKeyBytes(bb, ansPath, "D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FA;;;"+svcSID+")")
			}
		}
	}()
	return d
}

// p4LySweepText is an answer for the facts.
func p4LySweepText(a p4LySweepAns) string {
	if a.Err != "" && len(a.Holders) == 0 {
		return "error: " + a.Err
	}
	s := fmt.Sprintf("%d holder(s) of %d handles listed", len(a.Holders), a.Total)
	if len(a.Holders) > 0 {
		s += ": " + strings.Join(a.Holders, " | ")
	}
	if a.Err != "" {
		s += " (" + a.Err + ")"
	}
	return s
}

// p4LySetOwner sets tok's default owner (TokenOwner) to the logon SID and
// reads it back (round 5e, wbc). Windows takes as owner only the user or
// a group the token marks SE_GROUP_OWNER; the result says which held.
func p4LySetOwner(tok windows.Token, logon string) string {
	sid, err := windows.StringToSid(logon)
	if err != nil {
		return err.Error()
	}
	o := struct{ Owner *windows.SID }{sid}
	set := errString(windows.SetTokenInformation(tok, windows.TokenOwner, (*byte)(unsafe.Pointer(&o)), uint32(unsafe.Sizeof(o))))
	return "set " + set + "; read back " + p4TokenOwner(tok)
}

// p4TokenOwner reads tok's default owner.
func p4TokenOwner(tok windows.Token) string {
	var n uint32
	_ = windows.GetTokenInformation(tok, windows.TokenOwner, nil, 0, &n)
	if n == 0 {
		return "no size"
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(tok, windows.TokenOwner, &buf[0], n, &n); err != nil {
		return err.Error()
	}
	return (*struct{ Owner *windows.SID })(unsafe.Pointer(&buf[0])).Owner.String()
}

// p4LsFacts logs round 5e's s2 and s3, and asserts the design: s2 shows
// the launcher gone and resumes its program; s3 (a handle kept open)
// refuses.
func p4LsFacts(t *testing.T, y *p4LyY) {
	if y == nil {
		return
	}
	n := "launcher " + y.Label
	p4Fact(t, n+" gone", "launcher_exit", y.LauncherExit, "object_counts_before_close", y.ObjCounts,
		"holders_before_close", y.SweepBefore, "hook", y.Hook, "handles_closed", y.HandlesClosed,
		"holders_after_close", y.SweepAfter, "gone_check", y.Gone, "refused", y.Refused, "gone_after_hook_closed", y.GoneAfterHook,
		"program_resume", y.ProgResume, "program_ran", strconv.FormatBool(y.Program.LogonSID != ""),
		"how", "gone: the pid no longer opens, or opens a process with another creation time; holders: every handle in the system to the launcher's process and first-thread objects, by the administrator with SeDebugPrivilege")
	if !strings.HasPrefix(y.LauncherExit, "exited") {
		t.Errorf("variant %s: the launcher did not exit: %q", y.Label, y.LauncherExit)
		return
	}
	switch y.Label {
	case "s2":
		if y.Refused != "" || !strings.HasPrefix(y.Gone, "gone") {
			t.Errorf("variant s2: the launcher was not shown gone after the service closed its handles: %q", y.Gone)
		}
		if !strings.HasPrefix(y.ProgResume, "ok") {
			t.Errorf("variant s2: the program was not resumed: %q", y.ProgResume)
		}
	case "s3":
		if y.Refused == "" || !strings.HasPrefix(y.Gone, "still there") || !strings.HasPrefix(y.Hook, "duplicate ok") {
			t.Errorf("variant s3: not refused for the kept handle: hook %q, gone check %q, refused %q", y.Hook, y.Gone, y.Refused)
		}
		if y.ProgResume != "" || y.Program.LogonSID != "" {
			t.Errorf("variant s3: the program ran (resume %q)", y.ProgResume)
		}
		if !strings.HasPrefix(y.GoneAfterHook, "gone") {
			t.Errorf("variant s3: the launcher was not gone once the hook's handle closed: %q", y.GoneAfterHook)
		}
	}
}
