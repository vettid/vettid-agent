//go:build windows

package service

// AGENT-PLAN §6 A3.10c, round 5d:
//
//   - (a) Item 21 split: y1 takes the logon SID out of the launcher token's
//     default list only, y2 out of the launcher's process list only, y3
//     out of its first thread's list only (z's lists otherwise). Each
//     launcher's standard output and error come to the service through a
//     handle list, and its exit code is read.
//   - (b) The w variants (probe4g) run on z's lists.
//   - (c) S4U through the Task Scheduler API (PowerShell's
//     Register-ScheduledTask), as the administrator.
//   - Item 29, item 17 in the spec's order on z's lists: the launcher
//     starts its program held and exits (its exit code read); then the
//     service resumes the program, which tries its launcher by pid, by
//     each recorded tid, its token, and NtImpersonateThread. s1: the
//     service still holds the launcher's process and thread handles; s2:
//     it has closed them (the job, which holds the program too, stays).
//   - Item 30: at the test's end, every process whose image is under the
//     probe's folder, found with SeDebugPrivilege: who it is, whether the
//     administrator could open it without the privilege, and its job.

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// p4LyListsFor returns the launcher's default, process and thread lists
// for label: y and yb none with the logon SID (round 5b); y1, y2 and y3
// each one without it; everything else z's.
func p4LyListsFor(label, logon, svc string, ba bool) (def, proc, thread string) {
	def, proc, thread = p4LzDefaultDACL(logon, svc), p4LzProcSDDL(logon, svc), p4LzThreadSDDL(logon, svc)
	switch label {
	case "y", "yb":
		return p4LyLauncherDefault(svc, ba), p4LyLauncherProc(svc), p4LyLauncherThread(svc)
	case "y1":
		def = p4LyLauncherDefault(svc, false)
	case "y2":
		proc = p4LyLauncherProc(svc)
	case "y3":
		thread = p4LyLauncherThread(svc)
	}
	return def, proc, thread
}

// p4LyIsY reports whether label is one of item 21's variants (y, yb, y1,
// y2, y3).
func p4LyIsY(label string) bool {
	return label == "y" || label == "yb" || label == "y1" || label == "y2" || label == "y3"
}

// p4LyIsS reports whether label is item 29's design path (round 5e: s2,
// and s3 with a handle kept open; 5d's s1, the handles held, is settled).
func p4LyIsS(label string) bool { return label == "s2" || label == "s3" }

// p4LyOutput collects a child's standard output and error from the read
// end of a pipe until it ends (all write ends closed), up to 4 KiB.
type p4LyOutput struct {
	done chan string
}

// p4LyCapture makes a pipe whose write end goes into a child through a
// handle list; it returns the attribute list to pass, the inheritable
// write end (to close once the child is made) and the collector.
func p4LyCapture() (*windows.ProcThreadAttributeListContainer, windows.Handle, *p4LyOutput, error) {
	var r, w windows.Handle
	if err := windows.CreatePipe(&r, &w, nil, 0); err != nil {
		return nil, 0, nil, err
	}
	var wi windows.Handle
	err := windows.DuplicateHandle(windows.CurrentProcess(), w, windows.CurrentProcess(), &wi, 0, true, windows.DUPLICATE_SAME_ACCESS)
	windows.CloseHandle(w)
	if err != nil {
		windows.CloseHandle(r)
		return nil, 0, nil, err
	}
	al, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		windows.CloseHandle(r)
		windows.CloseHandle(wi)
		return nil, 0, nil, err
	}
	handles := []windows.Handle{wi}
	if err := al.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), unsafe.Sizeof(handles[0])); err != nil {
		al.Delete()
		windows.CloseHandle(r)
		windows.CloseHandle(wi)
		return nil, 0, nil, err
	}
	o := &p4LyOutput{done: make(chan string, 1)}
	go func() {
		defer windows.CloseHandle(r)
		var all []byte
		buf := make([]byte, 512)
		for {
			var n uint32
			err := windows.ReadFile(r, buf, &n, nil)
			if len(all) < 4096 {
				all = append(all, buf[:n]...)
			}
			if err != nil || n == 0 {
				break
			}
		}
		if len(all) > 4096 {
			all = all[:4096]
		}
		o.done <- strings.TrimSpace(string(all))
	}()
	return al, wi, o, nil
}

// get returns what the child wrote, waiting at most a little: the child
// has exited (or is ended) by the time it is asked.
func (o *p4LyOutput) get() string {
	if o == nil {
		return "not captured"
	}
	select {
	case s := <-o.done:
		o.done <- s
		if s == "" {
			return "(nothing)"
		}
		return fmt.Sprintf("%q", s)
	case <-time.After(2 * time.Second):
		return "still open after 2 s (the launcher, or a child of it, holds the pipe)"
	}
}

// p4LyExitCode reads a process's exit code through h.
func p4LyExitCode(h windows.Handle) string {
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return "GetExitCodeProcess: " + err.Error()
	}
	if code == 259 {
		return "still running"
	}
	return fmt.Sprintf("%d (%#x)", code, code)
}

// p4LyTokenTry opens pid for query-limited and its token for
// TOKEN_QUERY|TOKEN_DUPLICATE (item 29).
func p4LyTokenTry(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "OpenProcess: " + err.Error()
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &tok); err != nil {
		return "OpenProcessToken: " + err.Error()
	}
	defer tok.Close()
	r, _ := tok.IsRestricted()
	return fmt.Sprintf("ok: logon %s, groups %s, restricted %v", logonSIDOf(tok), p4LzLogonGroups(tok), r)
}

// p4LyProcsUnder lists, with SeDebugPrivilege, the processes whose image
// is under dir (item 30): pid, parent, user, whether they open without
// the privilege, whether they are in a job, and their image. It ends
// each one it finds.
func p4LyProcsUnder(t *testing.T, dir string) {
	var tok windows.Token
	debug := "OpenProcessToken failed"
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err == nil {
		debug = errString(setPrivilege(tok, "SeDebugPrivilege", true))
		defer func() {
			_ = setPrivilege(tok, "SeDebugPrivilege", false)
			tok.Close()
		}()
	}
	// Without the privilege first: which of them the plain open reaches.
	plain := map[uint32]string{}
	_ = setPrivilege(tok, "SeDebugPrivilege", false)
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		p4Fact(t, "cleanup holders", "snapshot", err.Error())
		return
	}
	defer windows.CloseHandle(snap)
	var entries []windows.ProcessEntry32
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		entries = append(entries, e)
		var res []string
		for _, r := range []struct {
			name string
			mask uint32
		}{{"query_limited", windows.PROCESS_QUERY_LIMITED_INFORMATION}, {"terminate", windows.PROCESS_TERMINATE}} {
			if h, err := windows.OpenProcess(r.mask, false, e.ProcessID); err != nil {
				res = append(res, r.name+" "+err.Error())
			} else {
				res = append(res, r.name+" ok")
				windows.CloseHandle(h)
			}
		}
		plain[e.ProcessID] = strings.Join(res, ", ")
	}
	debug += "; again: " + errString(setPrivilege(tok, "SeDebugPrivilege", true))
	found := 0
	for _, en := range entries {
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, en.ProcessID)
		if err != nil {
			continue
		}
		buf := make([]uint16, windows.MAX_LONG_PATH)
		n := uint32(len(buf))
		img := ""
		if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
			img = windows.UTF16ToString(buf[:n])
		}
		if !strings.HasPrefix(strings.ToLower(img), strings.ToLower(dir)+`\`) {
			windows.CloseHandle(h)
			continue
		}
		found++
		user := ""
		var pt windows.Token
		if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &pt) == nil {
			user = readTokenFacts(pt).User + ", logon " + logonSIDOf(pt)
			pt.Close()
		} else {
			user = "token not readable"
		}
		var in int32
		job := "unknown"
		if ok, _, _ := procIsProcessInJob.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&in))); ok != 0 {
			job = fmt.Sprint(in != 0)
		}
		p4Fact(t, "cleanup holders", "pid", fmt.Sprint(en.ProcessID), "parent", fmt.Sprint(en.ParentProcessID), "user", user,
			"open_without_debug", plain[en.ProcessID], "in_a_job", job, "image", img, "ended", errString(windows.TerminateProcess(h, 1)))
		_, _ = windows.WaitForSingleObject(h, 5000)
		windows.CloseHandle(h)
	}
	p4Fact(t, "cleanup holders", "found", fmt.Sprint(found), "debug_privilege", debug)
}

// p4LdS4U registers, as the administrator, a task as u with the S4U
// logon through the Task Scheduler API (PowerShell), and removes it.
func p4LdS4U(u probeUser, tag string) string {
	name := "vettid-p4-deny-s4uapi-" + tag
	script := "$ErrorActionPreference='Stop'; " +
		"$p = New-ScheduledTaskPrincipal -UserId '" + u.Name + "' -LogonType S4U; " +
		"$a = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c exit 0'; " +
		"Register-ScheduledTask -TaskName '" + name + "' -Action $a -Principal $p | Out-Null; 'registered'; " +
		"Unregister-ScheduledTask -TaskName '" + name + "' -Confirm:$false; 'removed'"
	return p4Run(2*time.Minute, "powershell", "-NoProfile", "-NonInteractive", "-Command", script)
}
