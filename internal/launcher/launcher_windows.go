//go:build windows

package launcher

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Exit codes. The service resumes the program only on 0 (§3 (d)).
const (
	ExitOK       = 0
	ExitFailed   = 1 // a step failed; the report names it
	ExitUsage    = 2 // a command line the launcher refuses; no report
	ExitNoReport = 3 // the report pipe could not be opened or written
)

var (
	advapi32                  = windows.NewLazySystemDLL("advapi32.dll")
	procCreateRestrictedToken = advapi32.NewProc("CreateRestrictedToken")
	procAccessCheck           = advapi32.NewProc("AccessCheck")
)

const (
	disableMaxPrivilege = 0x1 // CreateRestrictedToken's DISABLE_MAX_PRIVILEGE
	maximumAllowed      = 0x02000000
	consoleLogonSID     = "S-1-2-1"

	// ownTokenRights are the rights of the launcher's own token handle,
	// opened before its lock (§3 (f)): CreateRestrictedToken and
	// CreateProcessAsUser, the program token's two lists set through the
	// restricted token's handle (same rights), the logon SID's read and
	// the lock itself.
	ownTokenRights = windows.TOKEN_DUPLICATE | windows.TOKEN_QUERY | windows.TOKEN_ASSIGN_PRIMARY |
		windows.TOKEN_ADJUST_DEFAULT | windows.WRITE_DAC | windows.READ_CONTROL

	// The pipes' opens (§3 (f)): never GENERIC_WRITE (on a pipe it holds
	// FILE_CREATE_PIPE_INSTANCE, which the report pipe's entry withholds).
	reportPipeRights = windows.FILE_WRITE_DATA | windows.SYNCHRONIZE
	secretPipeRights = windows.FILE_READ_DATA | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
)

// genericMapping is GENERIC_MAPPING.
type genericMapping struct {
	GenericRead, GenericWrite, GenericExecute, GenericAll uint32
}

// fileMapping is the generic mapping of files and folders.
var fileMapping = genericMapping{
	GenericRead:    windows.FILE_GENERIC_READ,
	GenericWrite:   windows.FILE_GENERIC_WRITE,
	GenericExecute: windows.FILE_GENERIC_EXECUTE,
	GenericAll:     0x1f01ff, // FILE_ALL_ACCESS
}

// Run is the launcher's main. It returns the exit code.
func Run(args []string) int {
	c, err := ParseArgs(args)
	if err != nil {
		noReport(err)
		return ExitUsage
	}
	hookStart()
	rp, err := openPipe(c.ReportPipe, reportPipeRights)
	if err != nil {
		noReport(fmt.Errorf("opening the report pipe: %w", err))
		return ExitNoReport
	}
	defer windows.CloseHandle(rp)
	l := &run{c: c, report: rp}
	code := l.steps()
	if hook("final-report-fail") {
		err = errors.New("a test fault") // before any of the frame is sent
	} else {
		err = l.send(KindFinal)
	}
	if err != nil {
		// Never leave a program the service was not told of. A program the
		// report would have named is ended and its end confirmed; one a
		// failed step already ended keeps that outcome. Either is said on
		// standard error, as the report cannot say it.
		msg := fmt.Sprintf("sending the final report: %v", err)
		switch {
		case l.pi.Process != 0 && l.rep.PID != 0:
			msg += "; the program: " + l.endProgram()
		case l.ended != "":
			msg += "; the program: " + l.ended
		}
		noReport(errors.New(msg))
		code = ExitNoReport
	}
	hookBeforeExit()
	l.close()
	return code
}

// noReport writes why the launcher exits without a report, as one line
// on its standard error, for the service's log (chosen; not in the
// spec). It is written when the command line is refused or the report
// pipe cannot be opened, before any program exists, and when the final
// report's send fails, after the program is ended or its end is reported
// unconfirmed. The standard handles are the program's; the line holds an
// error's text, never a value.
func noReport(err error) {
	h, e := windows.GetStdHandle(windows.STD_ERROR_HANDLE)
	if e != nil || h == 0 || h == windows.InvalidHandle {
		return
	}
	_, _ = (&handleWriter{h: h}).Write([]byte("vettid-agent-launcher: " + err.Error() + string(rune(10))))
}

// run is one launch.
type run struct {
	c      *Config
	report windows.Handle
	rep    Report

	own        windows.Token // the launcher's own token, opened before its lock
	restricted windows.Token // the program's token
	userSID    string        // the runner's user SID
	cwd        windows.Handle
	image      windows.Handle // the program's image, held from its pre-check to the started image's check
	entry      *heldEntry     // the folder's entry held, if any, until its duplicate into the program
	ended      string         // how a program a failed step ended went ("ended", or what failed), kept apart from the report's pid
	env        []uint16
	pi         windows.ProcessInformation
}

func (l *run) close() {
	clear(l.env)
	if l.entry != nil {
		windows.CloseHandle(l.entry.h)
	}
	for _, h := range []windows.Handle{l.pi.Thread, l.pi.Process, l.cwd, l.image, windows.Handle(l.restricted), windows.Handle(l.own)} {
		if h != 0 {
			windows.CloseHandle(h)
		}
	}
}

// step records a step's result; it returns whether the step succeeded.
func (l *run) step(name string, err error) bool {
	s := Step{Name: name, OK: err == nil}
	if err != nil {
		s.Error = err.Error()
	}
	l.rep.Steps = append(l.rep.Steps, s)
	return err == nil
}

func (l *run) send(kind string) error {
	l.rep.Kind = kind
	f := &handleWriter{h: l.report}
	return WriteFrame(f, &l.rep)
}

// steps runs the launcher's steps in §3 (f)'s order and stops at the
// first that fails. The program is never started unless its token's lock,
// both its lists and the folder succeeded, and never reported unless its
// token's list reads back exactly.
func (l *run) steps() int {
	if !l.step(StepTokenOpen, windows.OpenProcessToken(windows.CurrentProcess(), ownTokenRights, &l.own)) {
		return ExitFailed
	}
	logon, err := LogonSID(l.own)
	if !l.step(StepLogonSID, err) {
		return ExitFailed
	}
	l.rep.LogonSID = logon
	u, err := l.own.GetTokenUser()
	if err != nil {
		l.step(StepLogonSID, fmt.Errorf("the token's user: %w", err))
		return ExitFailed
	}
	l.userSID = u.User.Sid.String()
	if !l.step(StepTokenLock, setObjectList(windows.Handle(l.own), OwnTokenLock())) {
		return ExitFailed
	}
	l.restricted, err = restrict(l.own)
	if !l.step(StepRestrictedToken, err) {
		return ExitFailed
	}
	if !l.step(StepProgramDefault, SetDefaultList(l.restricted, ProgramDefaultList(logon, l.c.ServiceSID))) {
		return ExitFailed
	}
	if !l.step(StepProgramTokenList, setObjectList(windows.Handle(l.restricted), ProgramTokenList(logon))) {
		return ExitFailed
	}
	var granted uint32
	l.cwd, l.rep.CwdFinal, granted, err = holdFolder(l.c.Cwd, l.restricted)
	if !l.step(StepCwd, err) {
		return ExitFailed
	}
	l.rep.CwdListable = granted&windows.FILE_LIST_DIRECTORY != 0
	if l.rep.CwdID, err = fileID(l.cwd); err != nil {
		l.step(StepCwd, fmt.Errorf("the folder's id: %w", err))
		return ExitFailed
	}
	// The rights the program's duplicate will hold, checked with the
	// program's token before it exists ("an access list").
	if granted&ProgramFolderRights != ProgramFolderRights {
		l.step(StepCwdRights, fmt.Errorf("the program's token is granted %#x on the folder, not all of %#x", granted, ProgramFolderRights))
		return ExitFailed
	}
	// The hold of an entry: one entry of a listable folder, so the folder
	// cannot be emptied and turned into a junction while the program runs.
	l.entry, l.rep.CwdEntryNone, l.rep.CwdListEnded, err = holdEntry(l.cwd, l.restricted, l.rep.CwdListable)
	if err != nil {
		step := StepCwdList
		if errors.Is(err, errEntryAccessCheck) {
			step = StepCwdRights
		}
		l.step(step, fmt.Errorf("the hold of an entry: %w", err))
		return ExitFailed
	}
	switch l.rep.CwdEntryNone {
	case NoEntryBusy:
		l.step(StepCwdEntriesBusy, errors.New("no entry of the working folder could be held, and one or more is held open by another program"))
		return ExitFailed
	case NoEntryDenied:
		l.step(StepCwdEntriesDenied, errors.New("no entry of the working folder could be held, and none is held open by another program"))
		return ExitFailed
	}
	if l.entry != nil {
		l.rep.CwdEntryID, l.rep.CwdEntryKind = l.entry.id, l.entry.kind()
	}
	if l.c.ReadOnly {
		// The AccessCheck ran in holdFolder, with the program's token.
		l.rep.WriteGranted = granted&ReadOnlyWriteRights != 0
		l.step(StepReadOnlyCheck, nil)
		l.rep.ReadOnlyChecked = true
	}
	if err := l.secret(); err != nil {
		return ExitFailed
	}
	l.image, l.rep.ImageVolume, l.rep.ImageIndex, err = holdImage(l.c.Program)
	if !l.step(StepImage, err) {
		return ExitFailed
	}
	if !l.step(StepProgramStart, l.start(logon)) {
		return ExitFailed
	}
	clear(l.env)
	l.rep.PID, l.rep.TID = l.pi.ProcessId, l.pi.ThreadId
	idx := l.rep.ImageIndex
	if hook("image-mismatch") {
		idx++ // a test fault: the started image reads as another file
	}
	err = startedImage(l.pi.Process, l.rep.ImageVolume, idx)
	windows.CloseHandle(l.image)
	l.image = 0
	if err != nil {
		return l.abandon(StepImage, err)
	}
	// The held folder goes into the suspended program (0.1.7, §3 (c)), so
	// it stays held through the program's start; the launcher's own hold
	// ends here.
	var dup windows.Handle
	if hook("cwd-handle-fail") {
		err = errors.New("a test fault") // before the duplicate
	} else {
		err = windows.DuplicateHandle(windows.CurrentProcess(), l.cwd, l.pi.Process, &dup, ProgramFolderRights, false, 0)
	}
	if err != nil {
		return l.abandon(StepCwdHandle, fmt.Errorf("DuplicateHandle: %w", err))
	}
	windows.CloseHandle(l.cwd)
	l.cwd = 0
	l.rep.CwdHandle = uint64(dup)
	if l.entry != nil {
		// The held entry goes to the program the same way, with its rights
		// only.
		var edup windows.Handle
		if err := windows.DuplicateHandle(windows.CurrentProcess(), l.entry.h, l.pi.Process, &edup, l.entry.rights, false, 0); err != nil {
			return l.abandon(StepCwdHandle, fmt.Errorf("DuplicateHandle (the entry): %w", err))
		}
		windows.CloseHandle(l.entry.h)
		l.entry = nil
		l.rep.CwdEntryHandle = uint64(edup)
	}
	l.step(StepCwdHandle, nil)
	l.rep.TokenListSet, err = readBackTokenList(l.pi.Process, ProgramTokenList(logon))
	if err == nil && hook("readback-fail") {
		err = errors.New("a test fault")
	}
	if err != nil {
		return l.abandon(StepTokenReadBack, err)
	}
	l.step(StepTokenReadBack, nil)
	return ExitOK
}

// abandon ends the suspended program after a failed step (not reported,
// so not left), confirms its end, and records the step with both.
func (l *run) abandon(step string, err error) int {
	l.ended = l.endProgram()
	l.step(step, fmt.Errorf("%w; the program: %s", err, l.ended))
	l.rep.PID, l.rep.TID, l.rep.CwdHandle, l.rep.CwdEntryHandle = 0, 0, 0, 0
	return ExitFailed
}

// endProgram ends the suspended program and confirms its end by a wait;
// it says how that went: "ended", or what failed.
func (l *run) endProgram() string {
	if terr := windows.TerminateProcess(l.pi.Process, 1); terr != nil {
		return "TerminateProcess: " + terr.Error()
	}
	if ev, werr := windows.WaitForSingleObject(l.pi.Process, 5000); werr != nil || ev != windows.WAIT_OBJECT_0 {
		return fmt.Sprintf("its end not confirmed (%d, %v)", ev, werr)
	}
	return "ended"
}

// secret receives an env secret or the runner-owned key file's value
// (§3 (d)): an early report with the logon SID and the steps so far, then
// the value on the secret pipe, once. For env it builds the program's
// environment with it; for the key file it writes the file. Its copies
// are wiped. Without a secret it builds the environment alone.
func (l *run) secret() error {
	if l.c.SecretPipe == "" {
		var err error
		if l.env, err = envBlock("", nil); err != nil {
			l.step(StepProgramStart, err)
		}
		return err
	}
	sp, err := openPipe(l.c.SecretPipe, secretPipeRights)
	if !l.step(StepSecretRead, err) {
		return err
	}
	defer windows.CloseHandle(sp)
	if err := l.send(KindEarly); err != nil {
		l.step(StepReport, err)
		return err
	}
	value, err := readAll(sp, MaxFrame)
	defer clear(value)
	if err == nil && len(value) == 0 {
		err = errors.New("no value")
	}
	if !l.step(StepSecretRead, err) {
		return err
	}
	if l.c.EnvName != "" {
		l.env, err = envBlock(l.c.EnvName, value)
		if !l.step(StepSecretRead, err) {
			return err
		}
		return nil
	}
	if l.env, err = envBlock("", nil); err != nil {
		l.step(StepProgramStart, err)
		return err
	}
	if !l.step(StepKeyWrite, writeKey(l.c.KeyPath, KeyFileList(l.userSID), value)) {
		return errors.New("key write")
	}
	return nil
}

// start creates the program on the restricted token: suspended,
// DETACHED_PROCESS, its process's and first thread's lists given at
// creation, only its standard handles inherited, in the held folder's
// final path, with the environment built.
func (l *run) start(logon string) error {
	psa, err := SecurityAttributes(ProgramProcessList(logon, l.c.ServiceSID))
	if err != nil {
		return fmt.Errorf("the process list: %w", err)
	}
	tsa, err := SecurityAttributes(ProgramThreadList(logon, l.c.ServiceSID))
	if err != nil {
		return fmt.Errorf("the thread list: %w", err)
	}
	var std [3]windows.Handle
	for i, n := range []uint32{windows.STD_INPUT_HANDLE, windows.STD_OUTPUT_HANDLE, windows.STD_ERROR_HANDLE} {
		h, err := windows.GetStdHandle(n)
		if err != nil || h == 0 || h == windows.InvalidHandle {
			return fmt.Errorf("standard handle %d missing", i)
		}
		std[i] = h
	}
	handles := uniqueHandles(std[:])
	al, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return err
	}
	defer al.Delete()
	if err := al.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), uintptr(len(handles))*unsafe.Sizeof(handles[0])); err != nil {
		return fmt.Errorf("the handle list: %w", err)
	}
	si := &windows.StartupInfoEx{ProcThreadAttributeList: al.List()}
	si.Cb = uint32(unsafe.Sizeof(*si))
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput, si.StdOutput, si.StdErr = std[0], std[1], std[2]
	app, err := windows.UTF16PtrFromString(l.c.Program)
	if err != nil {
		return err
	}
	cl, err := windows.UTF16FromString(l.c.CmdLine)
	if err != nil {
		return err
	}
	dir, err := windows.UTF16PtrFromString(l.rep.CwdFinal)
	if err != nil {
		return err
	}
	flags := uint32(windows.CREATE_SUSPENDED | windows.DETACHED_PROCESS | windows.CREATE_UNICODE_ENVIRONMENT | windows.EXTENDED_STARTUPINFO_PRESENT)
	if err := windows.CreateProcessAsUser(l.restricted, app, &cl[0], psa, tsa, true, flags, &l.env[0], dir, &si.StartupInfo, &l.pi); err != nil {
		return fmt.Errorf("CreateProcessAsUser: %w", err)
	}
	return nil
}

// uniqueHandles drops repeats (one pipe end may serve two standard
// handles; a repeat in the handle list is refused).
func uniqueHandles(hs []windows.Handle) []windows.Handle {
	var out []windows.Handle
	for _, h := range hs {
		seen := false
		for _, o := range out {
			seen = seen || o == h
		}
		if !seen {
			out = append(out, h)
		}
	}
	return out
}

// openPipe opens a run pipe with exactly rights, for identification
// only (§3 (f)). It calls NtCreateFile, not CreateFile: CreateFile adds
// FILE_READ_ATTRIBUTES (and SYNCHRONIZE) to every open, which the report
// pipe's write-only entry (FILE_WRITE_DATA|SYNCHRONIZE) does not grant,
// so the open would be refused (measured on windows-2025).
func openPipe(name string, rights uint32) (windows.Handle, error) {
	rest, ok := strings.CutPrefix(name, `\\.\pipe\`)
	if !ok || rest == "" || strings.ContainsAny(rest, `\/`) {
		return 0, fmt.Errorf("%q is not a local pipe name", name)
	}
	path, err := windows.NewNTUnicodeString(`\Device\NamedPipe\` + rest)
	if err != nil {
		return 0, err
	}
	qos := windows.SECURITY_QUALITY_OF_SERVICE{ImpersonationLevel: windows.SecurityIdentification}
	qos.Length = uint32(unsafe.Sizeof(qos))
	oa := windows.OBJECT_ATTRIBUTES{ObjectName: path, Attributes: windows.OBJ_CASE_INSENSITIVE, SecurityQoS: &qos}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	if err := windows.NtCreateFile(&h, rights, &oa, &iosb, nil, 0, 0, windows.FILE_OPEN,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0); err != nil {
		return 0, fmt.Errorf("NtCreateFile: %w", err)
	}
	return h, nil
}

// handleWriter writes all of b to a pipe handle.
type handleWriter struct{ h windows.Handle }

func (w *handleWriter) Write(b []byte) (int, error) {
	done := 0
	for done < len(b) {
		var n uint32
		if err := windows.WriteFile(w.h, b[done:], &n, nil); err != nil {
			return done, err
		}
		if n == 0 {
			return done, errors.New("short write")
		}
		done += int(n)
	}
	return done, nil
}

// readAll reads h until the writer closes it, at most limit bytes, into
// one buffer it grows without leaving copies behind.
func readAll(h windows.Handle, limit int) ([]byte, error) {
	buf := make([]byte, 0, 4096)
	for {
		if len(buf) == cap(buf) {
			if cap(buf) >= limit {
				clear(buf)
				return nil, fmt.Errorf("the value is %d bytes or more; at most %d are taken", limit, limit-1)
			}
			nb := make([]byte, len(buf), min(2*cap(buf), limit))
			copy(nb, buf)
			clear(buf)
			buf = nb
		}
		var n uint32
		err := windows.ReadFile(h, buf[len(buf):cap(buf)], &n, nil)
		buf = buf[:len(buf)+int(n)]
		if errors.Is(err, windows.ERROR_BROKEN_PIPE) {
			return buf, nil
		}
		if err != nil {
			clear(buf)
			return nil, err
		}
	}
}

// LogonSID is the token's one logon SID (S-1-5-5-x-y).
func LogonSID(tok windows.Token) (string, error) {
	g, err := tok.GetTokenGroups()
	if err != nil {
		return "", err
	}
	// Every S-1-5-5-x-y group counts, whatever its attributes, and so does
	// every group marked as a logon SID: there must be one of each, and
	// they must be the same.
	var byPattern, byAttr []string
	for _, a := range g.AllGroups() {
		s := a.Sid.String()
		if ValidLogonSID(s) {
			byPattern = append(byPattern, s)
		}
		if a.Attributes&windows.SE_GROUP_LOGON_ID != 0 {
			byAttr = append(byAttr, s)
		}
	}
	if len(byPattern) != 1 || len(byAttr) != 1 || byPattern[0] != byAttr[0] {
		return "", fmt.Errorf("%d S-1-5-5-x-y groups and %d marked logon SIDs, not exactly one logon SID", len(byPattern), len(byAttr))
	}
	return byPattern[0], nil
}

// restrict builds the program's token from tok: every privilege removed
// but SeChangeNotifyPrivilege, and CONSOLE LOGON deny-only (§3 (c)). It
// checks the result holds no other privilege.
func restrict(tok windows.Token) (windows.Token, error) {
	console, err := windows.StringToSid(consoleLogonSID)
	if err != nil {
		return 0, err
	}
	deny := []windows.SIDAndAttributes{{Sid: console}}
	var r windows.Token
	if ok, _, e := procCreateRestrictedToken.Call(uintptr(tok), disableMaxPrivilege,
		uintptr(len(deny)), uintptr(unsafe.Pointer(&deny[0])), 0, 0, 0, 0, uintptr(unsafe.Pointer(&r))); ok == 0 {
		return 0, fmt.Errorf("CreateRestrictedToken: %w", e)
	}
	if err := onlyChangeNotify(r); err != nil {
		r.Close()
		return 0, err
	}
	if err := consoleDenyOnly(r); err != nil {
		r.Close()
		return 0, err
	}
	return r, nil
}

// consoleDenyOnly checks that tok holds CONSOLE LOGON, deny-only and not
// enabled.
func consoleDenyOnly(tok windows.Token) error {
	g, err := tok.GetTokenGroups()
	if err != nil {
		return fmt.Errorf("the restricted token's groups: %w", err)
	}
	for _, a := range g.AllGroups() {
		if a.Sid.String() != consoleLogonSID {
			continue
		}
		if a.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 || a.Attributes&windows.SE_GROUP_ENABLED != 0 {
			return fmt.Errorf("CONSOLE LOGON is not deny-only in the restricted token (%#x)", a.Attributes)
		}
		return nil
	}
	return errors.New("the restricted token holds no CONSOLE LOGON group")
}

// onlyChangeNotify checks that tok holds no privilege but
// SeChangeNotifyPrivilege.
func onlyChangeNotify(tok windows.Token) error {
	var n uint32
	_ = windows.GetTokenInformation(tok, windows.TokenPrivileges, nil, 0, &n)
	if n == 0 {
		return errors.New("the token's privileges: no size")
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(tok, windows.TokenPrivileges, &buf[0], n, &n); err != nil {
		return fmt.Errorf("the token's privileges: %w", err)
	}
	p := (*windows.Tokenprivileges)(unsafe.Pointer(&buf[0]))
	var cn windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeChangeNotifyPrivilege"), &cn); err != nil {
		return err
	}
	for _, a := range p.AllPrivileges() {
		if a.Luid != cn {
			return fmt.Errorf("the restricted token holds a privilege beyond SeChangeNotifyPrivilege (%d.%d)", a.Luid.HighPart, a.Luid.LowPart)
		}
	}
	return nil
}

// dacl is the DACL of an SDDL's descriptor.
func dacl(sddl string) (*windows.ACL, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	a, _, err := sd.DACL()
	return a, err
}

// setObjectList sets a kernel object's list, protected, to the SDDL's,
// and reads it back.
func setObjectList(h windows.Handle, sddl string) error {
	a, err := dacl(sddl)
	if err != nil {
		return err
	}
	if err := windows.SetSecurityInfo(h, windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, a, nil); err != nil {
		return fmt.Errorf("SetSecurityInfo: %w", err)
	}
	got, err := ObjectList(h)
	if err != nil {
		return err
	}
	if want, err := NormalList(sddl); err != nil || !SameList(got, want) {
		return fmt.Errorf("the list reads back as %s", got)
	}
	return nil
}

// ObjectList reads a kernel object's list in normal form.
func ObjectList(h windows.Handle) (string, error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "", fmt.Errorf("GetSecurityInfo: %w", err)
	}
	return listOf(sd)
}

// NormalList is the SDDL's list in normal form.
func NormalList(sddl string) (string, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return "", err
	}
	return listOf(sd)
}

// listOf is sd's list in normal form: the DACL and its protection only
// (no owner, group or auto-inherit flags), as SDDL. Two lists in normal
// form are the same when their entries (type, flags, mask, SID, in order)
// and their protection are.
func listOf(sd *windows.SECURITY_DESCRIPTOR) (string, error) {
	a, _, err := sd.DACL()
	if err != nil {
		return "", err
	}
	ctl, _, err := sd.Control()
	if err != nil {
		return "", err
	}
	n, err := windows.NewSecurityDescriptor()
	if err != nil {
		return "", err
	}
	if err := n.SetDACL(a, true, false); err != nil {
		return "", err
	}
	if ctl&windows.SE_DACL_PROTECTED != 0 {
		if err := n.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
			return "", err
		}
	}
	// String answers "" when the conversion fails: that is a failed read,
	// never a list.
	str := n.String()
	if str == "" {
		return "", errors.New("the list could not be read as SDDL")
	}
	return str, nil
}

// SameList reports whether two lists in normal form are the same; an
// empty one (a failed read) is never the same as anything.
func SameList(got, want string) bool { return got != "" && got == want }

// SetDefaultList sets tok's default access list to the SDDL's.
func SetDefaultList(tok windows.Token, sddl string) error {
	a, err := dacl(sddl)
	if err != nil {
		return err
	}
	dd := struct{ acl *windows.ACL }{a}
	if err := windows.SetTokenInformation(tok, windows.TokenDefaultDacl, (*byte)(unsafe.Pointer(&dd)), uint32(unsafe.Sizeof(dd))); err != nil {
		return fmt.Errorf("SetTokenInformation: %w", err)
	}
	got, err := DefaultList(tok)
	if err != nil {
		return err
	}
	if want, err := NormalList(sddl); err != nil || !SameList(got, want) {
		return fmt.Errorf("the default list reads back as %s", got)
	}
	return nil
}

// DefaultList reads tok's default access list in normal form.
func DefaultList(tok windows.Token) (string, error) {
	var n uint32
	_ = windows.GetTokenInformation(tok, windows.TokenDefaultDacl, nil, 0, &n)
	if n == 0 {
		return "", errors.New("the default list: no size")
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(tok, windows.TokenDefaultDacl, &buf[0], n, &n); err != nil {
		return "", fmt.Errorf("the default list: %w", err)
	}
	acl := *(**windows.ACL)(unsafe.Pointer(&buf[0]))
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return "", err
	}
	if err := sd.SetDACL(acl, true, false); err != nil {
		return "", err
	}
	return listOf(sd)
}

// readBackTokenList reads the list of the program's actual primary token
// (opened through the process handle the create returned) and, if it is
// not exactly want, sets it there and reads it again (§3 (c)). It reports
// whether it had to set it.
func readBackTokenList(proc windows.Handle, want string) (bool, error) {
	var t windows.Token
	if err := windows.OpenProcessToken(proc, windows.READ_CONTROL|windows.WRITE_DAC, &t); err != nil {
		return false, fmt.Errorf("OpenProcessToken: %w", err)
	}
	defer t.Close()
	got, err := ObjectList(windows.Handle(t))
	if err != nil {
		return false, err
	}
	w, err := NormalList(want)
	if err != nil {
		return false, err
	}
	if SameList(got, w) {
		return false, nil
	}
	return true, setObjectList(windows.Handle(t), want)
}

// SecurityAttributes holds the SDDL's descriptor, not inheritable.
func SecurityAttributes(sddl string) (*windows.SecurityAttributes, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}, nil
}

// holdFolder opens the working folder as the runner and holds it
// (AGENT-PLAN §4.9; AGENT-SEPARATE-ACCOUNT 0.1.7 §3 (c)): every element of
// the path as given is opened without following a link and refused if it
// is a reparse point; the folder is then opened once with
// FolderHoldRights, sharing read and write and never delete, checked to be
// a directory and not a reparse point through that handle, and its final
// path read from the handle must equal the path given but for case. The
// program's token is checked against the folder's list (AccessCheck),
// which answers whether it may list the folder and, for a read-only run,
// write to it. It returns the handle, the final path and the rights the
// program's token is granted.
//
// An element above the folder that the runner may not open (a member's
// profile folder above a share, the service's state folder above the run
// folders) is passed over (AGENT-PLAN 0.1.27, chosen): a junction or
// symbolic link there changes the final path, which must equal the path
// given, so it is refused all the same. Said plainly: a volume mount
// point there leaves the final path unchanged, so it is accepted; only an
// administrator can make one.
func holdFolder(path string, program windows.Token) (windows.Handle, string, uint32, error) {
	parts := strings.Split(path, `\`)
	for i := 2; i <= len(parts); i++ {
		p := strings.Join(parts[:i], `\`)
		if i == 2 && parts[1] == "" {
			continue // "C:\" itself
		}
		h, err := openNoFollow(p, windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) && i < len(parts) {
			continue // the final path's comparison covers it
		}
		if err != nil {
			return 0, "", 0, fmt.Errorf("opening %q: %w", p, err)
		}
		err = plainDirectory(h)
		windows.CloseHandle(h)
		if err != nil {
			return 0, "", 0, fmt.Errorf("%q: %w", p, err)
		}
	}
	h, err := openNoFollow(path, FolderHoldRights, folderHoldShare)
	if err != nil {
		return 0, "", 0, fmt.Errorf("holding the folder: %w", err)
	}
	fail := func(err error) (windows.Handle, string, uint32, error) {
		windows.CloseHandle(h)
		return 0, "", 0, err
	}
	if err := plainDirectory(h); err != nil {
		return fail(err)
	}
	final, err := finalPath(h)
	if err != nil {
		return fail(err)
	}
	if !sameOrdinalIgnoreCase(strings.TrimRight(final, `\`), strings.TrimRight(path, `\`)) {
		return fail(errors.New("the folder's final path differs from the path given"))
	}
	granted, err := programAccess(h, program)
	if err != nil {
		return fail(err)
	}
	return h, final, granted, nil
}

// FolderHoldRights are the rights of the launcher's open of the working
// folder (AGENT-SEPARATE-ACCOUNT 0.1.7 §3 (c)): FILE_TRAVERSE, a right the
// sharing check counts, so the open holds the folder; FILE_READ_ATTRIBUTES
// for its checks; READ_CONTROL for the AccessCheck; SYNCHRONIZE. No
// write, delete or list right.
const FolderHoldRights = windows.FILE_TRAVERSE | windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL | windows.SYNCHRONIZE

// ProgramFolderRights are the rights of the held folder's duplicate in the
// program (AGENT-SEPARATE-ACCOUNT 0.1.7 §3 (c)): FILE_TRAVERSE,
// FILE_READ_ATTRIBUTES (the service's check before the resume reads,
// through its duplicate of this handle, whether the folder has become a
// reparse point, and its id) and SYNCHRONIZE. The launcher checks them
// with the program's token before the start; a denied one refuses the run
// as "an access list" (cwd_rights). The sharing hold is on the file
// object, which a duplicate keeps whatever its rights (measured: a
// duplicate with SYNCHRONIZE only still refuses a rename or delete of the
// folder and a rename of its parent once the launcher's handle is
// closed).
const ProgramFolderRights = windows.FILE_TRAVERSE | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE

// folderHoldShare is the hold's sharing: read and write, never delete, so
// the folder and every folder above it cannot be renamed, moved or
// deleted while it is held.
const folderHoldShare = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE

// fileID is the identity of the file h names, as "<volume serial
// number>:<file id>" in hex: the 128-bit FILE_ID_INFO where the volume
// gives one, else the 64-bit file index (BY_HANDLE_FILE_INFORMATION)
// widened. h needs FILE_READ_ATTRIBUTES.
func fileID(h windows.Handle) (string, error) {
	var info struct {
		VolumeSerialNumber uint64
		FileID             [16]byte
	}
	err := windows.GetFileInformationByHandleEx(h, windows.FileIdInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	if err == nil {
		var id [16]byte
		for i := range id {
			id[i] = info.FileID[15-i] // FILE_ID_128 is little-endian
		}
		return fmt.Sprintf("%016x:%x", info.VolumeSerialNumber, id), nil
	}
	if !errors.Is(err, windows.ERROR_INVALID_PARAMETER) && !errors.Is(err, windows.ERROR_NOT_SUPPORTED) && !errors.Is(err, windows.ERROR_INVALID_FUNCTION) {
		return "", fmt.Errorf("FileIdInfo: %w", err)
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return "", err
	}
	return fmt.Sprintf("%016x:%032x", fi.VolumeSerialNumber, uint64(fi.FileIndexHigh)<<32|uint64(fi.FileIndexLow)), nil
}

// validFileID reports whether s is fileID's form with a file id that is
// not zero.
func validFileID(s string) bool {
	vol, id, ok := strings.Cut(s, ":")
	return ok && len(vol) == 16 && len(id) == 32 && strings.Trim(s, "0123456789abcdef:") == "" &&
		strings.Count(s, ":") == 1 && strings.Trim(id, "0") != ""
}

var procCompareStringOrdinal = windows.NewLazySystemDLL("kernel32.dll").NewProc("CompareStringOrdinal")

// sameOrdinalIgnoreCase compares as the file system does:
// CompareStringOrdinal with case ignored. It fails closed.
func sameOrdinalIgnoreCase(a, b string) bool { return compareOrdinalIgnoreCase(a, b) == 0 }

// InFolder says whether path is folder or below it, compared as
// sameOrdinalIgnoreCase does, element by element: "/" is read as "\"
// and one trailing separator is dropped, so C:\a\bc is not in C:\a\b.
// Both must be clean drive paths (cleanDrivePath), as the launcher's
// final path is (finalPath); any other, such as C: or one with a . or ..
// element, is in nothing and holds nothing.
func InFolder(path, folder string) bool {
	p, ok1 := cleanDrivePath(path)
	f, ok2 := cleanDrivePath(folder)
	if !ok1 || !ok2 {
		return false
	}
	if sameOrdinalIgnoreCase(p, f) {
		return true
	}
	// The prefix is cut in UTF-16 units: ordinal case folding maps one
	// unit to one, so the folder's units match the path's first ones.
	pu, err1 := windows.UTF16FromString(p)
	fu, err2 := windows.UTF16FromString(f)
	if err1 != nil || err2 != nil {
		return false
	}
	pu, fu = pu[:len(pu)-1], fu[:len(fu)-1]
	if len(pu) <= len(fu) || pu[len(fu)] != '\\' {
		return false
	}
	return sameOrdinalIgnoreCase(windows.UTF16ToString(pu[:len(fu)]), f)
}

// InFolderExact is InFolder with case kept, the drive letter aside: for
// final paths, read from handles, which give each name as the folder
// holds it. Under a folder with case sensitivity on, proj and PROJ are
// two folders, which InFolder takes for one.
func InFolderExact(path, folder string) bool {
	p, ok1 := cleanDrivePath(path)
	f, ok2 := cleanDrivePath(folder)
	if !ok1 || !ok2 {
		return false
	}
	p, f = strings.ToUpper(p[:1])+p[1:], strings.ToUpper(f[:1])+f[1:]
	return p == f || strings.HasPrefix(p, f+`\`)
}

// cleanDrivePath reads "/" as "\" and checks that s is a clean full
// path on a drive: a drive letter, a colon and a separator, then
// elements that are not empty, ".", ".." or hold a colon or a NUL, with
// at most one trailing separator. It returns s without that separator,
// and a drive's root as its letter and colon, so that the root holds
// every path on its drive.
func cleanDrivePath(s string) (string, bool) {
	s = strings.ReplaceAll(s, "/", `\`)
	if !absWindows.MatchString(s) || strings.ContainsRune(s, 0) {
		return "", false
	}
	if s[3:] == "" {
		return s[:2], true
	}
	rest := strings.TrimSuffix(s[3:], `\`)
	if rest == "" {
		return "", false // C:\\
	}
	for _, e := range strings.Split(rest, `\`) {
		if e == "" || e == "." || e == ".." || strings.Contains(e, ":") {
			return "", false
		}
	}
	return s[:3] + rest, true
}

// compareOrdinalIgnoreCase is CompareStringOrdinal with case ignored, as
// -1, 0 or 1; a string it cannot compare (one holding a NUL) is never
// equal, and sorts after.
func compareOrdinalIgnoreCase(a, b string) int {
	ua, err1 := windows.UTF16FromString(a)
	ub, err2 := windows.UTF16FromString(b)
	if err1 != nil || err2 != nil {
		return 1
	}
	r, _, _ := procCompareStringOrdinal.Call(uintptr(unsafe.Pointer(&ua[0])), uintptr(len(ua)-1),
		uintptr(unsafe.Pointer(&ub[0])), uintptr(len(ub)-1), 1)
	switch r {
	case 1: // CSTR_LESS_THAN
		return -1
	case 2: // CSTR_EQUAL
		return 0
	default:
		return 1
	}
}

func openNoFollow(path string, rights, share uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(p, rights, share, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

// plainDirectory checks, through h, that it is a directory and not a
// reparse point.
func plainDirectory(h windows.Handle) error {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return err
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("a reparse point")
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("not a folder")
	}
	return nil
}

// finalPath is h's final path, as a drive path (\\?\ removed); a path
// that is not on a drive letter is refused.
func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0 /* FILE_NAME_NORMALIZED|VOLUME_NAME_DOS */)
	if err != nil {
		return "", fmt.Errorf("GetFinalPathNameByHandle: %w", err)
	}
	if int(n) >= len(buf) {
		return "", errors.New("the final path is too long")
	}
	p := windows.UTF16ToString(buf[:n])
	p, ok := strings.CutPrefix(p, `\\?\`)
	if !ok || !absWindows.MatchString(p) {
		return "", errors.New("the final path is not on a drive")
	}
	return p, nil
}

// programAccess runs AccessCheck for the program's token (an
// identification copy of the restricted token) on the held folder's
// descriptor and returns the rights granted (MAXIMUM_ALLOWED): the
// read-only check (AGENT-PLAN §4.9) and the hold's list right.
func programAccess(folder windows.Handle, program windows.Token) (uint32, error) {
	sd, err := windows.GetSecurityInfo(folder, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return 0, fmt.Errorf("the folder's descriptor: %w", err)
	}
	var imp windows.Token
	if err := windows.DuplicateTokenEx(program, windows.TOKEN_QUERY, nil, windows.SecurityIdentification, windows.TokenImpersonation, &imp); err != nil {
		return 0, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	defer imp.Close()
	var granted, status uint32
	privs := make([]byte, 256)
	plen := uint32(len(privs))
	if ok, _, e := procAccessCheck.Call(uintptr(unsafe.Pointer(sd)), uintptr(imp), maximumAllowed,
		uintptr(unsafe.Pointer(&fileMapping)), uintptr(unsafe.Pointer(&privs[0])), uintptr(unsafe.Pointer(&plen)),
		uintptr(unsafe.Pointer(&granted)), uintptr(unsafe.Pointer(&status))); ok == 0 {
		return 0, fmt.Errorf("AccessCheck: %w", e)
	}
	if status == 0 {
		granted = 0 // nothing granted
	}
	return granted, nil
}

// startedImage checks the started process's image (AGENT-PLAN §4.9): the
// path QueryFullProcessImageNameW gives, opened without following a link,
// must be the file the pre-check read (its volume serial number and file
// index).
func startedImage(proc windows.Handle, vol uint32, idx uint64) error {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(proc, 0, &buf[0], &n); err != nil {
		return fmt.Errorf("QueryFullProcessImageNameW: %w", err)
	}
	p := windows.UTF16ToString(buf[:n])
	h, err := openNoFollow(p, windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if err != nil {
		return fmt.Errorf("opening the started image: %w", err)
	}
	defer windows.CloseHandle(h)
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return err
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("the started image's path is a reparse point")
	}
	if fi.VolumeSerialNumber != vol || uint64(fi.FileIndexHigh)<<32|uint64(fi.FileIndexLow) != idx {
		return errors.New("the started image is not the file checked before the start")
	}
	return nil
}

// holdImage opens the program image and reads its volume serial number
// and file index (a pre-check; the service's own read decides). The
// handle is kept until the started image has been checked. It holds
// FILE_EXECUTE and shares read only (no write, no delete): the share
// check counts only opens that hold a data, execute or delete right, so
// with the execute right no one can write, rename, delete or swap the
// file out and back in meanwhile, while the program's own create, which
// opens it to execute and read, still can.
func holdImage(path string) (windows.Handle, uint32, uint64, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0, 0, err
	}
	h, err := windows.CreateFile(p, windows.FILE_EXECUTE|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("opening the image: %w", err)
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		windows.CloseHandle(h)
		return 0, 0, 0, err
	}
	return h, fi.VolumeSerialNumber, uint64(fi.FileIndexHigh)<<32 | uint64(fi.FileIndexLow), nil
}

// writeKey writes the runner-owned key file (§2): CREATE_NEW (anything at
// the path fails the write), never following a link, with its protected
// list given at creation, so its owner is the runner's user SID.
func writeKey(path, sddl string, value []byte) error {
	sa, err := SecurityAttributes(sddl)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.FILE_WRITE_DATA|windows.SYNCHRONIZE, 0, sa, windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return fmt.Errorf("creating the key file: %w", err)
	}
	defer windows.CloseHandle(h)
	if _, err := (&handleWriter{h: h}).Write(value); err != nil {
		return fmt.Errorf("writing the key file: %w", err)
	}
	if err := windows.FlushFileBuffers(h); err != nil {
		return fmt.Errorf("flushing the key file: %w", err)
	}
	return nil
}

// envBlock is the program's environment block: the launcher's own
// environment (which the service built), without any variable named
// name, and, with a value, name set to it. Entries are sorted by name in
// Windows' ordinal order with case ignored (CompareStringOrdinal), as
// CreateProcess documents, and the value's entry is put at its sorted
// place. Entries with no "=" or an empty name ("=C:=..." per-drive
// folders) are dropped. The value must
// be UTF-8 without NUL; it is never held in a string, and the block is
// made at its final size, so no append leaves a copy of it behind. The
// caller wipes the block.
func envBlock(name string, value []byte) ([]uint16, error) {
	return envBlockFrom(os.Environ(), name, value)
}

func envBlockFrom(env []string, name string, value []byte) ([]uint16, error) {
	type entry struct {
		key string // the name, for the order
		kv  string // "" for the value's entry
	}
	var es []entry
	for _, kv := range env {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			continue // the per-drive folders ("=C:=...") and malformed entries
		}
		if name != "" && sameOrdinalIgnoreCase(k, name) {
			continue
		}
		es = append(es, entry{key: k, kv: kv})
	}
	units := 0
	if value != nil {
		if !utf8.Valid(value) {
			return nil, errors.New("the value is not UTF-8")
		}
		for i := 0; i < len(value); {
			r, n := utf8.DecodeRune(value[i:])
			if r == 0 {
				return nil, errors.New("the value holds a NUL")
			}
			units += utf16.RuneLen(r)
			i += n
		}
		es = append(es, entry{key: name})
	}
	sort.SliceStable(es, func(i, j int) bool { return compareOrdinalIgnoreCase(es[i].key, es[j].key) < 0 })
	size := 1 // the block's ending NUL
	if len(es) == 0 {
		size = 2 // an empty block is two NULs
	}
	head := utf16.Encode([]rune(name + "="))
	for _, e := range es {
		if e.kv == "" {
			size += len(head) + units + 1
			continue
		}
		u, err := windows.UTF16FromString(e.kv)
		if err != nil {
			return nil, err
		}
		size += len(u)
	}
	b := make([]uint16, 0, size)
	for _, e := range es {
		if e.kv != "" {
			u, _ := windows.UTF16FromString(e.kv)
			b = append(b, u...)
			continue
		}
		b = append(b, head...)
		for i := 0; i < len(value); {
			r, n := utf8.DecodeRune(value[i:])
			b = utf16.AppendRune(b, r)
			i += n
		}
		b = append(b, 0)
	}
	if len(es) == 0 {
		b = append(b, 0)
	}
	b = append(b, 0)
	if len(b) != size || cap(b) != size {
		clear(b)
		return nil, errors.New("the environment block's size was miscounted")
	}
	return b, nil
}
