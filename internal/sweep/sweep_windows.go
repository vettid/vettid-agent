//go:build windows

package sweep

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Recorder is the slots' durable records, as the sweep reads and clears
// them (runslots.Records).
type Recorder interface {
	Has(slot int) (bool, error)
	Marked(slot int) (bool, error)
	Clear(slot int) error
}

// Config is what one sweep needs.
type Config struct {
	// Runners is each of the pairing's runner SIDs and its slot.
	Runners map[string]int
	// Live asks the service what is live (the channel's live query). It
	// returns an empty Live when the service is not running: then no job
	// is live.
	Live func() (Live, error)
	// Records is the slots' records; nil if there is no records folder.
	Records Recorder
	// CreateWait and CreateTries bound the wait for a create the service
	// reports in progress (chosen: 1 s, 10 times).
	CreateWait  time.Duration
	CreateTries int
}

// Found is a process the sweep reports: its id, image and session, its
// slot (0 if not known) and, for one left alone, why.
type Found struct {
	PID     uint32
	Image   string
	Session uint32
	Slot    int
	Why     string
}

// Report is what a sweep did and found.
type Report struct {
	// NoDebug: SeDebugPrivilege could not be enabled; nothing was opened,
	// ended or cleared, and every slot with a record stays out of use.
	NoDebug bool
	// Listed is how many processes were looked at.
	Listed int
	// Ended: a runner's processes outside every live job, ended and the
	// end confirmed.
	Ended []Found
	// NotEnded: a runner's processes outside every live job that could
	// not be ended, or whose end was not confirmed.
	NotEnded []Found
	// Unsure: a runner's processes in some job that could not be told
	// apart from a live job's (the job state, or the live jobs, could not
	// be read). Left alone.
	Unsure []Found
	// Unidentified: processes whose owner and token user could both not
	// be read. Left alone.
	Unidentified []Found
	// Cleared is the slots whose crash record was cleared.
	Cleared []int
	// Kept is why each slot stays out of use, for the slots that do.
	Kept map[int]string
	// Marked is the slots that carry a key mark (only the repair clears
	// it).
	Marked []int
}

func (r *Report) keep(slot int, why string) {
	if r.Kept == nil {
		r.Kept = map[int]string{}
	}
	if _, ok := r.Kept[slot]; !ok {
		r.Kept[slot] = why
	}
}

// The open of each process (§3): query, terminate and the object's
// owner, and SYNCHRONIZE so an end is confirmed by a wait (chosen); if
// refused, query only.
const (
	fullOpen  = windows.PROCESS_QUERY_LIMITED_INFORMATION | windows.PROCESS_TERMINATE | windows.READ_CONTROL | windows.SYNCHRONIZE
	queryOpen = windows.PROCESS_QUERY_LIMITED_INFORMATION
)

// endWait bounds the wait that confirms a process's end (chosen).
const endWait = 5000 // ms

// Sweep runs one sweep. Its error is only for a sweep that could not
// run at all (the process list unreadable); everything else is in the
// report.
func Sweep(c Config) (Report, error) {
	var rep Report
	slots := slotsOf(c.Runners)
	if err := debugOn(); err != nil {
		rep.NoDebug = true
		for _, s := range slots {
			if has, _ := hasRecord(c.Records, s); has {
				rep.keep(s, "SeDebugPrivilege could not be enabled, so its record is not cleared")
			}
		}
		rep.Marked = marked(c.Records, slots)
		return rep, nil
	}
	live, lerr := c.Live()
	ids, err := listProcesses()
	if err != nil {
		return rep, fmt.Errorf("listing the processes: %w", err)
	}
	self := uint32(os.Getpid())
	var again []*proc
	for _, id := range ids {
		if id == 0 || id == 4 || id == self {
			continue
		}
		p, ok := inspect(id, c.Runners)
		if !ok {
			continue // exited
		}
		rep.Listed++
		switch Decide(p.Proc, live, lerr == nil, false) {
		case Skip, LeaveLive, LeaveCreating:
			p.close()
		case End:
			end(p, &rep)
		case ReadAgain:
			again = append(again, p)
		case Keep:
			keepProc(p, lerr, &rep)
			p.close()
		}
	}
	if len(again) > 0 {
		live2, lerr2 := c.Live()
		for _, p := range again {
			switch Decide(p.Proc, live2, lerr2 == nil, true) {
			case End:
				end(p, &rep)
			case Keep:
				keepProc(p, lerr2, &rep)
				p.close()
			default:
				p.close()
			}
		}
	}
	clearRecords(c, slots, &rep)
	rep.Marked = marked(c.Records, slots)
	return rep, nil
}

func keepProc(p *proc, lerr error, rep *Report) {
	f := p.found()
	switch {
	case p.Ident == Unidentified:
		f.Why = "neither its owner nor its token could be read"
		rep.Unidentified = append(rep.Unidentified, f)
		for s := 1; s <= maxSlot; s++ {
			rep.keep(s, "a process the sweep cannot identify")
		}
	default:
		f.Why = "it is in some job, and whether that job is live cannot be read"
		if lerr != nil {
			f.Why += fmt.Sprintf(" (the service's answer: %v)", lerr)
		}
		rep.Unsure = append(rep.Unsure, f)
		rep.keep(p.Slot, "a runner process the sweep could not tell apart from a live run's")
	}
}

// maxSlot is the highest slot number (runslots.Count).
const maxSlot = 2

func slotsOf(runners map[string]int) []int {
	seen := map[int]bool{}
	var out []int
	for _, s := range runners {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Ints(out)
	return out
}

func hasRecord(r Recorder, slot int) (bool, error) {
	if r == nil {
		return false, nil
	}
	return r.Has(slot)
}

func marked(r Recorder, slots []int) []int {
	var out []int
	if r == nil {
		return nil
	}
	for _, s := range slots {
		if m, _ := r.Marked(s); m {
			out = append(out, s)
		}
	}
	return out
}

// clearRecords clears each slot's crash record once nothing of that slot
// is left: no process of its runner was left unended or unsure, and no
// process at all is unidentified. A slot the service reports creating is
// waited for, and its record read again.
func clearRecords(c Config, slots []int, rep *Report) {
	for _, s := range slots {
		has, err := hasRecord(c.Records, s)
		if err != nil {
			rep.keep(s, fmt.Sprintf("its record cannot be read: %v", err))
			continue
		}
		if !has {
			continue
		}
		if _, kept := rep.Kept[s]; kept {
			continue // what keeps it is already said
		}
		creating, err := waitCreate(c, s)
		if err != nil {
			rep.keep(s, fmt.Sprintf("whether its create is in progress cannot be read: %v", err))
			continue
		}
		if creating {
			rep.keep(s, "the service still reports its create in progress")
			continue
		}
		if has, err := hasRecord(c.Records, s); err != nil || !has {
			if err != nil {
				rep.keep(s, fmt.Sprintf("its record cannot be read: %v", err))
			}
			continue // the create finished and the service cleared it
		}
		if err := c.Records.Clear(s); err != nil {
			rep.keep(s, fmt.Sprintf("its record could not be cleared: %v", err))
			continue
		}
		rep.Cleared = append(rep.Cleared, s)
	}
}

// waitCreate reads the live answer until slot's create is no longer in
// progress, within the configured tries; creating says it still is.
func waitCreate(c Config, slot int) (creating bool, err error) {
	tries := c.CreateTries
	if tries < 1 {
		tries = 1
	}
	for i := 0; ; i++ {
		lv, err := c.Live()
		if err != nil {
			return false, err
		}
		if !lv.creating(slot) {
			return false, nil
		}
		if i+1 >= tries {
			return true, nil
		}
		time.Sleep(c.CreateWait)
	}
}

// proc is a process the sweep has open.
type proc struct {
	Proc
	h       windows.Handle
	canEnd  bool
	image   string
	session uint32
}

func (p *proc) close() {
	if p.h != 0 {
		windows.CloseHandle(p.h)
		p.h = 0
	}
}

func (p *proc) found() Found {
	return Found{PID: p.PID, Image: p.image, Session: p.session, Slot: p.Slot}
}

// end ends p and confirms the end by a wait; p is closed.
func end(p *proc, rep *Report) {
	defer p.close()
	f := p.found()
	if !p.canEnd {
		f.Why = "it could not be opened to end it"
		rep.NotEnded = append(rep.NotEnded, f)
		rep.keep(p.Slot, "a runner process outside every live job that could not be ended")
		return
	}
	terr := windows.TerminateProcess(p.h, 1)
	ev, werr := windows.WaitForSingleObject(p.h, endWait)
	if werr != nil || ev != windows.WAIT_OBJECT_0 {
		f.Why = fmt.Sprintf("its end is not confirmed (terminate: %v, wait: %d, %v)", terr, ev, werr)
		rep.NotEnded = append(rep.NotEnded, f)
		rep.keep(p.Slot, "a runner process outside every live job whose end is not confirmed")
		return
	}
	rep.Ended = append(rep.Ended, f)
}

// inspect opens process id and reads what the decision needs; ok is false
// for one that exited before it was opened.
func inspect(id uint32, runners map[string]int) (*proc, bool) {
	p := &proc{Proc: Proc{PID: id}}
	h, err := windows.OpenProcess(fullOpen, false, id)
	if err == nil {
		p.h, p.canEnd = h, true
	} else {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return nil, false
		}
		h, err = windows.OpenProcess(queryOpen, false, id)
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return nil, false
		}
		if err == nil {
			p.h = h
		}
	}
	var owner, user string
	if p.h != 0 {
		if p.canEnd {
			owner = ownerOf(p.h)
		}
		user = tokenUser(p.h)
		p.image = imageOf(p.h)
		var created, exit, kernel, usr windows.Filetime
		if windows.GetProcessTimes(p.h, &created, &exit, &kernel, &usr) == nil {
			p.Created = uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)
		}
		p.Job = jobState(p.h)
	} else {
		p.Job = JobUnknown
	}
	_ = windows.ProcessIdToSessionId(id, &p.session)
	p.Ident, p.Slot = Identify(owner, user, runners)
	if p.Ident == Runner && p.Created == 0 {
		// Without its creation time it cannot be matched to a live job.
		if p.Job == InSomeJob {
			p.Job = JobUnknown
		}
	}
	return p, true
}

func ownerOf(h windows.Handle) string {
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return ""
	}
	o, _, err := sd.Owner()
	if err != nil || o == nil {
		return ""
	}
	return o.String()
}

func tokenUser(h windows.Handle) string {
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return ""
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil || u.User.Sid == nil {
		return ""
	}
	return u.User.Sid.String()
}

func imageOf(h windows.Handle) string {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

var procIsProcessInJob = windows.NewLazySystemDLL("kernel32.dll").NewProc("IsProcessInJob")

// jobState is IsProcessInJob(h, NULL): whether h is in any job.
func jobState(h windows.Handle) JobState {
	var in int32
	if r, _, _ := procIsProcessInJob.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&in))); r == 0 {
		return JobUnknown
	}
	if in != 0 {
		return InSomeJob
	}
	return InNoJob
}

// listProcesses is processIDs; a variable so a test can sweep no
// process at all.
var listProcesses = processIDs

// processIDs lists every process's id.
func processIDs() ([]uint32, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	var ids []uint32
	for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		ids = append(ids, pe.ProcessID)
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, err
	}
	return ids, nil
}

// debugOn is enableDebug; a variable so a test can take the privilege
// away.
var debugOn = enableDebug

// enableDebug enables SeDebugPrivilege in this process's token and reads
// the token back to confirm it is enabled (AdjustTokenPrivileges
// succeeds without assigning one the token does not hold).
func enableDebug() error {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()
	name, err := windows.UTF16PtrFromString("SeDebugPrivilege")
	if err != nil {
		return err
	}
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, name, &luid); err != nil {
		return err
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	if err := windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil); err != nil {
		return err
	}
	var n uint32
	_ = windows.GetTokenInformation(tok, windows.TokenPrivileges, nil, 0, &n)
	if n == 0 {
		return errors.New("the token's privileges cannot be read")
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(tok, windows.TokenPrivileges, &buf[0], n, &n); err != nil {
		return err
	}
	privs := (*windows.Tokenprivileges)(unsafe.Pointer(&buf[0]))
	for _, p := range privs.AllPrivileges() {
		if p.Luid == luid && p.Attributes&windows.SE_PRIVILEGE_ENABLED != 0 {
			return nil
		}
	}
	return errors.New("SeDebugPrivilege is not held")
}
