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

	"github.com/vettid/vettid-agent/internal/runslots"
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
	// returns Live{Stopped: true} only when the service manager reports
	// the service stopped; any other state, or an answer that cannot be
	// read, is an error.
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
	// Ended: a runner's processes outside every live job, ended by the
	// sweep and the end confirmed.
	Ended []Found
	// Exited: a runner's processes outside every live job that exited
	// before the sweep could end them (its end failed, then the wait
	// found it gone).
	Exited []Found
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
	// MarkUnread is why each slot's key mark could not be read, for the
	// slots where it could not: such a slot is taken as marked.
	MarkUnread map[int]string
}

// Degraded says whether the sweep left something undone: it could not
// run with SeDebugPrivilege, a slot stays out of use, a slot carries a
// key mark or its mark could not be read, or a process was left alone.
func (r Report) Degraded() bool {
	return r.NoDebug || len(r.Kept) > 0 || len(r.Marked) > 0 || len(r.MarkUnread) > 0 ||
		len(r.NotEnded) > 0 || len(r.Unsure) > 0 || len(r.Unidentified) > 0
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
		marked(c.Records, slots, &rep)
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
		p, ok := inspectProc(id, c.Runners)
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
	marked(c.Records, slots, &rep)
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
	case lerr != nil:
		f.Why = "which runs are live could not be read from the service: " + lerr.Error()
		rep.Unsure = append(rep.Unsure, f)
		rep.keep(p.Slot, "a runner process left alone because which runs are live could not be read")
	case p.Job == JobUnknown:
		f.Why = "whether it is in a job could not be read"
		rep.Unsure = append(rep.Unsure, f)
		rep.keep(p.Slot, "a runner process the sweep could not tell apart from a live run's")
	default:
		f.Why = "it is in a job, and its start time could not be read to match it to a live run's"
		rep.Unsure = append(rep.Unsure, f)
		rep.keep(p.Slot, "a runner process the sweep could not tell apart from a live run's")
	}
}

// maxSlot is the highest slot number.
const maxSlot = runslots.Count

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

// marked reports each slot's key mark: a mark found, or a mark that
// could not be read (taken as marked).
func marked(r Recorder, slots []int, rep *Report) {
	if r == nil {
		return
	}
	for _, s := range slots {
		m, err := r.Marked(s)
		switch {
		case err != nil:
			if rep.MarkUnread == nil {
				rep.MarkUnread = map[int]string{}
			}
			rep.MarkUnread[s] = err.Error()
		case m:
			rep.Marked = append(rep.Marked, s)
		}
	}
}

// clearRecords clears each slot's crash record once nothing of that slot
// is left: no process of its runner was left unended or unsure, and no
// process at all is unidentified. A record is cleared only while the
// service cannot be writing it: the service manager reports the service
// stopped, or the service holds that slot out of use for its record
// (Live.Held). A slot the service reports creating is waited for; a slot
// it reports in use or free holds the service's own record, which is
// left alone.
func clearRecords(c Config, slots []int, rep *Report) {
	for _, s := range slots {
		has, err := hasRecord(c.Records, s)
		if err != nil {
			rep.keep(s, "its record could not be read: "+err.Error())
			continue
		}
		if !has {
			continue
		}
		if _, kept := rep.Kept[s]; kept {
			continue // what keeps it is already said
		}
		held, creating, err := waitHeld(c, s)
		switch {
		case err != nil:
			rep.keep(s, "which runs are live could not be read from the service, so its record is not cleared: "+err.Error())
			continue
		case creating:
			rep.keep(s, "the service still reports a run starting in it")
			continue
		case !held:
			continue // the service's own record, of a run it holds
		}
		if has, err := hasRecord(c.Records, s); err != nil {
			rep.keep(s, "its record could not be read: "+err.Error())
			continue
		} else if !has {
			continue // the service resolved it meanwhile
		}
		if err := c.Records.Clear(s); err != nil {
			rep.keep(s, "its record could not be cleared: "+err.Error())
			continue
		}
		rep.Cleared = append(rep.Cleared, s)
	}
}

// waitHeld reads the live answer until slot's create is no longer in
// progress, within the configured tries: held says its record may be
// cleared (Live.held), creating that its create is still in progress.
func waitHeld(c Config, slot int) (held, creating bool, err error) {
	tries := c.CreateTries
	if tries < 1 {
		tries = 1
	}
	for i := 0; ; i++ {
		lv, err := c.Live()
		if err != nil {
			return false, false, err
		}
		if lv.held(slot) {
			return true, false, nil
		}
		if !lv.creating(slot) {
			return false, false, nil
		}
		if i+1 >= tries {
			return false, true, nil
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

// end ends p and confirms the end by a wait; p is closed. A process is
// reported ended only when the sweep's own end succeeded and the wait
// confirmed it.
func end(p *proc, rep *Report) {
	defer p.close()
	f := p.found()
	if !p.canEnd {
		f.Why = "it could not be opened to end it"
		rep.NotEnded = append(rep.NotEnded, f)
		rep.keep(p.Slot, "a runner process outside every live run that could not be ended")
		return
	}
	terr := windows.TerminateProcess(p.h, 1)
	ev, werr := windows.WaitForSingleObject(p.h, endWait)
	gone := werr == nil && ev == windows.WAIT_OBJECT_0
	switch {
	case terr != nil && gone:
		rep.Exited = append(rep.Exited, f)
	case terr != nil:
		f.Why = "it could not be ended: " + terr.Error()
		rep.NotEnded = append(rep.NotEnded, f)
		rep.keep(p.Slot, "a runner process outside every live run that could not be ended")
	case !gone:
		f.Why = fmt.Sprintf("its end was not confirmed within %d seconds", endWait/1000)
		rep.NotEnded = append(rep.NotEnded, f)
		rep.keep(p.Slot, "a runner process outside every live run whose end was not confirmed")
	default:
		rep.Ended = append(rep.Ended, f)
	}
}

// inspectProc is inspect; a variable so a test can sweep processes of
// its own making.
var inspectProc = inspect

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
