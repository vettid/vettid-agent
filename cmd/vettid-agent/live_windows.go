//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
	installer "github.com/vettid/vettid-agent/internal/install"
	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/runslots"
	"github.com/vettid/vettid-agent/internal/sweep"
	"github.com/vettid/vettid-agent/internal/taskdeny"
)

// slotsLive is the service's run slots as the live query reads them.
type slotsLive struct{ s *runslots.Slots }

func (l slotsLive) LiveJobs() (liveAnswer, error) {
	if l.s == nil {
		return liveAnswer{}, errors.New("no run slots")
	}
	lv, err := l.s.Live()
	if err != nil {
		return liveAnswer{}, err
	}
	a := liveAnswer{Creating: lv.Creating}
	for _, j := range lv.Jobs {
		a.Jobs = append(a.Jobs, liveJob{PID: j.PID, Created: j.Created})
	}
	return a, nil
}

// recordsDir is pairing n's slot records folder, records\ in its state
// directory (chosen; not in the spec), which only administrators and the
// service can change.
func recordsDir(n string) (string, error) {
	dir, err := stateDir(n)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "records"), nil
}

// liveWait bounds the live query, its dial and its exchange (chosen).
const liveWait = 10 * time.Second

// serviceState is scmState; a variable so a test can give each state.
var serviceState = scmState

// scmState is pairing n's service's state as the service manager
// reports it (SERVICE_STOPPED, SERVICE_RUNNING and so on).
func scmState(n string) (uint32, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, fmt.Errorf("the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(m)
	p, err := windows.UTF16PtrFromString(channel.ServiceName(n))
	if err != nil {
		return 0, err
	}
	h, err := windows.OpenService(m, p, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0, fmt.Errorf("the connector service %s: %w", channel.ServiceName(n), err)
	}
	defer windows.CloseServiceHandle(h)
	var ss windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(h, &ss); err != nil {
		return 0, fmt.Errorf("the connector service's state: %w", err)
	}
	return ss.CurrentState, nil
}

// stateNames are the service states as the report says them.
var stateNames = map[uint32]string{
	windows.SERVICE_STOPPED:          "stopped",
	windows.SERVICE_START_PENDING:    "starting",
	windows.SERVICE_STOP_PENDING:     "stopping",
	windows.SERVICE_RUNNING:          "running",
	windows.SERVICE_CONTINUE_PENDING: "resuming",
	windows.SERVICE_PAUSE_PENDING:    "pausing",
	windows.SERVICE_PAUSED:           "paused",
}

// notAnswering is the live answer when the service's channel is not
// there: nothing is live only if the service manager reports the
// service stopped; any other state, or a state that cannot be read, is
// an error.
func notAnswering(n string, cause error) (sweep.Live, error) {
	st, err := serviceState(n)
	if err != nil {
		return sweep.Live{}, fmt.Errorf("the service does not answer (%v), and its state could not be read: %w", cause, err)
	}
	if st == windows.SERVICE_STOPPED {
		return sweep.Live{Stopped: true}, nil
	}
	name, ok := stateNames[st]
	if !ok {
		name = "in an unknown state"
	}
	return sweep.Live{}, fmt.Errorf("the service is %s but does not answer: %w", name, cause)
}

// deadliner is a connection whose reads and writes can be bounded.
type deadliner interface{ SetDeadline(time.Time) error }

// queryLive asks pairing n's service what is live (channel.OpLive). The
// service is never started for this.
func queryLive(n string) (sweep.Live, error) {
	pipe, err := stubReadPipe(n)
	if errors.Is(err, channel.ErrNoService) {
		return notAnswering(n, err)
	}
	if err != nil {
		return sweep.Live{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), liveWait)
	defer cancel()
	conn, err := stubDial(ctx, channel.DialConfig{Pipe: pipe, Service: stubService(n), Op: channel.OpLive, Version: readVersion().Version})
	if errors.Is(err, channel.ErrNoService) {
		return notAnswering(n, err)
	}
	if err != nil {
		return sweep.Live{}, fmt.Errorf("asking the service: %w", err)
	}
	defer conn.Close()
	d, ok := conn.(deadliner)
	if !ok {
		return sweep.Live{}, errors.New("asking the service: the channel cannot bound its wait")
	}
	if err := d.SetDeadline(time.Now().Add(liveWait)); err != nil {
		return sweep.Live{}, fmt.Errorf("asking the service: %w", err)
	}
	if err := channel.SendRequest(conn, channel.Request{}); err != nil {
		return sweep.Live{}, fmt.Errorf("asking the service: %w", err)
	}
	var out bytes.Buffer
	code, err := channel.Relay(io.LimitReader(conn, 1<<20), &out)
	if err != nil {
		return sweep.Live{}, fmt.Errorf("reading the service's answer: %w", err)
	}
	if code != 0 {
		return sweep.Live{}, fmt.Errorf("the service could not answer: %s", strings.TrimSpace(out.String()))
	}
	return parseLive(out.Bytes())
}

// parseLive reads the live query's answer: exactly the line the service
// writes (json.Marshal of a liveAnswer and a newline), with every field
// present and no null, each slot 1 to runslots.Count, listed once, and
// each job process a non-zero id and creation time. Anything else is an
// error.
func parseLive(b []byte) (sweep.Live, error) {
	bad := func(why string) (sweep.Live, error) {
		return sweep.Live{}, fmt.Errorf("the service's answer cannot be read: %s", why)
	}
	line, ok := bytes.CutSuffix(b, []byte("\n"))
	if !ok {
		return bad("it is not one line")
	}
	var a liveAnswer
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if err := d.Decode(&a); err != nil {
		return bad(err.Error())
	}
	if a.Creating == nil || a.Jobs == nil {
		return bad("a field is missing or null")
	}
	seen := map[int]bool{}
	for _, s := range a.Creating {
		if s < 1 || s > runslots.Count {
			return bad("a slot number out of range")
		}
		if seen[s] {
			return bad("a slot listed twice")
		}
		seen[s] = true
	}
	for _, j := range a.Jobs {
		if j.PID == 0 || j.Created == 0 {
			return bad("a job process without its id or creation time")
		}
	}
	// Only the bytes the service writes: no other spelling, order,
	// spacing, repeated name, null or anything after it.
	if want, err := json.Marshal(a); err != nil || !bytes.Equal(line, want) {
		return bad("it is not in the form the service writes")
	}
	lv := sweep.Live{Creating: a.Creating}
	for _, j := range a.Jobs {
		lv.Jobs = append(lv.Jobs, sweep.Job{PID: j.PID, Created: j.Created})
	}
	return lv, nil
}

// statusSweep is the elevated status's sweep of pairing n
// (AGENT-SEPARATE-ACCOUNT §3, the elevated status and repair sweep): run
// only from an elevated process, it ends the runner processes outside
// every live job and reports it, with the slots' key marks. It returns
// 1 when the sweep left something undone (the live answer unread, a
// slot out of use, a key mark, a process left alone, a runner account
// missing) or could not run, 0 otherwise. With no runner account and no
// records folder it does nothing; not elevated, it says the sweep did
// not run. Elevated, it then reads the runner accounts back
// (statusRunnerAccounts).
func statusSweep(n string, stdout, stderr io.Writer) int {
	elevated := windows.GetCurrentThreadEffectiveToken().IsElevated()
	code := sweepStatus(n, stdout, stderr)
	if c := statusRunnerAccounts(n, elevated, stdout, stderr); c > code {
		code = c
	}
	return code
}

// runnerAccount reads back pairing n's runner in slot: whether a local
// user has its name, and how it differs from a runner as installed
// (runner.Check's problems: its rights and denies, its flags, hidden,
// not an administrator; and taskdeny's: denied scheduled tasks). A test
// replaces it.
var runnerAccount = func(n string, slot int) (name string, found bool, problems []string, err error) {
	name, err = runner.Name(n, slot)
	if err != nil {
		return "", false, nil, err
	}
	// An account that can't be looked up is the sweep's to report.
	sid, found, err := runner.LocalSID(n, slot)
	if err != nil || !found {
		return name, false, nil, nil
	}
	r, err := runner.Check(name)
	if err != nil {
		return name, true, nil, err
	}
	problems = r.Problems()
	// Scheduled tasks denied to it: the top entries and every task file
	// and folder under them (AGENT-SEPARATE-ACCOUNT §3). Judged from the
	// account's SID, its local groups and the batch logon's groups, not
	// from a real batch logon's token as install and upgrade judge it:
	// status holds no runner password. A group only a real logon adds
	// (one a policy of this computer gives batch logons) is not seen
	// here; install and upgrade's walk sees it.
	if err := taskdeny.CheckTree(sid); errors.Is(err, taskdeny.ErrMissing) {
		problems = append(problems, "it is not denied scheduled tasks ("+taskdeny.Detail(err)+")")
	} else if err != nil {
		return name, true, nil, err
	}
	return name, true, problems, nil
}

// statusRunnerAccounts is the elevated status's re-check of pairing n's
// runner accounts (AGENT-PLAN A3.10c: the console, RDP and network logon
// denies are re-checked only by the elevated status and at install and
// upgrade; the service can't read account rights). A runner that is not
// as installed, or can't be read back, is named, with exit status 1; a
// missing one, or one that can't be looked up, is the sweep's to report.
// Not elevated, it says nothing. The texts are chosen, not in the spec.
func statusRunnerAccounts(n string, elevated bool, stdout, stderr io.Writer) int {
	if !elevated {
		return 0
	}
	code := 0
	for slot := 1; slot <= runslots.Count; slot++ {
		name, found, problems, err := runnerAccount(n, slot)
		switch {
		case err != nil:
			fmt.Fprintf(stderr, "vettid-agent status: the run account %s (slot %d) could not be read back: %v\n", name, slot, err)
			code = 1
		case !found:
		case len(problems) > 0:
			fmt.Fprintf(stdout, "Run account %s (slot %d) is not as installed: %s.\n", name, slot, strings.Join(problems, "; "))
			code = 1
		}
	}
	return code
}

// sweepStatus is the elevated status's sweep (statusSweep's first part).
func sweepStatus(n string, stdout, stderr io.Writer) int {
	// The effective token: a caller impersonating another user is that user.
	elevated := windows.GetCurrentThreadEffectiveToken().IsElevated()
	notSwept := func() int {
		fmt.Fprintln(stdout, "Runner processes: not swept. Run status as an administrator to sweep them.")
		return 0
	}
	cfg := sweep.Config{
		Runners: map[string]int{},
		Live:    func() (sweep.Live, error) { return queryLive(n) },
	}
	var missing []int
	for slot := 1; slot <= runslots.Count; slot++ {
		sid, ok, err := runner.LocalSID(n, slot)
		if err != nil {
			if !elevated {
				return notSwept()
			}
			fmt.Fprintf(stderr, "vettid-agent status: the runner account of slot %d could not be read: %v\n", slot, err)
			return 1
		}
		if !ok {
			missing = append(missing, slot)
			continue
		}
		cfg.Runners[sid.String()] = slot
	}
	dir, err := recordsDir(n)
	if err != nil {
		fmt.Fprintf(stderr, "vettid-agent status: the records' folder: %v\n", err)
		return 1
	}
	// Elevated, the pairing's state folder is checked and held before
	// anything in it is looked at or opened (AGENT-PLAN A5.5, 0.1.32).
	// With no state folder, there are no records: nothing under it is
	// looked at.
	noState := false
	if elevated {
		h, err := holdStateFolder(n)
		switch {
		case errors.Is(err, os.ErrNotExist):
			noState = true
		case err != nil:
			fmt.Fprintf(stderr, "vettid-agent status: the state folder: %v\n", err)
			return 1
		default:
			defer windows.CloseHandle(h)
		}
	}
	lerr := os.ErrNotExist
	if !noState {
		_, lerr = os.Lstat(dir)
	}
	if len(cfg.Runners) == 0 && (!elevated || errors.Is(lerr, os.ErrNotExist)) {
		// No runner account, and no records folder (or none this account
		// may look into): runs in separate accounts are not set up.
		return 0
	}
	if !elevated {
		return notSwept()
	}
	var recs *runslots.Records
	if lerr == nil {
		recs, err = runslots.NewRecords(dir, stubService(n))
		if err != nil {
			fmt.Fprintf(stderr, "vettid-agent status: the records' folder: %v\n", err)
			return 1
		}
		defer recs.Close()
		cfg.Records = recs
	} else if !errors.Is(lerr, os.ErrNotExist) {
		fmt.Fprintf(stderr, "vettid-agent status: the records' folder: %v\n", lerr)
		return 1
	}
	if len(cfg.Runners) == 0 && !recordsHeld(recs) {
		// The service makes the records folder at every start: with no
		// runner account and no record or key mark in it, runs in
		// separate accounts are still not set up.
		return 0
	}
	rep, err := sweep.Sweep(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "vettid-agent status: the sweep: %v\n", err)
		return 1
	}
	writeSweep(stdout, rep, missing)
	if rep.Degraded() || len(missing) > 0 {
		return 1
	}
	return 0
}

// writeSweep prints the sweep's report and the slots whose runner
// account is missing (plain lines; chosen, not in the spec: the owner
// words the status texts).
func writeSweep(w io.Writer, r sweep.Report, missing []int) {
	fmt.Fprintln(w, "Runner processes (elevated sweep):")
	if r.NoDebug {
		fmt.Fprintln(w, "  SeDebugPrivilege could not be enabled, so no process was opened or ended.")
	}
	if r.LiveErr != "" {
		fmt.Fprintf(w, "  Which runs are live could not be read from the service (%s), so nothing that depends on it was ended.\n", r.LiveErr)
	}
	proc := func(f sweep.Found) string {
		s := fmt.Sprintf("process %d (%s, session %d", f.PID, f.Image, f.Session)
		if f.Slot != 0 {
			s += fmt.Sprintf(", slot %d", f.Slot)
		}
		return s + ")"
	}
	for _, f := range r.Ended {
		fmt.Fprintf(w, "  Ended %s: it was outside every live run.\n", proc(f))
	}
	for _, f := range r.Exited {
		fmt.Fprintf(w, "  Gone %s: it exited before the sweep could end it.\n", proc(f))
	}
	for _, f := range r.NotEnded {
		fmt.Fprintf(w, "  Not ended %s: %s.\n", proc(f), f.Why)
	}
	for _, f := range r.Unsure {
		fmt.Fprintf(w, "  Left alone %s: %s.\n", proc(f), f.Why)
	}
	for _, f := range r.Unidentified {
		fmt.Fprintf(w, "  Left alone %s: %s.\n", proc(f), f.Why)
	}
	for _, s := range sortedKeys(r.Kept) {
		fmt.Fprintf(w, "  Slot %d stays out of use: %s.\n", s, r.Kept[s])
	}
	for _, s := range r.Marked {
		fmt.Fprintf(w, "  Slot %d's key folder was found a link or replaced; it stays out of use until it is repaired.\n", s)
	}
	for _, s := range sortedKeys(r.MarkUnread) {
		fmt.Fprintf(w, "  Slot %d's key mark could not be read (%s), so it is taken as marked and stays out of use until it is repaired.\n", s, r.MarkUnread[s])
	}
	for _, s := range missing {
		fmt.Fprintf(w, "  Slot %d has no runner account, so no run can use it.\n", s)
	}
	if !r.NoDebug {
		fmt.Fprintf(w, "  Looked at %d processes; %d could not be identified.\n", r.Listed, len(r.Unidentified))
	}
}

func sortedKeys(m map[int]string) []int {
	var out []int
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

// recordsHeld says whether any slot has a record or a key mark in recs
// (one that cannot be read counts as there).
func recordsHeld(recs *runslots.Records) bool {
	if recs == nil {
		return false
	}
	for slot := 1; slot <= runslots.Count; slot++ {
		if has, err := recs.Has(slot); has || err != nil {
			return true
		}
		if m, err := recs.Marked(slot); m || err != nil {
			return true
		}
	}
	return false
}

// programFilesDir is the Program Files folder; a test replaces it.
var programFilesDir = func() (string, error) {
	return windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
}

// statusUpgradeHold says, from any account, whether an upgrade's or a
// repair's hold is in pairing n's program folder (which every account
// may read). One there means that an upgrade or repair is running, or
// stopped part way without saying so (its process ended), leaving runs
// held and perhaps the service's start disabled, with exit status 1; one
// whose presence can't be read is said too. The texts are chosen, not in
// the spec.
func statusUpgradeHold(n string, stdout, stderr io.Writer) int {
	pf, err := programFilesDir()
	if err == nil {
		_, err = os.Lstat(filepath.Join(pf, "VettID", n, channel.UpgradeHoldName))
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		return 0
	case err != nil:
		fmt.Fprintf(stderr, "vettid-agent status: whether an upgrade or repair of pairing %s holds its runs could not be read: %v\n", n, err)
		return 1
	}
	fmt.Fprintf(stdout, "Pairing %s's runs are held by an upgrade or repair, and its service's start may be disabled: one is running, or one stopped part way. If none is running, an administrator runs the upgrade again, or, from the installed program, vettid-agent install --repair --name %s.\n", n, n)
	return 1
}

// memberCheckServicesLeft is installer.MemberCheckServicesLeft; a test
// seam.
var memberCheckServicesLeft = installer.MemberCheckServicesLeft

// statusElevated says whether status runs elevated; a test seam.
var statusElevated = func() bool { return windows.GetCurrentThreadEffectiveToken().IsElevated() }

// statusMemberCheckLeft says whether the member-check service of an
// install is there: one running now, or one an interrupted install left.
// The next install or an uninstall removes it. Only an administrator
// can see one: its access list is SYSTEM and administrators only, and the
// list of services leaves out, with no error, a service the caller may
// not query. So, not elevated, none found says that this wasn't checked,
// as does access denied to the list itself (a sign-in without
// INTERACTIVE), and neither changes the answer.
var statusMemberCheckLeft = func(stdout, stderr io.Writer) int {
	left, err := memberCheckServicesLeft()
	switch {
	case !statusElevated() && (errors.Is(err, windows.ERROR_ACCESS_DENIED) || err == nil && len(left) == 0):
		fmt.Fprintf(stdout, "Not checked: whether install's member-check service (%s...) is there. Only an administrator can see it: run `vettid-agent status --name <n>` as an administrator.\n", installer.MemberCheckPrefix)
		return 0
	case err != nil:
		fmt.Fprintf(stderr, "vettid-agent status: whether a member-check service of install's (%s...) is there could not be read: %v\n", installer.MemberCheckPrefix, err)
		return 1
	case len(left) == 0:
		return 0
	}
	fmt.Fprintf(stdout, "Install's member-check service %s is there: an install is running, or one stopped part way. If none is running, the next install or an uninstall removes it.\n", strings.Join(left, ", "))
	return 1
}
