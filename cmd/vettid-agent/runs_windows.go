//go:build windows

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	runs "github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/runfolders"
	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/runslots"
	"github.com/vettid/vettid-agent/internal/runstart"
)

// answerKept is how long a run's answer is kept after its end, and the
// service held for it (AGENT-SEPARATE-ACCOUNT §5: no idle stop while a run
// is in flight or its answer is kept). A variable only so the runtest
// build can shorten it.
var answerKept = 10 * time.Minute

// launcherPath is the launcher's path: vettid-agent-launcher.exe beside
// this program, in its administrator-only folder, which is also the
// launcher's current directory (chosen; not in the spec). A variable so a
// test can name another.
var launcherPath = func() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(exe), "vettid-agent-launcher.exe"), nil
}

// maxRunOutput bounds the output a run's answer keeps (chosen).
const maxRunOutput = 1 << 20

// holder is what holds the service up (the host's Hold and Release).
type holder interface {
	Hold()
	Release()
}

// runOutcome is what a run came to.
type runOutcome struct {
	// Slot is the slot the run used; 0 if none was taken.
	Slot int
	// Started says the program started (runstart.Start returned a run).
	Started bool
	// Exit is the program's exit code, and Exited whether it exited by
	// itself before its end.
	Exit   uint32
	Exited bool
	// Output is its standard output and error, at most maxRunOutput.
	Output []byte
	// Err is why the run did not start or its end is not confirmed; the
	// slot then stays out of use until Tidy confirms it.
	Err error
}

// startRun runs program (an absolute path) with args in a free slot, as
// that slot's runner (AGENT-PLAN A3.10c): Take, runstart.Start with the
// slot's stored password (cleared once Start returns), Started, the wait
// (within timeout), then Done, which ends the job and removes the run's
// folders. The service is held from the Take until answerKept after Done
// (h). A batch file is refused here: its command line is A3.8b's.
func (ss *serviceSlots) startRun(h holder, program string, args []string, timeout time.Duration) runOutcome {
	ss.mu.RLock()
	defer ss.mu.RUnlock()
	if ss.slots == nil || ss.pws == nil {
		return runOutcome{Err: errors.New("the service holds no run slots: " + ss.why)}
	}
	p, err := runs.Prepare(program, "")
	if err != nil {
		return runOutcome{Err: fmt.Errorf("the program: %w", err)}
	}
	defer p.Close()
	vol, idx, batch := p.Image()
	if batch {
		return runOutcome{Err: errors.New("a batch file is not run here")}
	}
	launcher, err := launcherPath()
	if err != nil {
		return runOutcome{Err: fmt.Errorf("the launcher: %w", err)}
	}
	lease, err := ss.slots.Take(false)
	if err != nil {
		return runOutcome{Err: err}
	}
	h.Hold()
	defer time.AfterFunc(answerKept, h.Release)
	o := runOutcome{Slot: lease.Slot()}
	spec, err := ss.runSpec(lease, launcher, p.Path, args, vol, idx)
	if err != nil {
		_, derr := lease.Done(nil, nil)
		o.Err = errors.Join(err, derr)
		return o
	}
	r, err := runstart.Start(spec)
	clear(spec.Password)
	if err != nil {
		_, derr := lease.Done(nil, err)
		o.Err = errors.Join(err, derr)
		return o
	}
	o.Started = true
	if err := lease.Started(r); err != nil {
		ss.log.Warn("a run's start could not be marked", "slot", o.Slot, "err", err)
	}
	read := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(io.LimitReader(r.Output, maxRunOutput))
		read <- b
	}()
	exit, werr := r.Wait(timeout)
	res, derr := lease.Done(r, nil)
	o.Output = <-read
	switch {
	case werr == nil:
		o.Exit, o.Exited = exit, true
	case res.Exited:
		o.Exit, o.Exited = res.ExitCode, true
	}
	o.Err = derr
	return o
}

// runSpec is the run's runstart.Spec for lease: the slot's runner and
// stored password, the launcher, an environment the service builds with
// the run's own profile folders (§3 (a)), and the run's work folder as
// its current directory.
func (ss *serviceSlots) runSpec(lease *runslots.Lease, launcher, program string, args []string, vol uint32, idx uint64) (runstart.Spec, error) {
	slot := lease.Slot()
	name, err := runner.Name(ss.n, slot)
	if err != nil {
		return runstart.Spec{}, err
	}
	sid, ok, err := runner.LocalSID(ss.n, slot)
	if err != nil || !ok {
		return runstart.Spec{}, fmt.Errorf("slot %d's runner account: %v (there %v)", slot, err, ok)
	}
	sealed, ok, err := ss.pws.Load()
	if err != nil || !ok {
		return runstart.Spec{}, fmt.Errorf("the runner passwords: %v (stored %v)", err, ok)
	}
	pw, err := sealed.Open(slot)
	if err != nil {
		return runstart.Spec{}, err
	}
	f := lease.Folders
	sysRoot := os.Getenv("SystemRoot")
	env := []string{
		"SystemRoot=" + sysRoot, "windir=" + sysRoot, "SystemDrive=" + os.Getenv("SystemDrive"),
		"PATH=" + filepath.Join(sysRoot, "System32"),
		"USERPROFILE=" + f.Path(runfolders.Home), "HOME=" + f.Path(runfolders.Home),
		"TEMP=" + f.Path(runfolders.Tmp), "TMP=" + f.Path(runfolders.Tmp),
		"APPDATA=" + f.Path(runfolders.AppData), "LOCALAPPDATA=" + f.Path(runfolders.LocalAppData),
	}
	cmd := []string{windows.EscapeArg(program)}
	for _, a := range args {
		cmd = append(cmd, windows.EscapeArg(a))
	}
	return runstart.Spec{
		Slot: slot, RunnerName: name, RunnerSID: sid.String(), Password: pw, ServiceSID: ss.service,
		Launcher: launcher, LauncherDir: filepath.Dir(launcher), Env: env,
		Program: program, CmdLine: strings.Join(cmd, " "), Cwd: f.Path(runfolders.Work),
		ImageVolume: vol, ImageIndex: idx, Way: runstart.WayNone,
		Folders: f, Record: ss.slots.Records(), Log: ss.log,
	}, nil
}
