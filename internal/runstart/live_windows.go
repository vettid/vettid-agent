//go:build windows

package runstart

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
)

// JobProcess is a process in a run's job: its id and creation time (a
// FILETIME as one number), which together name it even after the id is
// reused.
type JobProcess struct {
	PID     uint32
	Created uint64
}

// JobProcesses is the processes in the run's job now, for the elevated
// sweep's query of the live jobs (AGENT-SEPARATE-ACCOUNT §3, the
// elevated status and repair sweep). A process that exits between the
// job's listing and its open is left out, and so is an id that by then
// names a process outside the job. A run whose end is confirmed has
// none. An error means the job's processes cannot all be named: the
// sweep must then treat every process in some job as possibly this
// run's.
func (r *Run) JobProcesses() ([]JobProcess, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.job == 0 {
		return nil, nil
	}
	ids, err := jobProcesses(r.job)
	if err != nil {
		return nil, fmt.Errorf("listing the run's job: %w", err)
	}
	var out []JobProcess
	for _, id := range ids {
		p, ok, err := jobProcess(r.job, uint32(id))
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, p)
		}
	}
	return out, nil
}

// jobProcess reads process id's creation time, checking it is still in
// job; ok is false for a process that has exited or an id that now names
// a process outside the job.
func jobProcess(job windows.Handle, id uint32) (JobProcess, bool, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, id)
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return JobProcess{}, false, nil // exited
	}
	if err != nil {
		return JobProcess{}, false, fmt.Errorf("opening process %d of the run's job: %w", id, err)
	}
	defer windows.CloseHandle(h)
	in, err := isInJob(h, job)
	if err != nil {
		return JobProcess{}, false, fmt.Errorf("checking process %d is in the run's job: %w", id, err)
	}
	if !in {
		return JobProcess{}, false, nil // the id was reused outside the job
	}
	var created, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &created, &exit, &kernel, &user); err != nil {
		return JobProcess{}, false, fmt.Errorf("reading process %d's creation time: %w", id, err)
	}
	return JobProcess{PID: id, Created: uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)}, true, nil
}
