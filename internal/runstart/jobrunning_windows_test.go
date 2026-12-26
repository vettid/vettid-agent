//go:build windows

package runstart

import (
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/windows"
)

// inJob starts cmd /c with args in a new job and returns the job and a
// handle to the process (kept, so the process object outlives its exit).
func inJob(t *testing.T, args ...string) (windows.Handle, windows.Handle, *exec.Cmd) {
	t.Helper()
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(job) })
	cmd := exec.Command("cmd.exe", append([]string{"/d", "/c"}, args...)...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(h) })
	if err := windows.AssignProcessToJobObject(job, h); err != nil {
		windows.TerminateProcess(h, 1)
		t.Fatal(err)
	}
	return job, h, cmd
}

// TestRunningInJob: a process of the job still running counts; one that
// has ended (signaled, its object still held) does not, even when asked
// for by its id as a listing just after its exit can give it; nor does
// an id that names a process outside the job.
func TestRunningInJob(t *testing.T) {
	job, h, cmd := inJob(t, "ping -n 30 127.0.0.1 >nul")
	pid := uint32(cmd.Process.Pid)
	if processEnded(job, pid) {
		t.Fatal("a running process said ended")
	}
	if n, err := runningInJob(job); err != nil || n < 1 {
		t.Fatalf("running: %d, %v", n, err)
	}
	if err := windows.TerminateJobObject(job, 1); err != nil {
		t.Fatal(err)
	}
	if ev, err := windows.WaitForSingleObject(h, 5000); err != nil || ev != windows.WAIT_OBJECT_0 {
		t.Fatalf("waiting: %#x, %v", ev, err)
	}
	cmd.Wait()
	in, err := isInJob(h, job)
	if err != nil || !in {
		t.Fatalf("the ended process is in the job: %v, %v", in, err)
	}
	// Its object is still there (h): an open by id finds it, signaled.
	if !processEnded(job, pid) {
		t.Fatal("an ended process said running")
	}
	if !processEnded(job, uint32(os.Getpid())) {
		t.Fatal("a process outside the job said running")
	}
	if n, err := runningInJob(job); err != nil || n != 0 {
		t.Fatalf("after the end: %d, %v", n, err)
	}
}
