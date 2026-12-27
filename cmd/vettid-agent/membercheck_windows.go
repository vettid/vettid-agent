//go:build windows

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	installer "github.com/vettid/vettid-agent/internal/install"
)

// runMemberCheck is the check of a domain member's own token, run as
// SYSTEM by its own service for a moment while installing
// (installer.CheckMemberToken). Its only input is the member's SID; its
// only output is the service's exit code.
func runMemberCheck(args []string, _, stderr io.Writer) int {
	fs := flag.NewFlagSet("member-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sid := fs.String("sid", "", "the member's `SID`")
	var hold, startHold *time.Duration
	if memberCheckHoldFlags != nil {
		hold, startHold = memberCheckHoldFlags(fs)
	}
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: vettid-agent member-check --sid SID (started by install, as a service, only)")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	if _, err := windows.StringToSid(*sid); err != nil {
		fs.Usage()
		return 2
	}
	in, err := isWindowsService()
	if err != nil || !in {
		fmt.Fprintln(stderr, "vettid-agent member-check: install starts this as a service; it does nothing on its own.")
		return 2
	}
	s := memberCheckService{sid: *sid}
	if hold != nil {
		s.hold, s.startHold = *hold, *startHold
	}
	// A service of its own process: svc.Run doesn't use the name.
	if err := svc.Run(installer.MemberCheckPrefix, s); err != nil {
		return 1
	}
	return 0
}

// memberCheckHoldFlags is set only in the runtest build (CI's tests): it
// adds --test-hold, a wait before the check, so that its time limit and
// its end part way can be tested, and --test-start-hold, a wait before
// it reports running, for the cleanup's wait on a pending state.
var memberCheckHoldFlags func(fs *flag.FlagSet) (hold, startHold *time.Duration)

type memberCheckService struct {
	sid             string
	hold, startHold time.Duration
}

// Execute runs the check and stops with its verdict. A stop asked for
// before it ends stops it with no verdict.
func (s memberCheckService) Execute(_ []string, reqs <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	time.Sleep(s.startHold)
	done := make(chan uint32, 1)
	go func() {
		time.Sleep(s.hold)
		done <- installer.MemberCheckCode(s.sid)
	}()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case code := <-done:
			st <- svc.Status{State: svc.StopPending}
			return true, code
		case r := <-reqs:
			switch r.Cmd {
			case svc.Interrogate:
				st <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				return false, uint32(windows.ERROR_OPERATION_ABORTED)
			}
		}
	}
}
