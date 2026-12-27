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
	var test *memberCheckTest
	if memberCheckTestFlags != nil {
		test = memberCheckTestFlags(fs)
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
	s := memberCheckService{sid: *sid, limit: installer.MemberCheckLimit}
	if test != nil {
		s.hold, s.startHold = *test.hold, *test.startHold
		if *test.limit != 0 {
			s.limit = *test.limit
		}
	}
	// A service of its own process: svc.Run doesn't use the name.
	if err := svc.Run(installer.MemberCheckPrefix, s); err != nil {
		return 1
	}
	return 0
}

// memberCheckTestFlags is set only in the runtest build (CI's tests): it
// adds --test-hold, a wait before the check, so that the time limits and
// its end part way can be tested; --test-start-hold, a wait before it
// reports running, for the cleanup's wait on a pending state; and
// --test-limit, its own time limit in place of
// installer.MemberCheckLimit.
var memberCheckTestFlags func(fs *flag.FlagSet) *memberCheckTest

type memberCheckTest struct{ hold, startHold, limit *time.Duration }

type memberCheckService struct {
	sid                    string
	hold, startHold, limit time.Duration
}

// Execute runs the check and stops with its verdict, once the installer
// has said it holds this process (installer.MemberCheckRelease). A stop
// asked for before then stops it with no verdict; at its own time limit
// it stops with installer.MemberCheckLimitCode, never a pass. The check
// itself can't be cancelled (a logon waiting for a domain controller):
// the process ends with it left running.
func (s memberCheckService) Execute(_ []string, reqs <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	start := time.Now()
	limit := time.NewTimer(s.limit)
	defer limit.Stop()
	st <- svc.Status{State: svc.StartPending}
	time.Sleep(s.startHold)
	done := make(chan uint32, 1)
	go func() {
		time.Sleep(s.hold)
		done <- installer.MemberCheckCode(s.sid)
	}()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	var verdict *uint32
	released := false
	for {
		if verdict != nil && released {
			st <- svc.Status{State: svc.StopPending}
			// Its own time limit once both are in: a verdict ready at
			// the same moment as the timer is not given.
			if time.Since(start) >= s.limit {
				return true, installer.MemberCheckLimitCode
			}
			return true, *verdict
		}
		select {
		case code := <-done:
			verdict = &code
		case <-limit.C:
			st <- svc.Status{State: svc.StopPending}
			return true, installer.MemberCheckLimitCode
		case r := <-reqs:
			switch r.Cmd {
			case installer.MemberCheckRelease:
				released = true
			case svc.Interrogate:
				st <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				return false, uint32(windows.ERROR_OPERATION_ABORTED)
			}
		}
	}
}
