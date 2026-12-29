//go:build linux && runtest

package runhelper

// The runtest build's seams for the root tests of the last hidden-path check
// (AGENT-LINUX-CHECKER §8). VETTID_TEST_HIDDEN, set in the helper's unit by
// the test, holds comma-separated words:
//
//	tree=<dir>    the guard watches <dir>/systemd and <dir>/dbus, not the
//	              machine's paths, and judges every socket that is on neither list
//	noevents      the watches' events are no reason to check, so only the
//	              checks the helper makes itself find what shows through
//	gate=<path>   a run waits, after the connector's go and before its last
//	              check, by making <path>.at and waiting for <path>.go
//	absentrefuses an absent varlink.json refuses, as it always does outside the
//	              tests (the runtest default is: an absent file lets runs through)
//	failkill      writes to cgroup.freeze and cgroup.kill fail
//	failpids      and so do the kill of each process through its pidfd and the
//	              cleaner's kill of the runner's processes
//	gate2=<path>  a run waits, just before the loop that waits for its end,
//	              by making <path>.at and waiting for <path>.go
//	holdlast=<ms> the guard's lock is held for that long just before the last
//	              check, whose bound is then 300 ms
//
// VETTID_TEST_STARTED=<path>, a variable of its own, makes a run create
// <path> once it has been told started and is about to wait for its end,
// so that a test can tell a run that is going from one that is still
// starting.

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func init() {
	// The root tests make helper units with no varlink.json, so without the
	// word "absentrefuses" an absent file does not refuse.
	absentVarlinkIsMissing = false
	v := os.Getenv("VETTID_TEST_HIDDEN")
	if v == "" {
		return
	}
	for _, w := range strings.Split(v, ",") {
		k, val, _ := strings.Cut(w, "=")
		switch k {
		case "tree":
			hiddenTestConfig = func(c *HiddenConfig) {
				sys := filepath.Join(val, "systemd")
				c.Dbus = filepath.Join(val, "dbus")
				c.Systemd = sys
				c.Private = filepath.Join(sys, "private")
				c.Manager = filepath.Join(sys, "io.systemd.Manager")
				c.Userdb = filepath.Join(sys, "userdb")
				c.SockNode = filepath.Join(sys, "inaccessible/sock")
				c.DirNode = filepath.Join(sys, "inaccessible/dir")
				c.Exempt = []string{}
				c.File, c.State = VarlinkFile{V: 1}, VarlinkValid
			}
		case "absentrefuses":
			absentVarlinkIsMissing = true
		case "noevents":
			eventRelevant = func(uint32) bool { return false }
		case "gate":
			testGate = func() {
				_ = os.WriteFile(val+".at", nil, 0o600)
				for i := 0; i < 600; i++ {
					if _, err := os.Lstat(val + ".go"); err == nil {
						return
					}
					time.Sleep(50 * time.Millisecond)
				}
			}
		case "failkill":
			cgWriteHook = func(name string) error {
				if name == "cgroup.freeze" || name == "cgroup.kill" {
					return unix.EIO
				}
				return nil
			}
		case "failpids":
			cgPidfdSend = func(int, unix.Signal) error { return unix.EPERM }
			killPIDHook = func() error { return unix.EPERM }
		case "gate2":
			beforeRunning = func() {
				_ = os.WriteFile(val+".at", nil, 0o600)
				for i := 0; i < 600; i++ {
					if _, err := os.Lstat(val + ".go"); err == nil {
						return
					}
					time.Sleep(50 * time.Millisecond)
				}
			}
		case "holdlast":
			ms, _ := strconv.Atoi(val)
			lastCheckWait = 300 * time.Millisecond
			beforeLastCheck = func(g *HiddenGuard) {
				g.mu.Lock()
				go func() { time.Sleep(time.Duration(ms) * time.Millisecond); g.mu.Unlock() }()
			}
		}
	}
}

// init of the started marker runs after the one above, so that it wraps
// whatever that one made of beforeRunning.
func init() {
	p := os.Getenv("VETTID_TEST_STARTED")
	if p == "" {
		return
	}
	prev := beforeRunning
	beforeRunning = func() {
		_ = os.WriteFile(p, nil, 0o600)
		prev()
	}
}
