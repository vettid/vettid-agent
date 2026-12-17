//go:build linux

package main

// `vettid-agent state-wipe --name <n> [--check]` (AGENT-LINUX-RUNTIME §5, the
// elevated pair's and forget's step 4): it runs as the connector's account
// and nothing else, started by the elevated command through a uid and gid
// drop (stateWipeAs), so that root never follows a path inside the folder
// the connector's account can change. It opens the state folder with
// O_DIRECTORY|O_NOFOLLOW and each file in it relative to that with
// O_NOFOLLOW|O_NONBLOCK, checks with fstat that it is a regular file with
// one link owned by this account, overwrites it with zeros, syncs it and
// removes it. A link, a FIFO or any other kind of file is refused and
// touched by nothing. With --check it only says whether a state file (or
// the leftover of a write) is there.
//
// The answer is the last line of standard output: "state-wipe: none",
// "state-wipe: present" (check) or "state-wipe: wiped".

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/channel"
)

// The check of the drop and the state's root, which tests replace.
var (
	wipeVerify    = verifyDropped
	wipeStateRoot = stateRoot
)

func runStateWipe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("state-wipe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "the `NAME` of the pairing")
	check := fs.Bool("check", false, "only say whether a state file is there")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: vettid-agent state-wipe --name NAME [--check] (run by pair and forget as the connector's account only)")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || !channel.ValidName(*name) {
		fs.Usage()
		return 2
	}
	uid, err := wipeVerify(*name)
	if err != nil {
		fmt.Fprintf(stderr, "vettid-agent state-wipe: %v\n", err)
		return 1
	}
	res, err := wipeStateFolder(filepath.Join(wipeStateRoot, *name), uid, *check)
	if err != nil {
		var partial *wipePartialError
		if errors.As(err, &partial) {
			fmt.Fprintf(stderr, "vettid-agent state-wipe: PARTIAL: %v\n", err)
			if partial.notDurable {
				return wipeNotDurableExit
			}
			return wipePartialExit
		}
		fmt.Fprintf(stderr, "vettid-agent state-wipe: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, res)
	return 0
}

// verifyDropped checks that this process is the pairing's connector
// account and nothing more (AGENT-LINUX-RUNTIME §8, the uid drop): real,
// effective and saved uid and gid are the account's, which is not root's,
// no supplementary group, no capability; then it sets no_new_privs and
// reads it back. It returns the account's uid.
func verifyDropped(n string) (uint32, error) {
	u, err := user.Lookup(channel.ConnectorUser(n))
	if err != nil {
		return 0, errors.New("the pairing's connector account does not exist")
	}
	uid64, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid64, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil || uid64 == 0 || gid64 == 0 {
		return 0, errors.New("the pairing's connector account is not usable")
	}
	uid, gid := int(uid64), int(gid64)
	r, e, s := unix.Getresuid()
	if r != uid || e != uid || s != uid {
		return 0, errors.New("not run as the pairing's connector account")
	}
	r, e, s = unix.Getresgid()
	if r != gid || e != gid || s != gid {
		return 0, errors.New("not run as the pairing's connector account's group")
	}
	if groups, err := unix.Getgroups(); err != nil || len(groups) != 0 {
		return 0, errors.New("the process holds supplementary groups")
	}
	if capsHeld() {
		return 0, errors.New("the process holds capabilities")
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return 0, fmt.Errorf("no_new_privs could not be set: %w", err)
	}
	if v, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); err != nil || v != 1 {
		return 0, errors.New("no_new_privs is not set")
	}
	return uint32(uid), nil
}

// capsHeld reports whether the process has an effective or permitted
// capability, from /proc/self/status; unreadable counts as held.
func capsHeld() bool {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return true
	}
	seen := 0
	for _, l := range strings.Split(string(b), "\n") {
		for _, k := range []string{"CapEff:", "CapPrm:"} {
			if v, ok := strings.CutPrefix(l, k); ok {
				seen++
				if strings.Trim(strings.TrimSpace(v), "0") != "" {
					return true
				}
			}
		}
	}
	return seen != 2
}
