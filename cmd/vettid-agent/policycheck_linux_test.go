//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/vettid/vettid-agent/internal/checker"
)

// The subcommand takes no arguments: systemd starts it with none.
func TestPolicyCheckTakesNoArguments(t *testing.T) {
	var out, errb bytes.Buffer
	if got := run([]string{"policycheck", "x"}, &out, &errb); got != 2 || errb.Len() == 0 {
		t.Errorf("exit %d, %q", got, errb.String())
	}
	var found bool
	for _, c := range commands {
		found = found || c.name == "policycheck" && c.run != nil
	}
	if !found {
		t.Error("policycheck is not a command")
	}
}

// The oneshot runs its pass and exits 0 whatever the pass finds (a failure
// would count against the service's trigger), and it makes the pass of the
// environment it is given, once.
func TestPolicyCheckRunsOnePassAndExitsZero(t *testing.T) {
	var errb bytes.Buffer
	runs := 0
	got := policyCheckWith(nil, &errb, func() *checker.PassEnv {
		runs++
		missing := checker.Chain{Start: t.TempDir(), Rel: []string{"nothing-here"}}
		return &checker.PassEnv{
			State: &checker.PassState{Chain: missing}, Root: missing,
			PairingChain: func(string) checker.Chain { return missing },
			Boot:         func() (string, error) { return "", errors.New("no boot id") },
			BootNow:      func() (int64, error) { return 0, errors.New("no clock") },
			Round:        func(context.Context) *checker.PkgRound { return nil },
			Logf:         func(f string, a ...any) { fmt.Fprintf(&errb, f+"\n", a...) },
		}
	})
	if got != 0 || runs != 1 || errb.Len() == 0 {
		t.Errorf("exit %d, %d passes, log %q", got, runs, errb.String())
	}
}
