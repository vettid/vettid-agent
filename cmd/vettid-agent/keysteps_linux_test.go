//go:build linux

package main

import (
	"bytes"
	"io"
	"strings"

	"github.com/vettid/vettid-agent/internal/channel"
	"testing"
)

// The elevated key steps run for root only; from any other account the
// hooks do nothing and the service refuses the request, with the text for
// it (the sudo wrapper and the administrator checks come later).
func TestKeyStepsAreForRootOnly(t *testing.T) {
	oldU, oldE := getuid, geteuid
	defer func() { getuid, geteuid = oldU, oldE }()
	getuid, geteuid = func() int { return 1000 }, func() int { return 1000 }
	if runningAsRoot() {
		t.Fatal("runningAsRoot is true for a user who is not root")
	}
	if ran, rc, rel := pairKeyStep("work", true, io.Discard); ran || rc != 0 || rel != nil {
		t.Errorf("pair's key step ran: %v %d", ran, rc)
	}
	if ran, rc := forgetKeyStep("work", io.Discard, io.Discard); ran || rc != 0 {
		t.Errorf("forget's key step ran: %v %d", ran, rc)
	}
}

// The root check is strict: the real and the effective uid are both 0.
func TestRunningAsRootIsStrict(t *testing.T) {
	oldU, oldE := getuid, geteuid
	defer func() { getuid, geteuid = oldU, oldE }()
	for _, c := range []struct {
		ruid, euid int
		want       bool
	}{
		{0, 0, true},
		{1000, 0, false}, // setuid root, run by someone else
		{0, 1000, false},
		{1000, 1000, false},
		{0, 1, false},
	} {
		getuid, geteuid = func() int { return c.ruid }, func() int { return c.euid }
		if got := runningAsRoot(); got != c.want {
			t.Errorf("ruid %d euid %d: %v, want %v", c.ruid, c.euid, got, c.want)
		}
		// And the hooks follow it. Not root, they do not run and the
		// service refuses the request. Mixed uids, they refuse here, with
		// their own exit code, before any channel is opened.
		if !c.want {
			var o, e bytes.Buffer
			ran, rc, rel := pairKeyStep("work", true, &o)
			ran2, rc2 := forgetKeyStep("work", &o, &e)
			if mixed := c.ruid != c.euid; mixed {
				if !ran || rc != 1 || rel != nil || !strings.Contains(o.String(), textMixedUIDs) || !ran2 || rc2 != 1 || !strings.Contains(e.String(), textMixedUIDs) {
					t.Errorf("ruid %d euid %d: ran %v/%v rc %d/%d %q %q", c.ruid, c.euid, ran, ran2, rc, rc2, o.String(), e.String())
				}
			} else if ran || rel != nil || ran2 {
				t.Errorf("ruid %d euid %d: a key step ran", c.ruid, c.euid)
			}
		}
	}
}

// A check answers none or present, a wipe none or wiped; nothing else.
func TestParseWipeAnswer(t *testing.T) {
	for _, c := range []struct {
		out   string
		check bool
		want  string
		ok    bool
	}{
		{wipeNone + "\n", true, wipeNone, true},
		{wipePresent + "\n", true, wipePresent, true},
		{wipeWiped + "\n", true, "", false},
		{wipeNone + "\n", false, wipeNone, true},
		{wipeWiped + "\n", false, wipeWiped, true},
		{wipePresent + "\n", false, "", false},
		{"noise\n" + wipeWiped + "\n", false, wipeWiped, true},
		{"", true, "", false},
		{"state-wipe: maybe\n", false, "", false},
	} {
		got, err := parseWipeAnswer(c.out, c.check)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("%q check=%v: %q %v", c.out, c.check, got, err)
		}
	}
}

// A caller with mixed uids never reaches the channel: the exchange is not run.
func TestMixedUIDsNeverReachTheChannel(t *testing.T) {
	oldU, oldE := getuid, geteuid
	oldX := pairExchange
	defer func() { getuid, geteuid, pairExchange = oldU, oldE, oldX }()
	getuid, geteuid = func() int { return 1000 }, func() int { return 0 }
	reached := false
	pairExchange = func(string, string, channel.Op, func() (channel.Request, error), io.Writer, io.Writer) int {
		reached = true
		return 0
	}
	var o, e bytes.Buffer
	if rc := runPair([]string{"--name", "work", "ABCD-EFGH"}, &o, &e); rc != 1 || reached || !strings.Contains(e.String(), textMixedUIDs) {
		t.Errorf("pair: rc %d reached %v %q", rc, reached, e.String())
	}
	if rc := runForget([]string{"--name", "work"}, &o, &e); rc != 1 {
		t.Errorf("forget: rc %d", rc)
	}
}
