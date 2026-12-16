//go:build windows

package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// measuredStartFailure is a start failure as this machine's System log
// renders it (another service's, error 0xC035001E).
const measuredStartFailure = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Service Control Manager' Guid='{555908d1-a6d7-4695-8e1e-26931d2012f4}' EventSourceName='Service Control Manager'/><EventID Qualifiers='49152'>7000</EventID><Version>0</Version><Level>2</Level><Task>0</Task><Opcode>0</Opcode><Keywords>0x8080000000000000</Keywords><TimeCreated SystemTime='2026-11-09T15:06:06.6809113Z'/><EventRecordID>4397</EventRecordID><Correlation/><Execution ProcessID='1416' ThreadID='7112'/><Channel>System</Channel><Computer>tyler</Computer><Security/></System><EventData><Data Name='param1'>Nested Network Virtualization</Data><Data Name='param2'>%%3224698910</Data><Binary>6C003100760068006C00770066000000</Binary></EventData></Event>`

func TestParseEventXML(t *testing.T) {
	e, err := parseEventXML(measuredStartFailure)
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 11, 9, 15, 6, 6, 680911300, time.UTC)
	if e.ID != 7000 || !e.Time.Equal(want) || len(e.Params) != 2 || e.Params[0] != "Nested Network Virtualization" || e.Params[1] != "%%3224698910" || e.Binary != "6C003100760068006C00770066000000" {
		t.Errorf("parsed %+v", e)
	}
	if startRefusedNoGrant(e) {
		t.Error("another error read as the missing grant")
	}
	if _, err := parseEventXML("<Event"); err == nil {
		t.Error("a torn event was read")
	}
}

func TestStartRefusedNoGrant(t *testing.T) {
	for _, c := range []struct {
		e    scmEvent
		want bool
	}{
		{scmEvent{ID: 7000, Params: []string{"x", "%%1314"}}, true},
		{scmEvent{ID: 7000, Params: []string{"x", " %%1314 "}}, true},
		{scmEvent{ID: 7000, Params: []string{"x", "%%13140"}}, false},
		{scmEvent{ID: 7000, Params: []string{"x", "1314"}}, false},
		{scmEvent{ID: 7000, Params: []string{"x"}}, false},
		{scmEvent{ID: 7009, Params: []string{"x", "%%1314"}}, false},
	} {
		if got := startRefusedNoGrant(c.e); got != c.want {
			t.Errorf("%+v: %v", c.e, got)
		}
	}
}

// The binary data names the service in UTF-16LE with its terminating
// zero, as measured.
func TestSameService(t *testing.T) {
	// "vettid-agent-ab" in UTF-16LE, then the zero.
	bin := "760065007400740069006400" + "2D00610067006500" + "6E0074002D006100" + "62000000"
	if !sameService(scmEvent{Binary: bin}, "ab") {
		t.Error("its own name not matched")
	}
	if !sameService(scmEvent{Binary: strings.ToLower(bin)}, "ab") {
		t.Error("lower case not matched")
	}
	if sameService(scmEvent{Binary: bin}, "abc") || sameService(scmEvent{Binary: "6C003100760068006C00770066000000"}, "ab") {
		t.Error("another service's name matched")
	}
	if !sameService(scmEvent{}, "ab") {
		t.Error("an event with no binary data is judged by its display name")
	}
}

func TestStatusMissingGrant(t *testing.T) {
	ss, lf, lo := serviceState, lastStartFailure, lastOwnEvent
	t.Cleanup(func() { serviceState, lastStartFailure, lastOwnEvent = ss, lf, lo })
	refused := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		what                string
		state               uint32
		stateErr            error
		fail                scmEvent
		found               bool
		failErr, ownErr     error
		own                 time.Time
		code                int
		wantOut, wantStderr string
	}{
		{what: "refused, never run since", state: windows.SERVICE_STOPPED, fail: scmEvent{ID: 7000, Time: refused, Params: []string{"", "%%1314"}}, found: true,
			code: 1, wantOut: "The connector service for pairing p can't start: Windows refuses it because its account no longer holds the right \"Replace a process level token\" (SeAssignPrimaryTokenPrivilege, Windows error 1314), which install gave it. An administrator gives it back by running `vettid-agent install --repair --name p` from the installed program.\n"},
		{what: "refused, run since", state: windows.SERVICE_STOPPED, fail: scmEvent{ID: 7000, Time: refused, Params: []string{"", "%%1314"}}, found: true, own: refused.Add(time.Second)},
		{what: "refused, an older run", state: windows.SERVICE_STOPPED, fail: scmEvent{ID: 7000, Time: refused, Params: []string{"", "%%1314"}}, found: true, own: refused.Add(-time.Hour), code: 1, wantOut: "can't start"},
		{what: "another service's", state: windows.SERVICE_STOPPED, fail: scmEvent{ID: 7000, Time: refused, Params: []string{"", "%%1314"}, Binary: "6C003100760068006C00770066000000"}, found: true},
		{what: "another error", state: windows.SERVICE_STOPPED, fail: scmEvent{ID: 7000, Time: refused, Params: []string{"", "%%1058"}}, found: true},
		{what: "none", state: windows.SERVICE_STOPPED},
		{what: "running", state: windows.SERVICE_RUNNING, fail: scmEvent{ID: 7000, Time: refused, Params: []string{"", "%%1314"}}, found: true},
		{what: "state unread", stateErr: errors.New("no service"), fail: scmEvent{ID: 7000, Time: refused, Params: []string{"", "%%1314"}}, found: true},
		{what: "System log unread", state: windows.SERVICE_STOPPED, failErr: errors.New("access is denied"), code: 1, wantStderr: "could not be read from the System log: access is denied"},
		{what: "Application log unread", state: windows.SERVICE_STOPPED, fail: scmEvent{ID: 7000, Time: refused, Params: []string{"", "%%1314"}}, found: true, ownErr: errors.New("access is denied"), code: 1, wantStderr: "could not be read from the Application log: access is denied"},
	} {
		t.Run(c.what, func(t *testing.T) {
			serviceState = func(string) (uint32, error) { return c.state, c.stateErr }
			lastStartFailure = func(string) (scmEvent, bool, error) { return c.fail, c.found, c.failErr }
			lastOwnEvent = func(string) (time.Time, error) { return c.own, c.ownErr }
			var out, errOut bytes.Buffer
			code := statusMissingGrant("p", &out, &errOut)
			if code != c.code || (c.wantOut == "") != (out.Len() == 0) || !strings.Contains(out.String(), c.wantOut) ||
				(c.wantStderr == "") != (errOut.Len() == 0) || !strings.Contains(errOut.String(), c.wantStderr) {
				t.Errorf("exit %d, stdout %q, stderr %q", code, out.String(), errOut.String())
			}
		})
	}
}

// The real logs, read without elevation: a service with no events has
// none.
func TestMissingGrantLogsRead(t *testing.T) {
	n := "none" + randomHex(4)
	if _, found, err := lastStartFailure(n); err != nil || found {
		t.Errorf("System log: %v, %v", found, err)
	}
	if own, err := lastOwnEvent(n); err != nil || !own.IsZero() {
		t.Errorf("Application log: %v, %v", own, err)
	}
}
