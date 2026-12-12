//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runslots"
)

// With the service's own run slots open, the live query lists what they
// hold: here a slot taken whose start has not returned (a create in
// progress), then nothing once its lease is done.
func TestHostLiveFromSlots(t *testing.T) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	cfg := runslots.Config{RunsDir: filepath.Join(base, "runs"), RecordsDir: filepath.Join(base, "records"), ServiceSID: u.User.Sid.String()}
	if err := os.Mkdir(cfg.RunsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := runslots.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	th := startHost(t, 0)
	th.h.Slots = slotsLive{s}
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	text, code := askLive(t, th)
	var a liveAnswer
	if code != 0 || json.Unmarshal([]byte(strings.TrimSpace(text)), &a) != nil {
		t.Fatalf("live: %d %q", code, text)
	}
	if len(a.Creating) != 1 || a.Creating[0] != 1 {
		t.Errorf("live with slot 1 taken: %+v", a)
	}
	if a.Jobs == nil {
		t.Errorf("live with slot 1 taken: a field missing: %q", text)
	}
	if _, err := l.Done(nil, nil); err != nil {
		t.Fatal(err)
	}
	text, code = askLive(t, th)
	a = liveAnswer{}
	if code != 0 || json.Unmarshal([]byte(strings.TrimSpace(text)), &a) != nil || len(a.Creating) != 0 || len(a.Jobs) != 0 {
		t.Errorf("live after Done: %d %q", code, text)
	}
}

// The Windows service's host carries the run slots it is given into the
// live query, and with none the query has no slots to answer from.
func TestWindowsHostCarriesSlots(t *testing.T) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	cfg := runslots.Config{RunsDir: filepath.Join(base, "runs"), RecordsDir: filepath.Join(base, "records"), ServiceSID: u.User.Sid.String()}
	if err := os.Mkdir(cfg.RunsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := runslots.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := windowsHost(filepath.Join(base, "state"), channel.ServiceConfig{AccessMinutes: 30, IdleStopSeconds: 60}, logger, s)
	if sl, ok := h.Slots.(slotsLive); !ok || sl.s != s {
		t.Errorf("the host's slots: %#v, want the slots given", h.Slots)
	}
	if h.AccessMinutes != 30 || h.IdleStop.Seconds() != 60 {
		t.Errorf("the host's configuration: %d minutes, idle stop %v", h.AccessMinutes, h.IdleStop)
	}
	if h := windowsHost(filepath.Join(base, "state"), channel.ServiceConfig{}, logger, nil); h.Slots != nil {
		t.Errorf("with no slots, the host's slots: %#v", h.Slots)
	}
	if _, err := (slotsLive{}).LiveJobs(); err == nil {
		t.Error("slotsLive with no slots answered")
	}
}

// The sweep reads the service's answer only in exactly the form the
// service writes.
func TestParseLive(t *testing.T) {
	lv, err := parseLive([]byte(`{"creating":[1,2],"jobs":[{"pid":10,"created":20}]}` + "\n"))
	if err != nil || len(lv.Creating) != 2 || lv.Creating[1] != 2 || len(lv.Jobs) != 1 || lv.Jobs[0].PID != 10 || lv.Jobs[0].Created != 20 ||
		lv.Stopped {
		t.Fatalf("parseLive: %+v, %v", lv, err)
	}
	if lv, err := parseLive([]byte(`{"creating":[],"jobs":[]}` + "\n")); err != nil || len(lv.Jobs) != 0 {
		t.Fatalf("parseLive of nothing live: %+v, %v", lv, err)
	}
	for _, bad := range []string{
		"",
		"\n",
		"not json\n",
		"null\n",
		"{}\n",
		`{"creating":[]}` + "\n",
		`{"jobs":[]}` + "\n",
		`{"creating":null,"jobs":[]}` + "\n",
		`{"creating":[],"jobs":null}` + "\n",
		`{"creating":[null],"jobs":[]}` + "\n",
		`{"creating":[],"jobs":[null]}` + "\n",
		`{"creating":[],"jobs":[{"pid":1}]}` + "\n",
		`{"creating":[],"jobs":[{"created":2}]}` + "\n",
		`{"creating":[],"jobs":[{"pid":0,"created":2}]}` + "\n",
		`{"creating":[],"jobs":[{"pid":1,"created":0}]}` + "\n",
		`{"creating":[],"jobs":[{"pid":1,"created":2,"x":3}]}` + "\n",
		`{"creating":[0],"jobs":[]}` + "\n",
		`{"creating":[3],"jobs":[]}` + "\n",
		`{"creating":[1,1],"jobs":[]}` + "\n",
		`{"creating":[],"jobs":[],"held":[]}` + "\n",
		`{"creating":[],"jobs":[],"other":1}` + "\n",
		`{"jobs":[],"creating":[]}` + "\n",
		`{"creating":[],"creating":[],"jobs":[]}` + "\n",
		`{"creating": [],"jobs":[]}` + "\n",
		`{"creating":[],"jobs":[]}`,
		`{"creating":[],"jobs":[]}` + "\n\n",
		`{"creating":[],"jobs":[]}{"creating":[],"jobs":[]}` + "\n",
	} {
		if lv, err := parseLive([]byte(bad)); err == nil {
			t.Errorf("parseLive(%q): %+v", bad, lv)
		}
	}
}

// noDeadline is a connection that cannot bound its wait.
type noDeadline struct{ io.ReadWriter }

func (noDeadline) Close() error { return nil }

// When the service's channel is not there, nothing is live only if the
// service manager reports the service stopped: every other state, and a
// state that cannot be read, is an error. Another dial error is an
// error without asking the service manager, and so is a connection that
// cannot bound its wait.
func TestQueryLiveStates(t *testing.T) {
	origPipe, origDial, origState := stubReadPipe, stubDial, serviceState
	t.Cleanup(func() { stubReadPipe, stubDial, serviceState = origPipe, origDial, origState })
	var state uint32
	var stateErr error
	asked := 0
	serviceState = func(string) (uint32, error) { asked++; return state, stateErr }
	gone := func(string) (string, error) { return "", channel.ErrNoService }
	there := func(string) (string, error) { return `\\.\pipe\test`, nil }

	for _, how := range []string{"no pipe", "no channel"} {
		if how == "no pipe" {
			stubReadPipe = gone
		} else {
			stubReadPipe = there
			stubDial = func(context.Context, channel.DialConfig) (io.ReadWriteCloser, error) {
				return nil, channel.ErrNoService
			}
		}
		state, stateErr = windows.SERVICE_STOPPED, nil
		if lv, err := queryLive("test"); err != nil || !lv.Stopped {
			t.Errorf("%s, stopped: %+v, %v", how, lv, err)
		}
		for _, st := range []uint32{windows.SERVICE_RUNNING, windows.SERVICE_START_PENDING, windows.SERVICE_STOP_PENDING,
			windows.SERVICE_PAUSED, windows.SERVICE_PAUSE_PENDING, windows.SERVICE_CONTINUE_PENDING, 99} {
			state = st
			if lv, err := queryLive("test"); err == nil || lv.Stopped {
				t.Errorf("%s, state %d: %+v, %v; want an error", how, st, lv, err)
			}
		}
		state, stateErr = windows.SERVICE_STOPPED, errors.New("access denied")
		if lv, err := queryLive("test"); err == nil || lv.Stopped {
			t.Errorf("%s, state unreadable: %+v, %v; want an error", how, lv, err)
		}
	}

	stubReadPipe = there
	asked = 0
	state, stateErr = windows.SERVICE_STOPPED, nil
	stubDial = func(context.Context, channel.DialConfig) (io.ReadWriteCloser, error) { return nil, channel.ErrBadHello }
	if lv, err := queryLive("test"); err == nil || lv.Stopped || asked != 0 {
		t.Errorf("another dial error: %+v, %v, the service manager asked %d times", lv, err, asked)
	}
	stubReadPipe = func(string) (string, error) { return "", errors.New("the configuration is unreadable") }
	if lv, err := queryLive("test"); err == nil || lv.Stopped || asked != 0 {
		t.Errorf("another pipe error: %+v, %v, the service manager asked %d times", lv, err, asked)
	}
	stubReadPipe = there
	stubDial = func(context.Context, channel.DialConfig) (io.ReadWriteCloser, error) {
		return noDeadline{ReadWriter: struct {
			io.Reader
			io.Writer
		}{eofReader{}, io.Discard}}, nil
	}
	if _, err := queryLive("test"); err == nil || !strings.Contains(err.Error(), "bound its wait") {
		t.Errorf("a connection with no deadline: %v", err)
	}
}

type eofReader struct{}

func (eofReader) Read([]byte) (int, error) { return 0, io.EOF }

// recordsHeld: no records folder, or one with nothing in it, holds
// nothing; a record or a key mark in any slot holds it.
func TestRecordsHeld(t *testing.T) {
	if recordsHeld(nil) {
		t.Error("no records folder: held")
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "records")
	recs, err := runslots.NewRecords(dir, u.User.Sid.String())
	if err != nil {
		t.Fatal(err)
	}
	defer recs.Close()
	if recordsHeld(recs) {
		t.Error("an empty records folder: held")
	}
	if err := recs.Creating(2); err != nil {
		t.Fatal(err)
	}
	if !recordsHeld(recs) {
		t.Error("slot 2's record: not held")
	}
	if err := recs.Clear(2); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "slot1.keymark"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !recordsHeld(recs) {
		t.Error("slot 1's key mark: not held")
	}
}
