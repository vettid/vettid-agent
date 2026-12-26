//go:build windows && runtest

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/runslots"
	"github.com/vettid/vettid-agent/internal/runstart"
)

// With the service's own run slots open and a run started in slot 1, the
// live query lists that run's job processes (read through the run
// slots' test seam, since no real run starts here); once its lease is
// done, nothing is live.
func TestHostLiveJobFromSlots(t *testing.T) {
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
	run := &runstart.Run{}
	defer runslots.SetJobProcesses(func(r *runstart.Run) ([]runstart.JobProcess, error) {
		if r != run {
			t.Errorf("a job read for another run")
		}
		return []runstart.JobProcess{{PID: 4321, Created: 133000000000000001}}, nil
	})()
	th := startHost(t, 0)
	th.h.Slots = slotsLive{s}
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Started(run); err != nil {
		t.Fatal(err)
	}
	text, code := askLive(t, th)
	if code != 0 || strings.TrimSpace(text) != `{"creating":[],"jobs":[{"pid":4321,"created":133000000000000001}]}` {
		t.Fatalf("live with a run started: %d %q", code, text)
	}
	lv, err := parseLive([]byte(text))
	if err != nil || len(lv.Jobs) != 1 || lv.Jobs[0].PID != 4321 {
		t.Errorf("the sweep's reading of it: %+v, %v", lv, err)
	}
	// The stand-in run can't be ended: its mark is cleared, as a
	// confirmed end does, before Done.
	_ = l.Started(nil)
	if _, err := l.Done(nil, nil); err != nil {
		t.Fatal(err)
	}
	text, code = askLive(t, th)
	var a liveAnswer
	if code != 0 || json.Unmarshal([]byte(strings.TrimSpace(text)), &a) != nil || len(a.Jobs) != 0 || len(a.Creating) != 0 {
		t.Errorf("live after Done: %d %q", code, text)
	}
}
