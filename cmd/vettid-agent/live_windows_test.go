//go:build windows

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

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
	if _, err := l.Done(nil, nil); err != nil {
		t.Fatal(err)
	}
	text, code = askLive(t, th)
	a = liveAnswer{}
	if code != 0 || json.Unmarshal([]byte(strings.TrimSpace(text)), &a) != nil || len(a.Creating) != 0 || len(a.Jobs) != 0 {
		t.Errorf("live after Done: %d %q", code, text)
	}
}

// The sweep reads the service's answer as exactly one object of the
// answer's form.
func TestParseLive(t *testing.T) {
	lv, err := parseLive([]byte(`{"creating":[2],"jobs":[{"pid":10,"created":20}]}` + "\n"))
	if err != nil || len(lv.Creating) != 1 || lv.Creating[0] != 2 || len(lv.Jobs) != 1 || lv.Jobs[0].PID != 10 || lv.Jobs[0].Created != 20 {
		t.Fatalf("parseLive: %+v, %v", lv, err)
	}
	for _, bad := range []string{
		``,
		`not json`,
		`{"creating":[],"jobs":[],"other":1}`,
		`{"creating":[],"jobs":[]}{"creating":[],"jobs":[]}`,
		`{"creating":[],"jobs":[{"pid":1,"created":2,"x":3}]}`,
	} {
		if lv, err := parseLive([]byte(bad)); err == nil {
			t.Errorf("parseLive(%q): %+v", bad, lv)
		}
	}
}
