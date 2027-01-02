//go:build windows

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/share"
)

var testSharePlan = channel.SharePlan{
	Runners: []string{"S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"},
	Member:  "S-1-5-21-1-2-3-1000",
}

// shareHost is a test host whose share op answers with testSharePlan.
func shareHost(t *testing.T) *testHost {
	t.Helper()
	// The host makes its state folder (state.Open) as it starts.
	th := startHost(t, 0)
	th.h.ShareAccounts = func() (channel.SharePlan, error) { return testSharePlan, nil }
	th.h.ShareOwn = []string{`C:\ProgramData\VettID`}
	return th
}

// startShare sends req and reads up to the plan: the plan, or the
// refusal's text and code.
func startShare(t *testing.T, th *testHost, req channel.ShareRequest) (*fakeClient, *channel.SharePlan, string, int) {
	t.Helper()
	c := th.connect(t, channel.OpShare)
	if a := c.waitAnswer(t); a != "accept" {
		t.Fatalf("share: %s", a)
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := channel.SendShare(c, req); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	p, code, err := channel.ReadSharePlan(c, &out)
	if err != nil {
		t.Fatalf("ReadSharePlan: %v (%q)", err, out.String())
	}
	return c, p, out.String(), code
}

// endShare sends the client's word and reads the answer.
func endShare(t *testing.T, c *fakeClient, applied bool) (string, int) {
	t.Helper()
	if err := channel.SendShareDone(c, channel.ShareDone{Applied: applied}); err != nil {
		t.Fatal(err)
	}
	return c.console(t)
}

func records(t *testing.T, th *testHost) []share.Record {
	t.Helper()
	rs, err := share.Load(th.h.Dir)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// A share is recorded pending before the plan is sent, made final on the
// client's word, and status lists it; a removal likewise.
func TestHostShare(t *testing.T) {
	th := shareHost(t)
	c, p, _, _ := startShare(t, th, channel.ShareRequest{Folder: `C:\Projects\app`})
	if p == nil || p.Member != testSharePlan.Member || p.Runners[0] != testSharePlan.Runners[0] {
		t.Fatalf("plan: %+v", p)
	}
	if rs := records(t, th); len(rs) != 1 || rs[0].State != share.Pending {
		t.Errorf("before the client's word: %+v", rs)
	}
	text, code := endShare(t, c, true)
	if code != 0 || !strings.Contains(text, "read-only") {
		t.Errorf("done: %d %q", code, text)
	}
	if rs := records(t, th); len(rs) != 1 || rs[0] != (share.Record{Folder: `C:\Projects\app`, State: share.Final}) {
		t.Errorf("after: %+v", rs)
	}
	if lines := strings.Join(th.h.shareLines(), "\n"); !strings.Contains(lines, `C:\Projects\app (read-only)`) {
		t.Errorf("status: %q", lines)
	}

	c, _, _, _ = startShare(t, th, channel.ShareRequest{Folder: `C:\Projects\app`, Remove: true})
	if rs := records(t, th); len(rs) != 1 || rs[0].State != share.Removing {
		t.Errorf("removing, before the client's word: %+v", rs)
	}
	if text, code := endShare(t, c, true); code != 0 || !strings.Contains(text, "no longer shared") {
		t.Errorf("removed: %d %q", code, text)
	}
	if rs := records(t, th); len(rs) != 0 {
		t.Errorf("after the removal: %+v", rs)
	}
	if lines := th.h.shareLines(); len(lines) != 1 || lines[0] != "Shared folders: none." {
		t.Errorf("status with none: %q", lines)
	}
}

// A client that says its write failed, or that goes away (killed) at any
// step after the plan, leaves the share recorded as unfinished, and status
// says so; a removal cut short stays recorded as being removed.
func TestHostShareCutShort(t *testing.T) {
	th := shareHost(t)
	c, _, _, _ := startShare(t, th, channel.ShareRequest{Folder: `C:\a`, Write: true})
	if text, code := endShare(t, c, false); code != 1 || !strings.Contains(text, "unfinished") {
		t.Errorf("not applied: %d %q", code, text)
	}
	c, _, _, _ = startShare(t, th, channel.ShareRequest{Folder: `C:\b`})
	c.Close() // killed after the plan
	c, _, _, _ = startShare(t, th, channel.ShareRequest{Folder: `C:\c`})
	if _, err := c.Write([]byte(`{"applied":tr`)); err != nil { // killed mid-word
		t.Fatal(err)
	}
	c.Close()
	// The host serves one share at a time: this one waits for the others.
	c, _, _, _ = startShare(t, th, channel.ShareRequest{Folder: `C:\d`})
	if _, code := endShare(t, c, true); code != 0 {
		t.Fatal("a later share failed")
	}
	want := map[string]share.Record{
		`C:\a`: {Folder: `C:\a`, Write: true, State: share.Pending},
		`C:\b`: {Folder: `C:\b`, State: share.Pending},
		`C:\c`: {Folder: `C:\c`, State: share.Pending},
		`C:\d`: {Folder: `C:\d`, State: share.Final},
	}
	rs := records(t, th)
	for _, r := range rs {
		if want[r.Folder] != r {
			t.Errorf("record %+v, want %+v", r, want[r.Folder])
		}
		if r.Folder != `C:\d` && r.Usable() {
			t.Errorf("%s is usable", r.Folder)
		}
	}
	if len(rs) != len(want) {
		t.Errorf("records: %+v", rs)
	}
	if lines := strings.Join(th.h.shareLines(), "\n"); strings.Count(lines, "unfinished") != 3 {
		t.Errorf("status: %q", lines)
	}

	// A switch from write to read-only cut short still says write.
	c, _, _, _ = startShare(t, th, channel.ShareRequest{Folder: `C:\d`, Write: true})
	endShare(t, c, true)
	c, _, _, _ = startShare(t, th, channel.ShareRequest{Folder: `C:\d`})
	c.Close()
	c, _, _, _ = startShare(t, th, channel.ShareRequest{Folder: `C:\a`, Remove: true})
	if text, code := endShare(t, c, false); code != 1 || !strings.Contains(text, "being removed") {
		t.Errorf("removal not applied: %d %q", code, text)
	}
	for _, r := range records(t, th) {
		switch r.Folder {
		case `C:\d`:
			if !r.Write || r.State != share.Pending {
				t.Errorf("switch to read-only cut short: %+v", r)
			}
		case `C:\a`:
			if r.State != share.Removing {
				t.Errorf("removal cut short: %+v", r)
			}
		}
	}
}

// Refused before anything is recorded: where shares are not built, a
// folder not of the form, a connector folder, and when the run accounts
// can't be read.
func TestHostShareRefusals(t *testing.T) {
	th := shareHost(t)
	for name, c := range map[string]struct {
		folder string
		want   string
	}{
		"a root":              {`C:\`, "root"},
		"a trailing slash":    {`C:\a\`, "full path"},
		"a UNC path":          {`\\server\share\x`, "full path"},
		"the connector's":     {`C:\ProgramData\VettID\agent`, "connector's own folder"},
		"above the connector": {`C:\ProgramData`, "connector's own folder"},
	} {
		_, p, text, code := startShare(t, th, channel.ShareRequest{Folder: c.folder})
		if p != nil || code != 1 || !strings.Contains(text, c.want) {
			t.Errorf("%s: %+v %d %q", name, p, code, text)
		}
	}
	th.h.ShareAccounts = func() (channel.SharePlan, error) {
		return channel.SharePlan{}, errors.New("slot 2's run account is not there")
	}
	if _, p, text, code := startShare(t, th, channel.ShareRequest{Folder: `C:\a`}); p != nil || code != 1 || !strings.Contains(text, "slot 2") {
		t.Errorf("no run accounts: %+v %d %q", p, code, text)
	}
	th.h.ShareAccounts = nil
	if _, p, text, code := startShare(t, th, channel.ShareRequest{Folder: `C:\a`}); p != nil || code != 1 || !strings.Contains(text, "not built") {
		t.Errorf("not built: %+v %d %q", p, code, text)
	}
	if rs := records(t, th); len(rs) != 0 {
		t.Errorf("refusals recorded: %+v", rs)
	}
}

// The share op holds new runs from before it records anything until it
// ends: refused, with nothing recorded, while a run is live or a run's
// end is not confirmed; held between the plan and the client's word; let
// go after success, failure and a lost client.
func TestHostShareHoldsRuns(t *testing.T) {
	th := shareHost(t)
	var mu sync.Mutex
	held := 0
	var refuse error
	th.h.ShareHoldRuns = func() (func(), error) {
		mu.Lock()
		defer mu.Unlock()
		if refuse != nil {
			return nil, refuse
		}
		held++
		return func() { mu.Lock(); held--; mu.Unlock() }, nil
	}
	heldNow := func() int { mu.Lock(); defer mu.Unlock(); return held }
	released := func(what string) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); heldNow() != 0; {
			if time.Now().After(end) {
				t.Fatalf("%s: runs still held", what)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	for _, c := range []struct {
		err  error
		text string
	}{{&runBusyError{live: true}, "A run of this pairing is live"}, {&runBusyError{}, "is not confirmed yet"}} {
		mu.Lock()
		refuse = c.err
		mu.Unlock()
		_, p, text, code := startShare(t, th, channel.ShareRequest{Folder: `C:\Projects\app`})
		if p != nil || code != 1 || !strings.Contains(text, c.text) || !strings.Contains(text, "restart the connector service") {
			t.Errorf("refused hold: plan %v, %d %q", p, code, text)
		}
		if rs := records(t, th); len(rs) != 0 {
			t.Errorf("recorded with runs not held: %+v", rs)
		}
	}
	mu.Lock()
	refuse = nil
	mu.Unlock()
	for _, end := range []string{"applied", "not applied", "lost"} {
		c, p, _, _ := startShare(t, th, channel.ShareRequest{Folder: `C:\Projects\app`})
		if p == nil {
			t.Fatalf("%s: no plan", end)
		}
		if heldNow() != 1 {
			t.Errorf("%s: runs not held between the plan and the client's word", end)
		}
		switch end {
		case "applied":
			endShare(t, c, true)
		case "not applied":
			endShare(t, c, false)
		case "lost":
			c.Close()
		}
		released(end)
	}
}

// A hold of the runs that waits past the request's deadline (for the
// slots' lock) doesn't leave the share recorded with no plan sent: the
// deadline is set again once runs are held.
func TestHostShareSlowHold(t *testing.T) {
	old := requestWait
	requestWait = 200 * time.Millisecond
	t.Cleanup(func() { requestWait = old })
	th := shareHost(t)
	th.h.ShareHoldRuns = func() (func(), error) {
		time.Sleep(3 * requestWait)
		// Only the deadline set again after the hold is under test: the
		// steps after it get the normal wait, however slow the runner.
		requestWait = old
		return func() {}, nil
	}
	c, p, text, _ := startShare(t, th, channel.ShareRequest{Folder: `C:\Projects\app`})
	if p == nil {
		t.Fatalf("no plan after a slow hold: %q", text)
	}
	if out, code := endShare(t, c, true); code != 0 {
		t.Errorf("applied: %d %q", code, out)
	}
	if rs := records(t, th); len(rs) != 1 || rs[0].State != share.Final {
		t.Errorf("records: %+v", rs)
	}
}

// status shows a folder's name escaped: one with a bidirectional
// override, chosen by whoever named it, reaches the console as codes.
func TestHostShareLinesEscaped(t *testing.T) {
	th := shareHost(t)
	folder := `C:\Projects\a` + "\u202e" + `txt`
	if err := os.MkdirAll(th.h.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := share.Begin(th.h.Dir, folder, false, false); err != nil {
		t.Fatal(err)
	}
	lines := strings.Join(th.h.shareLines(), "\n")
	if strings.ContainsRune(lines, '\u202e') || !strings.Contains(lines, `\u{202e}`) {
		t.Errorf("status: %q", lines)
	}
}

// A refusal of the hold that comes past the request's deadline still
// reaches the client.
func TestHostShareSlowHoldRefused(t *testing.T) {
	old := requestWait
	requestWait = 200 * time.Millisecond
	t.Cleanup(func() { requestWait = old })
	th := shareHost(t)
	th.h.ShareHoldRuns = func() (func(), error) {
		time.Sleep(3 * requestWait)
		// Only the deadline set again after the hold is under test: the
		// steps after it get the normal wait, however slow the runner.
		requestWait = old
		return nil, &runBusyError{live: true}
	}
	_, p, text, code := startShare(t, th, channel.ShareRequest{Folder: `C:\Projects\app`})
	if p != nil || code != 1 || !strings.Contains(text, "A run of this pairing is live") {
		t.Errorf("slow refusal: plan %v, %d %q", p, code, text)
	}
}

// A record that can't be made final after the list was written says
// which command to run again: share for a share, share --remove for a
// removal.
func TestHostShareFinishFailedText(t *testing.T) {
	for _, remove := range []bool{false, true} {
		th := shareHost(t)
		c, p, _, _ := startShare(t, th, channel.ShareRequest{Folder: `C:\Projects\app`, Remove: remove})
		if p == nil {
			t.Fatalf("remove=%v: no plan", remove)
		}
		if err := os.WriteFile(filepath.Join(th.h.Dir, share.FileName), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		text, code := endShare(t, c, true)
		want := "until share is run again"
		if remove {
			want = "until share --remove is run again"
		}
		if code != 1 || !strings.Contains(text, want) {
			t.Errorf("remove=%v: %d %q", remove, code, text)
		}
	}
}
