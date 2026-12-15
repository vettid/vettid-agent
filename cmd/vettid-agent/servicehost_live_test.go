package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
)

type fakeSlots struct {
	a   liveAnswer
	err error
}

func (f fakeSlots) LiveJobs() (liveAnswer, error) { return f.a, f.err }

// askLive runs the live query against th and returns its answer.
func askLive(t *testing.T, th *testHost) (string, int) {
	t.Helper()
	c := th.connect(t, channel.OpLive)
	if a := c.waitAnswer(t); a != "accept" {
		t.Fatalf("live: %s", a)
	}
	if err := channel.SendRequest(c, channel.Request{}); err != nil {
		t.Fatal(err)
	}
	return c.console(t)
}

// The live query answers from the service's slots: with none, it
// cannot say what is live and answers exit 1 (the sweep then ends
// nothing); with slots, their live jobs and creates in progress and
// nothing else, every field present; and when the slots' jobs cannot all
// be read, exit 1.
func TestHostLive(t *testing.T) {
	th := startHost(t, 0)
	text, code := askLive(t, th)
	if code != 1 || !strings.Contains(text, "holds no run slots") {
		t.Errorf("no slots: %d %q, want exit 1", code, text)
	}

	th.h.Slots = fakeSlots{}
	text, code = askLive(t, th)
	if code != 0 || strings.TrimSpace(text) != `{"creating":[],"jobs":[]}` {
		t.Errorf("slots with nothing live: %d %q", code, text)
	}

	th.h.Slots = fakeSlots{a: liveAnswer{Creating: []int{2}, Jobs: []liveJob{{PID: 4242, Created: 133000000000000000}}}}
	text, code = askLive(t, th)
	var a liveAnswer
	if code != 0 || json.Unmarshal([]byte(strings.TrimSpace(text)), &a) != nil {
		t.Fatalf("slots: %d %q", code, text)
	}
	if len(a.Creating) != 1 || a.Creating[0] != 2 || len(a.Jobs) != 1 || a.Jobs[0] != (liveJob{PID: 4242, Created: 133000000000000000}) {
		t.Errorf("slots: %+v", a)
	}

	th.h.Slots = fakeSlots{err: errors.New("a job's process cannot be opened")}
	text, code = askLive(t, th)
	if code != 1 || !strings.Contains(text, "cannot all be read") {
		t.Errorf("an unreadable job: %d %q", code, text)
	}
}

// askRunners runs the runners op against th with pws and returns its
// answer.
func askRunners(t *testing.T, th *testHost, pws [][]byte) (string, int) {
	t.Helper()
	c := th.connect(t, channel.OpRunners)
	if a := c.waitAnswer(t); a != "accept" {
		t.Fatalf("runners: %s", a)
	}
	if err := channel.SendRunners(c, channel.RunnersRequest{Runners: pws}); err != nil {
		t.Fatal(err)
	}
	return c.console(t)
}

// The runners op stores the two passwords it carries (SetRunners), and
// its answer holds neither; it is refused where runs are not built, with
// another count of passwords, or with an empty or overlong one, and
// nothing is stored then.
func TestHostRunners(t *testing.T) {
	th := startHost(t, 0)
	pws := [][]byte{[]byte("Aa1!-first-test-password"), []byte("Bb2@-second-test-password")}
	text, code := askRunners(t, th, pws)
	if code != 1 || !strings.Contains(text, "not built") {
		t.Errorf("no SetRunners: %d %q", code, text)
	}
	var stored [][]byte
	th.h.RunnersStored = func() (bool, error) { return stored != nil, nil }
	th.h.SetRunners = func(got [][]byte) error {
		stored = nil
		for _, pw := range got {
			stored = append(stored, append([]byte(nil), pw...))
		}
		return nil
	}
	text, code = askRunners(t, th, pws)
	if code != 0 || !strings.Contains(text, "are stored") || strings.Contains(text, "first-test") || strings.Contains(text, "second-test") {
		t.Errorf("stored: %d %q", code, text)
	}
	if len(stored) != 2 || string(stored[0]) != string(pws[0]) || string(stored[1]) != string(pws[1]) {
		t.Errorf("SetRunners got %d passwords, not the two sent", len(stored))
	}
	for name, bad := range map[string][][]byte{
		"one password":    {pws[0]},
		"three passwords": {pws[0], pws[1], pws[0]},
		"an empty one":    {pws[0], {}},
		"an overlong one": {pws[0], []byte(strings.Repeat("a", maxRunnerPassword+1))},
		"a space":         {pws[0], []byte("Aa1! with a space")},
		"a control byte":  {pws[0], []byte("Aa1!" + string(rune(10)))},
		"a non-ASCII one": {pws[0], []byte("Aa1!é")},
	} {
		stored = nil
		text, code := askRunners(t, th, bad)
		if code != 1 || stored != nil {
			t.Errorf("%s: %d %q, stored %d", name, code, text, len(stored))
		}
	}
	th.h.SetRunners = func([][]byte) error { return errors.New("the folder is gone") }
	if text, code := askRunners(t, th, pws); code != 1 || !strings.Contains(text, "could not be stored") {
		t.Errorf("SetRunners failing: %d %q", code, text)
	}
	th.h.SetRunners = func([][]byte) error { return fmt.Errorf("%w: flushing passwords: a disk error", errRunnersMaybeStored) }
	if text, code := askRunners(t, th, pws); code != runnersMaybe || !strings.Contains(text, "is not known") {
		t.Errorf("maybe stored: %d %q", code, text)
	}
	// A request with no passwords asks whether a generation is stored:
	// 0 stored, runnersAbsent none, 1 when the store can't be read.
	for _, c := range []struct {
		stored bool
		err    error
		code   int
		text   string
	}{
		{true, nil, 0, "Runner passwords are stored."},
		{false, nil, runnersAbsent, "No runner passwords are stored."},
		{false, errors.New("the folder is gone"), 1, "could not be read: the folder is gone"},
	} {
		th.h.RunnersStored = func() (bool, error) { return c.stored, c.err }
		if text, code := askRunners(t, th, nil); code != c.code || !strings.Contains(text, c.text) {
			t.Errorf("the query (%v, %v): %d %q", c.stored, c.err, code, text)
		}
	}
	th.h.RunnersStored = nil
	if text, code := askRunners(t, th, nil); code != 1 || !strings.Contains(text, "not built") {
		t.Errorf("the query, not built: %d %q", code, text)
	}
}

// status ends with what the run slots say (SlotLines), and says nothing
// of them without.
func TestHostStatusSlots(t *testing.T) {
	th := startHost(t, 0)
	ask := func() string {
		t.Helper()
		c := th.connect(t, channel.OpStatus)
		if a := c.waitAnswer(t); a != "accept" {
			t.Fatalf("status: %s", a)
		}
		if err := channel.SendRequest(c, channel.Request{}); err != nil {
			t.Fatal(err)
		}
		text, code := c.console(t)
		if code != 0 {
			t.Fatalf("status: %d %q", code, text)
		}
		return text
	}
	if text := ask(); strings.Contains(text, "Run slot") {
		t.Errorf("status without slots: %q", text)
	}
	th.h.SlotLines = func() []string { return []string{"Run slot 1: free.", "Run slot 2: out of use: a test."} }
	if text := ask(); !strings.Contains(text, "Not paired") || !strings.HasSuffix(strings.TrimSpace(text), "Run slot 1: free.\nRun slot 2: out of use: a test.") {
		t.Errorf("status with slots: %q", text)
	}
}

// A query made while a write is still being stored waits for it: its
// answer is the write's outcome, never "none" from before it (a query
// after a write whose answer was lost).
func TestHostRunnersQueryWaitsForWrite(t *testing.T) {
	th := startHost(t, 0)
	var mu sync.Mutex
	stored := false
	th.h.RunnersStored = func() (bool, error) { mu.Lock(); defer mu.Unlock(); return stored, nil }
	entered, release := make(chan struct{}), make(chan struct{})
	th.h.SetRunners = func([][]byte) error {
		close(entered)
		<-release
		mu.Lock()
		stored = true
		mu.Unlock()
		return nil
	}
	pws := [][]byte{[]byte("Aa1!-first-test-password"), []byte("Bb2@-second-test-password")}
	// The write: accepted and sent; its answer is never read.
	w := th.connect(t, channel.OpRunners)
	if a := w.waitAnswer(t); a != "accept" {
		t.Fatalf("write: %s", a)
	}
	if err := channel.SendRunners(w, channel.RunnersRequest{Runners: pws}); err != nil {
		t.Fatal(err)
	}
	<-entered
	// Its client gave up waiting and closed, as a lost answer's does.
	w.Close()
	type answer struct {
		text string
		code int
	}
	// The query, with no t calls off the test goroutine.
	q := th.connect(t, channel.OpRunners)
	got := make(chan answer, 1)
	go func() {
		if a := <-q.answer; a != "accept" {
			got <- answer{a, -1}
			return
		}
		if err := channel.SendRunners(q, channel.RunnersRequest{}); err != nil {
			got <- answer{err.Error(), -1}
			return
		}
		var out bytes.Buffer
		code, err := channel.Relay(q, &out)
		if err != nil {
			got <- answer{err.Error(), -1}
			return
		}
		got <- answer{out.String(), code}
	}()
	select {
	case a := <-got:
		t.Fatalf("the query answered before the write ended: %d %q", a.code, a.text)
	case <-time.After(500 * time.Millisecond):
	}
	close(release)
	select {
	case a := <-got:
		if a.code != 0 {
			t.Errorf("after the write: %d %q", a.code, a.text)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the query never answered")
	}
}

// askRunnersRestored is askRunners for an upgrade's request.
func askRunnersRestored(t *testing.T, th *testHost, pws [][]byte) (string, int) {
	t.Helper()
	c := th.connect(t, channel.OpRunners)
	if a := c.waitAnswer(t); a != "accept" {
		t.Fatalf("runners: %s", a)
	}
	if err := channel.SendRunners(c, channel.RunnersRequest{Runners: pws, TasksRestored: true}); err != nil {
		t.Fatal(err)
	}
	return c.console(t)
}

// An upgrade's request ends a hold only through the service's own
// ClearTaskHold, after the pair is stored; a hold it keeps is
// runnersHeld, and a request with no passwords is refused.
func TestHostRunnersRestored(t *testing.T) {
	th := startHost(t, 0)
	pws := [][]byte{[]byte("Aa1!-first-test-password"), []byte("Bb2@-second-test-password")}
	var log []string
	th.h.RunnersStored = func() (bool, error) { return true, nil }
	th.h.SetRunners = func([][]byte) error { log = append(log, "set"); return nil }
	if text, code := askRunnersRestored(t, th, pws); code != runnersHeld || !strings.Contains(text, "Runs stay held") {
		t.Errorf("no ClearTaskHold: %d %q", code, text)
	}
	clearErr, was := error(nil), true
	th.h.ClearTaskHold = func() (bool, error) { log = append(log, "clear"); return was, clearErr }
	log = nil
	if text, code := askRunnersRestored(t, th, pws); code != 0 || !strings.Contains(text, "hold on runs is ended") || strings.Join(log, " ") != "set clear" {
		t.Errorf("cleared: %d %q, %v", code, text, log)
	}
	was = false
	if text, code := askRunnersRestored(t, th, pws); code != 0 || strings.Contains(text, "hold") {
		t.Errorf("no hold: %d %q", code, text)
	}
	clearErr = errors.New("slot 1's run account is not denied scheduled tasks (x)")
	if text, code := askRunnersRestored(t, th, pws); code != runnersHeld || !strings.Contains(text, "Runs stay held: slot 1") {
		t.Errorf("hold kept: %d %q", code, text)
	}
	// Not stored: the hold is not touched.
	th.h.SetRunners = func([][]byte) error { return errors.New("the folder is gone") }
	log = nil
	if _, code := askRunnersRestored(t, th, pws); code != 1 || len(log) != 0 {
		t.Errorf("not stored: %d, %v", code, log)
	}
	// A plain hand-over never asks.
	th.h.SetRunners = func([][]byte) error { return nil }
	if _, code := askRunners(t, th, pws); code != 0 || len(log) != 0 {
		t.Errorf("plain: %d, %v", code, log)
	}
	if text, code := askRunnersRestored(t, th, nil); code != 1 || !strings.Contains(text, "only with a new pair") {
		t.Errorf("no passwords: %d %q", code, text)
	}
}
