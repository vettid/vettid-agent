package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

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

// The live query answers from the service's slots: with none (the
// service starts no runs), nothing is live; with slots, their live jobs
// and creates in progress; and when the slots' jobs cannot all be read,
// exit 1, so the sweep ends nothing in a job.
func TestHostLive(t *testing.T) {
	th := startHost(t, 0)
	text, code := askLive(t, th)
	var a liveAnswer
	if code != 0 || json.Unmarshal([]byte(strings.TrimSpace(text)), &a) != nil {
		t.Fatalf("no slots: %d %q", code, text)
	}
	if a.Creating == nil || a.Jobs == nil || len(a.Creating) != 0 || len(a.Jobs) != 0 {
		t.Errorf("no slots: %+v, want both empty, not missing", a)
	}

	th.h.Slots = fakeSlots{a: liveAnswer{Creating: []int{2}, Jobs: []liveJob{{PID: 4242, Created: 133000000000000000}}}}
	text, code = askLive(t, th)
	a = liveAnswer{}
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
