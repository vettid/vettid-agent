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

// The live query answers from the service's slots: with none, it
// cannot say what is live and answers exit 1 (the sweep then ends and
// clears nothing); with slots, their live jobs, creates in progress and
// held slots, every field present; and when the slots' jobs cannot all
// be read, exit 1.
func TestHostLive(t *testing.T) {
	th := startHost(t, 0)
	text, code := askLive(t, th)
	if code != 1 || !strings.Contains(text, "holds no run slots") {
		t.Errorf("no slots: %d %q, want exit 1", code, text)
	}

	th.h.Slots = fakeSlots{}
	text, code = askLive(t, th)
	if code != 0 || strings.TrimSpace(text) != `{"creating":[],"jobs":[],"held":[]}` {
		t.Errorf("slots with nothing live: %d %q", code, text)
	}

	th.h.Slots = fakeSlots{a: liveAnswer{Creating: []int{2}, Jobs: []liveJob{{PID: 4242, Created: 133000000000000000}}, Held: []int{1}}}
	text, code = askLive(t, th)
	var a liveAnswer
	if code != 0 || json.Unmarshal([]byte(strings.TrimSpace(text)), &a) != nil {
		t.Fatalf("slots: %d %q", code, text)
	}
	if len(a.Creating) != 1 || a.Creating[0] != 2 || len(a.Jobs) != 1 || a.Jobs[0] != (liveJob{PID: 4242, Created: 133000000000000000}) ||
		len(a.Held) != 1 || a.Held[0] != 1 {
		t.Errorf("slots: %+v", a)
	}

	th.h.Slots = fakeSlots{err: errors.New("a job's process cannot be opened")}
	text, code = askLive(t, th)
	if code != 1 || !strings.Contains(text, "cannot all be read") {
		t.Errorf("an unreadable job: %d %q", code, text)
	}
}
