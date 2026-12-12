package sweep

import "testing"

func TestIdentify(t *testing.T) {
	runners := map[string]int{"S-1-5-21-1-1001": 1, "S-1-5-21-1-1002": 2}
	for _, c := range []struct {
		owner, user string
		want        Ident
		slot        int
	}{
		{"S-1-5-21-1-1001", "S-1-5-21-1-1001", Runner, 1},
		{"S-1-5-21-1-1002", "", Runner, 2},         // token unreadable, found by its owner
		{"", "S-1-5-21-1-1001", Runner, 1},         // owner unreadable, found by its token
		{"S-1-5-21-1-1002", "S-1-5-18", Runner, 2}, // the owner wins
		{"S-1-5-18", "S-1-5-21-1-1001", Runner, 1}, // a runner token under another owner
		{"S-1-5-18", "S-1-5-18", NotRunner, 0},
		{"S-1-5-18", "", NotRunner, 0},
		{"", "S-1-5-19", NotRunner, 0},
		{"", "", Unidentified, 0},
	} {
		got, slot := Identify(c.owner, c.user, runners)
		if got != c.want || slot != c.slot {
			t.Errorf("Identify(%q, %q): %v, %d; want %v, %d", c.owner, c.user, got, slot, c.want, c.slot)
		}
	}
}

func TestDecide(t *testing.T) {
	live := Live{Creating: []int{2}, Jobs: []Job{{PID: 100, Created: 7}}}
	runner := func(slot int, js JobState, pid uint32, created uint64) Proc {
		return Proc{PID: pid, Created: created, Ident: Runner, Slot: slot, Job: js}
	}
	for _, c := range []struct {
		name   string
		p      Proc
		liveOK bool
		second bool
		want   Action
	}{
		{"not a runner's", Proc{Ident: NotRunner, Job: InNoJob}, true, false, Skip},
		{"not a runner's, live unread", Proc{Ident: NotRunner, Job: InSomeJob}, false, false, Skip},
		{"unidentified", Proc{Ident: Unidentified, Job: InNoJob}, true, false, Keep},
		{"in no job", runner(1, InNoJob, 5, 1), true, false, End},
		{"in no job, live unread", runner(1, InNoJob, 5, 1), false, false, Keep},
		{"in no job, second read failed", runner(1, InNoJob, 5, 1), false, true, Keep},
		{"in no job, no creation time", runner(1, InNoJob, 5, 0), true, false, End},
		{"in some job, no creation time", runner(1, InSomeJob, 5, 0), true, false, Keep},
		{"in some job, no creation time, second read", runner(1, InSomeJob, 5, 0), true, true, Keep},
		{"unidentified, live unread", Proc{Ident: Unidentified, Job: InNoJob}, false, false, Keep},
		{"job unknown", runner(1, JobUnknown, 5, 1), true, false, Keep},
		{"in a live job", runner(1, InSomeJob, 100, 7), true, false, LeaveLive},
		{"its id in a live job, another creation time", runner(1, InSomeJob, 100, 8), true, false, ReadAgain},
		{"in some job, live unread", runner(1, InSomeJob, 100, 7), false, false, Keep},
		{"in some job, its slot creating", runner(2, InSomeJob, 5, 1), true, false, LeaveCreating},
		{"in some job, its slot creating, second read", runner(2, InSomeJob, 5, 1), true, true, LeaveCreating},
		{"in a job not live, first read", runner(1, InSomeJob, 5, 1), true, false, ReadAgain},
		{"in a job not live, second read", runner(1, InSomeJob, 5, 1), true, true, End},
		{"in a job live by the second read", runner(1, InSomeJob, 100, 7), true, true, LeaveLive},
		{"in a job, second read failed", runner(1, InSomeJob, 5, 1), false, true, Keep},
		{"in no job, its slot creating", runner(2, InNoJob, 5, 1), true, false, End},
	} {
		if got := Decide(c.p, live, c.liveOK, c.second); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// A record may be cleared only with the service stopped, or for a slot
// the service holds out of use for its record.
func TestLiveHeld(t *testing.T) {
	for _, c := range []struct {
		name string
		l    Live
		slot int
		want bool
	}{
		{"stopped", Live{Stopped: true}, 1, true},
		{"held", Live{Held: []int{2}}, 2, true},
		{"another slot held", Live{Held: []int{2}}, 1, false},
		{"creating", Live{Creating: []int{1}}, 1, false},
		{"running, nothing held", Live{}, 1, false},
	} {
		if got := c.l.held(c.slot); got != c.want {
			t.Errorf("%s: held(%d) = %v, want %v", c.name, c.slot, got, c.want)
		}
	}
}
