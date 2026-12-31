//go:build linux

package busask

// A root test that polkitd judges the member's service-manager subject as
// its kind (AGENT-LINUX-RUNTIME §11.4): with the member signed in nowhere,
// as the no-session subject (allow_any), and with one session, as that
// session's subject. Every action the checker enumerates is compared, and
// every answer is logged first. Run in a VM:
//
//	sudo env VETTID_TEST_LINUX_ROOT=1 VETTID_TEST_CHECKER_MEMBER=<account> \
//	  ./busask.test -test.run '^TestRootManagerSubjectMatchesItsKind$' -test.v -test.timeout 20m

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// kindBus keeps polkitd's answer for each action and each subject, the
// subject told by the cgroup of its process when it is asked.
type kindBus struct {
	Bus
	mu  sync.Mutex
	got map[string]map[string]CheckReply // kind -> action -> answer
}

func (k *kindBus) CheckAuthorization(ctx context.Context, s Subject, a string) (CheckReply, error) {
	r, err := k.Bus.CheckAuthorization(ctx, s, a)
	if err != nil {
		return r, err
	}
	cg, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", s.PID))
	kind := "no session"
	switch {
	case strings.Contains(string(cg), "/user@"):
		kind = "manager"
	case cgroupSession(string(cg)) != "":
		kind = "session"
	}
	k.mu.Lock()
	if k.got == nil {
		k.got = map[string]map[string]CheckReply{}
	}
	if k.got[kind] == nil {
		k.got[kind] = map[string]CheckReply{}
	}
	k.got[kind][a] = r
	k.mu.Unlock()
	return r, nil
}

func replyText(r CheckReply, ok bool) string {
	if !ok {
		return "not asked"
	}
	return fmt.Sprintf("authorized=%v challenge=%v", r.Authorized, r.Challenge)
}

// compare logs every difference between the manager's answers and the
// other kind's, and returns the number of actions and of differences.
func (k *kindBus) compare(t *testing.T, label, other string) (n, differ int) {
	t.Helper()
	m, o := k.got["manager"], k.got[other]
	ids := map[string]bool{}
	for id := range m {
		ids[id] = true
	}
	for id := range o {
		ids[id] = true
	}
	var l []string
	for id := range ids {
		l = append(l, id)
	}
	sort.Strings(l)
	auth := 0
	for _, id := range l {
		a, aok := m[id]
		b, bok := o[id]
		if a.Authorized || a.Challenge {
			auth++
		}
		if aok != bok || a.Authorized != b.Authorized || a.Challenge != b.Challenge {
			differ++
			t.Logf("%s: DIFFERS %s: manager %s; %s %s", label, id, replyText(a, aok), other, replyText(b, bok))
		}
	}
	t.Logf("%s: %d actions, %d differ (manager asked %d, %s asked %d, manager not denied for %d)",
		label, len(l), differ, len(m), other, len(o), auth)
	return len(l), differ
}

const kindsPolicy = "/usr/share/polkit-1/actions/org.vettid.test.kinds.policy"

var kindActions = []string{"org.vettid.test.any", "org.vettid.test.inactive", "org.vettid.test.active"}

// installKinds puts three test actions in place, each granted by default to
// one kind of subject, waits until polkitd lists them, and removes the file
// when the test ends.
func installKinds(t *testing.T) {
	t.Helper()
	action := func(id, any, inactive, active string) string {
		return "  <action id=\"" + id + "\">\n    <description>VettID test</description>\n    <message>VettID test</message>\n" +
			"    <defaults>\n      <allow_any>" + any + "</allow_any>\n      <allow_inactive>" + inactive +
			"</allow_inactive>\n      <allow_active>" + active + "</allow_active>\n    </defaults>\n  </action>\n"
	}
	body := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE policyconfig PUBLIC \"-//freedesktop//DTD polkit Policy Configuration 1.0//EN\" \"http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd\">\n<policyconfig>\n" +
		action(kindActions[0], "yes", "no", "no") + action(kindActions[1], "no", "yes", "no") + action(kindActions[2], "no", "no", "yes") +
		"</policyconfig>\n"
	t.Cleanup(func() {
		_ = os.Remove(kindsPolicy)
		if _, err := os.Stat(kindsPolicy); err == nil {
			t.Errorf("%s is still there", kindsPolicy)
		}
	})
	if err := os.WriteFile(kindsPolicy, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	for try := 0; try < 40; try++ {
		listed := 0
		for _, id := range kindActions {
			if exec.Command("pkaction", "--action-id", id).Run() == nil {
				listed++
			}
		}
		if listed == len(kindActions) {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatal("polkitd does not list the test actions")
}

func TestRootManagerSubjectMatchesItsKind(t *testing.T) {
	testMember(t)
	// The unit is the timing test's: no session, NoNewPrivileges, and on an
	// SELinux host the member-less unconfined context, since the hop's
	// start passes a pipe that a service domain may not.
	props := []string{"NoNewPrivileges=yes"}
	if _, err := os.Stat("/sys/fs/selinux/enforce"); err == nil {
		props = append(props, "SELinuxContext=unconfined_u:unconfined_r:unconfined_t:s0")
	}
	if inUnitProps(t, props...) {
		return
	}
	r := newHopRig(t, true)
	installKinds(t)
	for _, c := range []struct {
		label, other string
		session      bool
	}{{"A, no session", "no session", false}, {"B, one session", "session", true}} {
		if c.session {
			openSession(t, r.u)
		}
		a := managerAsker(t, r)
		kb := &kindBus{}
		open := a.Open
		a.Open = func(ctx context.Context) (Bus, error) {
			b, err := open(ctx)
			kb.Bus = b
			return kb, err
		}
		got := a.Ask(a.Ctx, r.uid)
		a.Close()
		t.Logf("%s: answer %+v", c.label, got)
		// A test action granted to a kind makes the answer admin; only the
		// per-subject answers are asserted.
		if len(kb.got["manager"]) == 0 || len(kb.got[c.other]) == 0 {
			t.Fatalf("%s: answers kept for %d manager and %d %s actions", c.label, len(kb.got["manager"]), len(kb.got[c.other]), c.other)
		}
		for _, id := range kindActions {
			for _, kind := range []string{"manager", c.other} {
				r, ok := kb.got[kind][id]
				t.Logf("%s: %s: %s: %s", c.label, id, kind, replyText(r, ok))
			}
			if _, ok := kb.got["manager"][id]; !ok {
				t.Errorf("%s: the manager subject was not asked %s", c.label, id)
			}
		}
		if !c.session {
			for _, id := range kindActions {
				if want := id == kindActions[0]; kb.got["manager"][id].Authorized != want || kb.got[c.other][id].Authorized != want {
					t.Errorf("%s: %s: authorized %v for the manager and %v for no session, want %v",
						c.label, id, kb.got["manager"][id].Authorized, kb.got[c.other][id].Authorized, want)
				}
			}
		}
		if _, differ := kb.compare(t, c.label, c.other); differ > 0 {
			t.Errorf("%s: %d actions are judged differently for the manager subject", c.label, differ)
		}
	}
}
