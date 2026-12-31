//go:build linux

package busask

// Root tests of the member's service-manager subject with the real hop, the
// real logind and polkitd (AGENT-LINUX-RUNTIME §11.4), run in a VM:
//
//	sudo env VETTID_TEST_LINUX_ROOT=1 VETTID_TEST_CHECKER_MEMBER=<account> \
//	  ./busask.test -test.run 'TestRootManagerSubject|TestRootUserDisplay'
//
// The account holds no session and does not linger; each test makes it
// linger and puts that back. A desktop session (a seat, a graphical
// display) is not made here: what a VM can show is a member signed in
// nowhere and one with a background session.

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/checker"
)

// managerAsker is a real asker with the manager subject on, whose hop is the
// rig's.
func managerAsker(t *testing.T, r *hopRig) *BusAsker {
	t.Helper()
	hopDebug = func(stage string, err error) { t.Logf("cause (%s): %v", stage, err) }
	t.Cleanup(func() { hopDebug = nil })
	a := realAsker(context.Background())
	a.Host = &SysHost{Proc: "/proc", Hop: r.h}
	a.ManagerSubject = true
	return a
}

// With the manager subject on and the member lingering, the full attempt
// gives an answer: the hop's process is asked beside the no-session
// subject, and nothing of the hop is left after.
func TestRootManagerSubjectIsAsked(t *testing.T) {
	testMember(t)
	if inCheckerUnit(t) {
		return
	}
	r := newHopRig(t, true)
	for _, withSession := range []bool{false, true} {
		if withSession {
			openSession(t, r.u)
		}
		a := managerAsker(t, r)
		rb := recorded(a)
		start := time.Now()
		got := a.Ask(a.Ctx, r.uid)
		t.Logf("session %v: %v: %+v asked %v", withSession, time.Since(start), got, rb.asked())
		a.Close()
		if got.Result != checker.ResultClear || len(got.NotChecked) != 0 || len(got.Reasons) != 0 {
			t.Fatalf("session %v: %+v", withSession, got)
		}
		want := 2
		if withSession {
			want = 3
		}
		if l := rb.asked(); len(l) != want {
			t.Errorf("session %v: asked about %v, want %d subjects", withSession, l, want)
		}
		if got.Polkit >= "124" && rb.pidfds < want {
			t.Errorf("session %v: polkit %s was asked about %d subjects by pidfd", withSession, got.Polkit, rb.pidfds)
		}
		if d, left := r.gone(t, 8*time.Second); left != nil {
			t.Errorf("session %v: left after %v: %v", withSession, d, left)
		}
	}
}

// The hop's process is judged: a polkit rule that grants a reboot to the
// member's processes of its user manager alone (polkit 124 and later sees
// the unit through the pidfd) makes the answer admin, and without the rule
// it is clear.
func TestRootManagerSubjectIsJudged(t *testing.T) {
	testMember(t)
	if inCheckerUnit(t) {
		return
	}
	if _, err := os.Stat("/etc/polkit-1"); err != nil {
		t.Skip("no /etc/polkit-1 here")
	}
	r := newHopRig(t, true)
	ask := func() checker.Answer {
		a := managerAsker(t, r)
		defer a.Close()
		return a.Ask(a.Ctx, r.uid)
	}
	before := ask()
	t.Logf("before: %+v", before)
	if n, _ := strconv.Atoi(before.Polkit); n < PidfdPolkit {
		t.Skipf("polkit %s: the rule needs the unit, which only a pidfd shows", before.Polkit)
	}
	if err := os.MkdirAll("/etc/polkit-1/rules.d", 0o755); err != nil {
		t.Fatal(err)
	}
	const rule = "/etc/polkit-1/rules.d/00-vettid-test-manager.rules"
	t.Cleanup(func() { _ = os.Remove(rule) })
	body := `polkit.addRule(function(action, subject) {
  if (subject.user == "` + r.u.Username + `" && subject.system_unit == "user@` + r.u.Uid + `.service" && action.id == "org.freedesktop.login1.reboot") {
    return polkit.Result.YES;
  }
});
`
	if err := os.WriteFile(rule, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	var got checker.Answer
	for try := 0; try < 8; try++ {
		if got = ask(); got.Result == checker.ResultAdmin {
			break
		}
		time.Sleep(time.Second)
	}
	t.Logf("with the rule: %+v", got)
	found := false
	for _, reason := range got.Reasons {
		found = found || (strings.HasPrefix(reason, checker.ReasonGrant+":") && strings.Contains(reason, "reboot"))
	}
	if got.Result != checker.ResultAdmin || !found {
		t.Errorf("a grant to the manager subject alone: %+v", got)
	}
	// with the manager subject off, the same rule grants nothing to the
	// subjects asked
	off := realAsker(context.Background())
	if g := off.Ask(off.Ctx, r.uid); g.Result == checker.ResultAdmin {
		t.Errorf("the rule reaches a subject that is not the manager's: %+v", g)
	}
	off.Close()
	if err := os.Remove(rule); err != nil {
		t.Fatal(err)
	}
	for try := 0; try < 8; try++ {
		if got = ask(); got.Result != checker.ResultAdmin {
			break
		}
		time.Sleep(time.Second)
	}
	if got.Result == checker.ResultAdmin {
		t.Errorf("still admin after the rule was removed: %+v", got)
	}
}

// The real hop's process reads as the checks need: through ReadHop its
// start time, cgroup, uids, NoNewPrivs 0 and no session, and a pidfd that
// has not ended, then ended once the hop is closed.
func TestRootReadHop(t *testing.T) {
	testMember(t)
	r := newHopRig(t, true)
	h := &SysHost{Proc: "/proc", Hop: r.h}
	hop, err := h.StartManagerHop(r.uid, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer hop.Close()
	f, err := h.ReadHop(hop, r.uid)
	t.Logf("%+v %v", f, err)
	if err != nil || !hopProcOK(hop, f) || !f.Known || f.NoNewPrivs {
		t.Errorf("%+v %v", f, err)
	}
	if want := "/user.slice/user-" + r.u.Uid + ".slice/user@" + r.u.Uid + ".service/app.slice/" + waitPrefix; !strings.HasPrefix(hop.Cgroup, want) {
		t.Errorf("cgroup %q", hop.Cgroup)
	}
	if f, err := h.ReadHop(hop, r.uid+1); err != nil || f.Uids {
		t.Errorf("another uid: %+v %v", f, err)
	}
	pid := hop.Proc.PID
	hop.Close()
	// the process is gone, or its pidfd says it ended
	for i := 0; i < 50; i++ {
		if _, err := os.Stat("/proc/" + strconv.Itoa(pid)); err != nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Errorf("process %d is still there after Close", pid)
}

// The logind user's display session reads, for a member signed in nowhere
// (none) and one with a session, and a uid logind doesn't know is none.
func TestRootUserDisplay(t *testing.T) {
	u := testMember(t)
	uid := uidOf(t, u)
	a := realAsker(context.Background())
	defer a.Close()
	b, err := a.getBus()
	if err != nil {
		t.Fatal(err)
	}
	if d, err := b.UserDisplay(context.Background(), uid); err != nil || d != "" {
		t.Errorf("signed in nowhere: %q %v", d, err)
	}
	if d, err := b.UserDisplay(context.Background(), 4294967290); err != nil || d != "" {
		t.Errorf("an unknown uid: %q %v", d, err)
	}
	openSession(t, u)
	d, err := b.UserDisplay(context.Background(), uid)
	t.Logf("with a background session: %q %v", d, err)
	if err != nil {
		t.Errorf("%v", err)
	}
	if d != "" {
		var ids []string
		l, _ := b.ListSessions(context.Background())
		for _, s := range l {
			ids = append(ids, s.ID)
		}
		if !slices.Contains(ids, d) {
			t.Errorf("display %q is not among the sessions %v", d, ids)
		}
	}
}

// The whole of checker.Run with the manager subject on, in the checker's own
// unit, with the member lingering: the manager's subject is asked beside the
// no-session subject, and the result file says clear with no codes.
//
// The unit has exactly the checker unit's own lines, ReadWritePaths= included
// (the pairing's folder): the set-up that writes elsewhere (the member's
// lingering, the program the hop runs, the pairing's folders) is made outside
// it, by the first run of the test.
func TestRootRunWithTheManagerSubjectWritesAClearResult(t *testing.T) {
	u := testMember(t)
	const pairing = "test"
	dir := checker.Dir(pairing)
	exe := os.Getenv("VETTID_TEST_HOP_EXE")
	if os.Getenv("VETTID_TEST_CHECKER_IN_UNIT") != "1" {
		if _, err := os.Lstat(dir); err == nil {
			t.Skipf("%s exists", dir)
		}
		r := newHopRig(t, true)
		for _, d := range []string{checker.BaseDir, dir} {
			if err := os.Mkdir(d, 0o700); err != nil && !os.IsExist(err) {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() { os.RemoveAll(dir); _ = os.Remove(checker.BaseDir) })
		for _, d := range []string{"tmp", "req", "res", "state", "state/quarantine"} {
			if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if inUnitPropsEnv(t, []string{"VETTID_TEST_HOP_EXE=" + r.exe}, installUnitProps(t, pairing)...) {
			return
		}
	}
	r := &hopRig{u: u, uid: uidOf(t, u), exe: exe, h: &Hop{Exe: exe}}
	rel := strings.Split(strings.TrimPrefix(dir, "/"), "/")
	e := &env{t: t, root: dir, sub: ".", chain: checker.Chain{Start: "/", Rel: rel, Owner: 0}, clock: &fakeClock{ns: 1e12}}
	e.cfg = checker.Config{
		Chain: e.chain, Member: func() (uint32, error) { return r.uid, nil }, Boot: checker.BootID,
		Clock: e.clock, Wall: time.Now, Inputs: checker.DefaultInputs(), Groups: groupsClean{},
	}
	for pass := 0; pass < 2; pass++ {
		a := managerAsker(t, r)
		rb := recorded(a)
		e.cfg.Asker, e.cfg.Polkit = a, a
		id := e.request()
		checker.Run(e.cfg) // Run closes the asker after the result is written
		res, ok := e.result(id)
		if !ok {
			t.Fatalf("pass %d: no result file", pass)
		}
		t.Logf("pass %d: %+v asked %v", pass, res, rb.asked())
		if !isClear(res) {
			t.Errorf("pass %d: the result file: %+v", pass, res)
		}
		// the no-session subject and the manager's: two processes
		if l := rb.asked(); len(l) != 2 {
			t.Errorf("pass %d: asked about %v, want the no-session subject and the manager's", pass, l)
		}
		if left := systemUnits(t); len(left) != 0 {
			t.Errorf("pass %d: units left after the pass: %v", pass, left)
		}
	}
}
