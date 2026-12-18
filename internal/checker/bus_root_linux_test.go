//go:build linux

package checker

// Root tests of the bus questions against the real system, run in a VM:
//
//	sudo env VETTID_TEST_LINUX_ROOT=1 VETTID_TEST_CHECKER_MEMBER=<account> \
//	  go test -race -run 'TestRootAsk|TestRootPassTiming' -v ./internal/checker/
//
// The account is an unprivileged one that holds no session, does not linger
// and runs nothing; the tests open sessions of its own and close them. They
// start a transient unit of their own for the checker's part, since a
// process of an ssh or console session would give the no-session subject a
// session. Where a test stops polkitd or logind it restores them; no polkit
// rule or unit file is changed for good (polkit is masked in /run for the
// test and unmasked after).

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

// TestMain makes this test binary the checker's waiting program when the
// checker forks it as /proc/self/exe with the wait arguments.
func TestMain(m *testing.M) {
	if len(os.Args) >= 3 && os.Args[1] == WaitArgs[0] && os.Args[2] == WaitArgs[1] {
		os.Exit(Wait(os.Stdout))
	}
	os.Exit(m.Run())
}

func testMember(t *testing.T) *user.User {
	t.Helper()
	rootTest(t)
	name := os.Getenv("VETTID_TEST_CHECKER_MEMBER")
	if name == "" {
		t.Skip("set VETTID_TEST_CHECKER_MEMBER=<an unprivileged account with no session>")
	}
	u, err := user.Lookup(name)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// inUnit re-runs the test as a transient service, in no session and with
// NoNewPrivileges as the checker's own unit has, and reports whether it did
// (the caller then returns). Already in no session, it runs in place.
func inUnit(t *testing.T) bool {
	t.Helper()
	if os.Getenv("VETTID_TEST_CHECKER_IN_UNIT") == "1" {
		return false
	}
	args := []string{"--pipe", "--wait", "--collect", "--quiet", "-p", "NoNewPrivileges=yes",
		"-E", "VETTID_TEST_CHECKER_IN_UNIT=1", "-E", "VETTID_TEST_LINUX_ROOT=1",
		"-E", "VETTID_TEST_CHECKER_MEMBER=" + os.Getenv("VETTID_TEST_CHECKER_MEMBER"),
		"-E", "VETTID_TEST_CHECKER_TIMING=" + os.Getenv("VETTID_TEST_CHECKER_TIMING"),
		os.Args[0], "-test.run", "^" + t.Name() + "$", "-test.v", "-test.timeout", "180s"}
	if testing.CoverMode() != "" {
		t.Skip("not under coverage")
	}
	out, err := exec.Command("systemd-run", args...).CombinedOutput()
	t.Logf("%s", out)
	if err != nil || bytes.Contains(out, []byte("--- FAIL")) {
		t.Fatalf("the test in its own unit: %v", err)
	}
	return true
}

func realAsker(ctx context.Context, uid uint32) *BusAsker {
	return &BusAsker{Ctx: ctx, Open: OpenSystemBus, Host: NewHost(), Member: func() (uint32, error) { return uid, nil }}
}

func uidOf(t *testing.T, u *user.User) uint32 {
	n, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	return uint32(n)
}

func sh(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// openSession starts a service as the member with PAMName=login, which
// opens a logind session of the member's (class background, no seat); its
// process sits in session-<id>.scope. The returned stop ends it.
func openSession(t *testing.T, u *user.User) (pid int, stop func()) {
	t.Helper()
	unit := fmt.Sprintf("vettid-c2-test-%d", time.Now().UnixNano())
	sh(t, "systemd-run", "--collect", "--quiet", "--unit", unit, "-p", "User="+u.Username, "-p", "PAMName=login",
		"-p", "StandardInput=null", "/bin/sleep", "600")
	stop = func() { _ = exec.Command("systemctl", "stop", unit+".service").Run() }
	t.Cleanup(stop)
	for i := 0; i < 50; i++ {
		pid, _ = strconv.Atoi(sh(t, "systemctl", "show", "-p", "MainPID", "--value", unit+".service"))
		if pid != 0 {
			if cg, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid)); cgroupSession(string(cg)) != "" {
				return pid, stop
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the session did not open")
	return 0, nil
}

// recordBus notes whom polkit was asked about, and can hook the sessions.
type recordBus struct {
	Bus
	mu      sync.Mutex
	pids    map[int]bool
	pidfds  int
	listed  int
	onList  func(n int)
	lastErr error
}

func (r *recordBus) CheckAuthorization(ctx context.Context, s Subject, a string) (CheckReply, error) {
	r.mu.Lock()
	if r.pids == nil {
		r.pids = map[int]bool{}
	}
	r.pids[s.PID] = true
	if s.Pidfd != nil {
		r.pidfds++
	}
	r.mu.Unlock()
	return r.Bus.CheckAuthorization(ctx, s, a)
}

func (r *recordBus) ListSessions(ctx context.Context) ([]Session, error) {
	r.mu.Lock()
	n := r.listed
	r.listed++
	r.mu.Unlock()
	if r.onList != nil {
		r.onList(n)
	}
	return r.Bus.ListSessions(ctx)
}

func recorded(a *BusAsker) *recordBus {
	rb := &recordBus{}
	open := a.Open
	a.Open = func(ctx context.Context) (Bus, error) {
		b, err := open(ctx)
		rb.Bus = b
		return rb, err
	}
	return rb
}

func (r *recordBus) asked() []int {
	var l []int
	for p := range r.pids {
		l = append(l, p)
	}
	sort.Ints(l)
	return l
}

func gone(pid int) bool { return unix.Kill(pid, 0) != nil }

// A member with no session gets a clear result from the no-session subject
// alone, and the waiting child is gone when the question ends.
func TestRootAskNoSession(t *testing.T) {
	u := testMember(t)
	if inUnit(t) {
		return
	}
	a := realAsker(context.Background(), uidOf(t, u))
	rb := recorded(a)
	defer a.Close()
	start := time.Now()
	got := a.Ask()
	t.Logf("%v: %+v", time.Since(start), got)
	if got.Result != ResultClear || got.Polkit == "" || len(got.NotChecked) != 0 || len(got.Reasons) != 0 {
		t.Fatalf("%+v", got)
	}
	l := rb.asked()
	if len(l) != 1 {
		t.Fatalf("asked about %v: only the no-session subject", l)
	}
	if rb.pidfds == 0 && got.Polkit >= "124" {
		t.Errorf("polkit %s was asked by pid", got.Polkit)
	}
	if !gone(l[0]) {
		time.Sleep(200 * time.Millisecond)
		if !gone(l[0]) {
			t.Errorf("the waiting child %d outlived the question", l[0])
		}
	}
}

// A member in a session is asked through a process of its own in that
// session as well as through the no-session subject.
func TestRootAskInSession(t *testing.T) {
	u := testMember(t)
	if inUnit(t) {
		return
	}
	pid, _ := openSession(t, u)
	a := realAsker(context.Background(), uidOf(t, u))
	rb := recorded(a)
	defer a.Close()
	got := a.Ask()
	t.Logf("%+v asked %v", got, rb.asked())
	if got.Result != ResultClear && got.Result != ResultAdmin {
		t.Fatalf("%+v", got)
	}
	if l := rb.asked(); len(l) != 2 {
		t.Fatalf("asked about %v: the session's process and the no-session subject", l)
	} else if l[0] != pid && l[1] != pid {
		t.Errorf("the session's process %d was not asked: %v", pid, l)
	}
}

// polkitd stopped (and kept from being started by the bus) is not checked.
func TestRootAskPolkitStopped(t *testing.T) {
	u := testMember(t)
	if inUnit(t) {
		return
	}
	if err := exec.Command("systemctl", "cat", "polkit.service").Run(); err != nil {
		t.Skip("no polkit.service here")
	}
	sh(t, "systemctl", "mask", "--runtime", "polkit.service")
	t.Cleanup(func() { _ = exec.Command("systemctl", "unmask", "--runtime", "polkit.service").Run() })
	sh(t, "systemctl", "stop", "polkit.service")
	ctx, cancel := context.WithTimeout(context.Background(), DefaultBudgetDuration)
	defer cancel()
	a := realAsker(ctx, uidOf(t, u))
	defer a.Close()
	if _, _, known := a.Identity(); known {
		t.Error("polkitd's identity is known while it is stopped")
	}
	got := a.Ask()
	t.Logf("%+v", got)
	if got.Result != ResultNotChecked || len(got.NotChecked) != 1 || got.NotChecked[0] != CodePolkitDown {
		t.Errorf("%+v", got)
	}
}

// logind stopped is not checked, never "none".
func TestRootAskLogindStopped(t *testing.T) {
	u := testMember(t)
	if inUnit(t) {
		return
	}
	sh(t, "systemctl", "stop", "systemd-logind.service")
	t.Cleanup(func() { _ = exec.Command("systemctl", "start", "systemd-logind.service").Run() })
	ctx, cancel := context.WithTimeout(context.Background(), DefaultBudgetDuration)
	defer cancel()
	a := realAsker(ctx, uidOf(t, u))
	defer a.Close()
	got := a.Ask()
	t.Logf("%+v", got)
	if got.Result != ResultNotChecked || len(got.NotChecked) != 1 || got.NotChecked[0] != CodeLogind {
		t.Errorf("%+v", got)
	}
}

// A session opened during the questions discards them: none before and a
// session after, so the questions are asked again, now through the session.
func TestRootAskSessionOpenedDuringThePass(t *testing.T) {
	u := testMember(t)
	if inUnit(t) {
		return
	}
	var pid int
	rounds := 0
	a := realAsker(context.Background(), uidOf(t, u))
	a.Between = func() {
		rounds++
		if rounds == 1 {
			pid, _ = openSession(t, u)
		}
	}
	rb := recorded(a)
	defer a.Close()
	got := a.Ask()
	t.Logf("%+v rounds %d asked %v", got, rounds, rb.asked())
	if rounds != 2 {
		t.Errorf("the pass was asked %d times, want 2: the first answers are discarded", rounds)
	}
	if got.Result != ResultClear && got.Result != ResultAdmin {
		t.Fatalf("%+v", got)
	}
	found := false
	for _, p := range rb.asked() {
		found = found || p == pid
	}
	if pid == 0 || !found {
		t.Errorf("the session's process %d was not asked in the end: %v", pid, rb.asked())
	}
}

// DefaultBudgetDuration is the pass's budget as a duration.
const DefaultBudgetDuration = time.Duration(DefaultBudget)

// The whole pass, many times, with the member in a session: the time of
// each (the bus connection, the digest, both session reads, the subjects,
// the fork and every CheckAuthorization) against the 4 seconds of §4.
func TestRootPassTiming(t *testing.T) {
	u := testMember(t)
	if os.Getenv("VETTID_TEST_CHECKER_TIMING") != "1" {
		t.Skip("set VETTID_TEST_CHECKER_TIMING=1")
	}
	if inUnit(t) {
		return
	}
	openSession(t, u)
	e := rootEnv(t)
	e.cfg.Clock = nil // the real CLOCK_BOOTTIME
	e.cfg.Inputs = DefaultInputs()
	uid := uidOf(t, u)
	e.cfg.Member = func() (uint32, error) { return uid, nil }
	e.cfg.Boot = BootID
	run := func() (time.Duration, Result) {
		ctx, cancel := context.WithTimeout(context.Background(), DefaultBudgetDuration)
		defer cancel()
		a := realAsker(ctx, uid)
		e.cfg.Asker, e.cfg.Polkit = a, a
		id := e.request()
		start := time.Now()
		Run(e.cfg)
		d := time.Since(start)
		r, _ := e.result(id)
		return d, r
	}
	// The first pass sets first_seen and may wait 2 s (§5.2); not counted.
	d, r := run()
	t.Logf("first pass: %v %+v", d, r)
	time.Sleep(2100 * time.Millisecond)
	var ds []time.Duration
	for i := 0; i < 20; i++ {
		d, r := run()
		if r.Result != ResultClear && r.Result != ResultAdmin {
			t.Fatalf("pass %d: %+v", i, r)
		}
		ds = append(ds, d)
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	t.Logf("20 passes: min %v p50 %v p99 %v max %v (the first pass above waits for the load rule; systemd's start of the unit is not in these)",
		ds[0], ds[10], ds[19], ds[19])
	if ds[19] > 2*time.Second {
		t.Errorf("the slowest pass took %v, over the 2 seconds of §4", ds[19])
	}
}

// What EnumerateActions gives, read through decodeActions, is what pkaction
// prints for every action (the measurement probe's own reading): the
// enumeration of the defaults, the annotations and the imply lists.
func TestRootActionsMatchPkaction(t *testing.T) {
	testMember(t)
	b, err := OpenSystemBus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	got, err := b.EnumerateActions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("pkaction", "--verbose")
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	want, err := admincheck.ParsePkaction(string(out))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) || len(got) == 0 {
		t.Errorf("%d actions over the bus, %d from pkaction", len(got), len(want))
	}
	bad := 0
	for id, w := range want {
		g, ok := got[id]
		if !ok || g.Any != w.Any || g.Inactive != w.Inactive || g.Active != w.Active || g.ExecPath != w.ExecPath ||
			g.ExecArgv1 != w.ExecArgv1 || !slices.Equal(g.Implies, w.Implies) {
			bad++
			if bad < 5 {
				t.Errorf("%s: bus %+v, pkaction %+v", id, g, w)
			}
		}
	}
	t.Logf("%d actions, %d differ", len(want), bad)
}

// A lingering member with no session has only its user manager, which
// systemd 258 and later list as a manager-class session (measured: systemd
// 259 lists one for the member, systemd 255 lists nothing; 262 lists one).
// That is "none": only the no-session subject is asked.
func TestRootAskLingeringMember(t *testing.T) {
	u := testMember(t)
	if inUnit(t) {
		return
	}
	sh(t, "loginctl", "enable-linger", u.Username)
	t.Cleanup(func() { _ = exec.Command("loginctl", "disable-linger", u.Username).Run() })
	for i := 0; i < 50; i++ {
		if exec.Command("systemctl", "is-active", "--quiet", "user@"+u.Uid+".service").Run() == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	rows := strings.Split(sh(t, "loginctl", "list-sessions", "--no-legend"), "\n")
	for _, r := range rows {
		if f := strings.Fields(r); len(f) > 1 && f[1] == u.Uid {
			t.Logf("logind lists for the member: %s, class %s", f[0], sh(t, "loginctl", "show-session", f[0], "-p", "Class", "--value"))
		}
	}
	a := realAsker(context.Background(), uidOf(t, u))
	rb := recorded(a)
	defer a.Close()
	got := a.Ask()
	t.Logf("%+v asked %v", got, rb.asked())
	if got.Result != ResultClear && got.Result != ResultAdmin {
		t.Fatalf("%+v", got)
	}
	if l := rb.asked(); len(l) != 1 {
		t.Errorf("asked about %v: only the no-session subject", l)
	}
}
