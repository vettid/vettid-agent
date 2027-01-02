//go:build linux

package busask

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
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/checker"
	"github.com/vettid/vettid-agent/internal/install"
)

// TestMain makes this test binary the checker's waiting program when the
// checker forks it as /proc/self/exe with the wait arguments.
func TestMain(m *testing.M) {
	if len(os.Args) >= 3 && os.Args[1] == WaitArgs[0] && os.Args[2] == WaitArgs[1] {
		os.Exit(Wait(os.Stdout))
	}
	// ... and the hop (as the member, a transient system unit) and the
	// waiting unit it starts in the member's manager (hop_root_linux_test.go).
	if len(os.Args) >= 4 && os.Args[1] == "hopcaller" {
		os.Exit(hopCaller(os.Args[2:]))
	}
	if len(os.Args) >= 6 && os.Args[1] == "checker" && os.Args[2] == "--hop-uid" && os.Args[4] == "--hop-id" {
		n, err := strconv.ParseUint(os.Args[3], 10, 32)
		if err != nil {
			os.Exit(2)
		}
		os.Exit(HopMain(uint32(n), os.Args[5]))
	}
	if len(os.Args) >= 3 && os.Args[1] == "checker" && os.Args[2] == "--hop-wait" {
		os.Exit(WaitUnit())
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

// inUnit re-runs the test as a transient service with the checker oneshot's
// own sandbox and capability set (inCheckerUnit), in no session, and reports
// whether it did (the caller then returns). Already in no session, it runs in
// place. Every root test that makes a claim about a pass runs this way.
func inUnit(t *testing.T) bool {
	t.Helper()
	return inCheckerUnit(t)
}

// inUnitWith is inUnit with the unit's one property given: a test of what
// the waiting child sets for itself runs where the checker has not set it.
func inUnitWith(t *testing.T, prop string) bool {
	t.Helper()
	return inUnitProps(t, prop)
}

// inUnitProps is inUnit with the unit's properties given.
func inUnitProps(t *testing.T, props ...string) bool {
	t.Helper()
	return inUnitPropsEnv(t, nil, props...)
}

// inUnitPropsEnv is inUnitProps with more environment (NAME=value) for the
// test inside.
func inUnitPropsEnv(t *testing.T, env []string, props ...string) bool {
	t.Helper()
	if os.Getenv("VETTID_TEST_CHECKER_IN_UNIT") == "1" {
		return false
	}
	args := []string{"--pipe", "--wait", "--collect", "--quiet"}
	for _, p := range props {
		args = append(args, "-p", p)
	}
	args = append(args, "-E", "VETTID_TEST_CHECKER_IN_UNIT=1", "-E", "VETTID_TEST_LINUX_ROOT=1")
	for _, k := range []string{"VETTID_TEST_CHECKER_MEMBER", "VETTID_TEST_CHECKER_TIMING",
		"VETTID_TEST_CHECKER_SESSIONS", "VETTID_TEST_CHECKER_PASSES"} {
		args = append(args, "-E", k+"="+os.Getenv(k))
	}
	for _, e := range env {
		args = append(args, "-E", e)
	}
	args = append(args, os.Args[0], "-test.run", "^"+t.Name()+"$", "-test.v", "-test.timeout", "55m")
	if testing.CoverMode() != "" {
		t.Skip("not under coverage")
	}
	out, err := exec.Command("systemd-run", args...).CombinedOutput()
	t.Logf("%s", out)
	if err != nil || bytes.Contains(out, []byte("--- FAIL")) {
		t.Fatalf("the test in its own unit: %v", err)
	}
	// A test that skipped in its unit has not run there, though the outer
	// test would pass: a skip inside is a failure.
	if bytes.Contains(out, []byte("--- SKIP")) {
		t.Fatalf("the test skipped in its own unit")
	}
	return true
}

// installUnitProps are the lines of install.CheckerServiceText(name)'s
// [Service] section but Type and ExecStart, unchanged: the unit as the checker
// runs, with its own ReadWritePaths=.
func installUnitProps(t *testing.T, name string) []string {
	t.Helper()
	var props []string
	in := false
	for _, ln := range strings.Split(install.CheckerServiceText(name), "\n") {
		switch {
		case ln == "[Service]":
			in = true
		case strings.HasPrefix(ln, "["):
			in = false
		case in && ln != "" && !strings.HasPrefix(ln, "Type=") && !strings.HasPrefix(ln, "ExecStart="):
			props = append(props, ln)
		}
	}
	return props
}

// checkerUnitProps are the properties of the checker oneshot's real unit
// (install.CheckerServiceText), taken from that function so that the two stay
// in step: every [Service] line but Type and ExecStart. The unit's own
// ReadWritePaths (the pairing's folder) is replaced by what the tests write
// to: the folders the rig makes its program and scratch files in
// (/usr/local/libexec and /run) and, for the tests that add a polkit rule or
// action, /etc/polkit-1/rules.d and /usr/share/polkit-1/actions. Nothing else
// is loosened.
func checkerUnitProps() []string {
	var props []string
	in := false
	for _, ln := range strings.Split(install.CheckerServiceText("test"), "\n") {
		switch {
		case ln == "[Service]":
			in = true
		case strings.HasPrefix(ln, "["):
			in = false
		case in && ln != "" && !strings.HasPrefix(ln, "Type=") && !strings.HasPrefix(ln, "ExecStart=") && !strings.HasPrefix(ln, "ReadWritePaths="):
			props = append(props, ln)
		}
	}
	return append(props, "ReadWritePaths=/usr/local/libexec /run -/etc/polkit-1/rules.d -/usr/share/polkit-1/actions")
}

// inCheckerUnit runs the test again in a transient unit with the checker
// oneshot's own sandbox and capability set, in the default service domain
// (no SELinuxContext). The test binary must be where a private /tmp does not
// hide it (/usr/local/sbin). It reports true in the outer run, which has then
// passed or failed the test.
func inCheckerUnit(t *testing.T) bool {
	t.Helper()
	return inUnitPropsEnv(t, nil, checkerUnitProps()...)
}

// inUnitEnv is inUnit with more environment (NAME=value) for the test inside.
func inUnitEnv(t *testing.T, env ...string) bool {
	t.Helper()
	return inUnitPropsEnv(t, env, checkerUnitProps()...)
}

func realAsker(ctx context.Context) *BusAsker {
	return &BusAsker{Ctx: ctx, Open: OpenSystemBus, Host: NewHost()}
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
// process sits in session-<id>.scope. The returned stop ends it. Its sleep
// outlives the longest run of these tests (CI's 900 s timeout included), so
// that a long run doesn't lose its sessions partway; the stop ends it sooner.
func openSession(t *testing.T, u *user.User) (pid int, stop func()) {
	t.Helper()
	unit := fmt.Sprintf("vettid-c2-test-%d", time.Now().UnixNano())
	sh(t, "systemd-run", "--collect", "--quiet", "--unit", unit, "-p", "User="+u.Username, "-p", "PAMName=login",
		"-p", "StandardInput=null", "/bin/sleep", "7200")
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
	mu     sync.Mutex
	pids   map[int]bool
	pidfds int
	listed int
	onList func(n int)
	// afterList runs after the real list was read, with it: a session may
	// end here, between the list and the Class read.
	afterList func(n int, list []Session)
	lastErr   error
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
	list, err := r.Bus.ListSessions(ctx)
	if r.afterList != nil && err == nil {
		r.afterList(n, list)
	}
	return list, err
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
	a := realAsker(context.Background())
	rb := recorded(a)
	defer a.Close()
	start := time.Now()
	got := a.Ask(a.Ctx, uidOf(t, u))
	t.Logf("%v: %+v", time.Since(start), got)
	if got.Result != checker.ResultClear || got.Polkit == "" || len(got.NotChecked) != 0 || len(got.Reasons) != 0 {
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
	leader, _ := openSession(t, u)
	a := realAsker(context.Background())
	rb := recorded(a)
	defer a.Close()
	got := a.Ask(a.Ctx, uidOf(t, u))
	t.Logf("%+v asked %v", got, rb.asked())
	if got.Result != checker.ResultClear {
		t.Fatalf("a fresh member must be clear: %+v", got)
	}
	// the unit's main process is the session's leader (never asked); the
	// session's other process (the PAM session's) and the waiting child are
	if l := rb.asked(); len(l) != 2 {
		t.Fatalf("asked about %v: a process of the session and the no-session subject", l)
	} else if l[0] == leader || l[1] == leader {
		t.Errorf("the session's leader %d was asked: %v", leader, l)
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
	a := realAsker(ctx)
	defer a.Close()
	if _, _, known := a.Identity(); known {
		t.Error("polkitd's identity is known while it is stopped")
	}
	got := a.Ask(a.Ctx, uidOf(t, u))
	t.Logf("%+v", got)
	if got.Result != checker.ResultNotChecked || len(got.NotChecked) != 1 || got.NotChecked[0] != checker.CodePolkitDown {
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
	a := realAsker(ctx)
	defer a.Close()
	got := a.Ask(a.Ctx, uidOf(t, u))
	t.Logf("%+v", got)
	if got.Result != checker.ResultNotChecked || len(got.NotChecked) != 1 || got.NotChecked[0] != checker.CodeLogind {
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
	a := realAsker(context.Background())
	a.Between = func() {
		rounds++
		if rounds == 1 {
			pid, _ = openSession(t, u)
		}
	}
	rb := recorded(a)
	defer a.Close()
	got := a.Ask(a.Ctx, uidOf(t, u))
	t.Logf("%+v rounds %d asked %v", got, rounds, rb.asked())
	if rounds != 2 {
		t.Errorf("the pass was asked %d times, want 2: the first answers are discarded", rounds)
	}
	if got.Result != checker.ResultClear {
		t.Fatalf("a fresh member must be clear: %+v", got)
	}
	if l := rb.asked(); pid == 0 || len(l) != 3 || slices.Contains(l, pid) {
		t.Errorf("in the end the session's process (not its leader %d) and the waiter were asked: %v", pid, l)
	}
}

// DefaultBudgetDuration is the pass's budget as a duration.
const DefaultBudgetDuration = time.Duration(checker.DefaultBudget)

// The whole pass, many times, with the member in a session: the time of
// each (the bus connection, the digest, both session reads, the subjects,
// the fork and every CheckAuthorization) against the 20 seconds of §4 (budget raised to 20 s).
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
	e.cfg.Inputs = checker.DefaultInputs()
	uid := uidOf(t, u)
	e.cfg.Member = func() (uint32, error) { return uid, nil }
	e.cfg.Boot = checker.BootID
	run := func() (time.Duration, checker.Result) {
		ctx, cancel := context.WithTimeout(context.Background(), DefaultBudgetDuration)
		defer cancel()
		a := realAsker(ctx)
		e.cfg.Asker, e.cfg.Polkit = a, a
		id := e.request()
		start := time.Now()
		checker.Run(e.cfg)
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
		if !isClear(r) {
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
		// pkaction trims the annotation's blanks (realmd's imply is two
		// tabs); polkitd splits on single spaces and keeps such a token,
		// which names no action: the same here.
		var imp []string
		for _, x := range g.Implies {
			if strings.TrimSpace(x) != "" {
				imp = append(imp, x)
			}
		}
		g.Implies = imp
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
	a := realAsker(context.Background())
	rb := recorded(a)
	defer a.Close()
	got := a.Ask(a.Ctx, uidOf(t, u))
	t.Logf("%+v asked %v", got, rb.asked())
	if got.Result != checker.ResultClear {
		t.Fatalf("a fresh member must be clear: %+v", got)
	}
	if l := rb.asked(); len(l) != 1 {
		t.Errorf("asked about %v: only the no-session subject", l)
	}
}

// sessionEnded waits until logind lists no session for the uid.
func sessionEnded(t *testing.T, uid string) {
	t.Helper()
	for i := 0; i < 100; i++ {
		gone := true
		for _, r := range strings.Split(sh(t, "loginctl", "list-sessions", "--no-legend"), "\n") {
			if f := strings.Fields(r); len(f) > 1 && f[1] == uid {
				// The session can end between the list and this read; a
				// read that fails is taken up by the next round's list.
				out, err := exec.Command("loginctl", "show-session", f[0], "-p", "Class", "--value").Output()
				if err != nil || !strings.HasPrefix(strings.TrimSpace(string(out)), "manager") {
					gone = false
				}
			}
		}
		if gone {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the session did not end")
}

// A session that ends between the list and its Class read: logind answers
// the property read of the vanished object with UnknownObject (read here as
// NoSuchSession), so the sessions are read again, and the pass is clear.
func TestRootAskSessionEndsBetweenListAndClass(t *testing.T) {
	u := testMember(t)
	if inUnit(t) {
		return
	}
	_, stop := openSession(t, u)
	a := realAsker(context.Background())
	rb := recorded(a)
	var stale Session
	var staleErr error
	rb.afterList = func(n int, list []Session) {
		if n != 0 {
			return
		}
		for _, s := range list {
			if s.UID == uidOf(t, u) && !strings.HasPrefix(s.Seat, "x") {
				stale = s
			}
		}
		stop()
		sessionEnded(t, u.Uid)
		_, staleErr = rb.Bus.SessionClass(context.Background(), stale)
		var raw error
		_, raw = rb.Bus.(*dbusBus).getString(context.Background(), loginName, stale.Path, "org.freedesktop.login1.Session", "Class", 0)
		t.Logf("the vanished session's Class read: %v (as the seam gives it: %v)", raw, staleErr)
	}
	defer a.Close()
	got := a.Ask(a.Ctx, uidOf(t, u))
	t.Logf("%+v lists %d", got, rb.listed)
	if !errors.Is(staleErr, ErrNoSuchSession) {
		t.Errorf("a read of the vanished session gave %v, not ErrNoSuchSession", staleErr)
	}
	if got.Result != checker.ResultClear || rb.listed < 3 {
		t.Errorf("%+v after %d lists", got, rb.listed)
	}
}

// The waiting child killed while the questions run: its answers are
// discarded and the pass is not checked.
func TestRootAskWaiterKilledDuringThePass(t *testing.T) {
	u := testMember(t)
	if inUnit(t) {
		return
	}
	a := realAsker(context.Background())
	rb := recorded(a)
	a.Between = func() {
		for _, pid := range rb.asked() {
			if cg, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid)); cgroupSession(string(cg)) == "" {
				_ = unix.Kill(pid, unix.SIGKILL)
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	defer a.Close()
	got := a.Ask(a.Ctx, uidOf(t, u))
	t.Logf("%+v", got)
	if got.Result != checker.ResultNotChecked || len(got.NotChecked) != 1 || got.NotChecked[0] != checker.CodeNoSessionSubj {
		t.Errorf("%+v", got)
	}
}

// The waiting child as /proc shows it: only the standard descriptors, the
// member's groups, NoNewPrivs, no capabilities, not in a session.
// This one reads the child's descriptor links, which another uid's need
// CAP_SYS_PTRACE (the checker's unit has none), so it runs in a unit with
// NoNewPrivileges only; it claims nothing about a pass.
func TestRootWaiterProcess(t *testing.T) {
	u := testMember(t)
	if inUnitWith(t, "NoNewPrivileges=yes") {
		return
	}
	w, err := NewHost().StartWaiter(uidOf(t, u), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	pid := w.Proc().PID
	ents, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if n, _ := strconv.Atoi(e.Name()); n > 2 {
			// the Go runtime's own epoll, eventfd and (Go 1.25 and later) its
			// read of the cgroup's cpu.max are not inherited ones
			link, _ := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, e.Name()))
			own := link == "anon_inode:[eventpoll]" || link == "anon_inode:[eventfd]" ||
				(strings.HasPrefix(link, "/sys/fs/cgroup/") && strings.HasSuffix(link, "/cpu.max"))
			if !own {
				t.Errorf("the child holds descriptor %d (%s)", n, link)
			}
		}
	}
	st, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	var groups, caps []string
	for _, l := range strings.Split(string(st), "\n") {
		if g, ok := strings.CutPrefix(l, "Groups:"); ok {
			groups = strings.Fields(g)
		}
		if c, ok := strings.CutPrefix(l, "CapEff:"); ok {
			caps = append(caps, strings.TrimSpace(c))
		}
	}
	want := strings.Fields(sh(t, "id", "-G", u.Username))
	sort.Strings(groups)
	sort.Strings(want)
	if !slices.Equal(groups, want) {
		t.Errorf("the child holds groups %v, the database gives %v", groups, want)
	}
	if nnp, found := admincheck.StatusNoNewPrivs(string(st)); !nnp || !found {
		t.Error("NoNewPrivs is not set")
	}
	if !admincheck.StatusUids(string(st), u.Uid) {
		t.Error("the child's uids are not all the member's")
	}
	if len(caps) != 1 || strings.Trim(caps[0], "0") != "" {
		t.Errorf("capabilities %v", caps)
	}
	cg, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if cgroupSession(string(cg)) != "" {
		t.Errorf("the child is in a session: %s", cg)
	}
	if !w.Alive() {
		t.Error("not alive")
	}
	w.Close()
	if w.Alive() {
		t.Error("alive after Close")
	}
}

// The waiting child sets NoNewPrivs itself: started by a checker that has
// not (a unit without NoNewPrivileges), it still has it, and the checker
// confirms it. (Under the checker's own unit it would be inherited.)
func TestRootWaiterSetsNoNewPrivsItself(t *testing.T) {
	u := testMember(t)
	if inUnitWith(t, "NoNewPrivileges=no") {
		return
	}
	st, _ := os.ReadFile("/proc/self/status")
	if nnp, _ := admincheck.StatusNoNewPrivs(string(st)); nnp {
		t.Fatal("the test's own process has NoNewPrivs: the child would only inherit it")
	}
	w, err := NewHost().StartWaiter(uidOf(t, u), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	cst, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", w.Proc().PID))
	if nnp, found := admincheck.StatusNoNewPrivs(string(cst)); !nnp || !found {
		t.Error("NoNewPrivs is not set in the child")
	}
}

// A session on a seat, where one can be made: UserActive and the active and
// inactive kinds meet the real logind. A headless VM may give none.
func TestRootAskSeatSession(t *testing.T) {
	u := testMember(t)
	if inUnit(t) {
		return
	}
	unit := fmt.Sprintf("vettid-c2-seat-%d", time.Now().UnixNano())
	out, err := exec.Command("systemd-run", "--collect", "--quiet", "--unit", unit, "-p", "User="+u.Username, "-p", "PAMName=login",
		"-p", "TTYPath=/dev/tty9", "-p", "StandardInput=tty", "-p", "TTYReset=yes", "-p", "TTYVHangup=yes", "/bin/sleep", "600").CombinedOutput()
	if err != nil {
		t.Skipf("no seat session could be started here: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("systemctl", "stop", unit+".service").Run() })
	time.Sleep(time.Second)
	seat := ""
	for _, r := range strings.Split(sh(t, "loginctl", "list-sessions", "--no-legend"), "\n") {
		if f := strings.Fields(r); len(f) > 1 && f[1] == u.Uid {
			if sv := sh(t, "loginctl", "show-session", f[0], "-p", "Seat", "--value"); sv != "" {
				seat = sv
				t.Logf("session %s on %s, user state %s", f[0], sv, sh(t, "loginctl", "show-user", u.Uid, "-p", "State", "--value"))
			}
		}
	}
	if seat == "" {
		t.Skip("logind gave the session no seat (a headless machine): the active and inactive kinds are not exercised for real")
	}
	a := realAsker(context.Background())
	rb := recorded(a)
	defer a.Close()
	b, err := a.getBus()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.UserActive(context.Background(), uidOf(t, u)); err != nil {
		t.Fatalf("UserActive: %v", err)
	}
	got := a.Ask(a.Ctx, uidOf(t, u))
	t.Logf("%+v asked %v", got, rb.asked())
	// A local session on a stock desktop with PackageKit (Ubuntu 26.04) is
	// granted PackageKit's offline-update triggers (yes for an inactive
	// session too), which §11.4 always refuses: that is admin, with those
	// reasons only. Anything else must be clear.
	switch got.Result {
	case checker.ResultClear:
	case checker.ResultAdmin:
		for _, r := range got.Reasons {
			if !strings.Contains(r, "trigger-offline-up") {
				t.Errorf("an unexpected refusal %s: %+v", r, got)
			}
		}
	default:
		t.Errorf("%+v", got)
	}
}

// isClear says the pass's result is clear (the scan of the groups the
// member holds finds nothing in these tests, groupsClean).
func isClear(r checker.Result) bool {
	return r.Result == checker.ResultClear && len(r.NotChecked) == 0 && len(r.Reasons) == 0
}

type countAsker struct {
	*BusAsker
	n int
}

func (c *countAsker) Ask(ctx context.Context, uid uint32) checker.Answer {
	c.n++
	return c.BusAsker.Ask(ctx, uid)
}

// AskKinds is what the pass calls on a KindAsker, so it is counted too.
func (c *countAsker) AskKinds(ctx context.Context, uid uint32, byKind bool) checker.Answer {
	c.n++
	return c.BusAsker.AskKinds(ctx, uid, byKind)
}

// polkitd restarted during a pass (from the hook between the questions and
// the second read): the pass's identity read at its end differs, the answers
// are discarded and asked again.
func TestRootPolkitRestartedDuringThePass(t *testing.T) {
	u := testMember(t)
	if inUnit(t) {
		return
	}
	e := rootEnv(t)
	e.cfg.Clock = nil
	e.cfg.Inputs = checker.DefaultInputs()
	uid := uidOf(t, u)
	e.cfg.Member = func() (uint32, error) { return uid, nil }
	e.cfg.Boot = checker.BootID
	run := func(between func()) (int, checker.Result) {
		a := realAsker(context.Background())
		a.Between = between
		ca := &countAsker{BusAsker: a}
		e.cfg.Asker, e.cfg.Polkit = ca, a
		id := e.request()
		checker.Run(e.cfg)
		r, _ := e.result(id)
		return ca.n, r
	}
	n, r := run(nil)
	t.Logf("warm-up: %d asks %+v", n, r)
	time.Sleep(2100 * time.Millisecond)
	if n, r := run(nil); n != 1 || !isClear(r) {
		t.Fatalf("without a restart: %d asks, %+v", n, r)
	}
	restarted := false
	n, r = run(func() {
		if !restarted {
			restarted = true
			sh(t, "systemctl", "restart", "polkit.service")
		}
	})
	t.Logf("with a restart: %d asks %+v", n, r)
	if n < 2 {
		t.Errorf("the pass was asked %d time: the restart did not discard the answers", n)
	}
	if !isClear(r) {
		t.Errorf("%+v", r)
	}
}

// The waiting child moved into another cgroup during the questions (what the
// member can have systemd do to a process of its own, by pid): polkit would
// judge it by that cgroup, so its answers are discarded and the pass is not
// checked, never clear. Here root moves it, which the kernel allows for any
// process; the member's own way through its service manager is not tried.
func TestRootAskWaiterMovedDuringThePass(t *testing.T) {
	u := testMember(t)
	// The cgroup is made, and removed, outside the unit: the unit's capability
	// set has no CAP_DAC_OVERRIDE, and /sys/fs/cgroup is not root's to write
	// without it. Inside, only its cgroup.procs is written, which root owns.
	dir := os.Getenv("VETTID_TEST_MOVE_CGROUP")
	if os.Getenv("VETTID_TEST_CHECKER_IN_UNIT") != "1" {
		dir = fmt.Sprintf("/sys/fs/cgroup/vtfix-moved-%d", time.Now().UnixNano())
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatalf("no cgroup to move the child to: %v", err)
		}
		t.Cleanup(func() {
			for i := 0; i < 50; i++ {
				if os.Remove(dir) == nil {
					return
				}
				time.Sleep(100 * time.Millisecond)
			}
			t.Errorf("the test's cgroup %s was not removed", dir)
		})
		if inUnitEnv(t, "VETTID_TEST_MOVE_CGROUP="+dir) {
			return
		}
	}
	var moved []int
	t.Cleanup(func() {
		for _, pid := range moved {
			_ = unix.Kill(pid, unix.SIGKILL)
		}
	})
	a := realAsker(context.Background())
	rb := recorded(a)
	a.Between = func() {
		for _, pid := range rb.asked() {
			if cg, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid)); cgroupSession(string(cg)) != "" {
				continue
			}
			if err := os.WriteFile(dir+"/cgroup.procs", []byte(strconv.Itoa(pid)), 0o644); err != nil {
				t.Errorf("moving %d: %v", pid, err)
				continue
			}
			moved = append(moved, pid)
		}
	}
	defer a.Close()
	got := a.Ask(a.Ctx, uidOf(t, u))
	t.Logf("%+v moved %v", got, moved)
	if len(moved) != 1 {
		t.Fatalf("moved %v", moved)
	}
	if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeNoSessionSubj}) {
		t.Errorf("%+v", got)
	}
}

// A polkit rules file that grants the member something the stock defaults
// don't (here a reboot, which the allowlist doesn't hold) makes the real
// pass say admin, with that grant as the reason. The file is removed after,
// and polkitd's reload is waited for both ways.
func TestRootPassRuleGrantIsAdmin(t *testing.T) {
	u := testMember(t)
	if inUnit(t) {
		return
	}
	if _, err := os.Stat("/etc/polkit-1"); err != nil {
		t.Skip("no /etc/polkit-1 here")
	}
	if err := os.MkdirAll("/etc/polkit-1/rules.d", 0o755); err != nil {
		t.Fatal(err)
	}
	const rule = "/etc/polkit-1/rules.d/00-vettid-test.rules"
	e := rootEnv(t)
	e.cfg.Clock = nil
	e.cfg.Inputs = checker.DefaultInputs()
	uid := uidOf(t, u)
	e.cfg.Member = func() (uint32, error) { return uid, nil }
	e.cfg.Boot = checker.BootID
	pass := func() checker.Result {
		a := realAsker(context.Background())
		e.cfg.Asker, e.cfg.Polkit = a, a
		id := e.request()
		checker.Run(e.cfg)
		r, _ := e.result(id)
		return r
	}
	// a warm-up, so the record of polkit's inputs exists
	t.Logf("before: %+v", pass())
	t.Cleanup(func() { _ = os.Remove(rule) })
	body := `polkit.addRule(function(action, subject) {
  if (subject.user == "` + u.Username + `" && action.id == "org.freedesktop.login1.reboot") {
    return polkit.Result.YES;
  }
});
`
	if err := os.WriteFile(rule, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	// polkitd reloads its rules on the change; the pass itself waits for
	// the inputs to settle, and is tried again while polkitd is slower.
	var r checker.Result
	for try := 0; try < 6; try++ {
		if r = pass(); r.Result == checker.ResultAdmin {
			break
		}
		time.Sleep(time.Second)
	}
	t.Logf("with the rule: %+v", r)
	found := false
	for _, reason := range r.Reasons {
		if strings.HasPrefix(reason, checker.ReasonGrant+":") && strings.Contains(reason, "reboot") {
			found = true
		}
	}
	if r.Result != checker.ResultAdmin || !found {
		t.Errorf("a rule that grants the member a reboot: %+v", r)
	}
	// without the rule, it is no longer an admin once polkitd has reloaded
	if err := os.Remove(rule); err != nil {
		t.Fatal(err)
	}
	for try := 0; try < 8; try++ {
		if r = pass(); r.Result != checker.ResultAdmin {
			break
		}
		time.Sleep(time.Second)
	}
	if r.Result == checker.ResultAdmin {
		t.Errorf("still admin after the rule was removed: %+v", r)
	}
}

// UserManagerPID is the MainPID of user@<uid>.service as the systemd manager
// gives it, over the real bus; a member with no user manager, or one the
// manager does not know, is an error, never a pid. The member lingers for the
// test and does not afterwards.
func TestRootUserManagerPID(t *testing.T) {
	u := testMember(t)
	uid, _ := strconv.ParseUint(u.Uid, 10, 32)
	unit := "user@" + u.Uid + ".service"
	_ = exec.Command("systemctl", "stop", unit).Run()
	if pid, err := UserManagerPID(context.Background(), uint32(uid)); err == nil && pid > 1 {
		// A manager that is not stopped by this (a session of the member's
		// keeps it): the next checks still hold.
		t.Logf("a user manager is running: %d", pid)
	}
	if out, err := exec.Command("loginctl", "enable-linger", u.Username).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("loginctl", "disable-linger", u.Username).Run() })
	if out, err := exec.Command("systemctl", "start", unit).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	want := ""
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		out, _ := exec.Command("systemctl", "show", "-p", "MainPID", "--value", unit).Output()
		if want = strings.TrimSpace(string(out)); want != "" && want != "0" {
			break
		}
	}
	got, err := UserManagerPID(context.Background(), uint32(uid))
	if err != nil || strconv.Itoa(got) != want {
		t.Errorf("%d %v, systemd says %q", got, err, want)
	}
	// An account the manager has no unit loaded for (a uid nothing uses).
	if pid, err := UserManagerPID(context.Background(), 4294967290); err == nil {
		t.Errorf("a pid %d for a user with no manager", pid)
	}
	// A context that has ended.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if pid, err := UserManagerPID(ctx, uint32(uid)); err == nil {
		t.Errorf("a pid %d under an ended context", pid)
	}
}

// The waiting child of the no-session subject is accepted in the checker
// oneshot's own unit, and a full pass there is clear: the child's program
// file is not compared, which needed CAP_SYS_PTRACE (the unit has none).
func TestRootStartWaiterAndPassInCheckerUnit(t *testing.T) {
	u := testMember(t)
	if inCheckerUnit(t) {
		return
	}
	uid := uidOf(t, u)
	w, err := NewHost().StartWaiter(uid, 3*time.Second)
	if err != nil {
		t.Fatalf("the waiting child in the checker's unit: %v", err)
	}
	if !w.Alive() || !w.Placed() {
		t.Error("the child is not alive in the checker's own cgroup")
	}
	w.Close()
	a := realAsker(context.Background())
	defer a.Close()
	got := a.Ask(a.Ctx, uid)
	t.Logf("%+v", got)
	if got.Result != checker.ResultClear || len(got.NotChecked) != 0 || len(got.Reasons) != 0 {
		t.Errorf("a pass in the checker's unit: %+v", got)
	}
}

// Both ways give the same answers (AGENT-LINUX-RUNTIME §11.4 "One polkit
// question for each kind of subject", point 7): N sessions of the test
// member are opened (VETTID_TEST_KIND_SESSIONS, 3 by default) and the same
// member is asked both ways, today's (every subject, BusAsker.EverySubject)
// and by kind. Every subject's answer to every action is compared (Authorized,
// Challenge, Temporary and the error), and the times and the counts of
// questions of each way are logged, VETTID_TEST_KIND_RUNS times each (3 by
// default). The sessions have no seat, so the kinds are few; that is what
// the test can open here.
//
//	sudo env VETTID_TEST_LINUX_ROOT=1 VETTID_TEST_CHECKER_MEMBER=<account> \
//	  ./busask.test -test.run '^TestRootByKindMatchesEverySubject$' -test.v -test.timeout 20m
func TestRootByKindMatchesEverySubject(t *testing.T) {
	u := testMember(t)
	// the sessions opened, beside the member's own (0 for none)
	sessions := 3
	if n, err := strconv.Atoi(os.Getenv("VETTID_TEST_KIND_SESSIONS")); err == nil && n >= 0 {
		sessions = min(n, MaxMemberSessions-1)
	}
	runs := envInt("VETTID_TEST_KIND_RUNS", 3)
	if inUnitEnv(t, fmt.Sprintf("VETTID_TEST_KIND_SESSIONS=%d", sessions), fmt.Sprintf("VETTID_TEST_KIND_RUNS=%d", runs)) {
		return
	}
	for i := 0; i < sessions; i++ {
		openSession(t, u)
	}
	uid := uidOf(t, u)
	type result struct {
		ans       checker.Answer
		got       map[string]admincheck.Answer // "subject | action"
		questions int64
		took      time.Duration
	}
	do := func(every bool) result {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		a := realAsker(ctx)
		a.ManagerSubject = true
		a.EverySubject = every
		var questions atomic.Int64
		open := a.Open
		a.Open = func(ctx context.Context) (Bus, error) {
			b, err := open(ctx)
			return countBus{b, &questions}, err
		}
		r := result{got: map[string]admincheck.Answer{}}
		a.Answered = func(answers []admincheck.Answer) {
			r.got = map[string]admincheck.Answer{}
			for _, x := range answers {
				r.got[x.Subject+" | "+x.Action] = x
			}
		}
		defer a.Close()
		start := time.Now()
		r.ans = a.AskKinds(ctx, uid, true)
		r.took, r.questions = time.Since(start), questions.Load()
		return r
	}
	var every, kinds []result
	for i := 0; i < runs; i++ {
		every, kinds = append(every, do(true)), append(kinds, do(false))
	}
	for i := range every {
		t.Logf("run %d: every subject %v, %d questions; by kind %v, %d questions", i,
			every[i].took, every[i].questions, kinds[i].took, kinds[i].questions)
	}
	// Every pair is compared: the two ways, asked one after the other in the
	// same run.
	compared, differ := 0, 0
	for i := range every {
		e, k := every[i], kinds[i]
		t.Logf("run %d, %d sessions opened: every subject %+v; by kind %+v; %d answers each", i, sessions, e.ans, k.ans, len(e.got))
		if e.ans.Result != k.ans.Result || !slices.Equal(e.ans.Reasons, k.ans.Reasons) || !slices.Equal(e.ans.NotChecked, k.ans.NotChecked) {
			t.Errorf("run %d: the results differ: every subject %+v, by kind %+v", i, e.ans, k.ans)
		}
		if len(e.got) == 0 {
			t.Fatalf("run %d: no answers were read", i)
		}
		keys := map[string]bool{}
		for key := range e.got {
			keys[key] = true
		}
		for key := range k.got {
			keys[key] = true
		}
		var l []string
		for key := range keys {
			l = append(l, key)
		}
		sort.Strings(l)
		for _, key := range l {
			x, xok := e.got[key]
			y, yok := k.got[key]
			if xok != yok || x.Authorized != y.Authorized || x.Challenge != y.Challenge || x.Temporary != y.Temporary || x.Err != y.Err {
				differ++
				t.Logf("run %d DIFFERS %s: every subject %+v (%v), by kind %+v (%v)", i, key, x, xok, y, yok)
			}
		}
		compared += len(l)
		if sessions >= 2 && k.questions >= e.questions {
			t.Errorf("run %d: by kind asked %d questions, every subject %d", i, k.questions, e.questions)
		}
	}
	t.Logf("%d answers compared over %d runs, %d differ", compared, len(every), differ)
	if differ > 0 {
		t.Errorf("%d answers differ between the two ways", differ)
	}
}
