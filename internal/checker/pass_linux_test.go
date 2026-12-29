//go:build linux

package checker

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// fakeClock is CLOCK_BOOTTIME that moves only when a pass waits.
type fakeClock struct {
	ns     int64
	sleeps []int64
}

func (c *fakeClock) Now() (int64, error) { return c.ns, nil }
func (c *fakeClock) n() int64            { return c.ns }
func (c *fakeClock) Sleep(n int64)       { c.sleeps = append(c.sleeps, n); c.ns += n }
func (c *fakeClock) slept() (t int64) {
	for _, s := range c.sleeps {
		t += s
	}
	return
}

type env struct {
	t     *testing.T
	root  string
	chain Chain
	polk  string
	clock *fakeClock
	cfg   Config
}

func newEnv(t *testing.T) *env {
	t.Helper()
	root := t.TempDir()
	// Explicit modes: the account's umask may leave group write on them.
	for _, d := range []string{"", "x", "x/tmp", "x/req", "x/res", "x/state", "x/state/quarantine", "polk"} {
		p := filepath.Join(root, d)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ch := Chain{Start: root, Rel: []string{"x"}, Owner: uint32(os.Geteuid())}
	e := &env{t: t, root: root, chain: ch, polk: filepath.Join(root, "polk"), clock: &fakeClock{ns: 1e12}}
	e.cfg = Config{
		Chain:  ch,
		Member: func() (uint32, error) { return 1001, nil },
		Boot:   func() (string, error) { return "boot-1", nil },
		Clock:  e.clock,
		Wall:   time.Now,
		Inputs: InputsUnder(e.polk),
		// the scan of polkit's rules reads files of the test's own account
		RulesSource: &fileSource{mask: true},
	}
	return e
}

func (e *env) dir(name string) string { return filepath.Join(e.root, "x", name) }

func (e *env) fd(name string) int {
	e.t.Helper()
	fd, err := e.chain.Open(name)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { unix.Close(fd) })
	return fd
}

// request writes a request as the helper does: tmp, then rename.
func (e *env) request() string {
	e.t.Helper()
	id, _ := NewID()
	if err := WriteFileAt(e.fd("tmp"), "req-"+id, e.fd("req"), id, RequestBody(id)); err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *env) result(id string) (Result, bool) {
	e.t.Helper()
	b, err := os.ReadFile(filepath.Join(e.dir("res"), id))
	if err != nil {
		return Result{}, false
	}
	r, err := ParseResult(b)
	if err != nil {
		e.t.Fatalf("%s: %v", b, err)
	}
	return r, true
}

func (e *env) names(dir string) []string {
	ents, _ := os.ReadDir(e.dir(dir))
	var out []string
	for _, x := range ents {
		out = append(out, x.Name())
	}
	return out
}

func (e *env) rule(name, content string) string {
	e.t.Helper()
	p := filepath.Join(e.polk, "etc", "polkit-1", "rules.d", name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		e.t.Fatal(err)
	}
	return p
}

// within fails the test if f does not return soon: a FIFO or a device in a
// folder must not block a pass.
func within(t *testing.T, d time.Duration, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatal("did not return: it blocked")
	}
}

// settled keeps the record of a pass that long ago saw polkit's inputs as
// they are now, so the next pass need not wait.
func (e *env) settle() {
	e.t.Helper()
	e.cfg.Asker = NoBusAsker{}
	Run(e.cfg)
	e.clock.ns += 10e9
}

func TestPassAnswersEachRequestNotCheckedWithTheNoBusCode(t *testing.T) {
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	ids := []string{e.request(), e.request()}
	Run(e.cfg)
	for _, id := range ids {
		r, ok := e.result(id)
		if !ok || r.ID != id || r.UID != 1001 || r.Boot != "boot-1" || r.Result != ResultNotChecked ||
			!slices.Equal(r.NotChecked, []string{CodeNoBus}) || len(r.Reasons) != 0 || r.Polkit != "" || r.Made != e.clock.ns {
			t.Errorf("%s: %+v", id, r)
		}
	}
	if n := e.names("req"); len(n) != 0 {
		t.Errorf("req/ not empty: %v", n)
	}
	if n := e.names("tmp"); len(n) != 0 {
		t.Errorf("tmp/ not empty: %v", n)
	}
	// The first pass waited the 2 seconds of §5.2, within the budget.
	if e.clock.slept() != Settle {
		t.Errorf("slept %d", e.clock.slept())
	}
	// The files are the helper's to read: 0600.
	st, _ := os.Stat(filepath.Join(e.dir("state"), LoadFile))
	if st == nil || st.Mode().Perm() != 0o600 {
		t.Errorf("the record: %v", st)
	}
}

func TestPassWithNoRequestAnswersNothingAndStillWaits(t *testing.T) {
	e := newEnv(t)
	Run(e.cfg)
	if n := e.names("res"); len(n) != 0 {
		t.Errorf("%v", n)
	}
}

// A request that is not exactly §3.1's is removed unanswered, and nothing
// in req/ blocks the pass.
func TestBadEntriesInReqAreRemovedWithoutBlocking(t *testing.T) {
	e := newEnv(t)
	req := e.dir("req")
	good := e.request()
	hex := func(c string) string { return strings.Repeat(c, 32) }
	write := func(name, content string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(req, name), []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(filepath.Join(req, name), mode)
	}
	write(hex("1"), "not json", 0o600)
	write(hex("2"), `{"v":1,"id":"`+hex("9")+`"}`, 0o600) // another id
	write(hex("3"), string(RequestBody(hex("3"))), 0o644) // mode
	write("short", string(RequestBody("short")), 0o600)   // not an id
	write(hex("A"), string(RequestBody(hex("A"))), 0o600) // upper case
	write(hex("4"), strings.Repeat("x", MaxRequest+1), 0o600)
	if err := os.Link(filepath.Join(req, hex("4")), filepath.Join(e.dir("tmp"), "second-link")); err != nil {
		t.Fatal(err) // hex("4") now has two links
	}
	if err := os.Symlink(good, filepath.Join(req, hex("5"))); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(req, hex("6")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(req, hex("7"), "sub", "deeper"), 0o700); err != nil {
		t.Fatal(err)
	}
	write(hex("7")+"/sub/f", "x", 0o600)
	// A link out of a folder is removed as a link, not followed.
	outside := t.TempDir()
	write2 := filepath.Join(outside, "keep")
	_ = os.WriteFile(write2, []byte("keep"), 0o600)
	if err := os.Symlink(outside, filepath.Join(req, hex("7"), "out")); err != nil {
		t.Fatal(err)
	}
	within(t, 3*time.Second, func() { Run(e.cfg) })
	if n := e.names("req"); len(n) != 0 {
		t.Errorf("req/ not empty: %v", n)
	}
	if _, ok := e.result(good); !ok {
		t.Error("the good request was not answered")
	}
	if n := e.names("res"); len(n) != 1 {
		t.Errorf("answers: %v", n)
	}
	if b, err := os.ReadFile(write2); err != nil || string(b) != "keep" {
		t.Error("a link was followed")
	}
}

// An entry that can't be removed is renamed into state/quarantine/, and
// req/ is left empty of it (§3.1).
func TestEntryThatCannotBeRemovedIsQuarantined(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can remove it; the root test covers the unremovable entry")
	}
	e := newEnv(t)
	bad := filepath.Join(e.dir("req"), strings.Repeat("7", 32))
	if err := os.MkdirAll(filepath.Join(bad, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bad, "sub", "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(bad, "sub"), 0o500); err != nil { // f can't be unlinked
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(filepath.Join(e.dir("state"), "quarantine"), 0o700)
		filepath.Walk(e.root, func(p string, i os.FileInfo, err error) error { _ = os.Chmod(p, 0o700); return nil })
	})
	Run(e.cfg)
	if n := e.names("req"); len(n) != 0 {
		t.Errorf("req/ not empty: %v", n)
	}
	if q, _ := os.ReadDir(filepath.Join(e.dir("state"), "quarantine")); len(q) != 1 {
		t.Errorf("quarantine: %v", q)
	}
}

// A request is written to tmp/ and renamed, so a half-written one is never
// listed; one written during a pass is left for the next pass.
func TestRequestWrittenDuringAPassIsAnsweredByTheNext(t *testing.T) {
	e := newEnv(t)
	first := e.request()
	half := filepath.Join(e.dir("tmp"), "req-"+strings.Repeat("e", 32))
	if err := os.WriteFile(half, []byte(`{"v":1,`), 0o600); err != nil {
		t.Fatal(err)
	}
	var later string
	e.cfg.Asker = askerFunc(func() Answer {
		if later == "" {
			later = e.request()
		}
		return NoBusAsker{}.Ask(context.Background(), 0)
	})
	Run(e.cfg)
	if _, ok := e.result(first); !ok {
		t.Error("the first request was not answered")
	}
	if _, ok := e.result(later); ok {
		t.Error("a request written during the pass was answered by it")
	}
	if n := e.names("req"); !slices.Equal(n, []string{later}) {
		t.Errorf("req/: %v", n)
	}
	Run(e.cfg)
	if _, ok := e.result(later); !ok {
		t.Error("the next pass did not answer it")
	}
	if _, err := os.Stat(half); err != nil {
		t.Error("a half-written request in tmp/ was touched before it was old")
	}
}

type askerFunc func() Answer

func (f askerFunc) Ask(context.Context, uint32) Answer { return f() }

func TestMemberOrBootUnreadableAnswersAndEmptiesReq(t *testing.T) {
	for _, c := range []struct {
		name string
		mod  func(*Config)
		code string
	}{
		{"member", func(c *Config) { c.Member = func() (uint32, error) { return 0, os.ErrPermission } }, CodeNoMember},
		{"boot", func(c *Config) { c.Boot = func() (string, error) { return "", os.ErrNotExist } }, CodeNoBoot},
	} {
		e := newEnv(t)
		c.mod(&e.cfg)
		id := e.request()
		bad := strings.Repeat("0", 32)
		_ = os.WriteFile(filepath.Join(e.dir("req"), bad), []byte("junk"), 0o600)
		Run(e.cfg)
		r, ok := e.result(id)
		if !ok || r.Result != ResultNotChecked || !slices.Equal(r.NotChecked, []string{c.code}) {
			t.Errorf("%s: %+v %v", c.name, r, ok)
		}
		if n := e.names("req"); len(n) != 0 {
			t.Errorf("%s: req/ %v", c.name, n)
		}
		if e.clock.slept() != 0 {
			t.Errorf("%s: waited for polkit with no one to ask for", c.name)
		}
	}
}

func TestFoldersWrongStillEmptiesReq(t *testing.T) {
	e := newEnv(t)
	id := e.request()
	if err := os.Chmod(e.dir("res"), 0o770); err != nil { // open to the group
		t.Fatal(err)
	}
	Run(e.cfg)
	if _, ok := e.result(id); ok {
		t.Error("answered into a folder that is wrong")
	}
	if n := e.names("req"); len(n) != 0 {
		t.Errorf("req/ %v", n)
	}
}

// Step 6: old results and old tmp/ entries are removed.
func TestCleanup(t *testing.T) {
	e := newEnv(t)
	now := e.clock.ns
	mk := func(name string, made int64) {
		r := Result{ID: name, Made: made, Result: ResultClear}
		b, _ := r.Marshal()
		if err := WriteFileAt(e.fd("tmp"), "t-"+name, e.fd("res"), name, b); err != nil {
			t.Fatal(err)
		}
	}
	old, fresh, edge := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	mk(old, now-StaleAfter-1)
	mk(fresh, now-StaleAfter/2)
	mk(edge, now+Settle-StaleAfter) // exactly 60 s old when the pass cleans up
	junk := strings.Repeat("d", 32)
	_ = os.WriteFile(filepath.Join(e.dir("res"), junk), []byte("{"), 0o600)
	_ = os.WriteFile(filepath.Join(e.dir("res"), "notanid"), []byte("x"), 0o600)
	future := strings.Repeat("e", 32)
	mk(future, now+5e9)
	_ = os.WriteFile(filepath.Join(e.dir("tmp"), "req-stale"), []byte("{"), 0o600)
	// tmp/ goes by ctime, on the wall clock: the file is young now ...
	Run(e.cfg)
	if _, err := os.Stat(filepath.Join(e.dir("tmp"), "req-stale")); err != nil {
		t.Error("a young tmp/ entry was removed")
	}
	// ... and old a minute later.
	e.cfg.Wall = func() time.Time { return time.Now().Add(61 * time.Second) }
	Run(e.cfg)
	if _, err := os.Stat(filepath.Join(e.dir("tmp"), "req-stale")); err == nil {
		t.Error("an old tmp/ entry was kept")
	}
	got := e.names("res")
	slices.Sort(got)
	if want := []string{fresh, edge}; !slices.Equal(got, want) {
		t.Errorf("res/: %v, want %v", got, want)
	}
}

// ---- the load record (§5.2) ----

func (e *env) record() Record {
	e.t.Helper()
	b, err := os.ReadFile(filepath.Join(e.dir("state"), LoadFile))
	if err != nil {
		e.t.Fatal(err)
	}
	var r Record
	if err := json.Unmarshal(b, &r); err != nil {
		e.t.Fatal(err)
	}
	return r
}

func TestAPassAfterTheTwoSecondsAnswersAtOnce(t *testing.T) {
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	e.settle()
	first := e.record().FirstSeen
	id := e.request()
	before := len(e.clock.sleeps)
	Run(e.cfg)
	if _, ok := e.result(id); !ok || len(e.clock.sleeps) != before {
		t.Errorf("answered %v, waited %v", ok, e.clock.sleeps[before:])
	}
	if e.record().FirstSeen != first {
		t.Error("first_seen moved though nothing changed")
	}
}

// A check begun inside the 2 seconds waits for them and is answered inside
// its budget; one whose budget ends first is refused.
func TestACheckInsideTheTwoSecondsWaitsOrIsRefused(t *testing.T) {
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	e.settle() // first_seen is 10 s ago
	e.rule("50-a.rules", "B")
	id := e.request()
	start := e.clock.ns
	Run(e.cfg)
	r, ok := e.result(id)
	if !ok || r.Made != e.clock.ns || e.clock.ns != start+Settle {
		t.Errorf("answered %v at +%d", ok, e.clock.ns-start)
	}
	if got := e.record().FirstSeen; got != start {
		t.Errorf("first_seen %d, want %d", got, start)
	}
	// Past the budget: refused as settling, and the request is gone.
	e.rule("50-a.rules", "C")
	e.cfg.Budget = Settle - 1
	id = e.request()
	Run(e.cfg)
	r, ok = e.result(id)
	if !ok || r.Result != ResultNotChecked || !slices.Equal(r.NotChecked, []string{CodeSettling}) {
		t.Errorf("%+v %v", r, ok)
	}
}

// A to B to A between two passes leaves D as it was, but the times show it.
func TestAToBToAResetsFirstSeen(t *testing.T) {
	e := newEnv(t)
	p := e.rule("50-a.rules", "A")
	e.settle()
	d1, m1, err := Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
	if err != nil {
		t.Fatal(err)
	}
	replace := func(content string) { // a new file each time: a new inode
		time.Sleep(15 * time.Millisecond) // a ctime tick apart
		tmp := p + ".new"
		if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, p); err != nil {
			t.Fatal(err)
		}
	}
	replace("B")
	replace("A")
	d2, m2, _ := Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
	if d1 != d2 || m1 == m2 {
		t.Fatalf("D equal %v, M equal %v", d1 == d2, m1 == m2)
	}
	id := e.request()
	start := e.clock.ns
	Run(e.cfg)
	if _, ok := e.result(id); !ok || e.record().FirstSeen != start || e.clock.slept() < 2*Settle {
		t.Errorf("first_seen %d want %d, waited %d", e.record().FirstSeen, start, e.clock.slept())
	}
}

func TestATouchResetsFirstSeen(t *testing.T) {
	e := newEnv(t)
	p := e.rule("50-a.rules", "A")
	e.settle()
	time.Sleep(30 * time.Millisecond) // past the file system's ctime tick
	now := time.Now()
	if err := os.Chtimes(p, now, now); err != nil {
		t.Fatal(err)
	}
	start := e.clock.ns
	e.request()
	Run(e.cfg)
	if e.record().FirstSeen != start {
		t.Error("a touch did not reset first_seen")
	}
}

// The base folders' own times are in M (the addition to the note).
func TestABaseFolderTouchChangesM(t *testing.T) {
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	_, m1, _ := Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
	time.Sleep(30 * time.Millisecond)
	now := time.Now()
	if err := os.Chtimes(filepath.Join(e.polk, "etc", "polkit-1"), now, now); err != nil {
		t.Fatal(err)
	}
	d2, m2, _ := Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
	d1, _, _ := Digest(InputsUnder(e.polk), e.clock.n, DefaultDigestBound)
	if m1 == m2 || d1 != d2 {
		t.Errorf("M equal %v, D equal %v", m1 == m2, d1 == d2)
	}
}

func TestALargeFileChangedWithoutChangingItsSizeChangesD(t *testing.T) {
	e := newEnv(t)
	p := e.rule("50-big.rules", strings.Repeat("x", 3<<20))
	d1, _, err := Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(p, os.O_WRONLY, 0)
	if _, err := f.WriteAt([]byte("y"), 3<<19); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if st, _ := os.Stat(p); st.Size() != 3<<20 {
		t.Fatal("the size changed")
	}
	d2, _, _ := Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
	if d1 == d2 {
		t.Error("D did not change")
	}
}

// Links, a FIFO, a device and a loop are recorded, and none blocks.
func TestDigestRecordsOddEntriesWithoutBlocking(t *testing.T) {
	e := newEnv(t)
	rules := filepath.Join(e.polk, "etc", "polkit-1", "rules.d")
	e.rule("50-a.rules", "A")
	if err := syscall.Mkfifo(filepath.Join(rules, "60-fifo.rules"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("/dev/zero", filepath.Join(rules, "61-zero.rules"))
	_ = os.Symlink("/dev/null", filepath.Join(rules, "62-null.rules"))
	_ = os.Symlink("63-b.rules", filepath.Join(rules, "63-a.rules"))
	_ = os.Symlink("63-a.rules", filepath.Join(rules, "63-b.rules"))
	_ = os.Symlink("64-self.rules", filepath.Join(rules, "64-self.rules"))
	// A chain longer than 40 hops.
	for i := 0; i < 45; i++ {
		_ = os.Symlink("70-hop"+itoa(i+1), filepath.Join(rules, "70-hop"+itoa(i)))
	}
	_ = os.WriteFile(filepath.Join(rules, "70-hop45"), []byte("end"), 0o644)
	_ = os.Symlink("50-a.rules", filepath.Join(rules, "65-ok.rules"))
	_ = os.Symlink("/nonexistent/x", filepath.Join(rules, "66-dangling.rules"))
	var d1, m1, d2 string
	within(t, 5*time.Second, func() {
		var err error
		d1, m1, err = Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
		if err != nil {
			t.Error(err)
		}
		d2, _, _ = Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
	})
	if d1 == "" || d1 != d2 || m1 == "" {
		t.Error("the digest is not stable over odd entries")
	}
	// A whole pass over them answers.
	id := e.request()
	within(t, 5*time.Second, func() { Run(e.cfg) })
	if _, ok := e.result(id); !ok {
		t.Error("not answered")
	}
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

// A link retargeted changes D; so does a link's target edited.
func TestDigestFollowsLinks(t *testing.T) {
	e := newEnv(t)
	rules := filepath.Join(e.polk, "etc", "polkit-1", "rules.d")
	target := filepath.Join(e.polk, "elsewhere.rules")
	_ = os.WriteFile(target, []byte("one"), 0o644)
	e.rule("50-a.rules", "A")
	if err := os.Symlink(target, filepath.Join(rules, "51-link.rules")); err != nil {
		t.Fatal(err)
	}
	d1, _, _ := Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
	_ = os.WriteFile(target, []byte("two"), 0o644)
	d2, _, _ := Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
	_ = os.Remove(filepath.Join(rules, "51-link.rules"))
	_ = os.Symlink(filepath.Join(e.polk, "none"), filepath.Join(rules, "51-link.rules"))
	d3, _, _ := Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
	if d1 == d2 || d2 == d3 || d1 == d3 {
		t.Error("a link's target or retarget did not change D")
	}
}

// The whole digest is bounded; a digest over it is not checked and names an
// input.
func TestDigestBound(t *testing.T) {
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	var n int64
	slow := func() int64 { n += 400e6; return n }
	_, _, err := Digest(e.cfg.Inputs, slow, DefaultDigestBound)
	se, ok := err.(*SlowError)
	if !ok || se.Input == "" {
		t.Fatalf("%v", err)
	}
	e.cfg.DigestBound = 1
	e.clock.ns = 0
	e.cfg.Clock = &steppingClock{fakeClock: e.clock}
	id := e.request()
	Run(e.cfg)
	r, ok := e.result(id)
	if !ok || r.Result != ResultNotChecked || len(r.NotChecked) != 1 || !strings.HasPrefix(r.NotChecked[0], CodeSlow) {
		t.Errorf("%+v", r)
	}
}

// steppingClock moves by a second at every reading.
type steppingClock struct{ *fakeClock }

func (c *steppingClock) Now() (int64, error) { c.ns += 1e9; return c.ns, nil }

// What the questions found changing makes the pass go round again, within
// its budget (§3.2 step 4).
func TestAChangeDuringTheQuestionsDiscardsTheAnswers(t *testing.T) {
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	e.settle()
	calls := 0
	e.cfg.Asker = askerFunc(func() Answer {
		calls++
		if calls == 1 {
			e.rule("50-a.rules", "changed during the questions")
		}
		return NoBusAsker{}.Ask(context.Background(), 0)
	})
	id := e.request()
	start := e.clock.ns
	Run(e.cfg)
	if _, ok := e.result(id); !ok || calls != 2 || e.clock.ns != start+Settle {
		t.Errorf("answered %v after %d asks at +%d", ok, calls, e.clock.ns-start)
	}
}

// The budget is 20 s (the owner's choice) and holds rule (b)'s settle wait
// and several rounds of questions asked again after a change: each round
// after a change costs one wait of Settle.
func TestTheBudgetHoldsSeveralRoundsOfSettling(t *testing.T) {
	if DefaultBudget != 20e9 || DefaultBudget < 4*Settle {
		t.Errorf("budget %d, settle %d", DefaultBudget, Settle)
	}
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	e.settle()
	calls := 0
	e.cfg.Asker = askerFunc(func() Answer {
		calls++
		if calls <= 3 {
			e.rule("50-a.rules", fmt.Sprint("changed ", calls))
		}
		return NoBusAsker{}.Ask(context.Background(), 0)
	})
	id := e.request()
	Run(e.cfg)
	r, ok := e.result(id)
	if !ok || calls != 4 || !slices.Equal(r.NotChecked, []string{CodeNoBus}) {
		t.Errorf("%d asks: %+v", calls, r)
	}
}

func TestAChangeDuringTheQuestionsPastTheBudgetIsNotChecked(t *testing.T) {
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	e.settle()
	e.cfg.Budget = DefaultBudget
	e.cfg.Asker = askerFunc(func() Answer {
		e.rule("50-a.rules", "changed")
		e.clock.ns += e.cfg.Budget // the questions took the whole budget
		return NoBusAsker{}.Ask(context.Background(), 0)
	})
	id := e.request()
	Run(e.cfg)
	r, ok := e.result(id)
	if !ok || !slices.Equal(r.NotChecked, []string{CodeChanged}) {
		t.Errorf("%+v", r)
	}
}

// A pass whose questions ran out of the budget says so (checker:budget), even
// when the inputs were read again afterward and differ, or could not be read
// in the time left: "changed" is for inputs that changed while the budget
// ended, not for a budget that ended.
func TestBudgetEndedDuringTheQuestionsIsBudgetNotChanged(t *testing.T) {
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	e.settle()
	e.cfg.Budget = DefaultBudget
	e.cfg.Asker = askerFunc2(func(context.Context) Answer {
		e.rule("50-a.rules", "changed")
		e.clock.ns += e.cfg.Budget
		return Answer{Result: ResultNotChecked, NotChecked: []string{CodeBudget}}
	})
	id := e.request()
	Run(e.cfg)
	r, ok := e.result(id)
	if !ok || !slices.Equal(r.NotChecked, []string{CodeBudget}) {
		t.Errorf("%+v", r)
	}
}

// polkitd that stops answering during the questions (its identity unreadable
// after them) and a budget that ends: the code is the identity's, not
// "changed", which is for inputs that changed.
func TestUnreadableIdentityPastTheBudgetIsNotChanged(t *testing.T) {
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	e.settle()
	e.cfg.Budget = DefaultBudget
	e.cfg.Polkit = &statePolkit{reads: func(n int) (int, int64, IdentityState) {
		if n == 0 {
			return 7, 5, IdentityKnown
		}
		return 0, 0, IdentityUnreadable
	}}
	e.cfg.Asker = askerFunc2(func(context.Context) Answer {
		e.clock.ns += e.cfg.Budget
		return Answer{Result: ResultClear}
	})
	id := e.request()
	Run(e.cfg)
	r, ok := e.result(id)
	if !ok || !slices.Equal(r.NotChecked, []string{CodePolkitIdentity}) {
		t.Errorf("%+v", r)
	}
}

type fakePolkit struct {
	pid   int
	start int64
	known bool
}

func (f *fakePolkit) Identity() (int, int64, bool) { return f.pid, f.start, f.known }

// (a): polkitd started after first_seen loads at once; unknown never does;
// a restart during the questions discards them.
func TestPolkitStartRule(t *testing.T) {
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	pk := &fakePolkit{pid: 7, start: e.clock.ns + 1, known: true}
	e.cfg.Polkit = pk
	id := e.request()
	Run(e.cfg)
	if _, ok := e.result(id); !ok || e.clock.slept() != 0 {
		t.Errorf("(a) waited %v", e.clock.sleeps)
	}
	// Started before first_seen, or unknown: (b) waits.
	e2 := newEnv(t)
	e2.rule("50-a.rules", "A")
	e2.cfg.Polkit = &fakePolkit{pid: 7, start: 5, known: true}
	e2.request()
	Run(e2.cfg)
	if e2.clock.slept() != Settle {
		t.Errorf("an old polkitd: waited %d", e2.clock.slept())
	}
	e3 := newEnv(t)
	e3.rule("50-a.rules", "A")
	e3.request()
	Run(e3.cfg) // UnknownPolkit by default
	if e3.clock.slept() != Settle {
		t.Errorf("unknown: waited %d", e3.clock.slept())
	}
	// A restart during the questions.
	e4 := newEnv(t)
	e4.rule("50-a.rules", "A")
	pk4 := &fakePolkit{pid: 7, start: 5, known: true}
	e4.cfg.Polkit = pk4
	e4.settle()
	asks := 0
	e4.cfg.Asker = askerFunc(func() Answer {
		asks++
		if asks == 1 {
			pk4.pid, pk4.start = 8, e4.clock.ns
		}
		return NoBusAsker{}.Ask(context.Background(), 0)
	})
	e4.request()
	Run(e4.cfg)
	if asks != 2 {
		t.Errorf("asks %d", asks)
	}
}

// The wall clock decides nothing but tmp/'s cleanup.
func TestWallClockIsNotUsedForDecisions(t *testing.T) {
	for _, wall := range []time.Time{time.Unix(0, 0), time.Unix(1<<33, 0)} {
		e := newEnv(t)
		e.rule("50-a.rules", "A")
		e.cfg.Wall = func() time.Time { return wall }
		id := e.request()
		Run(e.cfg)
		r, ok := e.result(id)
		if !ok || r.Made != e.clock.ns || e.clock.slept() != Settle {
			t.Errorf("wall %v: %+v slept %d", wall, r, e.clock.slept())
		}
	}
}

func TestRecordUnreadableIsNoRecord(t *testing.T) {
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	e.settle()
	if err := os.WriteFile(filepath.Join(e.dir("state"), LoadFile), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.request()
	Run(e.cfg)
	if e.record().FirstSeen != e.clock.ns-Settle {
		t.Errorf("a broken record was trusted: %+v", e.record())
	}
	// Another boot's record is none either.
	e.cfg.Boot = func() (string, error) { return "boot-2", nil }
	e.clock.ns += 10e9
	e.request()
	before := e.clock.slept()
	Run(e.cfg)
	if e.record().Boot != "boot-2" || e.clock.slept() != before+Settle {
		t.Errorf("%+v", e.record())
	}
}

func TestChainRefusesWhatIsWrong(t *testing.T) {
	e := newEnv(t)
	if err := os.Symlink(e.dir("req"), e.dir("lnk")); err != nil {
		t.Fatal(err)
	}
	ch := e.chain
	if fd, err := ch.Open("req"); err != nil {
		t.Fatal(err)
	} else {
		unix.Close(fd)
	}
	if _, err := (Chain{Start: e.root, Rel: []string{"x", "lnk"}, Owner: ch.Owner}).Open(); err == nil {
		t.Error("a link in the chain was followed")
	}
	if _, err := (Chain{Start: e.root, Rel: []string{"x"}, Owner: ch.Owner + 1}).Open("req"); err == nil {
		t.Error("a folder of another owner was accepted")
	}
	if err := os.Chmod(e.dir("req"), 0o702); err != nil {
		t.Fatal(err)
	}
	if _, err := ch.Open("req"); err == nil {
		t.Error("a folder open to others was accepted")
	}
	if _, err := ch.Open(".."); err == nil {
		t.Error("..")
	}
	_ = os.Chmod(e.dir("req"), 0o700)
	if _, err := ch.Open("missing"); err == nil {
		t.Error("a missing folder")
	}
}

// An edit in place (the same inode) that is undone leaves D as it was; only
// the ctime shows it, and first_seen is reset.
func TestInPlaceAToBToAResetsFirstSeen(t *testing.T) {
	e := newEnv(t)
	p := e.rule("50-a.rules", "A")
	e.settle()
	var before unix.Stat_t
	_ = unix.Stat(p, &before)
	d1, m1, _ := Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
	for _, c := range []string{"B", "A"} {
		time.Sleep(15 * time.Millisecond) // a ctime tick apart
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var after unix.Stat_t
	_ = unix.Stat(p, &after)
	d2, m2, _ := Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
	if before.Ino != after.Ino || d1 != d2 || m1 == m2 {
		t.Fatalf("same inode %v, D equal %v, M equal %v", before.Ino == after.Ino, d1 == d2, m1 == m2)
	}
	start := e.clock.ns
	e.request()
	Run(e.cfg)
	if e.record().FirstSeen != start {
		t.Errorf("first_seen %d, want %d", e.record().FirstSeen, start)
	}
}

// A request that is only in tmp/ is not a request: no pass answers it, and
// a young one is not touched.
func TestAHalfWrittenRequestIsNeverSeen(t *testing.T) {
	e := newEnv(t)
	id := strings.Repeat("c", 32)
	half := filepath.Join(e.dir("tmp"), "req-"+id)
	if err := os.WriteFile(half, RequestBody(id), 0o600); err != nil { // even a whole one
		t.Fatal(err)
	}
	Run(e.cfg)
	if _, ok := e.result(id); ok {
		t.Error("answered a request that was never renamed into req/")
	}
	if _, err := os.Stat(half); err != nil {
		t.Error("a young tmp/ entry was touched")
	}
	if n := e.names("req"); len(n) != 0 {
		t.Errorf("req/ %v", n)
	}
}

// An input that can't be read fails the digest, so an edit in it can't hide
// behind a constant; the pass names the input.
func TestUnreadableInputFailsTheDigest(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads it")
	}
	e := newEnv(t)
	p := e.rule("50-a.rules", "A")
	rules := filepath.Dir(p)
	t.Cleanup(func() { _ = os.Chmod(rules, 0o755); _ = os.Chmod(p, 0o644) })
	if err := os.Chmod(p, 0o000); err != nil {
		t.Fatal(err)
	}
	_, _, err := Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
	if _, ok := err.(*UnreadableError); !ok {
		t.Fatalf("a file that can't be opened: %v", err)
	}
	_ = os.Chmod(p, 0o644)
	if err := os.Chmod(rules, 0o000); err != nil { // can't be listed
		t.Fatal(err)
	}
	_, _, err = Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
	if _, ok := err.(*UnreadableError); !ok {
		t.Fatalf("a folder that can't be listed: %v", err)
	}
	id := e.request()
	Run(e.cfg)
	r, ok := e.result(id)
	if !ok || len(r.NotChecked) != 1 || r.NotChecked[0] != CodeNoDigest+"etc.rules.d" {
		t.Errorf("%+v", r)
	}
	// Absent is not unreadable: a missing folder and a path under a file.
	_ = os.Chmod(rules, 0o755)
	_ = os.RemoveAll(rules)
	if _, _, err := Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound); err != nil {
		t.Errorf("absent: %v", err)
	}
	_ = os.WriteFile(rules, []byte("a file"), 0o644)
	if _, _, err := Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound); err != nil {
		t.Errorf("a file where the folder is: %v", err)
	}
}

// Links are resolved as the kernel does: from the link's real folder, and a
// ".." after a component that is a link is refused rather than cleaned.
func TestLinkTargetsAreResolvedFromTheRealFolder(t *testing.T) {
	e := newEnv(t)
	etc := filepath.Join(e.polk, "etc", "polkit-1")
	real := filepath.Join(e.polk, "etc", "real", "deep")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(etc, 0o755)
	// rules.d is a link to a folder elsewhere; its child links to "../shared.rules".
	if err := os.Symlink("../real/deep", filepath.Join(etc, "rules.d")); err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(e.polk, "etc", "real", "shared.rules")
	_ = os.WriteFile(shared, []byte("one"), 0o644)
	if err := os.Symlink("../shared.rules", filepath.Join(real, "10-child.rules")); err != nil {
		t.Fatal(err)
	}
	d1, _, err := Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(shared, []byte("two"), 0o644)
	d2, _, _ := Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
	if d1 == d2 {
		t.Error("the child link's real target is not in D")
	}
	// "link/../x": the kernel goes to the link's target's parent, not ours.
	if err := os.Symlink("sub/../x.rules", filepath.Join(real, "20-bad.rules")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".", filepath.Join(real, "sub")); err != nil {
		t.Fatal(err)
	}
	_, _, err = Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
	if _, ok := err.(*UnreadableError); !ok {
		t.Errorf("a .. after a link: %v", err)
	}
	// ".." after a real folder is fine.
	_ = os.Remove(filepath.Join(real, "20-bad.rules"))
	_ = os.Remove(filepath.Join(real, "sub"))
	_ = os.Mkdir(filepath.Join(real, "sub"), 0o755)
	_ = os.Symlink("sub/../x.rules", filepath.Join(real, "20-ok.rules"))
	if _, _, err := Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound); err != nil {
		t.Error(err)
	}
}

// failClock cannot be read.
type failClock struct{ fakeClock }

func (c *failClock) Now() (int64, error) { return 0, os.ErrInvalid }

// A clock that can't be read answers not checked and does not loop.
func TestClockErrorAnswersNotChecked(t *testing.T) {
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	e.cfg.Clock = &failClock{}
	id := e.request()
	within(t, 3*time.Second, func() { Run(e.cfg) })
	r, ok := e.result(id)
	if !ok || r.Result != ResultNotChecked || len(r.NotChecked) != 1 || r.NotChecked[0] != CodeNoClock {
		t.Errorf("%+v", r)
	}
	if n := e.names("req"); len(n) != 0 {
		t.Errorf("req/ %v", n)
	}
}

// flakyClock fails from its failFrom-th reading on (0: never).
type flakyClock struct {
	fakeClock
	calls, failFrom int
}

func (c *flakyClock) Now() (int64, error) {
	c.calls++
	if c.failFrom > 0 && c.calls >= c.failFrom {
		return 0, os.ErrInvalid
	}
	return c.ns, nil
}

// A clock that fails after the questions (in the second snapshot, or when
// the answer is made) never lets the asker's answer through, even when the
// digests still match.
func TestClockFailingLateIsNotChecked(t *testing.T) {
	setup := func(c *flakyClock) *env {
		e := newEnv(t)
		e.rule("50-a.rules", "A")
		e.cfg.Clock = c
		e.settle()
		return e
	}
	// Count the readings of a settled pass.
	c := &flakyClock{fakeClock: fakeClock{ns: 1e12}}
	e := setup(c)
	e.request()
	before := c.calls
	Run(e.cfg)
	total := c.calls - before
	if total < 4 {
		t.Fatalf("%d readings", total)
	}
	for _, offset := range []int{1, 2, 3, 4} { // the last readings, down from the cleanup's
		c := &flakyClock{fakeClock: fakeClock{ns: 1e12}}
		e := setup(c)
		id := e.request()
		c.failFrom = c.calls + total - offset + 1
		Run(e.cfg)
		r, ok := e.result(id)
		if !ok {
			t.Fatalf("offset %d: no result", offset)
		}
		// Only a reading that failed before the answer changes it; the
		// cleanup's reading comes after.
		if offset > 1 && (r.Result != ResultNotChecked || len(r.NotChecked) != 1 || r.NotChecked[0] != CodeNoClock) {
			t.Errorf("offset %d: %+v", offset, r)
		}
		if r.Made > 1e12+20e9 || r.Made < 0 {
			t.Errorf("offset %d: made %d is not a reading", offset, r.Made)
		}
	}
}

// An asker is given the rest of the budget, and a pass past its deadline
// answers not checked whatever the asker said, the digests matching or not.
func TestAnswerPastTheBudgetIsNotChecked(t *testing.T) {
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	e.settle()
	e.cfg.Budget = DefaultBudget
	var left time.Duration
	e.cfg.Asker = askerFunc2(func(ctx context.Context) Answer {
		d, ok := ctx.Deadline()
		if !ok {
			t.Error("no deadline")
		}
		left = time.Until(d)
		e.clock.ns += DefaultBudget + 1e8 // a stable answer just past the budget
		return Answer{Result: ResultClear}
	})
	id := e.request()
	Run(e.cfg)
	r, ok := e.result(id)
	if !ok || r.Result != ResultNotChecked || len(r.NotChecked) != 1 || r.NotChecked[0] != CodeLate {
		t.Errorf("%+v", r)
	}
	if left <= 0 || left > time.Duration(DefaultBudget) {
		t.Errorf("the asker was given %v", left)
	}
	// A clear answer at the deadline itself has no time left for the scan:
	// it is never given clear unscanned.
	scans := 0
	e.cfg.Groups = scanFunc(func(context.Context, uint32) string { scans++; return CodeGroupsDiffer })
	e.cfg.Asker = askerFunc2(func(ctx context.Context) Answer { e.clock.ns += DefaultBudget; return Answer{Result: ResultClear} })
	id = e.request()
	Run(e.cfg)
	if r, _ := e.result(id); r.Result == ResultClear || !slices.Equal(r.NotChecked, []string{CodeLate}) || scans != 0 {
		t.Errorf("at the deadline (no time for the scan): %d scans, %+v", scans, r)
	}
	// No budget left to ask in: the asker is not called.
	e.cfg.Budget = 1
	called := false
	e.cfg.Asker = askerFunc2(func(context.Context) Answer { called = true; return Answer{Result: ResultClear} })
	e.settle()
	e.cfg.Clock = &steppingClock{fakeClock: e.clock}
	id = e.request()
	Run(e.cfg)
	if r, _ := e.result(id); called || r.Result != ResultNotChecked {
		t.Errorf("called %v: %+v", called, r)
	}
}

// cleanScan is a scan that finds every process holding what it should; it
// counts its calls.
type cleanScan struct{ calls *int }

func (c cleanScan) Scan(context.Context, uint32) (string, string) {
	if c.calls != nil {
		*c.calls++
	}
	return "", ""
}

// scanFunc is a scan of a function.
type scanFunc func(ctx context.Context, uid uint32) string

func (f scanFunc) Scan(ctx context.Context, uid uint32) (string, string) { return f(ctx, uid), "" }

type scanDetailFunc func() (string, string)

func (f scanDetailFunc) Scan(context.Context, uint32) (string, string) { return f() }

// The process the scan names goes into the result, made safe, and into the
// log; a code with no process has no detail.
func TestGroupsScanDetailIsInTheResult(t *testing.T) {
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	e.settle()
	var logged []string
	e.cfg.Logf = func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }
	e.cfg.Asker = askerFunc2(func(context.Context) Answer { return Answer{Result: ResultClear} })
	e.cfg.Groups = scanDetailFunc(func() (string, string) { return CodeGroupsDiffer, "pid 7 (a\nb)" })
	id := e.request()
	Run(e.cfg)
	r, _ := e.result(id)
	if r.Result != ResultNotChecked || r.Detail != "pid 7 (a?b)" || !slices.Equal(r.NotChecked, []string{CodeGroupsDiffer}) {
		t.Errorf("%+v", r)
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "pid 7 (a?b)") || !strings.Contains(logged[0], CodeGroupsDiffer) {
		t.Errorf("%q", logged)
	}
	e.cfg.Groups = scanDetailFunc(func() (string, string) { return CodeGroupsProc, "" })
	id = e.request()
	Run(e.cfg)
	if r, _ := e.result(id); r.Detail != "" || !slices.Equal(r.NotChecked, []string{CodeGroupsProc}) {
		t.Errorf("%+v", r)
	}
	// A clear result and an admin one have none.
	e.cfg.Groups = cleanScan{}
	id = e.request()
	Run(e.cfg)
	if r, _ := e.result(id); r.Result != ResultClear || r.Detail != "" {
		t.Errorf("%+v", r)
	}
}

// A pass with no scan wired in never answers clear: it is not checked with
// CodeGroupsUnchecked (AGENT-LINUX-CHECKER §3.2).
func TestNoScanHoldsAClearAnswer(t *testing.T) {
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	e.settle()
	e.cfg.Asker = askerFunc2(func(context.Context) Answer { return Answer{Result: ResultClear, Polkit: "124"} })
	id := e.request()
	Run(e.cfg)
	r, ok := e.result(id)
	if !ok || r.Result != ResultNotChecked || !slices.Equal(r.NotChecked, []string{CodeGroupsUnchecked}) || r.Polkit != "124" {
		t.Errorf("%+v", r)
	}
}

// With the scan finding nothing, a clear answer is clear; with the scan
// finding something, it is not checked with the scan's own code, and the
// polkit version is kept. An admin answer stays admin and another
// not-checked answer keeps its own codes, and neither asks the scan.
func TestGroupsScanDecidesAClearAnswer(t *testing.T) {
	for name, c := range map[string]struct {
		in    Answer
		scan  string
		want  Result
		calls int
	}{
		"clear and clean": {Answer{Result: ResultClear, Polkit: "124"}, "", Result{Result: ResultClear, Polkit: "124"}, 1},
		"clear, a process differs": {Answer{Result: ResultClear, Polkit: "124"}, CodeGroupsDiffer,
			Result{Result: ResultNotChecked, NotChecked: []string{CodeGroupsDiffer}, Polkit: "124"}, 1},
		"clear, /proc not scanned": {Answer{Result: ResultClear, Polkit: "124"}, CodeGroupsProc,
			Result{Result: ResultNotChecked, NotChecked: []string{CodeGroupsProc}, Polkit: "124"}, 1},
		"clear, no database": {Answer{Result: ResultClear, Polkit: "124"}, CodeGroupsDB,
			Result{Result: ResultNotChecked, NotChecked: []string{CodeGroupsDB}, Polkit: "124"}, 1},
		"admin": {Answer{Result: ResultAdmin, Reasons: []string{"polkit_grant:x"}, Polkit: "124"}, CodeGroupsDiffer,
			Result{Result: ResultAdmin, Reasons: []string{"polkit_grant:x"}, Polkit: "124"}, 0},
		"not checked": {Answer{Result: ResultNotChecked, NotChecked: []string{CodeBus}}, CodeGroupsDiffer,
			Result{Result: ResultNotChecked, NotChecked: []string{CodeBus}}, 0},
	} {
		e := newEnv(t)
		e.rule("50-a.rules", "A")
		e.settle()
		calls := 0
		var gotUID uint32
		e.cfg.Groups = scanFunc(func(_ context.Context, uid uint32) string { calls++; gotUID = uid; return c.scan })
		e.cfg.Asker = askerFunc2(func(context.Context) Answer { return c.in })
		id := e.request()
		Run(e.cfg)
		r, ok := e.result(id)
		if !ok || r.Result != c.want.Result || !slices.Equal(r.Reasons, c.want.Reasons) ||
			!slices.Equal(r.NotChecked, c.want.NotChecked) || r.Polkit != c.want.Polkit {
			t.Errorf("%s: %+v", name, r)
		}
		if calls != c.calls || (calls > 0 && gotUID != 1001) {
			t.Errorf("%s: the scan was asked %d times, for uid %d", name, calls, gotUID)
		}
	}
}

// The scan is given what is left of the pass's budget, as a context
// deadline; and with none left it is not asked and the pass is late.
func TestGroupsScanGetsTheRestOfTheBudget(t *testing.T) {
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	e.settle()
	var left time.Duration
	e.cfg.Groups = scanFunc(func(ctx context.Context, _ uint32) string {
		d, ok := ctx.Deadline()
		if !ok {
			t.Error("no deadline")
		}
		left = time.Until(d)
		return ""
	})
	e.cfg.Asker = askerFunc2(func(context.Context) Answer { return Answer{Result: ResultClear} })
	id := e.request()
	Run(e.cfg)
	if r, _ := e.result(id); r.Result != ResultClear {
		t.Errorf("%+v", r)
	}
	if left <= 0 || left > time.Duration(DefaultBudget) {
		t.Errorf("the scan was given %v", left)
	}

	// The asker uses the whole budget: the scan is not asked, and the pass
	// is not clear.
	e = newEnv(t)
	e.rule("50-a.rules", "A")
	e.settle()
	calls := 0
	e.cfg.Groups = cleanScan{&calls}
	e.cfg.Asker = askerFunc2(func(context.Context) Answer { e.clock.ns += DefaultBudget + 1; return Answer{Result: ResultClear} })
	id = e.request()
	Run(e.cfg)
	if r, _ := e.result(id); r.Result != ResultNotChecked || calls != 0 {
		t.Errorf("%d calls: %+v", calls, r)
	}

	// A scan that runs past the budget: the pass is late, never clear.
	e = newEnv(t)
	e.rule("50-a.rules", "A")
	e.settle()
	e.cfg.Groups = scanFunc(func(context.Context, uint32) string { e.clock.ns += DefaultBudget; return "" })
	e.cfg.Asker = askerFunc2(func(context.Context) Answer { e.clock.ns += 1; return Answer{Result: ResultClear} })
	id = e.request()
	Run(e.cfg)
	if r, _ := e.result(id); r.Result != ResultNotChecked || !slices.Equal(r.NotChecked, []string{CodeLate}) {
		t.Errorf("%+v", r)
	}
}

// statePolkit is a PolkitStart that tells the states of an identity read.
type statePolkit struct {
	reads func(n int) (int, int64, IdentityState)
	n     int
}

func (f *statePolkit) Identity() (int, int64, bool) {
	pid, start, st := f.IdentityState()
	return pid, start, st == IdentityKnown
}

func (f *statePolkit) IdentityState() (int, int64, IdentityState) {
	n := f.n
	f.n++
	return f.reads(n)
}

// A polkitd identity that can't be read is not the same polkitd twice: a
// clear answer is not given. A proven "no polkit route" is no identity by
// design, and says nothing against a clear answer. (The groups scan is clean in
// these tests.)
func TestUnreadableIdentityIsNotChecked(t *testing.T) {
	known := func(int) (int, int64, IdentityState) { return 7, 5, IdentityKnown }
	for name, c := range map[string]struct {
		reads func(int) (int, int64, IdentityState)
		want  string // the code of a clear answer
	}{
		"known twice": {known, ""},
		"unreadable twice": {func(int) (int, int64, IdentityState) { return 0, 0, IdentityUnreadable },
			CodePolkitIdentity},
		"no route twice": {func(int) (int, int64, IdentityState) { return 0, 0, IdentityNoRoute },
			""},
	} {
		e := newEnv(t)
		e.rule("50-a.rules", "A")
		e.settle()
		e.cfg.Polkit = &statePolkit{reads: c.reads}
		e.cfg.Groups = cleanScan{}
		e.cfg.Asker = askerFunc2(func(context.Context) Answer { return Answer{Result: ResultClear, Polkit: "124"} })
		id := e.request()
		Run(e.cfg)
		r, ok := e.result(id)
		if c.want == "" {
			if !ok || r.Result != ResultClear || r.Polkit != "124" {
				t.Errorf("%s: %+v", name, r)
			}
		} else if !ok || r.Result != ResultNotChecked || !slices.Equal(r.NotChecked, []string{c.want}) || r.Polkit != "124" {
			t.Errorf("%s: %+v", name, r)
		}
	}
	// Unreadable only after the questions: the two reads differ, the pass
	// asks again within its budget, and the second round's reads (unreadable
	// twice) are not checked, never clear.
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	e.settle()
	e.cfg.Polkit = &statePolkit{reads: func(n int) (int, int64, IdentityState) {
		if n == 1 {
			return 0, 0, IdentityUnreadable
		}
		if n >= 2 {
			return 0, 0, IdentityUnreadable
		}
		return 7, 5, IdentityKnown
	}}
	e.cfg.Groups = cleanScan{}
	e.cfg.Asker = askerFunc2(func(context.Context) Answer { return Answer{Result: ResultClear} })
	id := e.request()
	Run(e.cfg)
	if r, _ := e.result(id); r.Result != ResultNotChecked || !slices.Equal(r.NotChecked, []string{CodePolkitIdentity}) {
		t.Errorf("unreadable after the questions: %+v", r)
	}
	// An admin answer stands with an unreadable identity.
	e = newEnv(t)
	e.rule("50-a.rules", "A")
	e.settle()
	e.cfg.Polkit = &statePolkit{reads: func(int) (int, int64, IdentityState) { return 0, 0, IdentityUnreadable }}
	e.cfg.Asker = askerFunc2(func(context.Context) Answer {
		return Answer{Result: ResultAdmin, Reasons: []string{"polkit_grant:x"}}
	})
	id = e.request()
	Run(e.cfg)
	if r, _ := e.result(id); r.Result != ResultAdmin {
		t.Errorf("admin: %+v", r)
	}
}

type askerFunc2 func(context.Context) Answer

func (f askerFunc2) Ask(ctx context.Context, _ uint32) Answer { return f(ctx) }

// The digest's bound holds to the end: a clock that expires only at the last
// check makes it a SlowError.
func TestDigestBoundHoldsThroughTheEnd(t *testing.T) {
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	calls := 0
	if _, _, err := Digest(e.cfg.Inputs, func() int64 { calls++; return 0 }, DefaultDigestBound); err != nil {
		t.Fatal(err)
	}
	n := 0
	now := func() int64 {
		n++
		if n >= calls {
			return 2e9 // only the last check sees it
		}
		return 0
	}
	if _, _, err := Digest(e.cfg.Inputs, now, DefaultDigestBound); err == nil {
		t.Error("a digest over its bound at the end was accepted")
	} else if _, ok := err.(*SlowError); !ok {
		t.Errorf("%v", err)
	}
}

// Forty links are followed; the forty-first is a marker.
func TestLinkHopLimitIsForty(t *testing.T) {
	for _, tc := range []struct {
		links    int
		followed bool
	}{{40, true}, {41, false}} {
		e := newEnv(t)
		rules := filepath.Join(e.polk, "etc", "polkit-1", "rules.d")
		_ = os.MkdirAll(rules, 0o755)
		end := filepath.Join(e.polk, "end.rules")
		_ = os.WriteFile(end, []byte("one"), 0o644)
		// Only the first link is in the listed folder; the rest are in
		// a folder that is not listed. tc.links links in all.
		chain := filepath.Join(e.polk, "chain")
		_ = os.MkdirAll(chain, 0o755)
		name := func(i int) string {
			if i == 0 {
				return filepath.Join(rules, "start.rules")
			}
			return filepath.Join(chain, "hop"+itoa(i))
		}
		for i := 0; i < tc.links; i++ {
			target := name(i + 1)
			if i == tc.links-1 {
				target = end
			}
			if err := os.Symlink(target, name(i)); err != nil {
				t.Fatal(err)
			}
		}
		d1, _, err := Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
		if err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(end, []byte("two"), 0o644)
		d2, _, _ := Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
		if (d1 != d2) != tc.followed {
			t.Errorf("%d links: the end in D = %v, want %v", tc.links, d1 != d2, tc.followed)
		}
	}
}

// The scan is part of what the two readings of the inputs enclose
// (AGENT-LINUX-CHECKER §3.2): an input that changes while the scan runs
// makes the pass ask and scan again, and one that never settles is "changed",
// never a clear answer.
func TestGroupsScanIsInsideTheTwoReadings(t *testing.T) {
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	e.settle()
	scans := 0
	e.cfg.Groups = scanFunc(func(context.Context, uint32) string {
		scans++
		if scans == 1 {
			e.rule("60-b.rules", "B") // changes while the scan runs
		}
		return ""
	})
	asks := 0
	e.cfg.Asker = askerFunc2(func(context.Context) Answer { asks++; return Answer{Result: ResultClear} })
	id := e.request()
	Run(e.cfg)
	r, ok := e.result(id)
	if !ok || r.Result != ResultClear || scans != 2 || asks != 2 {
		t.Errorf("%+v after %d scans and %d asks", r, scans, asks)
	}

	e = newEnv(t)
	e.rule("50-a.rules", "A")
	e.settle()
	n := 0
	e.cfg.Groups = scanFunc(func(context.Context, uint32) string {
		n++
		e.rule("70-c.rules", strings.Repeat("x", n))
		return ""
	})
	e.cfg.Asker = askerFunc2(func(context.Context) Answer { return Answer{Result: ResultClear} })
	id = e.request()
	Run(e.cfg)
	if r, ok := e.result(id); !ok || r.Result != ResultNotChecked || len(r.NotChecked) != 1 || r.NotChecked[0] == CodeGroupsUnchecked {
		t.Errorf("an input that never settles: %+v", r)
	}
}

// managerScan is a scan that also names the user manager it read.
type managerScan struct {
	code string
	m    Manager
}

func (s managerScan) Scan(context.Context, uint32) (string, string) { return s.code, "" }
func (s managerScan) ScanManager(context.Context, uint32) (string, string, Manager) {
	return s.code, "", s.m
}

// The user manager a scan read is written into a clear result, and only
// there: not with a scan that names none, not into a result the scan made
// not checked.
func TestResultCarriesTheManagerTheScanRead(t *testing.T) {
	for name, c := range map[string]struct {
		scan      GroupScan
		pid       int
		start     uint64
		result    string
		wantCodes []string
	}{
		"read":             {managerScan{m: Manager{PID: 812, Start: 4444}}, 812, 4444, ResultClear, nil},
		"none read":        {managerScan{}, 0, 0, ResultClear, nil},
		"a plain scan":     {cleanScan{}, 0, 0, ResultClear, nil},
		"the scan differs": {managerScan{code: CodeGroupsDiffer, m: Manager{PID: 812, Start: 4444}}, 0, 0, ResultNotChecked, []string{CodeGroupsDiffer}},
	} {
		e := newEnv(t)
		e.rule("50-a.rules", "A")
		e.settle()
		e.cfg.Groups = c.scan
		e.cfg.Asker = askerFunc2(func(context.Context) Answer { return Answer{Result: ResultClear, Polkit: "124"} })
		id := e.request()
		Run(e.cfg)
		r, ok := e.result(id)
		if !ok || r.Result != c.result || r.ManagerPID != c.pid || r.ManagerStart != c.start || !slices.Equal(r.NotChecked, c.wantCodes) {
			t.Errorf("%s: %+v", name, r)
		}
	}
}
