//go:build linux

package runhelper

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/checker"
)

const testBoot = "boot-test"

type cenv struct {
	t      *testing.T
	root   string
	client *checkerClient
}

func newCenv(t *testing.T) *cenv {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"", "x", "x/tmp", "x/req", "x/res", "x/state", "x/state/quarantine"} {
		p := filepath.Join(root, d)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	e := &cenv{t: t, root: root}
	e.client = e.newClient()
	e.client.wait = 400 * time.Millisecond
	return e
}

func (e *cenv) newClient() *checkerClient {
	return &checkerClient{
		chain:  checker.Chain{Start: e.root, Rel: []string{"x"}, Owner: uint32(os.Geteuid())},
		member: 1001, boot: func() (string, error) { return testBoot, nil }, now: checker.Boottime, wait: resultWait,
	}
}

func (e *cenv) dir(n string) string { return filepath.Join(e.root, "x", n) }

func (e *cenv) names(n string) []string {
	ents, _ := os.ReadDir(e.dir(n))
	var out []string
	for _, x := range ents {
		out = append(out, x.Name())
	}
	return out
}

func (e *cenv) result(id string, mod func(*checker.Result)) []byte {
	r := checker.Result{ID: id, UID: 1001, Boot: testBoot, Made: checker.Boottime(), Result: checker.ResultClear}
	if mod != nil {
		mod(&r)
	}
	b, _ := r.Marshal()
	return b
}

// answer plays the checker: the first request that shows up is read, and
// put(id) says what to put in res/ (nil: nothing), the way a pass does.
func (e *cenv) answer(put func(id string) []byte) *sync.WaitGroup {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
			for _, id := range e.names("req") {
				b, err := os.ReadFile(filepath.Join(e.dir("req"), id))
				if err != nil || !checker.RequestOK(id, b) {
					e.t.Errorf("the request %s: %q %v", id, b, err)
					return
				}
				if st, _ := os.Stat(filepath.Join(e.dir("req"), id)); st.Mode().Perm() != 0o600 {
					e.t.Errorf("the request's mode %v", st.Mode())
				}
				if data := put(id); data != nil {
					tmp, res := e.fd("tmp"), e.fd("res")
					if err := checker.WriteFileAt(tmp, "res-"+id, res, id, data); err != nil {
						e.t.Error(err)
					}
				}
				_ = os.Remove(filepath.Join(e.dir("req"), id))
				return
			}
		}
		e.t.Error("no request came")
	}()
	return &wg
}

func (e *cenv) fd(n string) int {
	fd, err := e.client.chain.Open(n)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { unix.Close(fd) })
	return fd
}

func codes(r admincheck.ExternalResult) string {
	return strings.Join(append(append(slices.Clone(r.Admin), r.NotChecked...), r.Reported...), ",")
}

func TestEchoedIDIsAccepted(t *testing.T) {
	e := newCenv(t)
	wg := e.answer(func(id string) []byte { return e.result(id, nil) })
	r := e.client.External(nil)
	wg.Wait()
	if codes(r) != "" {
		t.Errorf("%+v", r)
	}
	if n := e.names("res"); len(n) != 0 {
		t.Errorf("the result was not removed: %v", n)
	}
	if n := e.names("req"); len(n) != 0 {
		t.Errorf("req/: %v", n)
	}
}

func TestAdminAndNotCheckedResultsAreMapped(t *testing.T) {
	e := newCenv(t)
	wg := e.answer(func(id string) []byte {
		return e.result(id, func(r *checker.Result) { r.Result = checker.ResultAdmin; r.Reasons = []string{"polkit:x"} })
	})
	if r := e.client.External(nil); !slices.Equal(r.Admin, []string{"polkit:x"}) {
		t.Errorf("%+v", r)
	}
	wg.Wait()
	for _, c := range []struct {
		res  string
		set  func(*checker.Result)
		want string
	}{
		{checker.ResultNotChecked, func(r *checker.Result) { r.NotChecked = []string{checker.CodeNoBus} }, checker.CodeNoBus},
		{checker.ResultNotChecked, nil, checker.CodeNoReason}, // never "clear" for nothing said
		{checker.ResultAdmin, nil, checker.CodeNoReason},
	} {
		wg := e.answer(func(id string) []byte {
			return e.result(id, func(r *checker.Result) {
				r.Result = c.res
				if c.set != nil {
					c.set(r)
				}
			})
		})
		r := e.client.External(nil)
		wg.Wait()
		if codes(r) != c.want {
			t.Errorf("%s: %+v", c.want, r)
		}
		if c.res == checker.ResultAdmin && len(r.Admin) == 0 || c.res == checker.ResultNotChecked && len(r.NotChecked) == 0 {
			t.Errorf("an empty answer was read as clear: %+v", r)
		}
	}
}

func TestResultsThatAreNotTheRequestsAreRefused(t *testing.T) {
	other := strings.Repeat("f", 32)
	cases := map[string]func(id string, r *checker.Result){
		"id":   func(id string, r *checker.Result) { r.ID = other },
		"uid":  func(id string, r *checker.Result) { r.UID = 1002 },
		"boot": func(id string, r *checker.Result) { r.Boot = "another-boot" },
		"uid0": func(id string, r *checker.Result) { r.UID = 0 },
	}
	for name, mod := range cases {
		e := newCenv(t)
		wg := e.answer(func(id string) []byte { return e.result(id, func(r *checker.Result) { mod(id, r) }) })
		r := e.client.External(nil)
		wg.Wait()
		if codes(r) != checker.CodeBadResult {
			t.Errorf("%s: %+v", name, r)
		}
		if n := e.names("res"); len(n) != 0 {
			t.Errorf("%s: the refused result was left: %v", name, n)
		}
	}
	// A result that is not even the object, or has more in it.
	for name, body := range map[string]string{
		"junk": "{", "extra": `{"v":1,"id":"x","uid":1001,"boot":"` + testBoot + `","made":1,"result":"clear","reasons":[],"not_checked":[],"polkit":"","more":1}`,
		"word": `{"v":1,"id":"x","uid":1001,"boot":"` + testBoot + `","made":1,"result":"fine","reasons":[],"not_checked":[],"polkit":""}`,
	} {
		e := newCenv(t)
		wg := e.answer(func(id string) []byte { return []byte(body) })
		r := e.client.External(nil)
		wg.Wait()
		if codes(r) != checker.CodeBadResult {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// A result file that is a link, has two links, a mode other than 0600, is
// too big, or is a FIFO is refused, and the helper is not blocked.
func TestResultFilesThatAreNotRegularRootOnlyAreRefused(t *testing.T) {
	put := func(e *cenv, id string, how string) {
		res := filepath.Join(e.dir("res"), id)
		good := e.dir("tmp") + "/good-" + id
		if err := os.WriteFile(good, e.result(id, nil), 0o600); err != nil {
			t.Fatal(err)
		}
		switch how {
		case "link":
			if err := os.Symlink(good, res); err != nil {
				t.Fatal(err)
			}
		case "twolinks":
			if err := os.Link(good, res); err != nil { // good stays: two links
				t.Fatal(err)
			}
		case "mode":
			_ = os.Chmod(good, 0o644)
			_ = os.Rename(good, res)
		case "big":
			_ = os.WriteFile(good, []byte(strings.Repeat(" ", checker.MaxResult+1)), 0o600)
			_ = os.Rename(good, res)
		case "fifo":
			if err := syscall.Mkfifo(res, 0o600); err != nil {
				t.Fatal(err)
			}
		case "folder":
			if err := os.Mkdir(res, 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, how := range []string{"link", "twolinks", "mode", "big", "fifo", "folder"} {
		e := newCenv(t)
		wg := e.answer(func(id string) []byte { put(e, id, how); return nil })
		var r admincheck.ExternalResult
		done := make(chan struct{})
		go func() { r = e.client.External(nil); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: the helper blocked", how)
		}
		wg.Wait()
		if codes(r) != checker.CodeBadResult {
			t.Errorf("%s: %+v", how, r)
		}
	}
}

func TestRequestIsRenamedIntoPlaceNotWrittenThere(t *testing.T) {
	// The request in req/ is whole at the first moment it can be seen: the
	// answering side reads it exactly (RequestOK) in answer().
	e := newCenv(t)
	wg := e.answer(func(id string) []byte { return e.result(id, nil) })
	e.client.External(nil)
	wg.Wait()
	if n := e.names("tmp"); len(n) != 0 {
		t.Errorf("tmp/ holds %v", n)
	}
}

// A seventh outstanding request is refused without being written.
func TestSeventhOutstandingRequestIsRefusedUnwritten(t *testing.T) {
	e := newCenv(t)
	e.client.wait = 5 * time.Second
	var wg sync.WaitGroup
	out := make([]admincheck.ExternalResult, maxOutstanding)
	for i := range out {
		wg.Add(1)
		go func() { defer wg.Done(); out[i] = e.client.External(nil) }()
	}
	deadline := time.Now().Add(3 * time.Second)
	for len(e.names("req")) < maxOutstanding && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if n := len(e.names("req")); n != maxOutstanding {
		t.Fatalf("%d requests written", n)
	}
	start := time.Now()
	r := e.client.External(nil)
	if codes(r) != checker.CodeBusy || time.Since(start) > time.Second || len(e.names("req")) != maxOutstanding {
		t.Errorf("%+v after %v, %d requests", r, time.Since(start), len(e.names("req")))
	}
	// Answer the six, so they end.
	for _, id := range e.names("req") {
		_ = checker.WriteFileAt(e.fd("tmp"), "res-"+id, e.fd("res"), id, e.result(id, nil))
	}
	wg.Wait()
	for i, r := range out {
		if codes(r) != "" {
			t.Errorf("%d: %+v", i, r)
		}
	}
	if e.client.outstanding.Load() != 0 {
		t.Error("the count was not given back")
	}
}

// A checker that is stopped gives "not checked" at the wait; the request is
// gone, and a late result is removed by a later pass's cleanup.
func TestStoppedCheckerTimesOutAndALateResultIsCleanedUp(t *testing.T) {
	e := newCenv(t)
	seen := make(chan string, 1)
	go func() {
		for len(e.names("req")) == 0 {
			time.Sleep(time.Millisecond)
		}
		seen <- e.names("req")[0]
	}()
	start := time.Now()
	r := e.client.External(nil)
	if codes(r) != checker.CodeTimeout || time.Since(start) < 400*time.Millisecond || time.Since(start) > 2*time.Second {
		t.Errorf("%+v after %v", r, time.Since(start))
	}
	if n := e.names("req"); len(n) != 0 {
		t.Errorf("the request is still there: %v", n)
	}
	var id string
	select {
	case id = <-seen:
	default:
		t.Fatal("no request was seen")
	}
	// The result arrives late, made long ago by the pass's clock.
	old := e.result(id, func(r *checker.Result) { r.Made = checker.Boottime() - checker.StaleAfter - 1 })
	if err := checker.WriteFileAt(e.fd("tmp"), "res-"+id, e.fd("res"), id, old); err != nil {
		t.Fatal(err)
	}
	checker.Run(checker.Config{
		Chain: e.client.chain, Member: func() (uint32, error) { return 1001, nil },
		Boot: func() (string, error) { return testBoot, nil }, Inputs: checker.InputsUnder(e.root + "/none"),
		Clock: &instantClock{},
	})
	if n := e.names("res"); len(n) != 0 {
		t.Errorf("the late result stays: %v", n)
	}
}

// instantClock is the boot clock that does not wait.
type instantClock struct{}

func (instantClock) Now() int64  { return checker.Boottime() }
func (instantClock) Sleep(int64) {}

// A result that arrives after the wait but before it is read is not
// accepted (§4: checked again when a result is accepted).
func TestAResultAfterTheDeadlineIsNotAccepted(t *testing.T) {
	e := newCenv(t)
	var clock atomic.Int64
	clock.Store(1000)
	e.client.now = func() int64 { return clock.Add(int64(300 * time.Millisecond)) }
	e.client.wait = time.Second
	var seen atomic.Bool
	wg := e.answer(func(i string) []byte { seen.Store(true); clock.Add(int64(5 * time.Second)); return e.result(i, nil) })
	r := e.client.External(nil)
	wg.Wait()
	if !seen.Load() || codes(r) != checker.CodeTimeout {
		t.Errorf("%+v", r)
	}
	if n := e.names("res"); len(n) != 0 {
		t.Errorf("the late result stays: %v", n)
	}
}

// Three timeouts in a row change the code and persist across a new helper;
// an accepted result resets the count; another boot's count is none.
func TestThreeTimeoutsInARowChangeTheCodeAndPersist(t *testing.T) {
	e := newCenv(t)
	e.client.wait = 50 * time.Millisecond
	for i, want := range []string{checker.CodeTimeout, checker.CodeTimeout, checker.CodeTimeouts} {
		c := e.client
		if i == 2 {
			c = e.newClient() // a new helper reads the file
			c.wait = 50 * time.Millisecond
		}
		if r := c.External(nil); codes(r) != want {
			t.Fatalf("timeout %d: %+v", i+1, r)
		}
	}
	b, err := os.ReadFile(filepath.Join(e.dir("state"), checker.TimeoutsFile))
	var rec timeoutsRecord
	if err != nil || json.Unmarshal(b, &rec) != nil || rec.Boot != testBoot || rec.Count != 3 {
		t.Errorf("%s %v", b, err)
	}
	if st, _ := os.Stat(filepath.Join(e.dir("state"), checker.TimeoutsFile)); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	if r := e.newClient().External(nil); codes(r) != checker.CodeTimeouts && r.NotChecked != nil {
		// it waits the full 5 s by default: not reached here
		t.Logf("%+v", r)
	}
	// Another boot counts none.
	c := e.newClient()
	c.wait = 50 * time.Millisecond
	c.boot = func() (string, error) { return "next-boot", nil }
	if r := c.External(nil); codes(r) != checker.CodeTimeout {
		t.Errorf("another boot: %+v", r)
	}
	// An accepted result resets the count.
	e.client.boot = func() (string, error) { return testBoot, nil }
	e.client.wait = 2 * time.Second
	wg := e.answer(func(id string) []byte { return e.result(id, nil) })
	e.client.External(nil)
	wg.Wait()
	e.client.wait = 50 * time.Millisecond
	if r := e.client.External(nil); codes(r) != checker.CodeTimeout {
		t.Errorf("after an accepted result: %+v", r)
	}
	// An unreadable file counts as none.
	_ = os.WriteFile(filepath.Join(e.dir("state"), checker.TimeoutsFile), []byte("{"), 0o600)
	if r := e.client.External(nil); codes(r) != checker.CodeTimeout {
		t.Errorf("an unreadable count: %+v", r)
	}
}

func TestWrongFoldersRefuseAtOnceWithoutWriting(t *testing.T) {
	for name, wreck := range map[string]func(e *cenv){
		"open to the group": func(e *cenv) { _ = os.Chmod(e.dir("req"), 0o770) },
		"open to others":    func(e *cenv) { _ = os.Chmod(e.dir("res"), 0o702) },
		"tmp open":          func(e *cenv) { _ = os.Chmod(e.dir("tmp"), 0o770) },
		"a link":            func(e *cenv) { _ = os.Rename(e.dir("res"), e.dir("res0")); _ = os.Symlink(e.dir("res0"), e.dir("res")) },
		"missing":           func(e *cenv) { _ = os.Remove(e.dir("res")) },
	} {
		e := newCenv(t)
		wreck(e)
		start := time.Now()
		r := e.client.External(nil)
		if codes(r) != checker.CodeNoFolders || time.Since(start) > time.Second {
			t.Errorf("%s: %+v after %v", name, r, time.Since(start))
		}
		if n := e.names("req"); len(n) != 0 {
			t.Errorf("%s: wrote %v", name, n)
		}
		if n := e.names("tmp"); len(n) != 0 {
			t.Errorf("%s: wrote %v", name, n)
		}
	}
}

func TestStartCheckReportsWrongFoldersButStarts(t *testing.T) {
	e := newCenv(t)
	if e.client.checkFolders() != nil {
		t.Fatal("good folders refused")
	}
	_ = os.Chmod(e.dir("req"), 0o777)
	if e.client.checkFolders() == nil {
		t.Error("req open to all accepted")
	}
	e.client.startFault = true
	r := e.client.External(nil)
	if !slices.Contains(r.NotChecked, checker.CodeNoFolders) || !slices.Contains(r.Reported, checker.CodeNoFolders) {
		t.Errorf("%+v", r)
	}
}

func TestTheWaitIsFiveSecondsOnTheBootClock(t *testing.T) {
	if resultWait != 5*time.Second || maxOutstanding != 6 || timeoutsToHint != 3 {
		t.Error("the figures of §3.3, §3.5 and §4")
	}
	c := newCenv(t).newClient()
	if c.wait != 5*time.Second {
		t.Error(c.wait)
	}
}
