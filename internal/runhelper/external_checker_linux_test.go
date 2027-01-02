//go:build linux

package runhelper

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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
		member: 1001, boot: func() (string, error) { return testBoot, nil }, now: checker.Boottime, wait: ResultWait,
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
	r := checker.Result{ID: id, UID: 1001, Boot: testBoot, Made: bt(), Result: checker.ResultClear}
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

// Two run starts and four checks may be outstanding, counted apart: a
// seventh request, and a third start or a fifth check, is refused without
// being written; four checks never keep a run start out.
func TestSeventhOutstandingRequestIsRefusedUnwritten(t *testing.T) {
	e := newCenv(t)
	e.client.wait = 5 * time.Second
	const total = maxStartRequests + maxCheckRequests
	ctxCheck := withKind(context.Background(), askCheck)
	var wg sync.WaitGroup
	out := make([]admincheck.ExternalResult, total)
	for i := range out {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i < maxCheckRequests {
				out[i] = e.client.External(ctxCheck)
			} else {
				out[i] = e.client.External(nil)
			}
		}()
	}
	deadline := time.Now().Add(3 * time.Second)
	for len(e.names("req")) < total && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if n := len(e.names("req")); n != total {
		t.Fatalf("%d requests written: the checks kept a start out", n)
	}
	for name, ctx := range map[string]context.Context{"a third start": nil, "a fifth check": ctxCheck} {
		start := time.Now()
		r := e.client.External(ctx)
		if codes(r) != checker.CodeBusy || time.Since(start) > time.Second || len(e.names("req")) != total {
			t.Errorf("%s: %+v after %v, %d requests", name, r, time.Since(start), len(e.names("req")))
		}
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
	if e.client.starts.Load() != 0 || e.client.checks.Load() != 0 {
		t.Error("the count was not given back")
	}
}

// A checker that is stopped gives "not checked" at the wait; the request is
// gone, and a late result is removed by a later pass's cleanup.
func TestStoppedCheckerTimesOutAndALateResultIsCleanedUp(t *testing.T) {
	e := newCenv(t)
	seen := make(chan string, 1)
	go func() {
		for stop := time.Now().Add(3 * time.Second); len(e.names("req")) == 0 && time.Now().Before(stop); time.Sleep(time.Millisecond) {
		}
		n := e.names("req")
		if len(n) == 0 {
			seen <- ""
			return
		}
		seen <- n[0]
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
	}
	if id == "" {
		t.Fatal("no request was seen")
	}
	// The result arrives late, made long ago by the pass's clock.
	old := e.result(id, func(r *checker.Result) { r.Made = bt() - checker.StaleAfter - 1 })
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

func (instantClock) Now() (int64, error) { return checker.Boottime() }
func (instantClock) Sleep(int64)         {}

// A result that arrives after the wait but before it is read is not
// accepted (§4: checked again when a result is accepted).
func TestAResultAfterTheDeadlineIsNotAccepted(t *testing.T) {
	e := newCenv(t)
	var clock atomic.Int64
	clock.Store(1000)
	e.client.now = func() (int64, error) { return clock.Add(int64(300 * time.Millisecond)), nil }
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
	count := func() int {
		b, err := os.ReadFile(filepath.Join(e.dir("state"), checker.TimeoutsFile))
		var rec timeoutsRecord
		if err != nil || json.Unmarshal(b, &rec) != nil || rec.Boot != testBoot {
			return 0
		}
		return rec.Count
	}
	// The first two timeouts keep the plain code and the count; the second
	// is by a new helper, which reads the file the first wrote.
	if r := e.client.External(nil); codes(r) != checker.CodeTimeout || count() != 1 {
		t.Fatalf("first: %+v, count %d", r, count())
	}
	second := e.newClient()
	second.wait = 50 * time.Millisecond
	if r := second.External(nil); codes(r) != checker.CodeTimeout || count() != 2 {
		t.Fatalf("second: %+v, count %d", r, count())
	}
	third := e.newClient()
	third.wait = 50 * time.Millisecond
	if r := third.External(nil); codes(r) != checker.CodeTimeouts || count() != 3 {
		t.Fatalf("third: %+v, count %d", r, count())
	}
	if st, _ := os.Stat(filepath.Join(e.dir("state"), checker.TimeoutsFile)); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	// Another boot counts none.
	c := e.newClient()
	c.wait = 50 * time.Millisecond
	c.boot = func() (string, error) { return "next-boot", nil }
	if r := c.External(nil); codes(r) != checker.CodeTimeout {
		t.Errorf("another boot: %+v", r)
	}
	// An accepted result resets the count.
	e.client.wait = 2 * time.Second
	wg := e.answer(func(id string) []byte { return e.result(id, nil) })
	e.client.External(nil)
	wg.Wait()
	if count() != 0 {
		t.Errorf("count after an accepted result: %d", count())
	}
	e.client.wait = 50 * time.Millisecond
	if r := e.client.External(nil); codes(r) != checker.CodeTimeout || count() != 1 {
		t.Errorf("after an accepted result: %+v", r)
	}
	// An unreadable file counts as none.
	_ = os.WriteFile(filepath.Join(e.dir("state"), checker.TimeoutsFile), []byte("{"), 0o600)
	if r := e.client.External(nil); codes(r) != checker.CodeTimeout {
		t.Errorf("an unreadable count: %+v", r)
	}
}

// A clear says nothing else; a checker that could not read the member or
// the boot is heard, but only as a not-checked answer; nothing that does not
// match is ever accepted.
func TestClearWithReasonsAndMismatchedDiagnoses(t *testing.T) {
	try := func(mod func(*checker.Result)) admincheck.ExternalResult {
		e := newCenv(t)
		wg := e.answer(func(id string) []byte { return e.result(id, mod) })
		r := e.client.External(nil)
		wg.Wait()
		return r
	}
	if r := try(func(r *checker.Result) { r.Reasons = []string{"x"} }); codes(r) != checker.CodeBadResult {
		t.Errorf("clear with reasons: %+v", r)
	}
	if r := try(func(r *checker.Result) { r.NotChecked = []string{"x"} }); codes(r) != checker.CodeBadResult {
		t.Errorf("clear with not_checked: %+v", r)
	}
	diag := func(code string, uid uint32, boot string) func(*checker.Result) {
		return func(r *checker.Result) {
			r.Result, r.NotChecked, r.UID, r.Boot = checker.ResultNotChecked, []string{code}, uid, boot
		}
	}
	if r := try(diag(checker.CodeNoMember, 0, testBoot)); codes(r) != checker.CodeNoMember {
		t.Errorf("no_member: %+v", r)
	}
	if r := try(diag(checker.CodeNoBoot, 1001, "")); codes(r) != checker.CodeNoBoot {
		t.Errorf("no_boot: %+v", r)
	}
	// Any other mismatch, or more than that one code, is a bad result.
	if r := try(diag("checker:no_bus", 0, "")); codes(r) != checker.CodeBadResult {
		t.Errorf("another code: %+v", r)
	}
	if r := try(func(r *checker.Result) {
		diag(checker.CodeNoMember, 0, "")(r)
		r.NotChecked = append(r.NotChecked, "x")
	}); codes(r) != checker.CodeBadResult {
		t.Errorf("two codes: %+v", r)
	}
	for _, res := range []string{checker.ResultClear, checker.ResultAdmin} {
		if r := try(func(r *checker.Result) { r.Result, r.UID = res, 0; r.Reasons = []string{"polkit:x"} }); codes(r) != checker.CodeBadResult {
			t.Errorf("%s with another uid: %+v", res, r)
		}
		if r := try(func(r *checker.Result) { r.Result, r.Boot = res, ""; r.NotChecked = []string{checker.CodeNoBoot} }); codes(r) != checker.CodeBadResult {
			t.Errorf("%s with no boot: %+v", res, r)
		}
	}
}

// A clock that can't be read refuses; it is never a time of 0.
func TestClockErrorIsNotChecked(t *testing.T) {
	e := newCenv(t)
	e.client.now = func() (int64, error) { return 0, os.ErrInvalid }
	done := make(chan admincheck.ExternalResult, 1)
	go func() { done <- e.client.External(nil) }()
	select {
	case r := <-done:
		if codes(r) != checker.CodeNoClock || len(e.names("req")) != 0 {
			t.Errorf("%+v, req %v", r, e.names("req"))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("looped")
	}
	// The clock fails after the request was written: the request goes.
	var calls atomic.Int32
	e.client.now = func() (int64, error) {
		if calls.Add(1) > 1 {
			return 0, os.ErrInvalid
		}
		return bt(), nil
	}
	if r := e.client.External(nil); codes(r) != checker.CodeNoClock || len(e.names("req")) != 0 {
		t.Errorf("%+v, req %v", r, e.names("req"))
	}
}

// The folder descriptors and the inotify descriptor are close-on-exec, so
// none reaches a run.
func TestDescriptorsAreCloexecDuringTheWait(t *testing.T) {
	// Inotify descriptors that other tests of the process (an earlier round
	// of -count, say) have left open are not this test's.
	before := map[string]bool{}
	if ents, err := os.ReadDir("/proc/self/fd"); err == nil {
		for _, de := range ents {
			if target, err := os.Readlink("/proc/self/fd/" + de.Name()); err == nil && target == "anon_inode:inotify" {
				before[de.Name()] = true
			}
		}
	}
	e := newCenv(t)
	e.client.wait = 600 * time.Millisecond
	done := make(chan struct{})
	go func() { e.client.External(nil); close(done) }()
	for stop := time.Now().Add(3 * time.Second); len(e.names("req")) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(stop) {
			t.Fatal("no request was written")
		}
	}
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	folders, inotify := 0, 0
	for _, de := range ents {
		target, err := os.Readlink("/proc/self/fd/" + de.Name())
		if err != nil {
			continue
		}
		kind := ""
		switch {
		case strings.HasPrefix(target, e.root):
			kind = "folder"
		case target == "anon_inode:inotify" && !before[de.Name()]:
			kind = "inotify"
		default:
			continue
		}
		info, err := os.ReadFile("/proc/self/fdinfo/" + de.Name())
		if err != nil {
			continue
		}
		var flags uint64
		for _, l := range strings.Split(string(info), "\n") {
			if v, ok := strings.CutPrefix(l, "flags:"); ok {
				flags, _ = strconv.ParseUint(strings.TrimSpace(v), 8, 64)
			}
		}
		if flags&unix.O_CLOEXEC == 0 {
			t.Errorf("a %s descriptor (%s) is not close-on-exec: %o", kind, target, flags)
		}
		if kind == "folder" {
			folders++
		} else {
			inotify++
		}
	}
	if folders < 3 || inotify != 1 {
		t.Errorf("saw %d folder descriptors and %d inotify descriptors", folders, inotify)
	}
	<-done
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

func TestTheWaitIsTwentyTwoSecondsOnTheBootClock(t *testing.T) {
	if ResultWait != 22*time.Second || maxStartRequests != 2 || maxCheckRequests != 4 || timeoutsToHint != 3 {
		t.Error("the figures of §3.3, §3.5 and §4")
	}
	c := newCenv(t).newClient()
	if c.wait != 22*time.Second {
		t.Error(c.wait)
	}
}

// bt is the boot clock for a test that can't do without it.
func bt() int64 { v, _ := checker.Boottime(); return v }

// The helper's clock is CLOCK_BOOTTIME, not the wall clock.
func TestHelperClockIsBoottime(t *testing.T) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		t.Fatal(err)
	}
	c := newCheckerClient("x", 1001, nil)
	v, err := c.now()
	if err != nil {
		t.Fatal(err)
	}
	if d := v - ts.Nano(); d < 0 || d > int64(2*time.Second) {
		t.Errorf("the helper's clock %d is not CLOCK_BOOTTIME %d", v, ts.Nano())
	}
	if v > time.Now().UnixNano()-int64(24*time.Hour) {
		t.Errorf("the helper's clock %d is as large as the wall clock", v)
	}
}

// A timeouts.json that is not the canonical bytes counts as none, whatever
// it says: a count of two in other bytes is not a count, so the next timeout
// is the first.
func TestNonCanonicalTimeoutsFileCountsAsNone(t *testing.T) {
	e := newCenv(t)
	path := filepath.Join(e.dir("state"), checker.TimeoutsFile)
	canon, err := (checker.Timeouts{Boot: testBoot, Count: 2}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"canonical":    canon,
		"a space":      append(append([]byte{}, canon[:len(canon)-1]...), ' ', '}'),
		"a newline":    append(append([]byte{}, canon...), '\n'),
		"an extra key": append(append([]byte{}, canon[:len(canon)-1]...), []byte(`,"x":1}`)...),
	} {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		c := e.newClient()
		c.wait = 50 * time.Millisecond
		r := c.External(nil)
		want := checker.CodeTimeout // the first timeout
		if name == "canonical" {
			want = checker.CodeTimeouts // the third
		}
		if codes(r) != want {
			t.Errorf("%s: %+v, want %s", name, r, want)
		}
	}
}

// Until the policy-check oneshot lands (AGENT-LINUX-CHECKER §3.6), a result
// of the checker that is clear is not checked, external:policycheck; admin
// stays admin and another not-checked result keeps its codes; what is
// reported is kept.
func TestClearIsHeldForThePolicyCheck(t *testing.T) {
	for name, c := range map[string]struct {
		in   admincheck.ExternalResult
		want admincheck.ExternalResult
	}{
		"clear":       {admincheck.ExternalResult{}, admincheck.ExternalResult{NotChecked: []string{"external:policycheck"}}},
		"reported":    {admincheck.ExternalResult{Reported: []string{"r"}}, admincheck.ExternalResult{NotChecked: []string{"external:policycheck"}, Reported: []string{"r"}}},
		"admin":       {admincheck.ExternalResult{Admin: []string{"polkit_grant:x"}}, admincheck.ExternalResult{Admin: []string{"polkit_grant:x"}}},
		"not checked": {admincheck.ExternalResult{NotChecked: []string{"checker:busy"}}, admincheck.ExternalResult{NotChecked: []string{"checker:busy"}}},
	} {
		got := holdPolicyCheck(func(context.Context) admincheck.ExternalResult { return c.in })(context.Background())
		if !slices.Equal(got.Admin, c.want.Admin) || !slices.Equal(got.NotChecked, c.want.NotChecked) || !slices.Equal(got.Reported, c.want.Reported) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// merged with a clear no-bus part, the check is not checked, and an
	// admin of the no-bus part is not touched
	out := admincheck.Merge(AdminResult{Result: AdminClear}, holdPolicyCheck(func(context.Context) admincheck.ExternalResult {
		return admincheck.ExternalResult{}
	})(context.Background()))
	if out.Result != AdminNotChecked || !slices.Equal(out.Reasons, []string{"external:policycheck"}) {
		t.Errorf("%+v", out)
	}
}

type clearAsker struct{}

func (clearAsker) Ask(context.Context, uint32) checker.Answer {
	return checker.Answer{Result: checker.ResultClear, Polkit: "124"}
}

type scanResult string

func (s scanResult) Scan(context.Context, uint32) (string, string) { return string(s), "pid 7 (sleep)" }

// With the checker's hold lifted (a pass with a scan of the groups the
// member holds), a clear pass is clear at the checker and the helper reads it
// as clear; the production helper still refuses it, through
// external:policycheck, until the policy-check oneshot lands (AGENT-LINUX-
// CHECKER §3.2). A pass whose scan finds a difference is not checked with
// the scan's own code, which the helper carries through.
func TestAClearPassIsClearAtTheCheckerAndStillHeldAtTheHelper(t *testing.T) {
	e := newCenv(t)
	e.client.wait = 20 * time.Second
	e.client.member = 1001
	polk := filepath.Join(e.root, "polk")
	if err := os.MkdirAll(polk, 0o700); err != nil {
		t.Fatal(err)
	}
	pass := func(scan checker.GroupScan) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			// The pass starts when the helper's request is in req/, not
			// before: it lists the requests once, after its load check, and
			// a request that is not there yet would wait for a pass that
			// never comes.
			for end := time.Now().Add(15 * time.Second); len(e.names("req")) == 0 && time.Now().Before(end); time.Sleep(time.Millisecond) {
			}
			checker.Run(checker.Config{
				Chain: e.client.chain, Member: func() (uint32, error) { return 1001, nil },
				Boot:   func() (string, error) { return testBoot, nil },
				Inputs: checker.InputsUnder(polk), Asker: clearAsker{}, Groups: scan,
			})
		}()
		t.Cleanup(func() { <-done })
	}
	pass(scanResult(""))
	if r := e.client.External(context.Background()); codes(r) != "" {
		t.Fatalf("the checker's clear pass, read by the helper: %+v", r)
	}
	pass(scanResult(""))
	r := holdPolicyCheck(e.client.External)(context.Background())
	if !slices.Equal(r.NotChecked, []string{CodePolicyCheck}) || len(r.Admin) != 0 {
		t.Errorf("the production helper: %+v", r)
	}
	out := admincheck.Merge(AdminResult{Result: AdminClear}, r)
	if out.Result != AdminNotChecked || !slices.Equal(out.Reasons, []string{"external:policycheck"}) {
		t.Errorf("%+v", out)
	}
	pass(scanResult(checker.CodeGroupsDiffer))
	// The process named by the scan reaches the helper's answer and the
	// merged outcome the helper sends to the connector.
	r = holdPolicyCheck(e.client.External)(context.Background())
	if !slices.Equal(r.NotChecked, []string{checker.CodeGroupsDiffer}) || r.Detail != "pid 7 (sleep)" {
		t.Errorf("a pass whose scan found a difference: %+v", r)
	}
	if out := admincheck.Merge(AdminResult{Result: AdminClear}, r); out.Result != AdminNotChecked || out.Detail != "pid 7 (sleep)" ||
		!slices.Equal(out.Reasons, []string{checker.CodeGroupsDiffer}) {
		t.Errorf("%+v", out)
	}
}

// A detail comes through only with the held-groups code that names a
// process: with another code, or on another kind of result, the helper drops
// it, and one that is not what SafeDetail gives is made safe.
func TestAcceptKeepsADetailOnlyForGroupsDifferAndRuleReaches(t *testing.T) {
	e := newCenv(t)
	id := strings.Repeat("a", 32)
	mk := func(mod func(*checker.Result)) []byte {
		r := checker.Result{ID: id, UID: 1001, Boot: testBoot, Made: bt(), Result: checker.ResultNotChecked,
			NotChecked: []string{checker.CodeGroupsDiffer}, Detail: "pid 7 (sleep)"}
		mod(&r)
		b, err := r.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for name, c := range map[string]struct {
		mod  func(*checker.Result)
		want string
	}{
		"groups_differ": {func(*checker.Result) {}, "pid 7 (sleep)"},
		"groups_proc":   {func(r *checker.Result) { r.NotChecked = []string{checker.CodeGroupsProc} }, ""},
		"groups_source": {func(r *checker.Result) {
			r.NotChecked = []string{checker.CodeGroupsSource}
			r.Detail = "sss:/var/lib/sss/mc/group"
		}, "sss:/var/lib/sss/mc/group"},
		"groups_db":    {func(r *checker.Result) { r.NotChecked = []string{checker.CodeGroupsDB} }, ""},
		"another code": {func(r *checker.Result) { r.NotChecked = []string{checker.CodeBus} }, ""},
		"two codes":    {func(r *checker.Result) { r.NotChecked = []string{checker.CodeGroupsDiffer, checker.CodeBus} }, ""},
		"made safe":    {func(r *checker.Result) { r.Detail = "pid 7 (a\nb)" }, "pid 7 (a?b)"},
		"rule_reaches_process": {func(r *checker.Result) {
			r.NotChecked, r.Detail = []string{checker.CodeRuleReachesProcess}, "/etc/polkit-1/rules.d/50-a.rules:2"
		}, "/etc/polkit-1/rules.d/50-a.rules:2"},
		"rule_reaches_process, made safe": {func(r *checker.Result) {
			r.NotChecked, r.Detail = []string{checker.CodeRuleReachesProcess}, "/etc/a\x1b.rules:2"
		}, "/etc/a?.rules:2"},
		"rule_reaches_process and another": {func(r *checker.Result) {
			r.NotChecked = []string{checker.CodeRuleReachesProcess, checker.CodeBus}
		}, ""},
	} {
		out, ok := e.client.accept(id, testBoot, mk(c.mod))
		if !ok || out.Detail != c.want {
			t.Errorf("%s: %+v %v", name, out, ok)
		}
	}
	// An admin result carries none.
	b, _ := checker.Result{ID: id, UID: 1001, Boot: testBoot, Made: bt(), Result: checker.ResultAdmin,
		Reasons: []string{"polkit_grant:x"}, Detail: "pid 7 (sleep)"}.Marshal()
	if out, ok := e.client.accept(id, testBoot, b); !ok || out.Detail != "" {
		t.Errorf("%+v %v", out, ok)
	}
}
