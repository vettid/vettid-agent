//go:build linux

package runhelper

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/channel"
)

// unreadableSys fails every read: a check on it can't be completed.
type unreadableSys struct{ admincheck.Sys }

var inputs int

func (unreadableSys) Input(string, int) ([]byte, []admincheck.FileInfo, error) {
	inputs++
	return nil, nil, errors.New("EIO")
}
func (unreadableSys) InputDir(string) ([]string, []admincheck.FileInfo, error) {
	return nil, nil, fs.ErrNotExist
}

// After a check that could not be completed, none is made for a minute:
// the run or proxy is refused, as not checked, without one; an answer that
// is complete starts the checks again (AGENT-LINUX-RUNTIME §11.3).
func TestAdminCheckerChecksAtMostOnceAMinuteAfterAFailure(t *testing.T) {
	a := NewAdminChecker(channel.ServiceConfig{MemberUID: 1001, ConnectorUID: 990, RunnerUIDs: []uint32{991, 992}}, unreadableSys{}, nil)
	at := time.Unix(1_000_000, 0)
	a.now = func() time.Time { return at }
	inputs = 0
	if r := a.Check(1001); r.Result != AdminNotChecked || inputs == 0 {
		t.Fatalf("the first check: %+v (%d reads)", r, inputs)
	}
	reads := inputs
	at = at.Add(59 * time.Second)
	if r := a.Check(1001); r.Result != AdminNotChecked || len(r.Reasons) != 1 || r.Reasons[0] != admincheck.NRetryLater || inputs != reads {
		t.Errorf("within the minute: %+v (%d reads, was %d)", r, inputs, reads)
	}
	at = at.Add(2 * time.Second)
	if r := a.Check(1001); r.Result != AdminNotChecked || r.Reasons[0] == admincheck.NRetryLater || inputs == reads {
		t.Errorf("after the minute: %+v (%d reads)", r, inputs)
	}
	// The minute counts from the check that failed.
	reads = inputs
	at = at.Add(30 * time.Second)
	if r := a.Check(1001); r.Reasons[0] != admincheck.NRetryLater || inputs != reads {
		t.Errorf("half a minute after the second failure: %+v", r)
	}
	// A complete answer (here: admin, uid 0) ends the wait.
	at = at.Add(time.Minute)
	if r := a.Check(0); r.Result != AdminAdmin {
		t.Fatalf("%+v", r)
	}
	at = at.Add(time.Second)
	reads = inputs
	if r := a.Check(1001); r.Reasons[0] == admincheck.NRetryLater || inputs == reads {
		t.Errorf("after a complete answer: %+v", r)
	}
}

// A helper with no checker refuses (never clear).
func TestNoCheckerIsNeverClear(t *testing.T) {
	h := New(Config{})
	if r := h.cfg.Admin(1001); r.Result != AdminNotChecked {
		t.Errorf("%+v", r)
	}
}

// The three answers that refuse: the member's administrator result and one
// that could not be completed end the run with member_is_admin; a result
// that is only about the service's accounts ends it with its own code.
func TestRunStartRefusalCodes(t *testing.T) {
	old := kernelRelease
	t.Cleanup(func() { kernelRelease = old })
	kernelRelease = func() string { return "6.1.0" } // before F_SEAL_EXEC
	for name, c := range map[string]struct {
		res  AdminResult
		code string
	}{
		"admin":        {AdminResult{Result: AdminAdmin, Reasons: []string{"group:docker"}, Gen: 1}, CodeMemberIsAdmin},
		"not checked":  {AdminResult{Result: AdminNotChecked, Reasons: []string{"timeout"}, Gen: 1}, CodeMemberIsAdmin},
		"service only": {AdminResult{Result: AdminAdmin, Reasons: []string{"svc_group"}, Gen: 1}, CodeServiceAdmin},
		"both":         {AdminResult{Result: AdminAdmin, Reasons: []string{"group:docker", "svc_sudo_rule"}, Gen: 1}, CodeMemberIsAdmin},
	} {
		h := testHelper(t)
		h.cfg.Admin = func(uint32) AdminResult { return c.res }
		// The step after the check stands in for everything a run makes:
		// a run let through reaches it, and it refuses, so the test fails on
		// the code rather than on a part of the run this helper leaves out.
		var passed atomic.Bool
		h.cfg.CorePattern = func() (string, error) { passed.Store(true); return "", errors.New("past the check") }
		conn := serve(t, h)
		id, _ := NewRunID()
		m := goodStart()
		m.Run = id
		cwd := "/var/lib/vettid-agent-run/work/1-" + id + "/work"
		m.Cwd = &cwd
		m.SecretFile = false
		files := append([]*os.File{memfd(t, elf, fourSeals)}, pipeFiles(t, 3)...)
		if err := conn.Send(m, files...); err != nil {
			t.Fatal(err)
		}
		seen := readUntil(t, conn, TypeEnded)
		if len(seen) != 3 || seen[0].Type != TypeAdmin || seen[0].Result != c.res.Result ||
			seen[1].Type != TypeError || seen[1].ErrorCode() != c.code {
			t.Errorf("%s: %+v", name, seen)
		}
		if passed.Load() {
			t.Errorf("%s: the run went past the check", name)
		}
	}
}

// A `check` is answered with `admin` only, with the result as the checker
// gave it.
func TestCheckIsAnsweredWithAdminOnly(t *testing.T) {
	h := testHelper(t)
	h.cfg.Admin = func(uint32) AdminResult {
		return AdminResult{Result: AdminAdmin, Reasons: []string{"group:docker"}, Gen: 1}
	}
	c := serve(t, h)
	id, _ := NewRunID()
	if err := c.Send(Message{Type: TypeCheck, Run: id}); err != nil {
		t.Fatal(err)
	}
	m, _, err := c.Read()
	if err != nil || m.Type != TypeAdmin || m.Run != id || m.Result != AdminAdmin || len(m.Reasons) != 1 || m.Reasons[0] != "group:docker" {
		t.Errorf("%+v %v", m, err)
	}
	_ = context.Background()
}

type slowSys struct {
	unreadableSys
	started chan struct{}
	release chan struct{}
	calls   atomic.Int32
}

func (s *slowSys) Input(string, int) ([]byte, []admincheck.FileInfo, error) {
	if s.calls.Add(1) == 1 {
		close(s.started)
	}
	<-s.release
	return nil, nil, errors.New("EIO")
}

// A request that arrives while a check runs shares its result: no second
// run is queued behind it.
func TestAdminCheckerSharesARunningCheck(t *testing.T) {
	sys := &slowSys{started: make(chan struct{}), release: make(chan struct{})}
	a := NewAdminChecker(channel.ServiceConfig{MemberUID: 1001, ConnectorUID: 990, RunnerUIDs: []uint32{991, 992}}, sys, nil)
	res := make(chan AdminResult, 2)
	go func() { res <- a.Check(1001) }()
	<-sys.started
	go func() { res <- a.Check(1001) }()
	time.Sleep(100 * time.Millisecond)
	close(sys.release)
	r1, r2 := <-res, <-res
	// The same no-bus result, each answer with its own count.
	if r1.Gen == 0 || r2.Gen == 0 || r1.Gen == r2.Gen {
		t.Errorf("counts %d %d", r1.Gen, r2.Gen)
	}
	r1.Gen, r2.Gen = 0, 0
	if !reflect.DeepEqual(r1, r2) || r1.Result != AdminNotChecked {
		t.Errorf("%+v %+v", r1, r2)
	}
	if n := sys.calls.Load(); n > 2 { // passwd and group of the one run
		t.Errorf("%d reads: a second check ran", n)
	}
}

// Every answer, a retry reply too, carries the next number of the
// checker's one count: the connector orders the answers by it.
func TestAdminCheckerNumbersEveryAnswer(t *testing.T) {
	a := NewAdminChecker(channel.ServiceConfig{MemberUID: 1001, ConnectorUID: 990, RunnerUIDs: []uint32{991, 992}}, unreadableSys{}, nil)
	at := time.Unix(1_000_000, 0)
	a.now = func() time.Time { return at }
	var last uint64
	for i, step := range []time.Duration{0, time.Second, 2 * time.Minute, time.Second} {
		at = at.Add(step)
		r := a.Check(1001)
		if r.Gen <= last {
			t.Errorf("answer %d: gen %d after %d (%+v)", i, r.Gen, last, r)
		}
		last = r.Gen
	}
	if last == 0 {
		t.Errorf("count %d", last)
	}
	// A result with no number is not taken as an answer.
	m := adminMessage("", AdminResult{Result: AdminClear})
	if m.Result != AdminNotChecked || m.Gen == 0 {
		t.Errorf("%+v", m)
	}
	m = adminMessage("", AdminResult{Result: AdminClear, Gen: 9})
	if m.Result != AdminClear || m.Gen != 9 {
		t.Errorf("%+v", m)
	}
}

// The process a not-checked result names goes into the `admin` message, over
// the wire as `detail`, and into nothing else.
func TestAdminMessageCarriesTheDetail(t *testing.T) {
	m := adminMessage("", AdminResult{Result: AdminNotChecked, Gen: 3, Reasons: []string{"checker:groups_differ"}, Detail: "pid 7 (sleep)"})
	if m.Detail != "pid 7 (sleep)" {
		t.Errorf("%+v", m)
	}
	b, err := json.Marshal(m)
	if err != nil || !strings.Contains(string(b), `"detail":"pid 7 (sleep)"`) {
		t.Errorf("%s %v", b, err)
	}
	b, _ = json.Marshal(adminMessage("", AdminResult{Result: AdminClear, Gen: 3}))
	if strings.Contains(string(b), "detail") {
		t.Errorf("%s", b)
	}
}
