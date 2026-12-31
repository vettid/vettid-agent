//go:build linux

package busask

// A root timing of the checker's pass with and without the member's
// service-manager subject (AGENT-LINUX-RUNTIME §11.4), run in a VM:
//
//	sudo env VETTID_TEST_LINUX_ROOT=1 VETTID_TEST_CHECKER_MEMBER=<account> \
//	  VETTID_TEST_CHECKER_TIMING=1 VETTID_TEST_CHECKER_SESSIONS=2 \
//	  ./busask.test -test.run '^TestRootPassTimingManager$' -test.v -test.timeout 60m
//
// The two modes are interleaved, one pass of each in turn, so that drift
// reaches both alike. The figures are logged; nothing is asserted on them.

import (
	"context"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/checker"
)

// countBus counts the questions put to polkit.
type countBus struct {
	Bus
	n *atomic.Int64
}

func (c countBus) CheckAuthorization(ctx context.Context, s Subject, a string) (CheckReply, error) {
	c.n.Add(1)
	return c.Bus.CheckAuthorization(ctx, s, a)
}

func envInt(name string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil && n > 0 {
		return n
	}
	return def
}

type timingMode struct {
	name    string
	manager bool
	ds      []time.Duration
	asks    []int64
	notClr  []string
}

func (m *timingMode) report(t *testing.T, host string, sessions int, lifted bool) {
	if len(m.ds) == 0 {
		return
	}
	ds := append([]time.Duration(nil), m.ds...)
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	n := len(ds)
	var sum int64
	for _, a := range m.asks {
		sum += a
	}
	t.Logf("TIMING %s sessions=%d lifted=%v mode=%q passes=%d min=%v p50=%v p99=%v max=%v not-clear=%d questions/pass=%.1f",
		host, sessions, lifted, m.name, n, ds[0], ds[(n-1)/2], ds[min(n-1, (n*99+99)/100-1)], ds[n-1], len(m.notClr),
		float64(sum)/float64(max(1, len(m.asks))))
	for _, s := range m.notClr {
		t.Logf("TIMING   not clear: %s", s)
	}
}

func TestRootPassTimingManager(t *testing.T) {
	u := testMember(t)
	if os.Getenv("VETTID_TEST_CHECKER_TIMING") != "1" {
		t.Skip("set VETTID_TEST_CHECKER_TIMING=1")
	}
	// The unit keeps NoNewPrivileges as the checker's own has. The context
	// of the unit is the member-less unconfined one, since the hop's start
	// passes a pipe that a service domain may not.
	props := []string{"NoNewPrivileges=yes"}
	if _, err := os.Stat("/sys/fs/selinux/enforce"); err == nil {
		props = append(props, "SELinuxContext=unconfined_u:unconfined_r:unconfined_t:s0")
	}
	if inUnitProps(t, props...) {
		return
	}
	sessions := envInt("VETTID_TEST_CHECKER_SESSIONS", 2)
	passes := envInt("VETTID_TEST_CHECKER_PASSES", 50)
	r := newHopRig(t, true)
	for i := 0; i < sessions; i++ {
		openSession(t, u)
	}
	e := rootEnv(t)
	e.cfg.Clock = nil // the real CLOCK_BOOTTIME
	e.cfg.Inputs = checker.DefaultInputs()
	uid := uidOf(t, u)
	e.cfg.Member = func() (uint32, error) { return uid, nil }
	e.cfg.Boot = checker.BootID
	host, _ := os.Hostname()

	run := func(m *timingMode, lifted bool) (time.Duration, checker.Result, int64) {
		ctx, cancel := context.WithTimeout(context.Background(), DefaultBudgetDuration)
		if lifted {
			cancel()
			ctx, cancel = context.WithCancel(context.Background())
		}
		defer cancel()
		var n atomic.Int64
		a := realAsker(ctx)
		a.Host = &SysHost{Proc: "/proc", Hop: r.h}
		a.ManagerSubject = m.manager
		open := a.Open
		a.Open = func(c context.Context) (Bus, error) {
			b, err := open(c)
			if err != nil {
				return b, err
			}
			return countBus{Bus: b, n: &n}, nil
		}
		e.cfg.Asker, e.cfg.Polkit = a, a
		id := e.request()
		start := time.Now()
		checker.Run(e.cfg)
		d := time.Since(start)
		res, _ := e.result(id)
		a.Close()
		return d, res, n.Load()
	}

	phase := func(lifted bool) (hitBudget bool) {
		modes := []*timingMode{{name: "without manager subject"}, {name: "with manager subject", manager: true}}
		// The first pass of each sets first_seen and may wait 2 s (§5.2);
		// it is not counted.
		for _, m := range modes {
			d, res, n := run(m, lifted)
			t.Logf("first pass (%s): %v asks=%d %+v", m.name, d, n, res)
		}
		time.Sleep(2100 * time.Millisecond)
		for i := 0; i < passes; i++ {
			for _, m := range modes {
				d, res, n := run(m, lifted)
				m.ds = append(m.ds, d)
				m.asks = append(m.asks, n)
				if !isClear(res) {
					m.notClr = append(m.notClr, "pass "+strconv.Itoa(i)+": "+string(res.Result)+" reasons="+strings.Join(res.Reasons, ",")+
						" notchecked="+strings.Join(res.NotChecked, ","))
				}
				if d >= DefaultBudgetDuration {
					hitBudget = true
				}
			}
		}
		for _, m := range modes {
			m.report(t, host, sessions, lifted)
			if len(m.notClr) > 0 {
				hitBudget = true
			}
		}
		return hitBudget
	}
	if phase(false) {
		t.Logf("TIMING some pass ran into the budget or was not clear: once more with the budget lifted")
		phase(true)
	}
}
