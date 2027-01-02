//go:build linux

package checker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/polkitscan"
)

// clockFails is the policy check's clock with a count of its readings, and
// from reading failFrom on (counted from 1; 0 is never) it can't be read.
type clockFails struct {
	calls, failFrom int
}

func (c *clockFails) read() (int64, error) {
	c.calls++
	if c.failFrom > 0 && c.calls >= c.failFrom {
		return 0, os.ErrInvalid
	}
	return Boottime()
}

// emptyRulesSource is a rules source with empty folders that says, at each
// folder opened, how many readings of the clock were made so far.
type emptyRulesSource struct{ at func() }

func (s emptyRulesSource) OpenDir(string) (polkitscan.Folder, error) {
	s.at()
	return emptyFolder{}, nil
}

type emptyFolder struct{}

func (emptyFolder) Names() ([]string, error)             { return nil, nil }
func (emptyFolder) ReadFile(string, int) ([]byte, error) { return nil, os.ErrNotExist }
func (emptyFolder) Check() error                         { return nil }
func (emptyFolder) Close() error                         { return nil }

// A clock that is read for the start of each read of the policy check but not
// after it (the digest, the second reading of D, the subgid file, the
// nsswitch.conf file) ends that read's bound: the read is not made, or is
// slow, and the answer is "not checked", never a digest taken with a bound
// that does not end (AGENT-LINUX-CHECKER §11.4). Each read's clock is its own:
// a failure at the start of one read does not set the deadline of another.
//
// The readings at which each read starts are found from a run that is not
// hindered: the second digest's is the one after the last folder the scan
// opened, the file reads' are counted back from the end of the run, by the
// readings that a lone read of the same file makes.
func TestPolicyClockFailingAtEachReadsStart(t *testing.T) {
	root := t.TempDir()
	polk := filepath.Join(root, "polk")
	if err := os.MkdirAll(filepath.Join(polk, "etc/polkit-1/rules.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	subgid, nss := filepath.Join(root, "subgid"), filepath.Join(root, "nss")
	old := policyClock
	t.Cleanup(func() { policyClock = old })

	run := func(c *clockFails, at func()) AdminPolicy {
		policyClock = c.read
		if at == nil {
			at = func() {}
		}
		done := make(chan AdminPolicy, 1)
		go func() {
			done <- PolicyBaseScan(InputsUnder(polk), subgid, nss, emptyRulesSource{at}, nil)(context.Background())
		}()
		select {
		case p := <-done:
			return p
		case <-time.After(10 * time.Second): // the test's own end, should a bound not end
			t.Fatal("the policy check did not end")
			return AdminPolicy{}
		}
	}
	lone := func(path string) int {
		c := &clockFails{}
		if _, err := fileSumOn(c.read, path); err != nil {
			t.Fatal(err)
		}
		return c.calls
	}

	base := &clockFails{}
	scanEnd := 0
	good := run(base, func() { scanEnd = base.calls })
	if good.D == "" || !good.Rules.Completed() || len(good.NotChecked) != 0 || good.Subgid == "" || good.Nsswitch == "" {
		t.Fatalf("%+v", good)
	}
	startNss := base.calls - lone(nss) + 1
	startSub := startNss - lone(subgid)
	startRules := scanEnd + 1

	t.Run("digest", func(t *testing.T) {
		// reading 1 starts the digest; reading 2 is the first one it makes
		// after its start, whose failure makes it slow, not endless
		p := run(&clockFails{failFrom: 2}, nil)
		if p.D != "" || len(p.NotChecked) == 0 || !strings.HasPrefix(p.NotChecked[0], CodeSlow) {
			t.Fatalf("%+v", p)
		}
	})
	t.Run("rules reading", func(t *testing.T) {
		p := run(&clockFails{failFrom: startRules}, nil)
		if p.D == "" || p.Rules != UndecidedRules(RulesReasonChanged) {
			t.Fatalf("%+v", p)
		}
	})
	t.Run("subgid", func(t *testing.T) {
		p := run(&clockFails{failFrom: startSub}, nil)
		if p.D == "" || !p.Rules.Completed() || len(p.NotChecked) != 2 || p.NotChecked[0] != CodeNoSubgid || p.NotChecked[1] != CodeNoNsswitch {
			t.Fatalf("%+v", p)
		}
	})
	t.Run("nsswitch", func(t *testing.T) {
		p := run(&clockFails{failFrom: startNss}, nil)
		if p.Subgid == "" || len(p.NotChecked) != 1 || p.NotChecked[0] != CodeNoNsswitch {
			t.Fatalf("%+v", p)
		}
	})
}
