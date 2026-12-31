//go:build linux

package busask

import (
	"context"
	"testing"
)

// The checker oneshot's asker asks the manager's subject (AGENT-LINUX-RUNTIME
// §11.4 "C7h"), on the system bus and the real host.
func TestCheckerAskerAsksTheManagerSubject(t *testing.T) {
	a := newCheckerAsker(context.Background())
	if !a.ManagerSubject {
		t.Error("the checker's asker does not ask the manager's subject")
	}
	if a.Open == nil {
		t.Error("no bus")
	}
	if _, ok := a.Host.(*SysHost); !ok {
		t.Errorf("host %T", a.Host)
	}
}
