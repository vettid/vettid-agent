//go:build linux

package busask

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/checker"
)

// Main is `vettid-agent checker --name <n>`, run by
// vettid-checker-<n>.service as root: one pass, and exit 0 whatever the
// answers (§3.2). It returns 2 only for a command line that is wrong, and
// refuses to run except as root.
func Main(name string, stderr io.Writer) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "vettid-agent checker runs as root only.")
		return 2
	}
	// The pass gives Ask its own context, bounded by the rest of the
	// budget on CLOCK_BOOTTIME; this one only bounds the bus's opening and
	// polkitd's identity read before that, to the whole budget (20 s: the
	// owner's choice, AGENT-LINUX-CHECKER §3.2, §4; budget raised to 20 s).
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(checker.DefaultBudget))
	defer cancel()
	member := func() (uint32, error) {
		c, err := channel.ReadServiceConfig(name)
		return c.MemberUID, err
	}
	asker := newCheckerAsker(ctx)
	checker.Run(checker.Config{
		Chain:  checker.ProdChain(name),
		Member: member,
		Inputs: checker.DefaultInputs(),
		Asker:  asker,
		Groups: &checker.ProcGroups{ManagerPID: UserManagerPID},
		Logf:   func(f string, a ...any) { fmt.Fprintf(stderr, f+"\n", a...) },
		Polkit: asker,
	})
	return 0
}

// newCheckerAsker is the checker oneshot's asker: the system bus, the real
// host, and the member's service-manager subject asked as one more subject
// (AGENT-LINUX-RUNTIME §11.4 "C7h").
func newCheckerAsker(ctx context.Context) *BusAsker {
	return &BusAsker{Ctx: ctx, Open: OpenSystemBus, Host: NewHost(), ManagerSubject: true}
}
