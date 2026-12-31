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
	// The checker oneshot asks the member's service-manager subject as one
	// more subject of its pass (AGENT-LINUX-RUNTIME §11.4 "C7h").
	asker := &BusAsker{Ctx: ctx, Open: OpenSystemBus, Host: NewHost(), ManagerSubject: true}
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
