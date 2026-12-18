//go:build linux

package busask

import (
	"fmt"
	"io"
	"os"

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
	// The questions to the bus are made under the pass's own 4 seconds on
	// CLOCK_BOOTTIME.
	clock := checker.BootClock()
	now, err := clock.Now()
	if err != nil {
		now = 0 // the pass itself answers not checked for an unreadable clock
	}
	ctx, cancel, left := BootContext(clock.Now, now+checker.DefaultBudget)
	defer cancel()
	member := func() (uint32, error) {
		c, err := channel.ReadServiceConfig(name)
		return c.MemberUID, err
	}
	asker := &BusAsker{Ctx: ctx, Open: OpenSystemBus, Host: NewHost(), Left: left}
	checker.Run(checker.Config{
		Chain:  checker.ProdChain(name),
		Member: member,
		Inputs: checker.DefaultInputs(),
		Asker:  asker,
		Polkit: asker,
	})
	return 0
}
