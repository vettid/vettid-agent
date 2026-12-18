//go:build linux

package checker

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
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
	// The questions to the bus are made under the pass's own 4 seconds.
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(DefaultBudget))
	defer cancel()
	member := func() (uint32, error) {
		c, err := channel.ReadServiceConfig(name)
		return c.MemberUID, err
	}
	asker := &BusAsker{Ctx: ctx, Open: OpenSystemBus, Host: NewHost(), Member: member}
	Run(Config{
		Chain:  ProdChain(name),
		Member: member,
		Inputs: DefaultInputs(),
		Asker:  asker,
		Polkit: asker,
	})
	return 0
}
