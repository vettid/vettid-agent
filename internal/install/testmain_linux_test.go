//go:build linux

package install

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/checker"
)

// TestMain lets the root tests use this test binary as the program the
// policy-check service starts: `<program> policycheck`, which here is the
// same function the real subcommand calls. No flag of `go test` is spelled
// like it.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "policycheck" {
		checker.EmptyPolicyRequests(checker.ProdPolicyChain(), time.Now())
		os.Exit(0)
	}
	if len(os.Args) == 2 && os.Args[1] == "policycheck-probe" {
		os.Exit(probeSandbox())
	}
	os.Exit(m.Run())
}

// probeSandbox is what the policy-check service's sandbox must give, tried
// from inside the unit: a write under /run, outside the service's own
// folder, fails (on a read-only file system), and a write in its own folder
// and in /etc/vettid-agent works. It prints a line "probe: <what> ok" for
// each check that came out as it should, and returns 1 for the first that
// did not. A file or folder a wrong success made is removed again.
func probeSandbox() int {
	bad := 0
	ro := func(what, dir string, mk func() error, undo func()) {
		if err := mk(); err == nil {
			undo()
			fmt.Printf("probe: %s: a write succeeded\n", what)
			bad = 1
		} else if !errors.Is(err, unix.EROFS) {
			fmt.Printf("probe: %s: %v, not EROFS\n", what, err)
			bad = 1
		} else {
			fmt.Printf("probe: ro %s ok\n", what)
		}
	}
	file := func(p string) (func() error, func()) {
		return func() error { return os.WriteFile(p, []byte("x"), 0o600) }, func() { os.Remove(p) }
	}
	for _, p := range []string{"/run/systemd/zz-probe", "/run/polkit-1/rules.d/zz-probe", "/run/lock/zz-probe", "/run/zz-probe"} {
		mk, undo := file(p)
		ro(strings.TrimSuffix(p, "/zz-probe"), "", mk, undo)
	}
	rw := func(what, p string) {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			fmt.Printf("probe: %s: %v\n", what, err)
			bad = 1
			return
		}
		os.Remove(p)
		fmt.Printf("probe: rw %s ok\n", what)
	}
	rw("/run/vettid-policycheck", "/run/vettid-policycheck/tmp/zz-probe")
	rw("/etc/vettid-agent", "/etc/vettid-agent/zz-probe")
	return bad
}
