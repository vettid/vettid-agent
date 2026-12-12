//go:build windows && runtest

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/channel"
)

// The test operation's answer crosses the console exchange whatever its
// output's size: 80 KiB and past 1 MiB, each line within the exchange's
// bound, read back whole through Relay.
func TestTestRunLines(t *testing.T) {
	for _, n := range []int{0, 100, 80 << 10, 1<<20 + 5000} {
		a := testRunAnswer{Slot: 2, Started: true, Exited: true, Exit: 3, Truncated: n > 1<<20, Output: strings.Repeat("0123456789abcdef", n/16+1)[:n]}
		var buf bytes.Buffer
		w := &consoleWriter{w: &buf}
		for _, l := range testRunLines(a) {
			if len(l) >= 64<<10 {
				t.Fatalf("%d bytes of output: a line of %d bytes", n, len(l))
			}
			w.Write([]byte(l + "\n"))
		}
		w.exit(0)
		var out bytes.Buffer
		code, err := channel.Relay(&buf, &out)
		if err != nil || code != 0 {
			t.Fatalf("%d bytes of output: Relay %d, %v", n, code, err)
		}
		got, err := parseTestRun(out.String())
		if err != nil || got.Output != a.Output || got.Slot != 2 || got.Exit != 3 || got.Truncated != a.Truncated {
			t.Errorf("%d bytes of output: read back %d bytes (same %v), %v", n, len(got.Output), got.Output == a.Output, err)
		}
	}
}
