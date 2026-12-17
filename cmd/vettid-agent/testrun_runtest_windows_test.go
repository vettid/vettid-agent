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
		a := testRunAnswer{Slot: 2, Started: true, Exited: true, Exit: 3, Truncated: n > 1<<20, Output: strings.Repeat("0123456789abcdef", n/16+1)[:n],
			ErrOutput: strings.Repeat("ERR-", n/8+1)[:n/2]}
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
		if err != nil || got.Output != a.Output || got.ErrOutput != a.ErrOutput || got.Slot != 2 || got.Exit != 3 || got.Truncated != a.Truncated {
			t.Errorf("%d bytes of output: read back %d bytes (same %v), %d of standard error (same %v), %v",
				n, len(got.Output), got.Output == a.Output, len(got.ErrOutput), got.ErrOutput == a.ErrOutput, err)
		}
	}
	// The outputs' bytes come back with their file, past a line's bound.
	big := strings.Repeat("x", 70<<10)
	a := testRunAnswer{Output: "o", Outputs: []testRunOutput{{Name: "a", Copied: true, Size: 3, Data: []byte("abc")},
		{Name: "b", Reason: "link"}, {Name: "c", Copied: true, Size: int64(len(big)), Data: []byte(big)}}}
	var buf bytes.Buffer
	w := &consoleWriter{w: &buf}
	for _, l := range testRunLines(a) {
		w.Write([]byte(l + "\n"))
	}
	w.exit(0)
	var out bytes.Buffer
	if _, err := channel.Relay(&buf, &out); err != nil {
		t.Fatal(err)
	}
	got, err := parseTestRun(out.String())
	if err != nil || len(got.Outputs) != 3 || string(got.Outputs[0].Data) != "abc" || got.Outputs[1].Data != nil ||
		string(got.Outputs[2].Data) != big || got.Outputs[1].Reason != "link" || got.Output != "o" {
		t.Errorf("outputs read back: %+v, %v", got.Outputs, err)
	}
}
