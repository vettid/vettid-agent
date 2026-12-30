//go:build linux

package busask

import (
	"strings"
	"testing"
)

func TestParseHopReply(t *testing.T) {
	good := map[string]int{
		"pid 2\n":       2,
		"pid 4242\n":    4242,
		"pid 4194304\n": 4194304,
	}
	for in, want := range good {
		if got, err := ParseHopReply([]byte(in)); err != nil || got != want {
			t.Errorf("%q: %d %v", in, got, err)
		}
	}
	for _, in := range []string{
		"", "\n", "pid\n", "pid \n", "pid 1\n", "pid 0\n", "pid -5\n", "pid +5\n", "pid 05\n", "pid 007\n",
		"pid 4194305\n", "pid 99999999\n", "pid 12345678\n", "pid 18446744073709551616\n",
		"pid 42", "pid 42\r\n", "pid 42\n\n", "pid 42\nextra", "pid 42\npid 43\n", "pid  42\n", "PID 42\n",
		"pid 4x2\n", "pid 4 2\n", " pid 42\n", "pid 42 \n", "pid 0x2a\n", "pid\t42\n", "pid 42\x00\n",
		"pid 4294967297\n", strings.Repeat("a", 33), strings.Repeat("9", 40) + "\n", "pid 42\n" + strings.Repeat("a", 40),
	} {
		if got, err := ParseHopReply([]byte(in)); err == nil {
			t.Errorf("%q accepted as %d", in, got)
		}
	}
	if b := HopReplyLine(77); string(b) != "pid 77\n" || len(b) > MaxHopReply {
		t.Errorf("%q", b)
	}
	if got, err := ParseHopReply(HopReplyLine(maxPid)); err != nil || got != maxPid {
		t.Errorf("%d %v", got, err)
	}
}
