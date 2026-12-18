//go:build linux

package checker

import (
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func rawBoot(t *testing.T) int64 {
	t.Helper()
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		t.Fatal(err)
	}
	return ts.Nano()
}

func near(t *testing.T, what string, got, want int64) {
	t.Helper()
	d := got - want
	if d < 0 || d > int64(2*time.Second) { // the reading is taken after the raw one
		t.Errorf("%s: %d is not CLOCK_BOOTTIME (%d)", what, got, want)
	}
	// The wall clock and CLOCK_REALTIME are decades of nanoseconds away from
	// a boot clock; a stand-in for them cannot pass.
	if w := time.Now().UnixNano(); got > w-int64(24*time.Hour) {
		t.Errorf("%s: %d is as large as the wall clock %d", what, got, w)
	}
	var rt unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_REALTIME, &rt)
	if got > rt.Nano()-int64(24*time.Hour) {
		t.Errorf("%s: %d is as large as CLOCK_REALTIME", what, got)
	}
}

// Boottime is CLOCK_BOOTTIME, not the wall clock, and so is the pass's
// default clock and the answer's made.
func TestBoottimeIsClockBoottime(t *testing.T) {
	raw := rawBoot(t)
	v, err := Boottime()
	if err != nil {
		t.Fatal(err)
	}
	near(t, "Boottime", v, raw)
	cl, err := BootClock().Now()
	if err != nil {
		t.Fatal(err)
	}
	near(t, "BootClock", cl, raw)
	c := Config{}
	c.defaults()
	dv, err := c.Clock.Now()
	if err != nil {
		t.Fatal(err)
	}
	near(t, "the pass's default clock", dv, raw)
}

// A pass on its default clock stamps its answers with CLOCK_BOOTTIME.
func TestPassMadeIsBoottimeByDefault(t *testing.T) {
	e := newEnv(t)
	e.cfg.Clock = nil       // the default
	e.cfg.Inputs = Inputs{} // nothing to digest, and a record that is old on the boot clock
	d, m, err := Digest(e.cfg.Inputs, func() int64 { return 0 }, DefaultDigestBound)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.dir("state")+"/"+LoadFile, mustRecord(t, Record{Boot: "boot-1", Digest: d, Meta: m, FirstSeen: 1}), 0o600); err != nil {
		t.Fatal(err)
	}
	raw := rawBoot(t)
	id := e.request()
	Run(e.cfg)
	r, ok := e.result(id)
	if !ok {
		t.Fatal("no result")
	}
	near(t, "made", r.Made, raw)
}

func mustRecord(t *testing.T, r Record) []byte {
	t.Helper()
	b, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
