//go:build linux

package checker

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"testing"
	"time"
)

// TestMeasureDigestTime times D and M over the system's polkit folders, as
// the run helper would read them at a run's start. Root only, by hand:
// VETTID_TEST_MEASURE_DIGEST=<readings>.
func TestMeasureDigestTime(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("VETTID_TEST_MEASURE_DIGEST"))
	if n <= 0 || os.Geteuid() != 0 {
		t.Skip("set VETTID_TEST_MEASURE_DIGEST and run as root")
	}
	in := DefaultInputs()
	now := func() int64 { v, _ := Boottime(); return v }
	for _, cold := range []bool{true, false} {
		var d []time.Duration
		for i := 0; i < n; i++ {
			if cold {
				_ = os.WriteFile("/proc/sys/vm/drop_caches", []byte("3"), 0)
			}
			t0 := now()
			if _, _, err := Digest(in, now, int64(10*time.Second)); err != nil {
				t.Fatalf("digest: %v", err)
			}
			d = append(d, time.Duration(now()-t0))
		}
		sort.Slice(d, func(a, b int) bool { return d[a] < d[b] })
		q := func(p float64) time.Duration { return d[int(p*float64(len(d)-1)+0.5)] }
		fmt.Printf("MEASURE cold=%v n=%d min=%v p50=%v p99=%v max=%v\n", cold, n, d[0], q(0.5), q(0.99), d[len(d)-1])
	}
	files := 0
	for _, i := range in.Inputs {
		if es, err := os.ReadDir(i.Path); err == nil {
			files += len(es)
		}
	}
	fmt.Printf("MEASURE entries=%d\n", files)
}
