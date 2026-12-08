//go:build windows

package launcher

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestMeasureCwdRace (a measurement, not for merge): the service's check
// just before the resume (the path opened without following links must
// be the held folder, with no reparse point) raced against an in-place
// junction set on the held, empty folder, in a loop as fast as it can.
// Two variants, 200 runs each: the racer starting just before the check,
// and starting just after the check passed (the worst case for the
// window between the resume and the loader's open). Counts are logged as
// MEASURE lines; nothing here fails the test but the set-up.
func TestMeasureCwdRace(t *testing.T) {
	t.Skip("measured at 7cb8a7f (CI run 47967364697); skipped to keep within the test timeout")
	w := newWorld(t)
	const runs = 200
	for _, variant := range []string{"racer before the check", "racer after the check"} {
		var caught, landed, notLanded, other int
		var racerWins, racerNever int
		for i := 0; i < runs; i++ {
			dir := filepath.Join(w.root, "r-"+randHex(t, 4))
			w.mkdir(dir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;"+w.logon+")")
			held := identity(dir)
			l := w.start(runOpts{cwd: dir, extraEnv: map[string]string{"VETTID_MEASURE_VARIANT": "a", "VETTID_MEASURE_FOLLOW": "1"}})
			if l.final.PID == 0 {
				other++
				continue
			}
			var stop, set atomic.Bool
			done := make(chan struct{})
			racer := func() {
				defer close(done)
				for !stop.Load() {
					if setJunction(dir, w.writable, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE) == nil {
						set.Store(true)
						return
					}
				}
			}
			if variant == "racer before the check" {
				go racer()
			}
			// (a): the service's check just before the resume.
			ok := identity(dir) == held
			if !ok {
				caught++
				stop.Store(true)
				<-done
				resumeAndRead(t, l) // ends normally; the service would end the job instead
				continue
			}
			if variant == "racer after the check" {
				go racer()
			}
			_, out := resumeAndRead(t, l)
			stop.Store(true)
			<-done
			if set.Load() {
				racerWins++
			} else {
				racerNever++
			}
			var f struct {
				RelFile string `json:"rel_file"`
			}
			if j := strings.Index(out, "{"); j >= 0 {
				_ = json.Unmarshal([]byte(out[j:]), &f)
			}
			switch {
			case strings.HasPrefix(strings.ToLower(f.RelFile), strings.ToLower(w.writable)+`\`):
				landed++
			case f.RelFile != "":
				notLanded++
			default:
				other++
			}
		}
		t.Logf("MEASURE [race] [%s] runs %d: caught by the check %d; passed the check and landed in the target %d; passed and stayed in the held folder %d; other %d; (after the check passed: the racer set the junction %d, never set it %d)",
			variant, runs, caught, landed, notLanded, other, racerWins, racerNever)
		time.Sleep(100 * time.Millisecond)
	}
}

// identity is the folder's id and whether the path is a reparse point,
// opened without following links: what the service's check compares.
func identity(path string) string {
	h, err := openNoFollow(path, windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if err != nil {
		return "open: " + err.Error()
	}
	defer windows.CloseHandle(h)
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return "info: " + err.Error()
	}
	return fmt.Sprintf("%08x:%08x%08x reparse=%v", fi.VolumeSerialNumber, fi.FileIndexHigh, fi.FileIndexLow, fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0)
}
