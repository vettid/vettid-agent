//go:build windows

package launcher

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestMeasureCwdRace2 (a measurement, not for merge): the same race as
// TestMeasureCwdRace (an in-place junction set as fast as possible on the
// held, empty folder, the racer starting just before or just after the
// service's pre-resume check), 200 runs each, for two further designs:
//   - c: the launcher writes its duplicated handle into the suspended
//     child's current-directory slot before the resume;
//   - e: the service, after the resume, reads the program's
//     current-directory handle and compares its file id with the held
//     folder's.
//
// Counts and a few sample lines are logged as MEASURE lines.
func TestMeasureCwdRace2(t *testing.T) {
	w := newWorld(t)
	const runs = 200
	for _, design := range []string{"e"} { // c measured at ac4c11b (CI run 47971118431)
		for _, racerAt := range []string{"before the check", "after the check"} {
			var caught, landed, stayed, other int
			var eCaught, eMissed, eNoHandle, eFileFirst int
			var eLatency []time.Duration
			slotKept := map[string]int{}
			eErrs := map[string]int{}
			samples := 0
			for i := 0; i < runs; i++ {
				dir := filepath.Join(w.root, "r2-"+randHex(t, 4))
				w.mkdir(dir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;"+w.logon+")")
				held := identity(dir)
				variant := "a"
				if design == "c" {
					variant = "cpeb"
				}
				l := w.start(runOpts{cwd: dir, extraEnv: map[string]string{"VETTID_MEASURE_VARIANT": variant, "VETTID_MEASURE_FOLLOW": "1"}})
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
				if racerAt == "before the check" {
					go racer()
				}
				if identity(dir) != held {
					caught++
					stop.Store(true)
					<-done
					resumeAndRead(t, l)
					continue
				}
				if racerAt == "after the check" {
					go racer()
				}
				var during func(proc windows.Handle, resumed time.Time)
				if design == "e" {
					during = func(proc windows.Handle, resumed time.Time) {
						// Read the program's current-directory handle until the
						// loader has set it (or 2 s), then compare its file id.
						relName := fmt.Sprintf("rel-%d.txt", l.final.PID)
						for time.Since(resumed) < 2*time.Second {
							h, _, err := CurDir(proc)
							if err != nil || h == 0 {
								continue
							}
							var dup windows.Handle
							if err := windows.DuplicateHandle(proc, h, windows.CurrentProcess(), &dup, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
								continue
							}
							// The loader's handle holds no FILE_READ_ATTRIBUTES (measured
							// at ac4c11b), so the check compares its final path, which
							// needs no access right, with the held folder's.
							got, perr := finalPath(dup)
							windows.CloseHandle(dup)
							if perr != nil {
								eErrs[perr.Error()]++
								continue
							}
							eLatency = append(eLatency, time.Since(resumed))
							if _, err := os.Stat(filepath.Join(w.writable, relName)); err == nil {
								eFileFirst++
							}
							if !strings.EqualFold(strings.TrimRight(got, `\`), dir) {
								eCaught++
							} else {
								eMissed++
							}
							return
						}
						eNoHandle++
					}
				}
				out := resumeWith(t, l, during)
				stop.Store(true)
				<-done
				var f struct {
					RelFile string `json:"rel_file"`
					CwdSlot string `json:"cwd_slot"`
				}
				if j := strings.Index(out, "{"); j >= 0 {
					_ = json.Unmarshal([]byte(out[j:]), &f)
				}
				switch {
				case strings.HasPrefix(strings.ToLower(f.RelFile), strings.ToLower(w.writable)+`\`):
					landed++
				case f.RelFile != "" && !strings.HasPrefix(f.RelFile, "create:"):
					stayed++
				default:
					other++
				}
				if design == "c" {
					// Did the loader keep the written handle? Compare the
					// value the launcher wrote with the program's own slot.
					dupv := ""
					if k := strings.Index(l.final.Measure, "dup="); k >= 0 {
						dupv = strings.Fields(l.final.Measure[k+4:])[0]
					}
					kept := strings.HasPrefix(f.CwdSlot, "handle "+dupv+" ")
					slotKept[fmt.Sprintf("slot value kept %v", kept)]++
				}
				if samples < 3 {
					samples++
					t.Logf("MEASURE [race2] [%s] [%s] sample: launcher %q; program rel_file %q, cwd_slot %q; racer set %v",
						design, racerAt, l.final.Measure, f.RelFile, f.CwdSlot, set.Load())
				}
			}
			line := fmt.Sprintf("MEASURE [race2] [%s] [%s] runs %d: caught by the pre-resume check %d; passed and landed in the target %d; passed and stayed in the held folder %d; other %d",
				design, racerAt, runs, caught, landed, stayed, other)
			if design == "c" {
				line += fmt.Sprintf("; %v", slotKept)
			}
			if design == "e" {
				line += fmt.Sprintf("; after-start check: caught %d, missed %d, no handle read %d, relative file already in the target at the check %d; latency from resume %s",
					eCaught, eMissed, eNoHandle, eFileFirst, latencies(eLatency))
				line += fmt.Sprintf("; path read errors %v", eErrs)
			}
			t.Log(line)
		}
	}
}

func latencies(d []time.Duration) string {
	if len(d) == 0 {
		return "none"
	}
	lo, hi, sum := d[0], d[0], time.Duration(0)
	for _, x := range d {
		lo, hi, sum = min(lo, x), max(hi, x), sum+x
	}
	return fmt.Sprintf("min %v, mean %v, max %v", lo, sum/time.Duration(len(d)), hi)
}

// resumeWith resumes the suspended program (as an administrator with
// SeDebugPrivilege), runs during (if any) right after the resume with a
// handle that can read its memory and duplicate its handles, waits for
// it, and returns its output.
func resumeWith(t *testing.T, l *launch, during func(proc windows.Handle, resumed time.Time)) string {
	enableDebug(t)
	th, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, l.final.TID)
	if err != nil {
		return "opening the thread: " + err.Error()
	}
	defer windows.CloseHandle(th)
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ|windows.PROCESS_DUP_HANDLE|windows.SYNCHRONIZE, false, l.final.PID)
	if err != nil {
		return "opening the process: " + err.Error()
	}
	defer windows.CloseHandle(proc)
	if _, err := windows.ResumeThread(th); err != nil {
		return "resume: " + err.Error()
	}
	resumed := time.Now()
	if during != nil {
		during(proc, resumed)
	}
	if ev, err := windows.WaitForSingleObject(proc, 30000); err != nil || ev != windows.WAIT_OBJECT_0 {
		return fmt.Sprintf("no exit: %d, %v", ev, err)
	}
	out, _ := io.ReadAll(io.LimitReader(l.out, 16384))
	return string(out)
}
