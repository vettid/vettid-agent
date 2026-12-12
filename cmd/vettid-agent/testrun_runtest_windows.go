//go:build windows && runtest

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
)

// The runtest build's test operation (channel.OpTestRun): it starts a run
// in the service before any tool can (A3.8b brings the tool), for the
// end-to-end tests of runs and the stop rule. Absent from every other
// build.

func init() {
	// The kept answer's time, shortened so the stop rule's test ends in
	// seconds; 10 minutes in every other build.
	answerKept = 15 * time.Second
	testOpHandlers[channel.OpTestRun] = testRun
}

// testRunTimeout bounds a test run.
const testRunTimeout = 2 * time.Minute

// testRunAnswer is the test operation's answer, one line of JSON.
type testRunAnswer struct {
	Slot    int    `json:"slot"`
	Started bool   `json:"started"`
	Exit    uint32 `json:"exit"`
	Exited  bool   `json:"exited"`
	Output  string `json:"output"`
	Err     string `json:"err,omitempty"`
}

func testRun(h *serviceHost, rw io.ReadWriter, requestRead func()) {
	out := &consoleWriter{w: rw}
	req, err := channel.ReadTestRun(rw)
	if err != nil {
		fmt.Fprintln(out, "The request could not be read.")
		out.exit(1)
		return
	}
	requestRead()
	ss, ok := h.runs.(*serviceSlots)
	if !ok {
		fmt.Fprintln(out, "The service holds no run slots.")
		out.exit(1)
		return
	}
	if req.Detach {
		// Held across the hand-over to the run, which holds the service
		// itself from its Take until its answer is no longer kept.
		h.Hold()
		go func() {
			defer h.Release()
			o := ss.startRun(h, req.Program, req.Args, testRunTimeout)
			h.Log.Info("a test run ended", "slot", o.Slot, "started", o.Started, "exit", o.Exit)
		}()
		fmt.Fprintln(out, `{"detached":true}`)
		out.exit(0)
		return
	}
	o := ss.startRun(h, req.Program, req.Args, testRunTimeout)
	a := testRunAnswer{Slot: o.Slot, Started: o.Started, Exit: o.Exit, Exited: o.Exited, Output: string(o.Output)}
	if o.Err != nil {
		a.Err = o.Err.Error()
	}
	b, _ := json.Marshal(a)
	fmt.Fprintln(out, string(b))
	out.exit(0)
}
