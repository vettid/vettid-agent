//go:build windows && runtest

package main

import (
	"context"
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
	Slot       int    `json:"slot"`
	Started    bool   `json:"started"`
	Exited     bool   `json:"exited"`
	Exit       uint32 `json:"exit"`
	TimedOut   bool   `json:"timed_out,omitempty"`
	Stopped    bool   `json:"stopped,omitempty"`
	WaitErr    string `json:"wait_err,omitempty"`
	BecameLink bool   `json:"became_link,omitempty"`
	LinkErr    string `json:"link_err,omitempty"`
	Output     string `json:"output"`
	Truncated  bool   `json:"truncated,omitempty"`
	Err        string `json:"err,omitempty"`
}

func answerOf(o runOutcome) testRunAnswer {
	a := testRunAnswer{Slot: o.Slot, Started: o.Started, Exited: o.Exited, Exit: o.Exit, TimedOut: o.TimedOut, Stopped: o.Stopped,
		BecameLink: o.BecameLink, Output: string(o.Output), Truncated: o.Truncated}
	if o.WaitErr != nil {
		a.WaitErr = o.WaitErr.Error()
	}
	if o.LinkErr != nil {
		a.LinkErr = o.LinkErr.Error()
	}
	if o.Err != nil {
		a.Err = o.Err.Error()
	}
	return a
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
			o := ss.startRun(context.Background(), h, req.Program, req.Args, testRunTimeout)
			h.Log.Info("a test run ended", "slot", o.Slot, "started", o.Started, "exit", o.Exit, "stopped", o.Stopped)
		}()
		fmt.Fprintln(out, `{"detached":true}`)
		out.exit(0)
		return
	}
	o := ss.startRun(context.Background(), h, req.Program, req.Args, testRunTimeout)
	b, _ := json.Marshal(answerOf(o))
	fmt.Fprintln(out, string(b))
	out.exit(0)
}
