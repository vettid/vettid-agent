//go:build windows && runtest

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/files"
	"github.com/vettid/vettid-agent/internal/redact"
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

// testRunTimeoutOf is a test run's time limit for the seconds it asked
// for: testRunTimeout when none or more was asked.
func testRunTimeoutOf(seconds int) time.Duration {
	if seconds <= 0 || seconds >= int(testRunTimeout/time.Second) {
		return testRunTimeout
	}
	return time.Duration(seconds) * time.Second
}

// testRunAnswer is the test operation's answer.
type testRunAnswer struct {
	Slot       int    `json:"slot"`
	Started    bool   `json:"started"`
	Exited     bool   `json:"exited"`
	Exit       uint32 `json:"exit"`
	TimedOut   bool   `json:"timed_out,omitempty"`
	Stopped    bool   `json:"stopped,omitempty"`
	WaitErr    string `json:"wait_err,omitempty"`
	LinkRead   bool   `json:"link_read"`
	BecameLink bool   `json:"became_link,omitempty"`
	LinkErr    string `json:"link_err,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
	Redacted   int    `json:"redacted,omitempty"`
	Err        string `json:"err,omitempty"`
	// Outputs is the copy-back's outcome, each file's bytes sent apart
	// (testRunLines); FilesErr why none was read.
	Outputs  []testRunOutput `json:"outputs,omitempty"`
	FilesErr string          `json:"files_err,omitempty"`
	// Output (standard output) and ErrOutput (standard error) are sent
	// apart from the answer's line (testRunLines).
	Output    string `json:"-"`
	ErrOutput string `json:"-"`
}

// text is the run's standard output then its standard error, for tests
// that look for a line in either.
func (a testRunAnswer) text() string { return a.Output + a.ErrOutput }

// testRunOutput is one output's outcome.
type testRunOutput struct {
	Name     string `json:"name"`
	Copied   bool   `json:"copied"`
	Reason   string `json:"reason,omitempty"`
	Size     int64  `json:"size"`
	Redacted bool   `json:"redacted,omitempty"`
	Data     []byte `json:"-"`
}

func answerOf(o runOutcome) testRunAnswer {
	a := testRunAnswer{Slot: o.Slot, Started: o.Started, Exited: o.Exited, Exit: o.Exit, TimedOut: o.TimedOut, Stopped: o.Stopped,
		LinkRead: o.LinkRead, BecameLink: o.BecameLink, Output: string(o.Output), ErrOutput: string(o.ErrOutput), Truncated: o.Truncated, Redacted: o.Redacted}
	if o.WaitErr != nil {
		a.WaitErr = o.WaitErr.Error()
	}
	if o.LinkErr != nil {
		a.LinkErr = o.LinkErr.Error()
	}
	if o.Err != nil {
		a.Err = o.Err.Error()
	}
	for _, f := range o.Outputs {
		a.Outputs = append(a.Outputs, testRunOutput{Name: f.Name, Copied: f.Copied, Reason: f.Reason, Size: f.Size, Redacted: f.Redacted, Data: f.Data})
	}
	if o.FilesErr != nil {
		a.FilesErr = o.FilesErr.Error()
	}
	return a
}

// outChunk is how many bytes of output each "out" line carries, base64
// encoded: well within the console exchange's line bound (64 KiB).
const outChunk = 30000

// testRunLines is the answer as the console exchange's text lines: the
// answer's JSON (without the output), then standard output in
// "out <base64>" lines and standard error in "err <base64>" lines, then
// each copied output's bytes in "file <index> <base64>" lines.
func testRunLines(a testRunAnswer) []string {
	b, _ := json.Marshal(a)
	lines := []string{string(b)}
	for _, s := range []struct{ kind, text string }{{"out ", a.Output}, {"err ", a.ErrOutput}} {
		for out := []byte(s.text); len(out) > 0; {
			n := min(len(out), outChunk)
			lines = append(lines, s.kind+base64.StdEncoding.EncodeToString(out[:n]))
			out = out[n:]
		}
	}
	for i, f := range a.Outputs {
		for d := f.Data; len(d) > 0; {
			n := min(len(d), outChunk)
			lines = append(lines, fmt.Sprintf("file %d %s", i, base64.StdEncoding.EncodeToString(d[:n])))
			d = d[n:]
		}
	}
	return lines
}

// parseTestRun reads testRunLines' text (the lines joined, as Relay
// writes them) back into the answer.
func parseTestRun(text string) (testRunAnswer, error) {
	lines := strings.Split(strings.TrimRight(text, "\r\n"), "\n")
	var a testRunAnswer
	if len(lines) == 0 || json.Unmarshal([]byte(strings.TrimSpace(lines[0])), &a) != nil {
		return a, fmt.Errorf("not a test run's answer: %.200q", text)
	}
	var out, errOut strings.Builder
	for _, l := range lines[1:] {
		l = strings.TrimSpace(l)
		if rest, ok := strings.CutPrefix(l, "file "); ok {
			var i int
			var enc string
			if _, err := fmt.Sscanf(rest, "%d %s", &i, &enc); err != nil || i < 0 || i >= len(a.Outputs) {
				return a, errors.New("a file line of the answer is not one")
			}
			b, err := base64.StdEncoding.DecodeString(enc)
			if err != nil {
				return a, err
			}
			a.Outputs[i].Data = append(a.Outputs[i].Data, b...)
			continue
		}
		to := &out
		enc, ok := strings.CutPrefix(l, "out ")
		if !ok {
			to = &errOut
			enc, ok = strings.CutPrefix(l, "err ")
		}
		if !ok {
			return a, errors.New("a line of the answer is not output")
		}
		b, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			return a, err
		}
		to.Write(b)
	}
	a.Output, a.ErrOutput = out.String(), errOut.String()
	return a, nil
}

func testRun(ctx context.Context, h *serviceHost, rw io.ReadWriter, requestRead func()) {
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
		// itself from its Take until its answer is no longer kept; the
		// service's stop ends it (stopRuns).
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
	timeout := testRunTimeoutOf(req.TimeoutSeconds)
	fl := runFiles{Outputs: req.Outputs, Redact: redact.NewSet([]byte(req.Redact))}
	defer fl.Redact.Clear()
	for _, in := range req.Inputs {
		fl.Inputs = append(fl.Inputs, files.Input{Name: in.Name, Approved: in.Approved, Data: in.Data})
	}
	for _, l := range testRunLines(answerOf(ss.startRunFiles(ctx, h, req.Program, req.Args, timeout, fl))) {
		fmt.Fprintln(out, l)
	}
	out.exit(0)
}
