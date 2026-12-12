//go:build runtest

package channel

import (
	"bytes"
	"encoding/json"
	"io"
)

// The runtest build's operation, absent from every other build
// (scripts/check-release-binaries refuses a tagged binary): it starts a
// run in the service before any tool can (AGENT-PLAN A3.10c's tests;
// A3.8b brings the tool).

// OpTestRun asks the service to start a run of a program in a free slot,
// for an elevated administrator only.
const OpTestRun Op = "testrun"

func init() { testOps[OpTestRun] = true }

// TestRunRequest is OpTestRun's request: the program (an absolute path)
// and its arguments, and Detach, for an answer once the run has started
// instead of once it has ended.
type TestRunRequest struct {
	Program string   `json:"program"`
	Args    []string `json:"args"`
	Detach  bool     `json:"detach,omitempty"`
	// TimeoutSeconds bounds the run (0: the operation's own bound).
	TimeoutSeconds int `json:"timeout_seconds,omitempty"`
	// Inputs are handed into the run's work\in, Outputs read back from
	// its work\out, and Redact is a stand-in value their bytes are
	// redacted for (AGENT-PLAN A3.10d's tests); the request's line bounds
	// them (64 KiB).
	Inputs  []TestRunInput `json:"inputs,omitempty"`
	Outputs []string       `json:"outputs,omitempty"`
	Redact  string         `json:"redact,omitempty"`
}

// TestRunInput is one input: its name, its approved size, and its bytes.
type TestRunInput struct {
	Name     string `json:"name"`
	Approved int64  `json:"approved"`
	Data     []byte `json:"data"`
}

// SendTestRun writes r as one line.
func SendTestRun(w io.Writer, r TestRunRequest) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, 10))
	return err
}

// ReadTestRun reads a client's TestRunRequest (the service's side).
func ReadTestRun(r io.Reader) (TestRunRequest, error) {
	var req TestRunRequest
	line, err := readConsoleLine(r)
	if err != nil {
		return req, err
	}
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if err := d.Decode(&req); err != nil {
		return TestRunRequest{}, ErrBadHello
	}
	return req, nil
}
