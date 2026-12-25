//go:build runtest

package channel

import (
	"bytes"
	"encoding/json"
	"io"
)

// OpTestGit asks the service for a whole git transfer through its own
// starter (AGENT-PLAN A3.10e's tests), for an elevated administrator
// only; absent from every other build, like OpTestRun.
const OpTestGit Op = "testgit"

func init() { testOps[OpTestGit] = true }

// TestGitRequest is OpTestGit's request: git's path, the transfer, the
// stand-in value and user the vault would answer with, and for a push
// the bundle's bytes (the request's line bounds them: 64 KiB).
type TestGitRequest struct {
	Git     string `json:"git"`
	Op      string `json:"op"`
	URL     string `json:"url"`
	Branch  string `json:"branch"`
	ID      string `json:"id,omitempty"`
	User    string `json:"user"`
	Value   []byte `json:"value"`
	Bundle  []byte `json:"bundle,omitempty"`
	Seconds int    `json:"seconds,omitempty"`
}

// SendTestGit writes r as one line.
func SendTestGit(w io.Writer, r TestGitRequest) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, 10))
	return err
}

// ReadTestGit reads a client's TestGitRequest (the service's side).
func ReadTestGit(r io.Reader) (TestGitRequest, error) {
	var req TestGitRequest
	line, err := readConsoleLine(r)
	if err != nil {
		return req, err
	}
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if err := d.Decode(&req); err != nil {
		return TestGitRequest{}, ErrBadHello
	}
	return req, nil
}
