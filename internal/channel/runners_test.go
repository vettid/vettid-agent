package channel

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// The runners op's line: what SendRunners writes ReadRunners reads back,
// with nothing after the line consumed; anything else is refused.
func TestRunnersLine(t *testing.T) {
	pws := [][]byte{[]byte("Aa1!-first"), []byte("Bb2@-second")}
	var b bytes.Buffer
	if err := SendRunners(&b, RunnersRequest{Runners: pws}); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b.Bytes(), pws[0]) || bytes.Contains(b.Bytes(), pws[1]) {
		t.Error("the line holds a password unencoded")
	}
	b.WriteString("after")
	req, err := ReadRunners(&b)
	if err != nil || len(req.Runners) != 2 || !bytes.Equal(req.Runners[0], pws[0]) || !bytes.Equal(req.Runners[1], pws[1]) {
		t.Fatalf("ReadRunners: %d passwords, %v", len(req.Runners), err)
	}
	if b.String() != "after" {
		t.Errorf("ReadRunners consumed past its line: %q left", b.String())
	}
	var empty bytes.Buffer
	if err := SendRunners(&empty, RunnersRequest{}); err != nil {
		t.Fatal(err)
	}
	if req, err := ReadRunners(&empty); err != nil || len(req.Runners) != 0 {
		t.Errorf("no passwords: %v, %v", req.Runners, err)
	}
	for _, bad := range []string{
		"",
		"no newline",
		"{}\n",
		`{"runners":[]}` + " \n",
		`{"runners":["QQ=="]` + "\n",
		`{"runners":"QQ=="}` + "\n",
		`{"runners":["QQ==",]}` + "\n",
		`{"runners":[,"QQ=="]}` + "\n",
		`{"runners":["QQ==""QQ=="]}` + "\n",
		`{"runners":["not base64!"]}` + "\n",
		`{"runners":["QQ=="` + "\n",
		`{"runners":["QQ==","QQ==","QQ==","QQ==","QQ=="]}` + "\n",
		`{"runners":["` + strings.Repeat("Q", maxRunnersLine) + `"]}` + "\n",
		` {"runners":[]}` + "\n",
	} {
		if req, err := ReadRunners(strings.NewReader(bad)); !errors.Is(err, ErrBadRunners) || req.Runners != nil {
			t.Errorf("ReadRunners(%.40q): %d passwords, %v", bad, len(req.Runners), err)
		}
	}
	if err := SendRunners(&b, RunnersRequest{Runners: make([][]byte, maxRunners+1)}); err == nil {
		t.Error("SendRunners with too many passwords: no error")
	}
	if err := SendRunners(&b, RunnersRequest{Runners: [][]byte{make([]byte, maxRunnersLine)}}); err == nil {
		t.Error("SendRunners with an overlong line: no error")
	}
}

// An upgrade's request also carries tasks_restored, read back as sent; a
// plain one reads back without it.
func TestRunnersLineRestored(t *testing.T) {
	pws := [][]byte{[]byte("Aa1!-first"), []byte("Bb2@-second")}
	for _, restored := range []bool{false, true} {
		var b bytes.Buffer
		if err := SendRunners(&b, RunnersRequest{Runners: pws, TasksRestored: restored}); err != nil {
			t.Fatal(err)
		}
		req, err := ReadRunners(&b)
		if err != nil || len(req.Runners) != 2 || req.TasksRestored != restored {
			t.Errorf("restored %v: %d passwords, restored %v, %v", restored, len(req.Runners), req.TasksRestored, err)
		}
	}
	for _, bad := range []string{
		`{"runners":["QQ=="],"tasks_restored":false}` + "\n",
		`{"runners":["QQ=="],"tasks_restored":true,}` + "\n",
		`{"runners":["QQ=="]],"tasks_restored":true}` + "\n",
	} {
		if _, err := ReadRunners(strings.NewReader(bad)); !errors.Is(err, ErrBadRunners) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
