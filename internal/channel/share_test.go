package channel

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

var testPlan = SharePlan{
	Runners: []string{"S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"},
	Member:  "S-1-5-21-1-2-3-1000",
}

// The request, the plan and the client's word go through as sent, and
// nothing after the plan's line is consumed.
func TestShareExchange(t *testing.T) {
	var b bytes.Buffer
	req := ShareRequest{Folder: `C:\Projects\app`, Write: true}
	if err := SendShare(&b, req); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadShare(&b); err != nil || got != req {
		t.Errorf("ReadShare: %+v %v", got, err)
	}
	b.Reset()
	if err := WriteText(&b, "a note"); err != nil {
		t.Fatal(err)
	}
	if err := WriteSharePlan(&b, testPlan); err != nil {
		t.Fatal(err)
	}
	b.WriteString("after\n")
	var out bytes.Buffer
	p, code, err := ReadSharePlan(&b, &out)
	if err != nil || code != 0 || p == nil || p.Member != testPlan.Member || p.Runners[1] != testPlan.Runners[1] {
		t.Fatalf("ReadSharePlan: %+v %d %v", p, code, err)
	}
	if out.String() != "a note\n" || b.String() != "after\n" {
		t.Errorf("text %q, left %q", out.String(), b.String())
	}
	b.Reset()
	if err := SendShareDone(&b, ShareDone{Applied: true}); err != nil {
		t.Fatal(err)
	}
	if d, err := ReadShareDone(&b); err != nil || !d.Applied {
		t.Errorf("ReadShareDone: %+v %v", d, err)
	}
}

// A refusal is text then an exit code, which the client returns with no
// plan; an exit code of 0 there is refused (it would read as a share made).
func TestShareRefusal(t *testing.T) {
	var b bytes.Buffer
	_ = WriteText(&b, "no")
	_ = WriteExit(&b, 1)
	var out bytes.Buffer
	if p, code, err := ReadSharePlan(&b, &out); p != nil || code != 1 || err != nil || out.String() != "no\n" {
		t.Errorf("refusal: %+v %d %v %q", p, code, err, out.String())
	}
	b.Reset()
	_ = WriteExit(&b, 0)
	if _, _, err := ReadSharePlan(&b, &out); !errors.Is(err, ErrBadHello) {
		t.Errorf("exit 0 before a plan: %v", err)
	}
}

// Requests and plans not of their form are refused.
func TestShareForms(t *testing.T) {
	for name, req := range map[string]ShareRequest{
		"no folder":        {},
		"write and remove": {Folder: `C:\a`, Write: true, Remove: true},
		"a long folder":    {Folder: `C:\` + strings.Repeat("a", maxShareFolder)},
	} {
		if err := SendShare(&bytes.Buffer{}, req); err == nil {
			t.Errorf("SendShare, %s: sent", name)
		}
	}
	for name, line := range map[string]string{
		"an unknown field": `{"folder":"C:\\a","extra":1}`,
		"write and remove": `{"folder":"C:\\a","write":true,"remove":true}`,
		"two values":       `{"folder":"C:\\a"} {}`,
	} {
		if _, err := ReadShare(strings.NewReader(line + "\n")); err == nil {
			t.Errorf("ReadShare, %s: read", name)
		}
	}
	for name, p := range map[string]SharePlan{
		"one runner":          {Runners: testPlan.Runners[:1], Member: testPlan.Member},
		"the same runner":     {Runners: []string{testPlan.Runners[0], testPlan.Runners[0]}, Member: testPlan.Member},
		"the member a runner": {Runners: []string{testPlan.Member, testPlan.Runners[1]}, Member: testPlan.Member},
		"not a SID":           {Runners: []string{"S-1-5-21-1-x", testPlan.Runners[1]}, Member: testPlan.Member},
		"a trailing hyphen":   {Runners: []string{"S-1-5-", testPlan.Runners[1]}, Member: testPlan.Member},
		"no member":           {Runners: testPlan.Runners},
	} {
		var b bytes.Buffer
		_ = WriteSharePlan(&b, p)
		if _, _, err := ReadSharePlan(&b, &bytes.Buffer{}); !errors.Is(err, ErrBadHello) {
			t.Errorf("plan, %s: %v", name, err)
		}
	}
	var b bytes.Buffer
	b.WriteString(`{"text":"x","plan":{"runners":[],"member":""}}` + "\n")
	if _, _, err := ReadSharePlan(&b, &bytes.Buffer{}); !errors.Is(err, ErrBadHello) {
		t.Errorf("text and plan in one line: %v", err)
	}
}
