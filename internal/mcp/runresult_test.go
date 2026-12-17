package mcp

import (
	"bytes"
	"testing"

	"github.com/vettid/vettid-agent/internal/leash/request"
)

// TestRunResultNotShown: a run's value is never written as a tool's
// result. A Result of item.run that reaches the MCP layer (through
// leash.check_status, which the request client never allows) is zeroed
// and answered run_not_started.
func TestRunResultNotShown(t *testing.T) {
	v := []byte("run-S3cret-value")
	out := resultOut(&request.Result{Op: request.OpRun, Run: &request.RunValue{ItemID: testItem, FieldID: "pw", Value: v}})
	if !out.isError || bytes.Contains(out.body, []byte("S3cret")) || !bytes.Contains(out.body, []byte(`"code":"run_not_started"`)) ||
		!bytes.Contains(out.body, []byte(`"message":"Your vault's answer came after this call ended, so nothing was run. Try again."`)) {
		t.Errorf("answer %s (error %v)", out.body, out.isError)
	}
	if !bytes.Equal(v, make([]byte, len(v))) {
		t.Error("the value was not zeroed")
	}
}
