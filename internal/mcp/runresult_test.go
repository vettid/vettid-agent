package mcp

import (
	"bytes"
	"testing"

	"github.com/vettid/vettid-agent/internal/leash/request"
)

// TestRunResultNotShown: a run's value is never written as a tool's
// result. Until the service runs programs with it, a Result of item.run
// that reaches the MCP layer (leash.check_status) is zeroed and answered
// as an error.
func TestRunResultNotShown(t *testing.T) {
	v := []byte("run-S3cret-value")
	out := resultOut(&request.Result{Op: request.OpRun, Run: &request.RunValue{ItemID: testItem, FieldID: "pw", Value: v}})
	if !out.isError || bytes.Contains(out.body, []byte("S3cret")) {
		t.Errorf("answer %s (error %v)", out.body, out.isError)
	}
	if !bytes.Equal(v, make([]byte, len(v))) {
		t.Error("the value was not zeroed")
	}
}
