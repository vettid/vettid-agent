//go:build windows

package runslots

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/runfolders"
	"github.com/vettid/vettid-agent/internal/runstart"
)

// A panic's value is never shown: the slot's reason (which status
// shows) and the log name its type only; the log has it once for each
// panic, with where it happened.
func TestPanicValueNotShown(t *testing.T) {
	const value = "a-value-that-must-not-show"
	var buf bytes.Buffer
	c := config(t)
	c.Log = slog.New(slog.NewTextHandler(&buf, nil))
	s := open(t, c)
	orig := endRun
	t.Cleanup(func() { endRun = orig })
	endRun = func(*runstart.Run) (runstart.EndResult, error) { panic(value) }
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Done(&runstart.Run{}, nil); err == nil || strings.Contains(err.Error(), value) {
		t.Fatalf("Done: %v", err)
	}
	st := wantState(t, s, 1, OutOfUse)
	if strings.Contains(st.Reason, value) || !strings.Contains(st.Reason, "(string)") {
		t.Errorf("the slot's reason: %q", st.Reason)
	}
	// Tidy's end panics too: logged, with the reason as before.
	if st := s.Tidy()[0]; st.State != OutOfUse || strings.Contains(st.Reason, value) {
		t.Errorf("after Tidy: %v %q", st.State, st.Reason)
	}
	// The work after an end.
	endRun = func(*runstart.Run) (runstart.EndResult, error) {
		return runstart.EndResult{JobEmpty: true, JobEnded: true}, nil
	}
	s.Tidy()
	l, err = s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	l.AfterEnd(func(*runfolders.Run) { panic(errors.New(value)) })
	if _, err := l.Done(&runstart.Run{}, nil); err == nil || strings.Contains(err.Error(), value) {
		t.Fatalf("Done with AfterEnd: %v", err)
	}
	log := buf.String()
	if strings.Contains(log, value) {
		t.Fatalf("the log has the panic's value:\n%s", log)
	}
	if n := strings.Count(log, "panicked"); n != 3 {
		t.Errorf("%d panics logged; want 3 (Done's end, Tidy's end, the work after an end):\n%s", n, log)
	}
	if !strings.Contains(log, "panic=string") || !strings.Contains(log, "panic=*errors.errorString") || !strings.Contains(log, "panicvalue_windows_test.go:") {
		t.Errorf("the log lacks a type or the place:\n%s", log)
	}
}
