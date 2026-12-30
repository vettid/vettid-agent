package main

import (
	"errors"
	"log/slog"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/vettid/vettid-agent/internal/runhelper"
)

type recordSink struct{ lines []string }

func (r *recordSink) Info(_ uint32, m string) error    { r.lines = append(r.lines, "I "+m); return nil }
func (r *recordSink) Warning(_ uint32, m string) error { r.lines = append(r.lines, "W "+m); return nil }
func (r *recordSink) Error(_ uint32, m string) error   { r.lines = append(r.lines, "E "+m); return nil }

// The cap cuts on a character's boundary, never inside one.
func TestCapValueUTF8(t *testing.T) {
	for _, v := range []string{
		strings.Repeat("a", maxLogValue-1) + "é",  // é straddles the cap
		strings.Repeat("a", maxLogValue-2) + "€x", // a 3-byte rune across it
		strings.Repeat("ü", 40),
		strings.Repeat("a", maxLogValue),
	} {
		c := capValue(v)
		if !utf8.ValidString(c) {
			t.Fatalf("capValue(%q) = %q, not valid UTF-8", v, c)
		}
		body := strings.TrimSuffix(c, "...")
		if len(body) > maxLogValue || !strings.HasPrefix(v, body) {
			t.Fatalf("capValue(%q) = %q", v, c)
		}
		if len(v) <= maxLogValue && c != v {
			t.Fatalf("capValue cut %q", v)
		}
	}
}

// The Event Log's line for each refusal: the code's fixed text; for 103
// also the privileges' names.
func TestRefusalMessage(t *testing.T) {
	m := refusalMessage(103, []string{"SeImpersonatePrivilege", "SeCreateGlobalPrivilege"})
	if m != "the service refuses to run: "+serviceRefusalText(103)+": SeImpersonatePrivilege, SeCreateGlobalPrivilege" {
		t.Fatalf("103: %q", m)
	}
	if m := refusalMessage(104, []string{"ignored"}); m != "the service refuses to run: "+serviceRefusalText(104) {
		t.Fatalf("104: %q", m)
	}
	sink := &recordSink{}
	slog.New(&eventLogHandler{sink: sink, name: "work"}).Error(refusalMessage(103, []string{"SeTcbPrivilege"}), "code", uint32(103))
	if len(sink.lines) != 1 || sink.lines[0] != "E pairing work: the service refuses to run: "+serviceRefusalText(103)+": SeTcbPrivilege code=103" {
		t.Fatalf("logged %q", sink.lines)
	}
}

// The Event Log gets the pairing's name, the message and the allowed
// attributes only: never an error's text, a grant, a path or a SID.
func TestEventLogHandlerAllowlist(t *testing.T) {
	sink := &recordSink{}
	log := slog.New(&eventLogHandler{sink: sink, name: "work"})
	secretish := `\\.\pipe\vettid-agent-work-0123456789abcdef0123456789abcdef S-1-5-21-1-2-3-1001 C:\ProgramData\VettID\agent\work`
	log.Warn("the MCP session ended", "err", errors.New(secretish), "grant", "g-123", "code", "session_required")
	log.With("err", secretish).Info("tool call", "tool", "leash.list_available", "outcome", "ok")
	log.Info("long", "code", strings.Repeat("x", 100))
	log.Error("the service refuses to run: x", "code", uint32(111), "path", secretish)
	log.Debug("not logged", "op", "mcp")
	want := []string{
		"W pairing work: the MCP session ended code=session_required",
		"I pairing work: tool call tool=leash.list_available outcome=ok",
		"I pairing work: long code=" + strings.Repeat("x", maxLogValue) + "...",
		"E pairing work: the service refuses to run: x code=111",
	}
	if strings.Join(sink.lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("logged:\n%s\nwant:\n%s", strings.Join(sink.lines, "\n"), strings.Join(want, "\n"))
	}
	for _, l := range sink.lines {
		for _, never := range []string{"pipe", "S-1-5-21", "ProgramData", "g-123"} {
			if strings.Contains(l, never) {
				t.Fatalf("%q holds %q", l, never)
			}
		}
	}
}

// The administrator finding's lines pass on the run's request id, slot
// and count as the service's log writes them, and nothing else; a value
// that fails its check is left out. Another message with the
// same keys, or the keys given by With, pass on none of them.
func TestEventLogHandlerRunStoppedAdmin(t *testing.T) {
	sink := &recordSink{}
	log := slog.New(&eventLogHandler{sink: sink, name: "work"})
	const id = "01JB2Z6V9K3M4N5P6Q7R8S9XY0"
	log.Warn(msgRunEndedAdmin, "request_id", id, "slot", 1, "processes", 3, "end_confirmed", true, "started", true, "value", "S3cret")
	log.Warn(msgRunEndUnconfirmedAdmin, "request_id", "", "slot", 2, "processes", -1)
	log.Warn(msgRunEndedAdmin, "request_id", `C:\ProgramData\VettID`, "slot", "S3cret", "processes", "x")
	log.Warn(msgRunEndedAdmin, "request_id", "81JB2Z6V9K3M4N5P6Q7R8S9XY0", "slot", 1, "processes", 0)
	log.Warn(msgRunEndedAdmin, "request_id", "01jb2z6v9k3m4n5p6q7r8s9xy0", "slot", 1, "processes", 0)
	log.Warn(msgRunEndedAdmin, "request_id", "01JB2Z6V9K3M4N5P6Q7R8S9XYU", "slot", 1, "processes", 0)
	log.With("request_id", id, "slot", 1).Warn("tool call", "request_id", id, "processes", 3, "outcome", "ok")
	log.Info("agent.request: a run's late outcome was handed to its run", "id", id, "request_id", id)
	log.With("request_id", id, "processes", 3).Warn(msgRunEndedAdmin, "slot", 1)
	want := []string{
		"W pairing work: " + msgRunEndedAdmin + " request_id=" + id + " slot=1 processes=3",
		"W pairing work: " + msgRunEndUnconfirmedAdmin + " slot=2 processes=-1",
		"W pairing work: " + msgRunEndedAdmin,
		"W pairing work: " + msgRunEndedAdmin + " slot=1 processes=0",
		"W pairing work: " + msgRunEndedAdmin + " slot=1 processes=0",
		"W pairing work: " + msgRunEndedAdmin + " slot=1 processes=0",
		"W pairing work: tool call outcome=ok",
		"I pairing work: agent.request: a run's late outcome was handed to its run",
		"W pairing work: " + msgRunEndedAdmin + " slot=1",
	}
	got, w := strings.Join(sink.lines, string(rune(10))), strings.Join(want, string(rune(10)))
	if got != w {
		t.Fatalf("logged:%c%s%cwant:%c%s", 10, got, 10, 10, w)
	}
}

// The run helper's lines for a run whose end could not be shown pass on
// each of their result words through the service's log, and never an
// error's text.
func TestEventLogHandlerRunEndResults(t *testing.T) {
	for _, msg := range []string{runhelper.MsgRunNotKilled, runhelper.MsgRunNotEnded} {
		for _, w := range runhelper.EndResults {
			sink := &recordSink{}
			log := slog.New(&eventLogHandler{sink: sink, name: "work"})
			log.Warn(msg, "code", runhelper.CodeHiddenPath, "result", w, "error", "open /sys/fs/cgroup/x: EIO")
			want := "W pairing work: " + msg + " code=" + runhelper.CodeHiddenPath + " result=" + w
			if len(sink.lines) != 1 || sink.lines[0] != want {
				t.Errorf("logged %q, want %q", sink.lines, want)
			}
		}
	}
}
