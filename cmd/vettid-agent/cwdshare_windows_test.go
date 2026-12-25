package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/launcher"
	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/runstart"
)

// writeShares writes a record of shares, in its own form, into dir.
func writeShares(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "shares.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestShareFor: a member-folder cwd starts only in a finished share of
// the pairing that holds it, element by element with case kept, the
// drive letter aside (AGENT-PLAN §4.9, step 4): one that holds it but
// for case is "Folder name differs in capitals". A read-only entry under
// a share with write is refused with the §11 text naming the entry, the
// shared folder and the pairing (step 5). The launcher's folder must be
// in the deeper of the entry and the share.
func TestShareFor(t *testing.T) {
	dir := t.TempDir()
	ss := &serviceSlots{n: "work", dir: dir}
	writeShares(t, dir, `{"shares":[`+
		`{"folder":"C:\\m\\rw","write":true,"state":"final"},`+
		`{"folder":"C:\\m\\ro","write":false,"state":"final"},`+
		`{"folder":"C:\\m\\Cs","write":false,"state":"final"},`+
		`{"folder":"C:\\m\\half","write":false,"state":"pending"},`+
		`{"folder":"C:\\m\\going","write":false,"state":"removing"}]}`)
	for _, tc := range []struct {
		cwd    string
		entry  request.CatalogFolder
		within string
		text   string
	}{
		{`C:\m\rw\src`, request.CatalogFolder{Path: `C:\m\rw`, Write: true}, `C:\m\rw`, ""},
		{`c:\m\ro\src`, request.CatalogFolder{Path: `c:\m\ro\src`}, `c:\m\ro\src`, ""},
		{`C:\m\ro\src`, request.CatalogFolder{Path: `C:\m`, Write: true}, `C:\m\ro`, ""},
		{`C:\m\rw\src`, request.CatalogFolder{Path: `C:\m\rw\src`}, "",
			fmt.Sprintf(TextCwdReadOnly, `C:\m\rw\src`, `C:\m\rw`, "work")},
		{`C:\m\rw\src`, request.CatalogFolder{Path: `C:\m`}, "",
			fmt.Sprintf(TextCwdReadOnly, `C:\m`, `C:\m\rw`, "work")},
		{`C:\M\RO\src`, request.CatalogFolder{Path: `C:\M\RO\src`}, "", TextCwdCase},
		{`C:\m\cs`, request.CatalogFolder{Path: `C:\m\cs`}, "", TextCwdCase},
		{`C:\m\Cs`, request.CatalogFolder{Path: `C:\m\Cs`}, `C:\m\Cs`, ""},
		{`C:\m\half`, request.CatalogFolder{Path: `C:\m\half`}, "", request.TextCwdNotShared},
		{`C:\m\going\x`, request.CatalogFolder{Path: `C:\m\going`}, "", request.TextCwdNotShared},
		{`C:\m\rwx`, request.CatalogFolder{Path: `C:\m\rwx`, Write: true}, "", request.TextCwdNotShared},
		{`C:\m`, request.CatalogFolder{Path: `C:\m`, Write: true}, "", request.TextCwdNotShared},
	} {
		within, shared, err := ss.shareFor(&memberCwd{path: tc.cwd, entry: tc.entry})
		var ce *cwdRefused
		switch {
		case tc.text == "" && (err != nil || within != tc.within || shared == ""):
			t.Errorf("%s: %q %q %v, want within %q", tc.cwd, within, shared, err, tc.within)
		case tc.text != "" && (!errors.As(err, &ce) || ce.text != tc.text || ce.code != ""):
			t.Errorf("%s: %v, want cwd_not_allowed %q", tc.cwd, err, tc.text)
		}
	}
	// No record at all: not shared.
	os.Remove(filepath.Join(dir, "shares.json"))
	var ce *cwdRefused
	if _, _, err := ss.shareFor(&memberCwd{path: `C:\m\rw`, entry: request.CatalogFolder{Path: `C:\m\rw`, Write: true}}); !errors.As(err, &ce) || ce.text != request.TextCwdNotShared {
		t.Errorf("no record: %v", err)
	}
	// A record that can't be read, or in which two shares hold the cwd
	// with case: run_failed, "Shared folders not readable", the log
	// saying which (TestRefusalLogsCause).
	for _, body := range []string{
		`{"shares":[{"folder":"C:\\m\\rw","state":"final"}]}`,
		`{"shares":[{"folder":"C:\\m","write":false,"state":"final"},{"folder":"C:\\m\\rw","write":false,"state":"final"}]}`,
	} {
		writeShares(t, dir, body)
		_, _, err := ss.shareFor(&memberCwd{path: `C:\m\rw`, entry: request.CatalogFolder{Path: `C:\m\rw`, Write: true}})
		if !errors.As(err, &ce) || ce.code != "run_failed" || ce.text != TextSharesUnreadable {
			t.Errorf("record %q: %v", body, err)
		}
		if err != nil && !strings.Contains(err.Error(), "the record of shared folders: ") {
			t.Errorf("record %q: the reason %q does not name the record", body, err)
		}
	}
}

// TestRefusalLogsCause: a run refused for its working folder is answered
// with the member's text; the console log holds the reason, and the
// Event Log, which drops every error's text, a fixed cause with no path.
func TestRefusalLogsCause(t *testing.T) {
	var buf bytes.Buffer
	tr := &toolRuns{log: slog.New(slog.NewTextHandler(&buf, nil))}
	cause := fmt.Errorf("the record of shared folders: %w", errors.New(`not of its form at C:\m\proj`))
	err := tr.refusal(sharesUnreadable("shares_unreadable", cause))
	if code, text := codeOf(err); code != "run_failed" || text != TextSharesUnreadable {
		t.Errorf("answer %q %q", code, text)
	}
	if !strings.Contains(buf.String(), "the record of shared folders: not of its form") || !strings.Contains(buf.String(), "refusal=cwd_shares_unreadable") {
		t.Errorf("log: %s", buf.String())
	}
	sink := &recordSink{}
	tr = &toolRuns{log: slog.New(&eventLogHandler{sink: sink, name: "work"})}
	tr.refusal(sharesUnreadable("shares_unreadable", cause))
	re := &runstart.Error{Step: runstart.StepCwdCase, Err: errors.New(`C:\m\rw`)}
	tr.refusal((&serviceSlots{n: "work"}).cwdStepRefused(preparedRun{shared: `C:\m`, spec: runstart.Spec{CwdEntry: `C:\m\rw`}}, re, re))
	want := "W pairing work: a run was refused refusal=cwd_shares_unreadable\nW pairing work: a run was refused refusal=cwd_step_cwd_case"
	if got := strings.Join(sink.lines, "\n"); got != want {
		t.Errorf("Event Log:\n%s\nwant:\n%s", got, want)
	}
}

// TestCwdStepRefused: for a member-folder run, a refusal at the working
// folder's steps gets AGENT-PLAN §4.9's code and text: the open or the
// path refused, run_failed "Folder not openable"; outside the entry or
// the share, the working-folder text; in one only but for case, "Folder
// name differs in capitals"; write in a read-only folder, the read-only
// text naming the entry and the share. For a work/ run, or another step
// (the launcher's report among them), or a run already started, it is
// left as it is.
func TestCwdStepRefused(t *testing.T) {
	ss := &serviceSlots{n: "work"}
	member := preparedRun{shared: `C:\m`, spec: runstart.Spec{CwdEntry: `C:\m\rw`}}
	for _, tc := range []struct {
		pr   preparedRun
		step string
		code string
		text string
	}{
		{member, launcher.StepCwd, "run_failed", TextCwdNotOpenable},
		{member, runstart.StepCwdOutside, "cwd_not_allowed", request.TextCwdNotShared},
		{member, runstart.StepCwdCase, "cwd_not_allowed", TextCwdCase},
		{member, runstart.StepReadOnlyWrite, "cwd_not_allowed", fmt.Sprintf(TextCwdReadOnly, `C:\m\rw`, `C:\m`, "work")},
		{member, launcher.StepImage, "", ""},
		{member, runstart.StepLauncherReport, "", ""},
		{preparedRun{}, launcher.StepCwd, "", ""},
		{preparedRun{}, runstart.StepReadOnlyWrite, "", ""},
	} {
		re := &runstart.Error{Step: tc.step, Err: errors.New("x")}
		got := ss.cwdStepRefused(tc.pr, re, re)
		var ce *cwdRefused
		switch {
		case tc.text == "" && got != error(re):
			t.Errorf("%s (%q): %v, want it as it is", tc.step, tc.pr.shared, got)
		case tc.text != "" && (!errors.As(got, &ce) || ce.text != tc.text || !errors.As(got, &re)):
			t.Errorf("%s: %v, want %q", tc.step, got, tc.text)
		}
		if code, _ := codeOf((&toolRuns{log: slog.New(slog.NewTextHandler(io.Discard, nil))}).refusal(got)); tc.text != "" && code != tc.code {
			t.Errorf("%s: code %q, want %q", tc.step, code, tc.code)
		}
	}
	started := &runstart.Error{Step: launcher.StepCwd, Started: true}
	if ss.cwdStepRefused(member, started, started) != error(started) {
		t.Error("a started run's refusal was changed")
	}
}
