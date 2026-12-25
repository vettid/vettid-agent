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

// TestShareFor: a member-folder cwd starts only in a final share of the
// pairing that holds it; a read-only entry under a share with write is
// refused with the §11 text naming the shared folder and the pairing;
// the launcher's folder must be in the deeper of the entry and the share.
func TestShareFor(t *testing.T) {
	dir := t.TempDir()
	ss := &serviceSlots{n: "work", dir: dir}
	writeShares(t, dir, `{"shares":[`+
		`{"folder":"C:\\m\\rw","write":true,"state":"final"},`+
		`{"folder":"C:\\m\\ro","write":false,"state":"final"},`+
		`{"folder":"C:\\m\\half","write":false,"state":"pending"},`+
		`{"folder":"C:\\m\\going","write":false,"state":"removing"}]}`)
	for _, tc := range []struct {
		cwd    string
		entry  request.CatalogFolder
		within string
		text   string
	}{
		{`C:\m\rw\src`, request.CatalogFolder{Path: `C:\m\rw`, Write: true}, `C:\m\rw`, ""},
		{`C:\M\RO\src`, request.CatalogFolder{Path: `C:\m\ro\src`}, `C:\m\ro\src`, ""},
		{`C:\m\ro\src`, request.CatalogFolder{Path: `C:\m`, Write: true}, `C:\m\ro`, ""},
		{`C:\m\rw\src`, request.CatalogFolder{Path: `C:\m\rw`}, "",
			fmt.Sprintf(TextCwdReadOnly, `C:\m\rw`, "work")},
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
		case tc.text != "" && (!errors.As(err, &ce) || ce.text != tc.text):
			t.Errorf("%s: %v, want %q", tc.cwd, err, tc.text)
		}
	}
	// A record that can't be read starts no run in a shared folder; nor
	// does none at all. The member is told the folder is not shared; the
	// log says what it was (TestRefusalLogsCause).
	for _, body := range []string{`{"shares":[{"folder":"C:\\m\\rw","state":"final"}]}`, ""} {
		if body == "" {
			os.Remove(filepath.Join(dir, "shares.json"))
		} else {
			writeShares(t, dir, body)
		}
		var ce *cwdRefused
		_, _, err := ss.shareFor(&memberCwd{path: `C:\m\rw`, entry: request.CatalogFolder{Path: `C:\m\rw`, Write: true}})
		if !errors.As(err, &ce) || ce.text != request.TextCwdNotShared {
			t.Errorf("record %q: %v", body, err)
		}
		if body != "" && !strings.Contains(err.Error(), "the record of shared folders: ") {
			t.Errorf("record %q: the reason %q does not name the record", body, err)
		}
	}
}

// TestRefusalLogsCause: a run refused for its working folder is answered
// with the member's text, and the log line holds the reason under it: a
// record of shared folders that can't be read is said so there.
func TestRefusalLogsCause(t *testing.T) {
	var buf bytes.Buffer
	tr := &toolRuns{log: slog.New(slog.NewTextHandler(&buf, nil))}
	err := tr.refusal(cwdNotShared(fmt.Errorf("the record of shared folders: %w", errors.New("not of its form"))))
	if code, text := codeOf(err); code != "cwd_not_allowed" || text != request.TextCwdNotShared {
		t.Errorf("answer %q %q", code, text)
	}
	if !strings.Contains(buf.String(), "the record of shared folders: not of its form") {
		t.Errorf("log: %s", buf.String())
	}
}

// TestCwdStepRefused: for a member-folder run, a refusal at the working
// folder's steps is cwd_not_allowed; for a work/ run, or another step, or
// a run already started, it is left as it is.
func TestCwdStepRefused(t *testing.T) {
	ss := &serviceSlots{n: "work"}
	member := preparedRun{shared: `C:\m\rw`}
	for _, tc := range []struct {
		pr   preparedRun
		step string
		text string
	}{
		{member, launcher.StepCwd, request.TextCwdNotShared},
		{member, runstart.StepCwdOutside, request.TextCwdNotShared},
		{member, runstart.StepReadOnlyWrite, fmt.Sprintf(TextCwdReadOnly, `C:\m\rw`, "work")},
		{member, launcher.StepImage, ""},
		{preparedRun{}, launcher.StepCwd, ""},
		{preparedRun{}, runstart.StepReadOnlyWrite, ""},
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
		if code, _ := codeOf((&toolRuns{log: slog.New(slog.NewTextHandler(io.Discard, nil))}).refusal(got)); tc.text != "" && code != "cwd_not_allowed" {
			t.Errorf("%s: code %q", tc.step, code)
		}
	}
	started := &runstart.Error{Step: launcher.StepCwd, Started: true}
	if ss.cwdStepRefused(member, started, started) != error(started) {
		t.Error("a started run's refusal was changed")
	}
}
