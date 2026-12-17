//go:build windows && runtest

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/files"
)

// realRunFiles: files handed in and out of a real run as a slot's runner
// (AGENT-PLAN A3.10d). The run reads its input from work\in and cannot
// change it or add to it; its outputs come back, one holding the
// stand-in secret redacted and listed, one never written reported
// missing. A run that leaves hard links or a junction among its outputs
// gets nothing read for them (link). A run turns work\out itself into a
// mount point to the state's folder (measured: write-data alone does
// it), and nothing is read through it (link). Whether the runner can
// make a hard link to a state file is measured and logged (so far it is
// refused for access); either way nothing is read through it. The
// service and its slots are intact after. cmd is cmd.exe's final path;
// the run's current directory is its work folder.
func realRunFiles(t *testing.T, in *installed, cmd string) {
	const stand = "STANDIN-secret-value-0451"
	input := []byte("handed-in-bytes\r\n")
	text, code := sendTestRun(t, in.n, channel.TestRunRequest{Program: cmd,
		Args: []string{"/d", "/c", `type in\in.txt` +
			` & ((echo x>>in\in.txt) 2>nul && echo IN-CHANGED || echo IN-UNCHANGED)` +
			` & ((echo y>in\new.txt) 2>nul && echo IN-ADDED || echo IN-NOT-ADDED)` +
			` & copy /y in\in.txt out\copy.txt >nul` +
			` & echo token=` + stand + `>out\secret.txt` +
			` & echo out=` + stand + ` & echo err=` + stand + ` 1>&2`},
		Inputs:  []channel.TestRunInput{{Name: "in.txt", Approved: int64(len(input)), Data: input}},
		Outputs: []string{"copy.txt", "secret.txt", "never.txt"},
		Redact:  stand,
	})
	if strings.Contains(text, stand) {
		t.Error("the stand-in secret is in the test run's answer")
	}
	a := runAnswer(t, "a run with files", text, code)
	t.Logf("a run with files: exit %d, output %q, files_err %q", a.Exit, a.text(), a.FilesErr)
	if !a.Exited || a.Exit != 0 || !strings.Contains(a.text(), "handed-in-bytes") {
		t.Errorf("the run did not read its input: %+v", a)
	}
	if !strings.Contains(a.text(), "IN-UNCHANGED") || !strings.Contains(a.text(), "IN-NOT-ADDED") {
		t.Errorf("work\\in is not read-only to the program: %q", a.text())
	}
	want := map[string]struct {
		copied   bool
		reason   string
		redacted bool
	}{"copy.txt": {true, "", false}, "secret.txt": {true, "", true}, "never.txt": {false, files.ReasonMissing, false}}
	if len(a.Outputs) != len(want) {
		t.Fatalf("outputs: %+v (%s)", a.Outputs, a.FilesErr)
	}
	for _, o := range a.Outputs {
		w := want[o.Name]
		if o.Copied != w.copied || o.Reason != w.reason || o.Redacted != w.redacted || o.Size != int64(len(o.Data)) {
			t.Errorf("output %s: %+v", o.Name, o)
		}
	}
	if !bytes.Equal(a.Outputs[0].Data, input) {
		t.Errorf("copy.txt: %q, want the input", a.Outputs[0].Data)
	}
	if s := string(a.Outputs[1].Data); strings.Contains(s, stand) || !strings.Contains(s, "token=[REDACTED]") {
		t.Errorf("secret.txt: %q", s)
	}
	// Standard output and standard error are redacted too, and the answer
	// counts the two replacements.
	if !strings.Contains(a.Output, "out=[REDACTED]") || !strings.Contains(a.ErrOutput, "err=[REDACTED]") || a.Redacted != 2 {
		t.Errorf("the streams: redacted %d, output %q, standard error %q", a.Redacted, a.Output, a.ErrOutput)
	}

	// Links among the outputs: a pair of hard links to one file (count
	// 2), a junction to the service's state folder, and a hard link to a
	// state file. Each command's outcome is checked: the pair and the
	// junction must be made; the hard link to the state file is a
	// measurement (the runner needs write-attributes on the file to make
	// it, which the state's list does not give it): made, it is link; not
	// made, it must be refused for access, and is missing. No quotes on the
	// command line: Go escapes a quote as \", which cmd does not read, so
	// the state's path must hold no space.
	if strings.ContainsAny(in.stateDir, " \"") {
		t.Fatalf("the state folder's path %q holds a space or a quote", in.stateDir)
	}
	runnersDir := in.stateDir + `\runners`
	text, code = sendTestRun(t, in.n, channel.TestRunRequest{Program: cmd,
		Args: []string{"/d", "/c", `echo one>out\a.txt` +
			` & mklink /H out\b.txt out\a.txt` +
			` & mklink /J out\j ` + in.stateDir +
			` & mklink /H out\h.txt ` + runnersDir + `\passwords`},
		Outputs: []string{"a.txt", "b.txt", "j", "h.txt"},
		Redact:  stand,
	})
	a = runAnswer(t, "a run leaving links", text, code)
	t.Logf("a run leaving links: output %q", a.text())
	if !strings.Contains(a.text(), `Hardlink created for out\b.txt`) || !strings.Contains(a.text(), `Junction created for out\j`) {
		t.Errorf("the run could not make the hard link pair or the junction, so those cases are not tested: %q", a.text())
	}
	if strings.Contains(a.text(), "syntax of the command is incorrect") {
		t.Errorf("a link command was not understood: %q", a.text())
	}
	stateLink := strings.Contains(a.text(), `Hardlink created for out\h.txt`)
	if !stateLink && !strings.Contains(a.text(), "Access is denied") {
		t.Errorf("the hard link to the state file was neither made nor refused for access: %q", a.text())
	}
	t.Logf("a hard link to the state file made by the runner: %v", stateLink)
	for _, o := range a.Outputs {
		bad := o.Copied || o.Data != nil
		switch o.Name {
		case "h.txt":
			// Made, it is link (two names); not made, missing.
			want := files.ReasonMissing
			if stateLink {
				want = files.ReasonLink
			}
			bad = bad || o.Reason != want
		default:
			bad = bad || o.Reason != files.ReasonLink
		}
		if bad {
			t.Errorf("output %s left as a link: %+v", o.Name, o)
		}
	}
	if len(a.Outputs) != 4 {
		t.Errorf("outputs of the links run: %+v (%s)", a.Outputs, a.FilesErr)
	}

	// work\out itself turned into a mount point to the state's runners
	// folder: the runner cannot delete work\out (its list gives the run no
	// delete), but sets a mount point on the existing empty folder with
	// write-data alone (FSCTL_SET_REPARSE_POINT; measured). It must be
	// made, so the case is tested; nothing is read and every output is
	// link.
	helper := buildSetReparse(t)
	text, code = sendTestRun(t, in.n, channel.TestRunRequest{Program: helper,
		Args:    []string{"out", runnersDir},
		Outputs: []string{"passwords", "other"},
		Redact:  stand,
	})
	a = runAnswer(t, "a run turning work\\out into a mount point", text, code)
	t.Logf("work\\out turned into a mount point by the runner: output %q", a.text())
	if !strings.Contains(a.text(), "REPARSE-SET") {
		t.Errorf("the runner did not make work\\out a mount point, so the case is not tested: %+v", a)
	}
	if len(a.Outputs) != 2 {
		t.Errorf("outputs with work\\out a mount point: %+v (%s)", a.Outputs, a.FilesErr)
	}
	for _, o := range a.Outputs {
		if o.Copied || o.Reason != files.ReasonLink || o.Data != nil {
			t.Errorf("output %s with work\\out a mount point: %+v", o.Name, o)
		}
	}
	b, _ := json.Marshal(a.Outputs)
	if bytes.Contains(b, []byte(`"copied":true`)) {
		t.Errorf("an output copied through the mount point: %s", b)
	}

	// The state is intact: the slots are free and a run still signs on
	// with the stored passwords.
	text, code = sendTestRun(t, in.n, channel.TestRunRequest{Program: cmd, Args: []string{"/d", "/c", "exit 5"}})
	if a := runAnswer(t, "a run after the links", text, code); !a.Exited || a.Exit != 5 {
		t.Errorf("a run after the links: %+v", a)
	}
	rc, out, _ := runAs(t, nil, "status", "--name", in.n)
	if !strings.Contains(out, "Run slot 1: free.") || !strings.Contains(out, "Run slot 2: free.") {
		t.Errorf("status after the runs with files: exit %d, %q", rc, out)
	}
}

// buildSetReparse builds testdata/setreparse into a new folder on the
// system drive, which a runner can read (the system drive's root lets
// Authenticated Users read what is made under it), and returns its final
// path; the folder goes when the test ends.
func buildSetReparse(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(os.Getenv("SystemDrive")+string(filepath.Separator), "vettid-e2e-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	exe := filepath.Join(dir, "setreparse.exe")
	if out, err := exec.Command("go", "build", "-buildvcs=false", "-o", exe, "./testdata/setreparse").CombinedOutput(); err != nil {
		t.Fatalf("building setreparse: %v: %s", err, out)
	}
	return finalPath(t, exe)
}
