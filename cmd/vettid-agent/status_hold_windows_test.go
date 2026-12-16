//go:build windows

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/channel"
)

// Status says when an upgrade's or a repair's hold is in the program
// folder (one that stopped part way may have left the start disabled),
// says when that can't be read, and says nothing with none there.
func TestStatusUpgradeHold(t *testing.T) {
	pf := t.TempDir()
	saved := programFilesDir
	t.Cleanup(func() { programFilesDir = saved })
	programFilesDir = func() (string, error) { return pf, nil }

	var out, errOut bytes.Buffer
	if code := statusUpgradeHold("work", &out, &errOut); code != 0 || out.Len() != 0 || errOut.Len() != 0 {
		t.Errorf("no folder: exit %d, %q, %q", code, out.String(), errOut.String())
	}
	dir := filepath.Join(pf, "VettID", "work")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if code := statusUpgradeHold("work", &out, &errOut); code != 0 || out.Len() != 0 || errOut.Len() != 0 {
		t.Errorf("no hold: exit %d, %q, %q", code, out.String(), errOut.String())
	}
	if err := os.WriteFile(filepath.Join(dir, channel.UpgradeHoldName), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	code := statusUpgradeHold("work", &out, &errOut)
	if code != 1 || !strings.Contains(out.String(), "Pairing work's runs are held by an upgrade or repair, and its service's start may be disabled") ||
		!strings.Contains(out.String(), "install --repair --name work.") || errOut.Len() != 0 {
		t.Errorf("a hold: exit %d, %q, %q", code, out.String(), errOut.String())
	}
	out.Reset()
	programFilesDir = func() (string, error) { return "", errors.New("no known folder") }
	if code := statusUpgradeHold("work", &out, &errOut); code != 1 || out.Len() != 0 || !strings.Contains(errOut.String(), "could not be read: no known folder") {
		t.Errorf("unreadable: exit %d, %q, %q", code, out.String(), errOut.String())
	}
}
