//go:build windows

package runslots

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// seamUsers are programs that call a run package's test seam: they build
// only with the runtest tag.
var seamUsers = []string{
	"../runstart/testdata/pendingonly",      // runstart.PendingError
	"../runfolders/testdata/keyhookonly",    // runfolders.SetKeyBeforeDelete
	"./testdata/jobsonly",                   // runslots.SetJobProcesses
	"../channel/testdata/testrunonly",       // channel.OpTestRun
	"../channel/testdata/testgitonly",       // channel.OpTestGit
	"../gittransfer/testdata/localhttponly", // gittransfer.AllowLocalHTTP
}

// TestSeamsOnlyWithTag: a default build (which release builds are) has
// none of the run packages' test seams, so a program calling one does
// not compile; with the runtest tag it does.
func TestSeamsOnlyWithTag(t *testing.T) {
	dir := t.TempDir()
	for _, p := range seamUsers {
		exe := filepath.Join(dir, filepath.Base(p)+".exe")
		out, err := exec.Command("go", "build", "-o", exe, p).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "undefined") {
			t.Errorf("%s without the tag: %v, said %q; want undefined", p, err, out)
		}
		if out, err := exec.Command("go", "build", "-tags", "runtest", "-o", exe, p).CombinedOutput(); err != nil {
			t.Errorf("%s with the runtest tag: %v: %s", p, err, out)
		}
	}
}

// TestReleaseHasNoTesting: neither Windows command depends on the
// testing package.
func TestReleaseHasNoTesting(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", "../../cmd/vettid-agent", "../../cmd/vettid-agent-launcher")
	cmd.Env = append(os.Environ(), "GOOS=windows")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v: %s", err, out)
	}
	deps := strings.Fields(string(out))
	for _, want := range []string{"github.com/vettid/vettid-agent/cmd/vettid-agent", "github.com/vettid/vettid-agent/cmd/vettid-agent-launcher"} {
		if !slices.Contains(deps, want) {
			t.Fatalf("go list did not list %s", want)
		}
	}
	if slices.Contains(deps, "testing") {
		t.Error("a Windows command depends on the testing package")
	}
}
