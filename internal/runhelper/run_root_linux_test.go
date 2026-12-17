//go:build linux

package runhelper

import (
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// A run that fails after its folder was made, and whose folder can't be
// removed, ends with the folder kept for the next try, and the reasons of
// the folder and of the cleaner (each once) in `ended` and on the slot; the
// next try removes the folder through the kept descriptor.
func TestRunDirEndKeepsTheFolderAndTheReasons(t *testing.T) {
	rootTest(t)
	beforeSealExec(t)
	h := testHelper(t)
	h.cfg.Root = testRunRoot(t)
	h.cfg.Svc.RunnerUIDs = []uint32{23456, 23457}
	h.cfg.RunnerGIDs = [2]uint32{23456, 23457}
	h.cfg.CorePattern = func() (string, error) { return "core", nil }
	h.cfg.Admin = func(uint32) AdminResult { return AdminResult{Result: AdminClear, Gen: 1} }
	// The run's cgroup can't be made: the run fails after its folder.
	h.cfg.Cg = &Cgroups{base: "/nonexistent-vettid-test/cg", root: "/"}
	keysOK := false
	h.cfg.Cleaners[0].Keys = func() bool { return keysOK }
	id, _ := NewRunID()
	old := unlinkat
	t.Cleanup(func() { unlinkat = old })
	failFolder := true
	unlinkat = func(d int, name string, flags int) error {
		if failFolder && name == RunDirName(1, id) && flags == unix.AT_REMOVEDIR {
			return unix.EIO
		}
		return old(d, name, flags)
	}
	c := serve(t, h)
	startFor(t, c, id)
	seen := readUntil(t, c, TypeEnded)
	end := seen[len(seen)-1]
	if end.Clean == nil || *end.Clean || end.Reason != ReasonRunDir+","+ReasonKeys {
		t.Fatalf("the end: %+v", seen)
	}
	h.mu.Lock()
	s := h.slots[0]
	h.mu.Unlock()
	if s.dir == nil || !slices.Equal(s.reasons, []string{ReasonRunDir, ReasonKeys}) || s.busy {
		t.Fatalf("the slot: %+v", s)
	}
	if _, err := os.Lstat(s.dir.Path()); err != nil {
		t.Fatalf("the folder is gone: %v", err)
	}
	// The next try finishes the folder, keeps the keys reason.
	failFolder = false
	h.retrySlot(1)
	h.mu.Lock()
	s = h.slots[0]
	h.mu.Unlock()
	if s.dir != nil || !slices.Equal(s.reasons, []string{ReasonKeys}) {
		t.Errorf("after the retry: dir %v, %v", s.dir, s.reasons)
	}
	if _, err := os.Lstat(h.cfg.Root.Path() + "/" + RunDirName(1, id)); !strings.Contains(errString(err), "no such file") {
		t.Errorf("the folder is left: %v", err)
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
