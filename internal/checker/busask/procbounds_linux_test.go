//go:build linux

package busask

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testExe = "/usr/local/bin/vettid-agent"

func TestReadBounded(t *testing.T) {
	// a file with no end is refused at its bound, not read
	if _, err := readBounded("/dev/zero", 100); !errors.Is(err, ErrTooLong) {
		t.Errorf("/dev/zero: %v", err)
	}
	dir := t.TempDir()
	for n, want := range map[int]bool{99: true, 100: true, 101: false} {
		p := filepath.Join(dir, fmt.Sprint(n))
		if err := os.WriteFile(p, make([]byte, n), 0o644); err != nil {
			t.Fatal(err)
		}
		b, err := readBounded(p, 100)
		if want != (err == nil) || (want && len(b) != n) {
			t.Errorf("%d bytes within 100: %d, %v", n, len(b), err)
		}
	}
}

// The command line is the member's to shape: a long one (a real file of
// megabytes, and one that never ends) is not read in full, and is not the
// program.
func TestWaitProgramBoundsTheCommandLine(t *testing.T) {
	for name, mk := range map[string]func(t *testing.T, p string){
		"a long file": func(t *testing.T, p string) {
			long := []byte(testWaitCmdline + strings.Repeat("x\x00", 4<<20))
			if err := os.WriteFile(p, long, 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"a file that never ends": func(t *testing.T, p string) {
			if err := os.Symlink("/dev/zero", p); err != nil {
				t.Fatal(err)
			}
		},
	} {
		root := t.TempDir()
		pdir := filepath.Join(root, "77")
		if err := os.MkdirAll(pdir, 0o755); err != nil {
			t.Fatal(err)
		}
		mk(t, filepath.Join(pdir, "cmdline"))
		h := &Hop{Proc: root, Poll: time.Millisecond}
		start := time.Now()
		h.waitProgram(context.Background(), 77, testExe, time.Now().Add(150*time.Millisecond))
		if d := time.Since(start); d < 100*time.Millisecond || d > 3*time.Second {
			t.Errorf("%s: waited %v (a long command line is not the program: wait to the bound)", name, d)
		}
	}
	// the exact command line, one byte more, is still accepted when exact
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "78"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "78", "cmdline"), []byte(testWaitCmdline), 0o644); err != nil {
		t.Fatal(err)
	}
	h := &Hop{Proc: root, Poll: time.Millisecond}
	start := time.Now()
	h.waitProgram(context.Background(), 78, testExe, time.Now().Add(5*time.Second))
	if time.Since(start) > time.Second {
		t.Error("the exact command line was not taken")
	}
}

// Each file of /proc/<pid>/ a member can shape has a bound; over it is an
// error, which each reader takes as "could not check".
func TestProcReadsAreBounded(t *testing.T) {
	for name, max := range map[string]int{"stat": MaxProcStat, "status": MaxProcStatus, "cgroup": MaxProcCgroup, "attr/current": MaxProcAttr} {
		root := t.TempDir()
		pdir := filepath.Join(root, "9", filepath.Dir(name))
		if err := os.MkdirAll(pdir, 0o755); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(root, "9", name)
		h := &SysHost{Proc: root}
		for n, ok := range map[int]bool{max: true, max + 1: false} {
			if err := os.WriteFile(p, make([]byte, n), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := h.readProc(9, name)
			if ok != (err == nil) {
				t.Errorf("%s of %d bytes (bound %d): %v", name, n, max, err)
			}
			hh := &Hop{Proc: root}
			_, err = hh.read(p, ProcBound(name))
			if ok != (err == nil) {
				t.Errorf("Hop.read of %s of %d bytes: %v", name, n, err)
			}
		}
	}
}

// The pass's readers refuse a process whose file is over its bound.
func TestProcReadersRefuseALongFile(t *testing.T) {
	w := goodWaiterFS()
	h := w.host(t)
	if !h.waiterOK(40, 1000) {
		t.Fatal("the control")
	}
	for _, name := range []string{"status", "cgroup"} {
		h := goodWaiterFS().host(t)
		p := filepath.Join(h.Proc, "40", name)
		b, _ := os.ReadFile(p)
		if err := os.WriteFile(p, append(b, make([]byte, ProcBound(name)+1)...), 0o644); err != nil {
			t.Fatal(err)
		}
		if h.waiterOK(40, 1000) {
			t.Errorf("a %s over its bound: the child is accepted", name)
		}
	}
	h = goodWaiterFS().host(t)
	if err := os.WriteFile(filepath.Join(h.Proc, "40", "stat"), make([]byte, MaxProcStat+1), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ProcStartTicks(40); !errors.Is(err, ErrTooLong) {
		t.Errorf("stat over its bound: %v", err)
	}
}
