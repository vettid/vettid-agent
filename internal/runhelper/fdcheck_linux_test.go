//go:build linux

package runhelper

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// memfd makes a memory file holding b with the given seals.
func memfd(t *testing.T, b []byte, seals int) *os.File {
	t.Helper()
	fd, err := unix.MemfdCreate("t", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Skipf("memfd_create: %v", err)
	}
	f := os.NewFile(uintptr(fd), "memfd")
	t.Cleanup(func() { f.Close() })
	if _, err := f.Write(b); err != nil {
		t.Fatal(err)
	}
	if seals != 0 {
		if _, err := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, seals); err != nil {
			t.Skipf("seal %x: %v", seals, err)
		}
	}
	return f
}

var elf = append([]byte{0x7f, 'E', 'L', 'F'}, make([]byte, 60)...)

// The four seals, spelled here and not taken from the code under test.
const fourSeals = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL

func TestCheckProgramFile(t *testing.T) {
	old := kernelRelease
	t.Cleanup(func() { kernelRelease = old })
	kernelRelease = func() string { return "6.1.0" } // before F_SEAL_EXEC
	if err := CheckProgramFile(memfd(t, elf, fourSeals)); err != nil {
		t.Errorf("a sealed ELF: %v", err)
	}
	for name, f := range map[string]*os.File{
		"unsealed":        memfd(t, elf, 0),
		"write seal only": memfd(t, elf, unix.F_SEAL_WRITE),
		"no seal seal":    memfd(t, elf, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK),
		"no write seal":   memfd(t, elf, unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL),
		"no grow seal":    memfd(t, elf, unix.F_SEAL_WRITE|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL),
		"no shrink seal":  memfd(t, elf, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SEAL),
		"not ELF":         memfd(t, []byte("#!/bin/sh\nexit 0\n    "), fourSeals),
		"empty":           memfd(t, nil, fourSeals),
	} {
		if err := CheckProgramFile(f); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// A plain file is no memory file: F_GET_SEALS fails on it.
	tmp, err := os.CreateTemp(t.TempDir(), "p")
	if err != nil {
		t.Fatal(err)
	}
	tmp.Write(elf)
	tmp.Chmod(0o755)
	if err := CheckProgramFile(tmp); err == nil {
		t.Error("a plain file accepted")
	}
	// A pipe, and a directory.
	if err := CheckProgramFile(pipeFiles(t, 1)[0]); err == nil {
		t.Error("a pipe accepted")
	}
	dir, _ := os.Open("/")
	defer dir.Close()
	if err := CheckProgramFile(dir); err == nil {
		t.Error("a directory accepted")
	}
	// A memory file the runner (other) can't execute: made without
	// S_IXOTH.
	noexec := memfd(t, elf, 0)
	if err := noexec.Chmod(0o660); err == nil {
		if _, err := unix.FcntlInt(noexec.Fd(), unix.F_ADD_SEALS, fourSeals); err == nil {
			if err := CheckProgramFile(noexec); err == nil {
				t.Error("a file without S_IXOTH accepted")
			}
		}
	}
}

// On Linux 6.3 and later F_SEAL_EXEC is required too.
func TestCheckProgramFileNeedsExecSealOnNewKernels(t *testing.T) {
	old := kernelRelease
	t.Cleanup(func() { kernelRelease = old })
	f := memfd(t, elf, fourSeals)
	kernelRelease = func() string { return "6.8.0-100-generic" }
	if err := CheckProgramFile(f); err == nil || !strings.Contains(err.Error(), "sealed") {
		t.Errorf("on 6.8 without F_SEAL_EXEC: %v", err)
	}
	kernelRelease = func() string { return "6.2.9" }
	if err := CheckProgramFile(f); err != nil {
		t.Errorf("on 6.2: %v", err)
	}
}

func TestKernelAtLeast(t *testing.T) {
	old := kernelRelease
	t.Cleanup(func() { kernelRelease = old })
	for rel, want := range map[string]bool{"6.3.0": true, "6.8.0-100-generic": true, "7.0": true, "6.2.99": false, "5.15.0-1": false, "6.10-rc1": true, "": true, "junk": true} {
		kernelRelease = func() string { return rel }
		if got := kernelAtLeast(6, 3); got != want {
			t.Errorf("%q: %v", rel, got)
		}
	}
}

func TestCheckSecretFile(t *testing.T) {
	const need = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK
	if err := CheckSecretFile(memfd(t, []byte("s3cret"), need)); err != nil {
		t.Errorf("a sealed secret: %v", err)
	}
	if err := CheckSecretFile(memfd(t, []byte("s3cret"), 0)); err == nil {
		t.Error("an unsealed secret accepted")
	}
	if err := CheckSecretFile(memfd(t, make([]byte, MaxSecretFile+1), need)); err == nil {
		t.Error("a secret past the cap accepted")
	}
	if err := CheckSecretFile(memfd(t, make([]byte, MaxSecretFile), need)); err != nil {
		t.Errorf("a secret at the cap: %v", err)
	}
	if err := CheckSecretFile(pipeFiles(t, 1)[0]); err == nil {
		t.Error("a pipe accepted")
	}
}

func TestCheckStream(t *testing.T) {
	if err := CheckStream(pipeFiles(t, 1)[0]); err != nil {
		t.Errorf("a pipe: %v", err)
	}
	nul, _ := os.Open(os.DevNull)
	defer nul.Close()
	if err := CheckStream(nul); err != nil {
		t.Errorf("/dev/null: %v", err)
	}
	zero, err := os.Open("/dev/zero")
	if err == nil {
		defer zero.Close()
		if err := CheckStream(zero); err == nil {
			t.Error("/dev/zero accepted")
		}
	}
	reg, _ := os.CreateTemp(t.TempDir(), "r")
	if err := CheckStream(reg); err == nil {
		t.Error("a regular file accepted")
	}
	sock, _ := connPair(t)
	f, _ := sock.File()
	defer f.Close()
	if err := CheckStream(f); err == nil {
		t.Error("a socket accepted")
	}
}

func TestCheckDescriptors(t *testing.T) {
	old := kernelRelease
	t.Cleanup(func() { kernelRelease = old })
	kernelRelease = func() string { return "6.1.0" }
	const need = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK
	mk := func() []*os.File {
		p := pipeFiles(t, 3)
		return append([]*os.File{memfd(t, elf, fourSeals)}, p...)
	}
	m := goodStart()
	m.SecretFile = false
	if err := CheckDescriptors(m, mk()); err != nil {
		t.Errorf("four descriptors: %v", err)
	}
	if err := CheckDescriptors(m, mk()[:3]); err == nil {
		t.Error("fewer accepted")
	}
	if err := CheckDescriptors(m, append(mk(), memfd(t, nil, need))); err == nil {
		t.Error("more accepted")
	}
	m.SecretFile = true
	if err := CheckDescriptors(m, append(mk(), memfd(t, []byte("x"), need))); err != nil {
		t.Errorf("with a secret: %v", err)
	}
	if err := CheckDescriptors(m, append(mk(), memfd(t, []byte("x"), 0))); err == nil {
		t.Error("an unsealed secret accepted")
	}
	if err := CheckDescriptors(m, mk()); err == nil {
		t.Error("a secret_file without its descriptor accepted")
	}
	m.SecretFile = false
	m.Inputs = []string{"a"}
	if err := StartSupported(m); err == nil {
		t.Error("inputs accepted")
	}
}

func TestKernelAtLeastStrict(t *testing.T) {
	old := kernelRelease
	t.Cleanup(func() { kernelRelease = old })
	for rel, want := range map[string]bool{
		"5.14.0": true, "6.8.0-100-generic": true, "5.15.0-1": true, "7.0": true, "10.1.2": true, "6.10-rc1": true,
		"5.13.19": false, "5.4.0-100": false, "4.19": false,
		"": false, "6x8": false, "6-8": false, "6,8": false, "junk": false, "6": false, "6.": false, ".6": false, "x.14": false, "6.x": false, "1234567.1": false,
	} {
		kernelRelease = func() string { return rel }
		if got := kernelAtLeastStrict(5, 14); got != want {
			t.Errorf("%q: %v, want %v", rel, got, want)
		}
	}
}

func TestKernelGate(t *testing.T) {
	old := kernelRelease
	t.Cleanup(func() { kernelRelease = old })
	for rel, want := range map[string]bool{"6.8.0-1": true, "5.14.21": true, "5.10.0": false, "": false, "nonsense": false} {
		kernelRelease = func() string { return rel }
		if err := kernelGate(); (err == nil) != want {
			t.Errorf("%q: %v", rel, err)
		}
	}
}
