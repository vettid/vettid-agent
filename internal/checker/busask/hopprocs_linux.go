//go:build linux

package busask

// The read of the waiting unit's cgroup.procs (AGENT-LINUX-RUNTIME §11.4
// "C7h", point 1). The member can write nothing into it that the kernel
// doesn't keep: it lists the pids that sit in that cgroup, one per line, in
// decimal. The read is to the end, at most MaxCgroupProcs bytes, and the file
// must hold exactly one line: the pid, in decimal with no leading zero, from
// 2 to 2^22. Anything else is "could not check".

import (
	"errors"
	"io"
	"os"
	"syscall"
)

// MaxCgroupProcs is the most bytes of cgroup.procs that are accepted.
const MaxCgroupProcs = 64

// ProcsResult says what a non-empty read of cgroup.procs holds.
type ProcsResult int

const (
	// ProcsOne: exactly one line, a pid in the allowed form.
	ProcsOne ProcsResult = iota
	// ProcsMany: more than one line, a repeated pid included.
	ProcsMany
	// ProcsBad: one line of another form, or a read too long.
	ProcsBad
)

// ParseCgroupProcs judges a read that isn't empty (the poll ends at the first
// one). The caller reads at most MaxCgroupProcs+1 bytes; a longer read is
// ProcsBad, or ProcsMany if it holds more than one line.
func ParseCgroupProcs(b []byte) (int, ProcsResult) {
	lines := 0
	for _, c := range b {
		if c == '\n' {
			lines++
		}
	}
	if lines > 1 {
		return 0, ProcsMany
	}
	if len(b) > MaxCgroupProcs || lines != 1 || b[len(b)-1] != '\n' {
		return 0, ProcsBad
	}
	d := b[:len(b)-1]
	if len(d) == 0 || len(d) > 7 || d[0] == '0' {
		return 0, ProcsBad
	}
	n := 0
	for _, c := range d {
		if c < '0' || c > '9' {
			return 0, ProcsBad
		}
		n = n*10 + int(c-'0')
	}
	if n < 2 || n > maxPid {
		return 0, ProcsBad
	}
	return n, ProcsOne
}

// readCgroupProcs reads at most MaxCgroupProcs+1 bytes of the file. A file
// that is not there (the unit's cgroup is not made yet, or is gone) reads as
// empty: "not yet".
func readCgroupProcs(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENODEV) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxCgroupProcs+1))
	if err != nil {
		if errors.Is(err, syscall.ENODEV) || errors.Is(err, syscall.ENOENT) {
			return nil, nil // the cgroup was removed between the open and the read
		}
		return nil, err
	}
	return b, nil
}

// The bounds of the reads of /proc files whose content a member can shape,
// each generous for real content. A file over its bound is "could not
// check" (the same as an unreadable one), never read short and never a clear.
const (
	// MaxProcStat bounds /proc/<pid>/stat (about 400 bytes in practice).
	MaxProcStat = 4096
	// MaxProcStatus bounds /proc/<pid>/status: the lines before "Groups:"
	// are about 1.5 KiB, and the groups line is at most 65536 gids.
	MaxProcStatus = 1 << 20
	// MaxProcCgroup bounds /proc/<pid>/cgroup (one line a hierarchy, each at
	// most a path).
	MaxProcCgroup = 16384
	// MaxProcAttr bounds /proc/<pid>/attr/current (a security context).
	MaxProcAttr = 4096
)

// ErrTooLong says a file is longer than its bound.
var ErrTooLong = errors.New("the file is longer than its bound")

// ProcBound is the bound of a file of /proc/<pid>/, by its name.
func ProcBound(name string) int {
	switch name {
	case "status":
		return MaxProcStatus
	case "cgroup":
		return MaxProcCgroup
	default: // stat, attr/current, and any other
		return MaxProcStat
	}
}

// readBounded reads the file, at most max bytes; one more is ErrTooLong.
func readBounded(path string, max int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, ErrTooLong
	}
	return b, nil
}
