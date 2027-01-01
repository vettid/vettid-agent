//go:build linux

package runhelper

// What the helper checks of the descriptors of a `start`, before it makes
// anything (AGENT-LINUX-RUNTIME §7, "What the helper checks on start").
// The descriptors' names and links prove nothing: each is judged by what
// the kernel says of the open file.

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// sealsNeeded are the four seals a program's memory file carries; the
// fifth, F_SEAL_EXEC, is needed on Linux 6.3 and later (execSealKernel).
const sealsNeeded = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL

// kernelRelease is uname's release, replaced by tests.
var kernelRelease = func() string {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return ""
	}
	return unix.ByteSliceToString(u.Release[:])
}

// kernelAtLeast reports whether the running kernel is at least major.minor;
// an unreadable release is "no" for the check that needs it to be old and
// "yes" here, so that F_SEAL_EXEC is demanded when in doubt.
func kernelAtLeast(major, minor int) bool {
	rel := kernelRelease()
	parts := strings.SplitN(rel, ".", 3)
	if len(parts) < 2 {
		return true
	}
	a, err1 := strconv.Atoi(parts[0])
	digits := parts[1]
	for i, r := range digits {
		if r < '0' || r > '9' {
			digits = digits[:i]
			break
		}
	}
	b, err2 := strconv.Atoi(digits)
	if err1 != nil || err2 != nil {
		return true
	}
	return a > major || (a == major && b >= minor)
}

// kernelAtLeastStrict is kernelAtLeast for a gate that must refuse when in
// doubt: a release that does not begin with "<major>.<minor>" and then
// end or continue with a non-digit is "no".
func kernelAtLeastStrict(major, minor int) bool {
	return KernelAtLeast(kernelRelease(), major, minor)
}

// KernelAtLeast is kernelAtLeastStrict for the release rel, which uname
// gave: the same rule, for a caller that wants the release itself too.
func KernelAtLeast(rel string, major, minor int) bool {
	i := 0
	num := func() (int, bool) {
		j := i
		for j < len(rel) && rel[j] >= '0' && rel[j] <= '9' {
			j++
		}
		if j == i || j-i > 6 {
			return 0, false
		}
		v, err := strconv.Atoi(rel[i:j])
		i = j
		return v, err == nil
	}
	a, ok := num()
	if !ok || i >= len(rel) || rel[i] != '.' {
		return false
	}
	i++
	b, ok := num()
	if !ok {
		return false
	}
	return a > major || (a == major && b >= minor)
}

func fstat(f *os.File) (unix.Stat_t, error) {
	var st unix.Stat_t
	err := unix.Fstat(int(f.Fd()), &st)
	return st, err
}

// seals reads a memory file's seals; EINVAL (not a sealable file) is an
// error.
func seals(f *os.File) (int, error) {
	return unix.FcntlInt(f.Fd(), unix.F_GET_SEALS, 0)
}

// CheckProgramFile checks the program's descriptor: a memory file with
// all four seals (and F_SEAL_EXEC where the kernel has it), of at most
// 512 MiB, that starts with the ELF magic and that the runner, who is
// "other" to it, can execute.
func CheckProgramFile(f *os.File) error {
	st, err := fstat(f)
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return errors.New("the program's descriptor is not a regular file")
	}
	s, err := seals(f)
	if err != nil {
		return errors.New("the program's descriptor is not a sealable memory file")
	}
	need := sealsNeeded
	if kernelAtLeast(6, 3) {
		need |= unix.F_SEAL_EXEC
	}
	if s&need != need {
		return errors.New("the program's memory file is not fully sealed")
	}
	if st.Size <= 0 || st.Size > MaxProgram {
		return errors.New("the program's size is not within the limit")
	}
	if st.Mode&unix.S_IXOTH == 0 {
		return errors.New("the program's memory file can't be executed by the runner")
	}
	var magic [4]byte
	if n, err := unix.Pread(int(f.Fd()), magic[:], 0); err != nil || n != 4 || magic != [4]byte{0x7f, 'E', 'L', 'F'} {
		return errors.New("the program is not an ELF file")
	}
	return nil
}

// CheckSecretFile checks the `file` secret's descriptor: a sealed memory
// file of at most MaxSecretFile bytes.
func CheckSecretFile(f *os.File) error {
	st, err := fstat(f)
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return errors.New("the secret's descriptor is not a regular file")
	}
	s, err := seals(f)
	if err != nil {
		return errors.New("the secret's descriptor is not a sealable memory file")
	}
	const need = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK
	if s&need != need {
		return errors.New("the secret's memory file is not sealed")
	}
	if st.Size < 0 || st.Size > MaxSecretFile {
		return errors.New("the secret is longer than the limit")
	}
	return nil
}

// CheckStream checks a standard stream's descriptor: a pipe, or the null
// device (character device 1:3).
func CheckStream(f *os.File) error {
	st, err := fstat(f)
	if err != nil {
		return errors.New("a standard stream can't be read")
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFIFO:
		return nil
	case unix.S_IFCHR:
		if unix.Major(uint64(st.Rdev)) == 1 && unix.Minor(uint64(st.Rdev)) == 3 {
			return nil
		}
	}
	return fmt.Errorf("a standard stream is neither a pipe nor the null device")
}

// CheckDescriptors checks the files of a `start` against its fields:
// the count, then each kind. files are [program, stdin, stdout, stderr,
// secret?, inputs...].
func CheckDescriptors(m Message, files []*os.File) error {
	if len(files) != Descriptors(m) {
		return bad(CodeBadDescriptors, "%d descriptors, expected %d", len(files), Descriptors(m))
	}
	if err := CheckProgramFile(files[0]); err != nil {
		return bad(CodeBadDescriptors, "%v", err)
	}
	for _, f := range files[1:4] {
		if err := CheckStream(f); err != nil {
			return bad(CodeBadDescriptors, "%v", err)
		}
	}
	rest := files[4:]
	if m.SecretFile {
		if err := CheckSecretFile(rest[0]); err != nil {
			return bad(CodeBadDescriptors, "%v", err)
		}
		rest = rest[1:]
	}
	if len(rest) != 0 {
		// Inputs are not taken yet (see StartSupported).
		return bad(CodeNotSupported, "inputs are not supported")
	}
	return nil
}

// StartSupported refuses what this helper does not carry out yet, before
// anything is made: inputs and outputs (A3.10d) come with a later part,
// and until they do a request that names them is refused rather than
// run without them.
func StartSupported(m Message) error {
	if len(m.Inputs) > 0 {
		return bad(CodeNotSupported, "inputs are not supported by this helper")
	}
	return nil
}
