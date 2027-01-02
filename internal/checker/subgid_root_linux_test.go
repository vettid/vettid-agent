//go:build linux

package checker

// The subgid scan as root on a real Linux: a throwaway account with a range in
// the real /etc/subgid (put back as it was), the real getent, and a group
// added inside the range and removed (AGENT-LINUX-RUNTIME §11.4, §13). Run as
// root with VETTID_TEST_LINUX_ROOT=1.

import (
	"context"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

func TestRootSubgidScanWithRealGetent(t *testing.T) {
	rootTest(t)
	if _, err := os.Stat(GetentPath); err != nil {
		t.Skip("no getent at its fixed path")
	}
	const start, count = 3999990000, 64
	orig, err := os.ReadFile(SubgidPath)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	st, serr := os.Stat(SubgidPath)
	t.Cleanup(func() {
		// Put the file back as it was, after the account and group are gone.
		if err == nil {
			_ = os.WriteFile(SubgidPath, orig, 0o644)
			if serr == nil {
				_ = os.Chmod(SubgidPath, st.Mode().Perm())
			}
		} else {
			_ = os.Remove(SubgidPath)
		}
	})
	t.Cleanup(func() { _ = exec.Command("userdel", "vtgsub").Run() })
	runCmd(t, "useradd", "--no-create-home", "--shell", "/usr/sbin/nologin", "vtgsub")
	u, uerr := user.Lookup("vtgsub")
	if uerr != nil {
		t.Fatal(uerr)
	}
	uid64, _ := strconv.ParseUint(u.Uid, 10, 32)
	uid := uint32(uid64)
	// The account's own range, as a line by name, and one by uid.
	line := "vtgsub:" + strconv.Itoa(start) + ":" + strconv.Itoa(count) + "\n"
	os.WriteFile(SubgidPath, append(append([]byte{}, strippedOf(orig, "vtgsub")...), line...), 0o644)

	scan := func() (AdminScan, *SubgidScanner) {
		sc := NewSubgidScanner(uid)
		now := testBootNow()
		a, err1 := FileSum(SubgidPath, now, int64(time.Second))
		b, err2 := FileSum(NsswitchPath, now, int64(time.Second))
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		return sc.Verdict(context.Background(), a, b), sc
	}
	if got, _ := scan(); got != (AdminScan{Verdict: ScanClean, Ranges: strconv.Itoa(start) + ":" + strconv.Itoa(count)}) {
		t.Fatalf("a range with no group in it: %+v", got)
	}

	// A group inside the range: the overlap names the range and the group.
	gid := strconv.Itoa(start + 10)
	runCmd(t, "groupadd", "-g", gid, "vtgsubg")
	t.Cleanup(func() { _ = exec.Command("groupdel", "vtgsubg").Run() })
	got, sc := scan()
	want := "range " + strconv.Itoa(start) + ":" + strconv.Itoa(count) + " holds gid " + gid + ", group vtgsubg"
	if got.Verdict != ScanOverlap || sc.Detail() != want {
		t.Fatalf("%+v %q, want %q", got, sc.Detail(), want)
	}
	// The helper's own look at /etc/group finds it too, with no scan at all.
	gb, _ := os.ReadFile("/etc/group")
	pb, _ := os.ReadFile("/etc/passwd")
	acc, perr := admincheck.ParseAccounts(string(pb), string(gb))
	if perr != nil {
		t.Fatal(perr)
	}
	ranges, rerr := loadRanges(SubgidPath, "/etc/passwd", uid)
	if rerr != nil || len(ranges) != 1 {
		t.Fatalf("%v %v", ranges, rerr)
	}
	clean := AdminPolicy{Subgid: "a", Nsswitch: "b", Scan: AdminScan{Verdict: ScanClean, Ranges: FormatRanges(ranges)}}
	if _, code, d := DecideSubgid(clean, "a", "b", ranges, acc.Groups); code != SubgidOverlap || !strings.Contains(d, "group vtgsubg") {
		t.Errorf("%q %q", code, d)
	}
	// The same line by uid is counted too.
	os.WriteFile(SubgidPath, append(append([]byte{}, strippedOf(orig, "vtgsub")...), []byte(u.Uid+":"+strconv.Itoa(start)+":"+strconv.Itoa(count)+"\n")...), 0o644)
	if got, _ := scan(); got.Verdict != ScanOverlap {
		t.Errorf("by uid: %+v", got)
	}

	// Gone again: clean.
	runCmd(t, "groupdel", "vtgsubg")
	if got, _ := scan(); got.Verdict != ScanClean {
		t.Errorf("after the group is removed: %+v", got)
	}

	// The real getent's other answers: a program missing at its path.
	os.WriteFile(SubgidPath, append(append([]byte{}, strippedOf(orig, "vtgsub")...), line...), 0o644)
	sc2 := NewSubgidScanner(uid)
	sc2.Getent = RunGetent("/usr/bin/getent-vettid-missing")
	a, _ := FileSum(SubgidPath, testBootNow(), int64(time.Second))
	b, _ := FileSum(NsswitchPath, testBootNow(), int64(time.Second))
	if got := sc2.Verdict(context.Background(), a, b); got != UndecidedScan(ScanReasonNoGetent) {
		t.Errorf("no getent: %+v", got)
	}
}

// strippedOf is the file without the lines of a name the test adds (useradd
// may have written one).
func strippedOf(b []byte, name string) []byte {
	var out []byte
	for _, l := range strings.SplitAfter(string(b), "\n") {
		if l != "" && !strings.HasPrefix(l, name+":") {
			out = append(out, l...)
		}
	}
	return out
}

func loadRanges(subgid, passwd string, uid uint32) ([]SubRange, error) {
	st, err := LoadSubgid(subgid, passwd, uid)
	return st.Ranges, err
}
