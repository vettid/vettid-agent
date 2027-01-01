//go:build linux

package install

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/checker"
)

// TestMain lets the root tests use this test binary as the program the
// policy-check service starts: `<program> policycheck`, which here is the
// same function the real subcommand calls. No flag of `go test` is spelled
// like it.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "policycheck" {
		checker.EmptyPolicyRequests(checker.ProdPolicyChain(), time.Now())
		os.Exit(0)
	}
	if len(os.Args) == 2 && os.Args[1] == "policycheck-probe" {
		os.Exit(probeSandbox("/run/vettid-policycheck/tmp", "/etc/vettid-agent", "/var/lib/vettid-policycheck"))
	}
	if len(os.Args) == 5 && os.Args[1] == "copy-self" {
		os.Exit(copySelf(os.Args[2], os.Args[3], os.Args[4]))
	}
	if len(os.Args) == 3 && os.Args[1] == "checker-probe" {
		os.Exit(probeSandbox("/run/vettid-checker/" + os.Args[2]))
	}
	os.Exit(m.Run())
}

// probeSandbox is what the policy-check service's sandbox must give, tried
// from inside the unit: a write under /run, outside the service's own
// folder, fails (on a read-only file system), and a write in its own folder
// and in /etc/vettid-agent works. It prints a line "probe: <what> ok" for
// each check that came out as it should, and returns 1 for the first that
// did not. A file or folder a wrong success made is removed again.
func probeSandbox(rwDirs ...string) int {
	bad := 0
	// Each probe file has a name of its own, made with O_EXCL, and only a
	// file made here is removed: nothing that was there is touched.
	try := func(dir string) (string, error) {
		var r [8]byte
		if _, err := rand.Read(r[:]); err != nil {
			return "", err
		}
		p := dir + "/zz-probe-" + hex.EncodeToString(r[:])
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
		if err != nil {
			return p, err
		}
		f.Close()
		return p, nil
	}
	for _, dir := range []string{"/run/systemd", "/run/polkit-1/rules.d", "/run/lock", "/run"} {
		p, err := try(dir)
		switch {
		case err == nil:
			os.Remove(p)
			fmt.Printf("probe: %s: a write succeeded\n", dir)
			bad = 1
		case !errors.Is(err, unix.EROFS):
			fmt.Printf("probe: %s: %v, not EROFS\n", dir, err)
			bad = 1
		default:
			fmt.Printf("probe: ro %s ok\n", dir)
		}
	}
	// What /run/systemd holds in the unit: the names, and those of the userdb
	// folder (the policy check binds it; the checker unit does not).
	names := func(dir string) string {
		des, err := os.ReadDir(dir)
		if err != nil {
			return "ERR"
		}
		var n []string
		for _, d := range des {
			n = append(n, d.Name())
		}
		return strings.Join(n, ",")
	}
	fmt.Printf("probe: systemd names=%s\n", names("/run/systemd"))
	fmt.Printf("probe: userdb names=%s\n", names("/run/systemd/userdb"))
	for _, dir := range rwDirs {
		p, err := try(dir)
		if err != nil {
			fmt.Printf("probe: %s: %v\n", dir, err)
			bad = 1
			continue
		}
		os.Remove(p)
		dir = strings.TrimSuffix(dir, "/tmp")
		fmt.Printf("probe: rw %s ok\n", dir)
	}
	return bad
}

// copySelf is what a test runs the copy of this binary for: it says it has
// started (by making the file ready), waits until the file go is there,
// and then copies itself to dst with the real program copy, as install
// does after the person has answered. The test renames another file over
// the path it was started from in between.
func copySelf(dst, ready, gofile string) int {
	if err := os.WriteFile(ready, nil, 0o600); err != nil {
		fmt.Println("ready:", err)
		return 1
	}
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(gofile); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	made, err := RealLinux{}.CopyProgram(dst)
	fmt.Printf("made=%v err=%v\n", made, err)
	return 0
}
