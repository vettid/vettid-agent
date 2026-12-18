//go:build linux

package checker

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func rootTest(t *testing.T) {
	t.Helper()
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
}

// rootTempBase makes a temporary folder under /usr/local/libexec, when that
// folder is already root's and closed to group and others (the chain walk
// needs every level so); otherwise the test is skipped. No system folder is
// changed.
func rootTempBase(t *testing.T) string {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat("/usr/local/libexec", &st); err != nil || st.Uid != 0 || st.Mode&0o022 != 0 {
		t.Skip("/usr/local/libexec is not a root-only folder here")
	}
	base, err := os.MkdirTemp("/usr/local/libexec", "vettid-test-")
	if err != nil {
		t.Fatal(err)
	}
	return base
}

// rootEnv is an env whose folders are root's, walked from "/" as in
// production (every level above them is root's too).
func rootEnv(t *testing.T) *env {
	t.Helper()
	base := rootTempBase(t)
	t.Cleanup(func() { os.RemoveAll(base) })
	for _, d := range []string{"", "x", "x/tmp", "x/req", "x/res", "x/state", "x/state/quarantine", "polk"} {
		p := filepath.Join(base, d)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(p, 0o700)
	}
	e := &env{t: t, root: base, polk: filepath.Join(base, "polk"), clock: &fakeClock{ns: 1e12}}
	rel := strings.Split(strings.TrimPrefix(base, "/"), "/")
	e.chain = Chain{Start: "/", Rel: append(rel, "x"), Owner: 0}
	e.cfg = Config{
		Chain: e.chain, Member: func() (uint32, error) { return 1001, nil }, Boot: func() (string, error) { return "boot-1", nil },
		Clock: e.clock, Wall: time.Now, Inputs: InputsUnder(e.polk),
	}
	return e
}

// A character device, a FIFO and a request that is not root's are removed
// from req/, and a pass over a device among polkit's inputs does not block;
// an honest request is answered.
func TestRootPassWithDevicesAndAForeignRequest(t *testing.T) {
	rootTest(t)
	e := rootEnv(t)
	req := e.dir("req")
	if err := unix.Mknod(filepath.Join(req, strings.Repeat("1", 32)), unix.S_IFCHR|0o600, int(unix.Mkdev(1, 3))); err != nil {
		t.Fatal(err)
	}
	foreign := strings.Repeat("2", 32)
	if err := os.WriteFile(filepath.Join(req, foreign), RequestBody(foreign), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(filepath.Join(req, foreign), 65534, 65534); err != nil {
		t.Fatal(err)
	}
	e.rule("50-a.rules", "A")
	rules := filepath.Join(e.polk, "etc", "polkit-1", "rules.d")
	if err := unix.Mknod(filepath.Join(rules, "60-null.rules"), unix.S_IFCHR|0o600, int(unix.Mkdev(1, 3))); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mknod(filepath.Join(rules, "61-zero.rules"), unix.S_IFCHR|0o600, int(unix.Mkdev(1, 5))); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mknod(filepath.Join(rules, "62-block.rules"), unix.S_IFBLK|0o600, int(unix.Mkdev(7, 0))); err != nil {
		t.Fatal(err)
	}
	good := e.request()
	within(t, 5*time.Second, func() { Run(e.cfg) })
	if n := e.names("req"); len(n) != 0 {
		t.Errorf("req/: %v", n)
	}
	if r, ok := e.result(good); !ok || r.Result != ResultNotChecked {
		t.Errorf("%+v %v", r, ok)
	}
	if n := e.names("res"); len(n) != 1 {
		t.Errorf("answers: %v", n)
	}
	// The result is root's, 0600, one link, as the helper requires.
	var st unix.Stat_t
	if err := unix.Stat(filepath.Join(e.dir("res"), good), &st); err != nil || st.Uid != 0 || st.Mode&0o7777 != 0o600 || st.Nlink != 1 {
		t.Errorf("%v %+v", err, st)
	}
}

// A request that was root's and now has two links is not answered.
func TestRootRequestWithTwoLinksIsRemoved(t *testing.T) {
	rootTest(t)
	e := rootEnv(t)
	id := e.request()
	if err := os.Link(filepath.Join(e.dir("req"), id), filepath.Join(e.dir("tmp"), "other")); err != nil {
		t.Fatal(err)
	}
	Run(e.cfg)
	if _, ok := e.result(id); ok {
		t.Error("answered")
	}
	if n := e.names("req"); len(n) != 0 {
		t.Errorf("%v", n)
	}
}

// Under the pass as root, a folder that another account owns is refused.
func TestRootFolderOfAnotherOwnerIsRefused(t *testing.T) {
	rootTest(t)
	e := rootEnv(t)
	id := e.request()
	if err := os.Chown(e.dir("res"), 65534, 65534); err != nil {
		t.Fatal(err)
	}
	Run(e.cfg)
	if n := e.names("res"); !slices.Equal(n, nil) {
		t.Errorf("answered into %v", n)
	}
	_ = id
}
