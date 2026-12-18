//go:build linux

package runhelper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/checker"
)

// rootTempBase makes a temporary folder under /usr/local/libexec when that
// folder is already root's and closed to group and others; otherwise the
// test is skipped. No system folder is changed.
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

// rootCenv is a client whose folders are root's, walked from "/" as the
// helper walks them.
func rootCenv(t *testing.T) *cenv {
	t.Helper()
	base := rootTempBase(t)
	t.Cleanup(func() { os.RemoveAll(base) })
	for _, d := range []string{"", "x", "x/tmp", "x/req", "x/res", "x/state", "x/state/quarantine"} {
		p := filepath.Join(base, d)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(p, 0o700)
	}
	e := &cenv{t: t, root: base}
	e.client = &checkerClient{
		chain:  checker.Chain{Start: "/", Rel: append(strings.Split(strings.TrimPrefix(base, "/"), "/"), "x"), Owner: 0},
		member: 1001, boot: func() (string, error) { return testBoot, nil }, now: checker.Boottime, wait: 400 * time.Millisecond,
	}
	return e
}

// A result that is root's is accepted from the real folders; one that is
// not root's is refused.
func TestRootResultMustBeRoots(t *testing.T) {
	rootTest(t)
	e := rootCenv(t)
	wg := e.answer(func(id string) []byte { return e.result(id, nil) })
	if r := e.client.External(nil); codes(r) != "" {
		t.Errorf("a root's result: %+v", r)
	}
	wg.Wait()

	e = rootCenv(t)
	wg = e.answer(func(id string) []byte {
		// Made by root, then given to another account.
		tmp := filepath.Join(e.dir("tmp"), "foreign-"+id)
		_ = os.WriteFile(tmp, e.result(id, nil), 0o600)
		_ = os.Chown(tmp, 65534, 65534)
		_ = os.Rename(tmp, filepath.Join(e.dir("res"), id))
		return nil
	})
	if r := e.client.External(nil); codes(r) != checker.CodeBadResult {
		t.Errorf("a result of another owner: %+v", r)
	}
	wg.Wait()
	if n := e.names("res"); len(n) != 0 {
		t.Errorf("left: %v", n)
	}
}

// A device in res/ in place of the result does not block the helper.
func TestRootDeviceInPlaceOfTheResult(t *testing.T) {
	rootTest(t)
	e := rootCenv(t)
	wg := e.answer(func(id string) []byte {
		_ = unix.Mknod(filepath.Join(e.dir("res"), id), unix.S_IFCHR|0o600, int(unix.Mkdev(1, 3)))
		return nil
	})
	done := make(chan string, 1)
	go func() { done <- codes(e.client.External(nil)) }()
	select {
	case c := <-done:
		if c != checker.CodeBadResult {
			t.Errorf("%s", c)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("blocked")
	}
	wg.Wait()
}

// Folders of the helper's start: wrong when another account owns them.
func TestRootStartCheck(t *testing.T) {
	rootTest(t)
	e := rootCenv(t)
	if err := e.client.checkFolders(); err != nil {
		t.Fatal(err)
	}
	_ = os.Chown(e.dir("res"), 65534, 65534)
	if e.client.checkFolders() == nil {
		t.Error("a folder of another owner was accepted")
	}
}
