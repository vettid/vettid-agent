//go:build linux

package channel

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

const dialRole = "VETTID_TEST_DIAL_LISTEN"

// TestRootDialListener is the server of another account: it listens and
// waits (a process of the root tests).
func TestRootDialListener(t *testing.T) {
	p := os.Getenv(dialRole)
	if p == "" {
		t.Skip("a process of the root tests")
	}
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_ = os.WriteFile(p+".ready", nil, 0o600)
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
	}
}

// DialRootSocket refuses a socket that is not exactly what install makes:
// a link, another mode or group, a folder others can change, a server that
// is not root, and a file swapped between the check and the connect.
func TestRootDialRootSocketRefusals(t *testing.T) {
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
	// (Not under /run, which is mounted noexec: the other account's
	// process is started from here.)
	_ = os.MkdirAll("/usr/local/libexec", 0o755)
	base, err := os.MkdirTemp("/usr/local/libexec", "vt-dial-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	const gid = 4242
	listen := func(name string, mode os.FileMode, g int) string {
		p := filepath.Join(base, name)
		l, err := net.Listen("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		l.(*net.UnixListener).SetUnlinkOnClose(false)
		t.Cleanup(func() { l.Close() })
		if err := os.Chown(p, 0, g); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := listen("good", 0o660, gid)
	c, err := DialRootSocket(context.Background(), good, gid)
	if err != nil {
		t.Fatalf("the socket as install makes it: %v", err)
	}
	c.Close()

	refused := func(name string, err error) {
		t.Helper()
		if err == nil || !errors.Is(err, ErrNotService) {
			t.Errorf("%s: %v", name, err)
		}
	}
	dial := func(p string, g uint32) error {
		c, err := DialRootSocket(context.Background(), p, g)
		if err == nil {
			c.Close()
		}
		return err
	}
	refused("a wider mode", dial(listen("wide", 0o666, gid), gid))
	refused("a narrower mode", dial(listen("narrow", 0o600, gid), gid))
	refused("another group", dial(listen("othergroup", 0o660, gid+1), gid))
	link := filepath.Join(base, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	refused("a link", dial(link, gid))
	refused("a relative path", dial("good", gid))

	// A folder others can write.
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(open, 0o777)
	l2, err := net.Listen("unix", filepath.Join(open, "s"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l2.Close() })
	_ = os.Chown(filepath.Join(open, "s"), 0, gid)
	_ = os.Chmod(filepath.Join(open, "s"), 0o660)
	refused("a folder others can write", dial(filepath.Join(open, "s"), gid))

	// A server that is not root: the socket is made by another account's
	// process and then given to root.
	other := filepath.Join(base, "other")
	self, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(base, "probe.test")
	if err := os.WriteFile(probe, self, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(probe, "-test.run=^TestRootDialListener$", "-test.count=1")
	cmd.Env = []string{dialRole + "=" + other}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	if err := os.Chmod(base, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	waitFile(t, other+".ready")
	_ = os.Chmod(base, 0o755)
	_ = os.Chown(other, 0, gid)
	_ = os.Chmod(other, 0o660)
	refused("a server that is not root", dial(other, gid))

	// The file swapped for another socket between the check and the connect.
	swapped := listen("swapped", 0o660, gid)
	spare := listen("spare", 0o660, gid)
	dialHook = func() { _ = os.Rename(spare, swapped) }
	t.Cleanup(func() { dialHook = func() {} })
	refused("a socket swapped after the check", dial(swapped, gid))
}

func waitFile(t *testing.T, p string) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(p); err == nil {
			return
		}
		exec.Command("sleep", "0.05").Run()
	}
	t.Fatalf("%s did not appear", p)
}
