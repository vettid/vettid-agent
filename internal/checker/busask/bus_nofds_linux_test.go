//go:build linux

package busask

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// privateBus starts a message bus of its own in a folder of the test and
// returns its address.
func privateBus(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("no dbus-daemon")
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "bus.conf")
	sock := filepath.Join(dir, "bus.sock")
	cfg := `<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><type>session</type><listen>unix:path=` + sock + `</listen>
<auth>EXTERNAL</auth>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy></busconfig>`
	if err := os.WriteFile(conf, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "--config-file="+conf, "--nofork", "--print-address")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	sc := bufio.NewScanner(out)
	if !sc.Scan() || !strings.HasPrefix(sc.Text(), "unix:") {
		t.Skipf("the bus did not start: %q", sc.Text())
	}
	return "unix:path=" + sock
}

// A message with a descriptor sent to a connection busask opens never
// arrives with one: the connection takes none, so the bus delivers none; a
// message without one arrives as usual.
func TestBusConnectionTakesNoDescriptors(t *testing.T) {
	addr := privateBus(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	recv, err := openBusAt(ctx, addr, false)
	if err != nil {
		t.Fatal(err)
	}
	defer recv.Close()
	var arrived atomic.Int32
	var plain atomic.Int32
	if err := recv.c.Export(&fdTarget{&arrived, &plain}, "/x", "x.y"); err != nil {
		t.Fatal(err)
	}
	// The sender can pass descriptors (it negotiates them), as polkitd or a
	// member's service could.
	send, err := dbus.Dial(addr, dbus.WithContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	defer send.Close()
	if err := send.Auth([]dbus.Auth{dbus.AuthExternal(strconvEuid())}); err != nil {
		t.Fatal(err)
	}
	if err := send.Hello(); err != nil {
		t.Fatal(err)
	}
	if !send.SupportsUnixFDs() {
		t.Skip("the test bus passes no descriptors")
	}
	if recv.c.SupportsUnixFDs() {
		t.Fatal("the receiving connection negotiated descriptors")
	}
	f, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	to := recv.c.Names()[0]
	// a call with a descriptor in the body: the bus can't hand it over
	call := send.Object(to, "/x").CallWithContext(ctx, "x.y.Fd", 0, dbus.UnixFD(f.Fd()))
	t.Logf("the call with a descriptor: %v", call.Err)
	if call.Err == nil || arrived.Load() != 0 {
		t.Errorf("a call with a descriptor was delivered: err %v, arrived %d", call.Err, arrived.Load())
	}
	// one without arrives as usual
	if err := send.Object(to, "/x").CallWithContext(ctx, "x.y.Plain", 0, "hello").Err; err != nil || plain.Load() != 1 {
		t.Errorf("a plain call: %v (arrived %d)", err, plain.Load())
	}
}

// fdTarget is the object the receiving connection exports.
type fdTarget struct{ arrived, plain *atomic.Int32 }

func (f *fdTarget) Fd(x dbus.UnixFD) *dbus.Error { f.arrived.Add(1); return nil }
func (f *fdTarget) Plain(s string) *dbus.Error   { f.plain.Add(1); return nil }

func strconvEuid() string { return strconv.Itoa(os.Geteuid()) }
