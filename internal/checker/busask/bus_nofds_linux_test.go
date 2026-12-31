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

// The lasting connections never negotiate descriptor passing: the one
// OpenSystemBus and the managers' make, and the one the sdClient and the
// polkit client keep.
func TestLastingConnectionsNegotiateNoDescriptors(t *testing.T) {
	addr := privateBus(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b, err := openBusAt(ctx, addr, false)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if b.c.SupportsUnixFDs() {
		t.Error("a lasting connection negotiated descriptors")
	}
	s, err := openBusAt(ctx, addr, true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !s.c.SupportsUnixFDs() {
		t.Skip("the test bus passes no descriptors")
	}
}

// Neither of the two calls that send a descriptor leaves its connection
// open, and each uses a connection of its own, with descriptor passing, other
// than the lasting one.
func TestDescriptorCallsUseAConnectionOfTheirOwn(t *testing.T) {
	addr := privateBus(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	f, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var shorts []*dbusBus
	onShortConn = func(b *dbusBus) { shorts = append(shorts, b) }
	defer func() { onShortConn = nil }()

	lasting, err := openBusAt(ctx, addr, false)
	if err != nil {
		t.Fatal(err)
	}
	defer lasting.Close()

	// the hop's start: a property that carries a descriptor
	sd := &sdClient{lasting}
	err = sd.StartTransient(ctx, "x.service", []Prop{{"StandardOutputFileDescriptor", dbus.MakeVariant(dbus.UnixFD(f.Fd()))}})
	t.Logf("start on a bus without systemd: %v", err)
	if len(shorts) != 1 || shorts[0] == lasting || !shorts[0].c.SupportsUnixFDs() {
		t.Fatalf("the start did not use a connection of its own: %d", len(shorts))
	}
	// a start without a descriptor uses the lasting one
	_ = sd.StartTransient(ctx, "x.service", []Prop{strProp("Type", "exec")})
	if len(shorts) != 1 {
		t.Error("a start without a descriptor made a connection")
	}
	// polkit's check with a pidfd
	_, _ = lasting.CheckAuthorization(ctx, Subject{Pidfd: f, UID: 1}, "a.b.c")
	if len(shorts) != 2 || shorts[1] == lasting || !shorts[1].c.SupportsUnixFDs() {
		t.Fatalf("the check did not use a connection of its own: %d", len(shorts))
	}
	// and none outlives its call
	for i, b := range shorts {
		select {
		case <-b.c.Context().Done():
		default:
			t.Errorf("connection %d is still open", i)
		}
	}
	// a check without a pidfd uses the lasting connection
	_, _ = lasting.CheckAuthorization(ctx, Subject{PID: 1, Start: 1, UID: 1}, "a.b.c")
	if len(shorts) != 2 {
		t.Error("a check without a pidfd made a connection")
	}
	if lasting.c.SupportsUnixFDs() {
		t.Error("the lasting connection negotiated descriptors")
	}
}
