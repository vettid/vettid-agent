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

// The three openers each give a connection that negotiates no descriptor
// passing, and a call carrying a descriptor never reaches it: the bus can't
// hand it over, while a plain call arrives as usual. The bus address of each
// is set to a private bus.
func TestTheThreeOpenersTakeNoDescriptors(t *testing.T) {
	addr := privateBus(t)
	oldSys, oldUser := systemBusAddress, userBusAddress
	systemBusAddress = addr
	userBusAddress = func(uint32) string { return addr }
	defer func() { systemBusAddress, userBusAddress = oldSys, oldUser }()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	openers := map[string]func() (*dbus.Conn, error){
		"OpenSystemBus": func() (*dbus.Conn, error) {
			b, err := OpenSystemBus(ctx)
			if err != nil {
				return nil, err
			}
			return b.(*dbusBus).c, nil
		},
		"OpenSystemd": func() (*dbus.Conn, error) {
			b, err := OpenSystemd(ctx)
			if err != nil {
				return nil, err
			}
			return b.(*sdClient).b.c, nil
		},
		"OpenUserSystemd": func() (*dbus.Conn, error) {
			b, err := OpenUserSystemd(ctx, 1001)
			if err != nil {
				return nil, err
			}
			return b.(*sdClient).b.c, nil
		},
	}
	for name, open := range openers {
		t.Run(name, func(t *testing.T) {
			recv, err := open()
			if err != nil {
				t.Fatal(err)
			}
			defer recv.Close()
			if recv.SupportsUnixFDs() {
				t.Fatal("the connection negotiated descriptor passing")
			}
			var arrived, plain atomic.Int32
			if err := recv.Export(&fdTarget{&arrived, &plain}, "/x", "x.y"); err != nil {
				t.Fatal(err)
			}
			// The sender can pass descriptors (it negotiates them).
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
			f, err := os.Open("/dev/null")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			to := recv.Names()[0]
			call := send.Object(to, "/x").CallWithContext(ctx, "x.y.Fd", 0, dbus.UnixFD(f.Fd()))
			if call.Err == nil || arrived.Load() != 0 {
				t.Errorf("a call with a descriptor was delivered: err %v, arrived %d", call.Err, arrived.Load())
			}
			if err := send.Object(to, "/x").CallWithContext(ctx, "x.y.Plain", 0, "hello").Err; err != nil || plain.Load() != 1 {
				t.Errorf("a plain call: %v (arrived %d)", err, plain.Load())
			}
		})
	}
}

// fdTarget is the object the receiving connection exports.
type fdTarget struct{ arrived, plain *atomic.Int32 }

func (f *fdTarget) Fd(x dbus.UnixFD) *dbus.Error { f.arrived.Add(1); return nil }
func (f *fdTarget) Plain(s string) *dbus.Error   { f.plain.Add(1); return nil }

func strconvEuid() string { return strconv.Itoa(os.Geteuid()) }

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
