//go:build linux

package admincheck

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Root tests: run as root with VETTID_TEST_LINUX_ROOT=1 on a Linux VM or
// the ubuntu CI runner (they read the real sudo, doas and PAM setup, make
// the probes as another account, and create and remove test accounts).
func needRoot(t *testing.T) {
	t.Helper()
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
}

func rootCmd(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
}

// testMember makes an account with a locked password and removes it (and
// its rule files) at the end.
func testMember(t *testing.T, name string) uint32 {
	t.Helper()
	rootCmd(t, "useradd", "-M", "-s", "/usr/sbin/nologin", name)
	t.Cleanup(func() {
		_ = os.Remove("/etc/sudoers.d/90-vt-" + name)
		_ = exec.Command("userdel", name).Run()
	})
	out, err := exec.Command("id", "-u", name).Output()
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return uint32(n)
}

func runReal(uid uint32) Outcome {
	return Config{Sys: System{}, MemberUID: uid, Refusing: []string{"docker", "disk", "root", "shadow"}, Report: true,
		// The policy checker's half is not built: a clear fake stands for it.
		External: func(context.Context) ExternalResult { return ExternalResult{} }}.Run(context.Background())
}

func hasReason(o Outcome, prefix string) bool {
	return slices.ContainsFunc(o.Reasons, func(r string) bool { return r == prefix || strings.HasPrefix(r, prefix+":") })
}

// The real sudo, cvtsudoers, PAM files and accounts: an account with no
// rules is clear, and each way of being an administrator is found.
func TestRootRealSystemDecisions(t *testing.T) {
	needRoot(t)
	if _, err := os.Stat("/usr/bin/sudo"); err != nil {
		t.Skip("no sudo here")
	}
	name := "vtadmtest"
	uid := testMember(t, name)
	base := runReal(uid)
	sv, _ := exec.Command("/usr/bin/sudo", "-V").CombinedOutput()
	t.Logf("sudo: %s", strings.SplitN(string(sv), "\n", 2)[0])
	if sudoIsRS() {
		// The system's sudo is sudo-rs (Ubuntu 26.04's default): its rules
		// are not read, so every result is not checked, never clear (or
		// admin, which wins, where this host leaves /usr/local open).
		if !(base.Result == OutNotChecked && hasReason(base, "sudo_impl")) && !usrLocalOpenHere(base) {
			t.Fatalf("with sudo-rs as sudo: %+v", base)
		}
		return
	}
	if base.Result != OutClear && !usrLocalOpenHere(base) {
		t.Fatalf("an account with no rules: %+v", base)
	}
	// clear: what an account with no rules gets on this host (clear, or only
	// a /usr/local folder this host leaves open to every account).
	clear := func(o Outcome) bool { return o.Result == base.Result && slices.Equal(o.Reasons, base.Reasons) }
	rule := "/etc/sudoers.d/90-vt-" + name
	put := func(body string) {
		t.Helper()
		if err := os.WriteFile(rule, []byte(body), 0o440); err != nil {
			t.Fatal(err)
		}
		rootCmd(t, originalVisudo(t), "-c", "-q", "-f", rule)
	}
	put(name + " ALL=(ALL) NOPASSWD: ALL\n")
	if o := runReal(uid); o.Result != OutAdmin || !hasReason(o, RSudoNoPassword) {
		t.Errorf("NOPASSWD: %+v", o)
	}
	put(name + " ALL=(ALL) ALL\n")
	if o := runReal(uid); !clear(o) {
		t.Errorf("a rule with a password: %+v", o)
	}
	put("Defaults:" + name + " !authenticate\n" + name + " ALL=(ALL) ALL\n")
	if o := runReal(uid); o.Result != OutAdmin || !hasReason(o, RSudoNoPassword) {
		t.Errorf("!authenticate: %+v", o)
	}
	put("Defaults:" + name + " timestamp_timeout=-1\n" + name + " ALL=(ALL) ALL\n")
	if o := runReal(uid); o.Result != OutAdmin || !hasReason(o, RSudoTimeout) {
		t.Errorf("timestamp_timeout=-1: %+v", o)
	}
	_ = os.Remove(rule)
	rootCmd(t, "usermod", "-aG", "disk", name)
	if o := runReal(uid); o.Result != OutAdmin || !hasReason(o, RGroup+":disk") && !hasReason(o, RGroup) {
		t.Errorf("a refusing group: %+v", o)
	}
	rootCmd(t, "gpasswd", "-d", name, "disk")
	rootCmd(t, "usermod", "-p", "", name)
	if o := runReal(uid); o.Result != OutAdmin || !hasReason(o, REmptyPassword) {
		t.Errorf("an empty password: %+v", o)
	}
	rootCmd(t, "usermod", "-L", name)
	if o := runReal(uid); !clear(o) {
		t.Errorf("after locking again: %+v", o)
	}
	if o := runReal(0); o.Result != OutAdmin || !hasReason(o, RUIDZero) {
		t.Errorf("uid 0: %+v", o)
	}
}

// sudoIsRS is true when a setuid sudo-rs is installed: the check judges
// every setuid sudo, and sudo-rs's rules are not read.
func sudoIsRS() bool {
	for _, p := range []string{"/usr/bin/sudo", "/usr/bin/sudo-rs", "/usr/lib/cargo/bin/sudo"} {
		out, err := exec.Command(p, "-V").CombinedOutput()
		if err == nil && strings.HasPrefix(string(out), "sudo-rs") {
			return true
		}
	}
	return false
}

// originalVisudo is the visudo of the original sudo, which the rules here
// are written for: where sudo-rs is the default (Ubuntu 26.04), plain visudo
// is sudo-rs's, which refuses settings such as !authenticate.
func originalVisudo(t *testing.T) string {
	t.Helper()
	for _, p := range []string{"/usr/sbin/visudo.ws", "/usr/bin/visudo.ws", "/usr/sbin/visudo", "/usr/bin/visudo"} {
		out, err := exec.Command(p, "-V").CombinedOutput()
		if err == nil && strings.HasPrefix(string(out), "visudo version") {
			t.Logf("visudo: %s", p)
			return p
		}
	}
	t.Skip("no visudo of the original sudo here")
	return ""
}

// usrLocalOpenHere is true when the result's only reason is a /usr/local
// folder that this host itself leaves writable beyond root (a CI runner's
// image does): a mode with group or other write, another owner, or an access
// list. It is checked here apart from the code under test.
func usrLocalOpenHere(o Outcome) bool {
	if o.Result != OutAdmin || !slices.Equal(o.Reasons, []string{RUsrLocalWritable}) {
		return false
	}
	for _, p := range []string{"/usr/local", "/usr/local/bin", "/usr/local/sbin"} {
		var st unix.Stat_t
		if unix.Stat(p, &st) != nil {
			continue
		}
		if st.Uid != 0 || st.Mode&0o022 != 0 {
			return true
		}
		if n, err := unix.Getxattr(p, "system.posix_acl_access", nil); err == nil && n > 0 {
			return true
		}
	}
	return false
}

// doas, when it is installed: a permit nopass rule is found.
func TestRootRealDoas(t *testing.T) {
	needRoot(t)
	if _, err := exec.LookPath("doas"); err != nil {
		t.Skip("no doas here")
	}
	name := "vtdoastest"
	uid := testMember(t, name)
	old, oerr := os.ReadFile("/etc/doas.conf")
	t.Cleanup(func() {
		if oerr == nil {
			_ = os.WriteFile("/etc/doas.conf", old, 0o600)
		} else {
			_ = os.Remove("/etc/doas.conf")
		}
	})
	if err := os.WriteFile("/etc/doas.conf", []byte("permit nopass "+name+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if o := runReal(uid); o.Result != OutAdmin || !hasReason(o, RDoasNopass) {
		t.Errorf("permit nopass: %+v", o)
	}
	if err := os.WriteFile("/etc/doas.conf", []byte("permit "+name+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if o := runReal(uid); hasReason(o, RDoasNopass) {
		t.Errorf("a rule with a password: %+v", o)
	}
}

// A folder with one root-only file, one world-readable file and sockets,
// reachable by the probe's account or not.
func probeFolder(t *testing.T) string {
	t.Helper()
	_ = os.MkdirAll("/usr/local/libexec", 0o755)
	d, err := os.MkdirTemp("/usr/local/libexec", "vt-probe-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	return d
}

func nobody() Subject {
	return Subject{User: User{Name: "nobody", UID: 65534, GID: 65534}, GIDs: []uint32{65534}, Groups: []string{"nogroup"}}
}

func listenAt(t *testing.T, p string, mode os.FileMode) net.Listener {
	t.Helper()
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return l
}

// The probe thread acts as the member: it can't open a file only root can
// read, and it can open one the member could (§13). A socket answers by
// its mode, and one that never answers ends in "could not check" within
// the time limit.
func TestRootProbeActsAsTheMember(t *testing.T) {
	needRoot(t)
	d := probeFolder(t)
	secret := filepath.Join(d, "secret")
	open := filepath.Join(d, "open")
	for p, m := range map[string]os.FileMode{secret: 0o600, open: 0o644} {
		if err := os.WriteFile(p, []byte("x"), m); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(p, m)
	}
	sockOpen := filepath.Join(d, "s-open")
	sockShut := filepath.Join(d, "s-shut")
	listenAt(t, sockOpen, 0o666)
	listenAt(t, sockShut, 0o600)
	// A socket that never accepts, with its queue full: a connect would
	// block for ever.
	sockFull := filepath.Join(d, "s-full")
	fullFD, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fullFD) })
	if err := unix.Bind(fullFD, &unix.SockaddrUnix{Name: sockFull}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sockFull, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := unix.Listen(fullFD, 0); err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ {
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { unix.Close(fd) })
		if err := unix.Connect(fd, &unix.SockaddrUnix{Name: sockFull}); err == unix.EAGAIN {
			break // the queue is full
		} else if err != nil || i > 100 {
			t.Fatalf("filling the queue: %v after %d", err, i)
		}
	}
	gone := filepath.Join(d, "gone")
	targets := []ProbeTarget{
		{Name: "secret", Path: secret}, {Name: "open", Path: open},
		{Name: "sockopen", Path: sockOpen, Socket: true}, {Name: "sockshut", Path: sockShut, Socket: true},
		{Name: "sockfull", Path: sockFull, Socket: true}, {Name: "gone", Path: gone, Socket: true},
	}
	t0 := time.Now()
	res := System{}.Probe(context.Background(), nobody(), targets)
	took := time.Since(t0)
	want := map[string]ProbeStatus{
		"secret": ProbeNo, "open": ProbeReached, "sockopen": ProbeReached, "sockshut": ProbeNo, "sockfull": ProbeCouldNot, "gone": ProbeNo,
	}
	for _, r := range res {
		if r.Status != want[r.Target.Name] {
			t.Errorf("%s: status %d, want %d", r.Target.Name, r.Status, want[r.Target.Name])
		}
	}
	if took > 4*time.Second {
		t.Errorf("the probes took %s", took)
	}
	// As root, the same file opens: the difference is the thread's, not
	// the file's.
	if fd, err := unix.Open(secret, unix.O_RDONLY, 0); err != nil {
		t.Errorf("root can't open it: %v", err)
	} else {
		unix.Close(fd)
	}
	// A member's mode that gives the access through its group.
	if err := os.Chown(secret, 0, 65534); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secret, 0o640); err != nil {
		t.Fatal(err)
	}
	res = System{}.Probe(context.Background(), nobody(), targets[:1])
	if res[0].Status != ProbeReached {
		t.Errorf("a file the member's group can read: %d", res[0].Status)
	}
}

// After the probes the thread is gone with its goroutine: no thread of
// this process keeps the member's file-system uid, and every other thread
// still reads root's files.
func TestRootProbeThreadIsDiscarded(t *testing.T) {
	needRoot(t)
	d := probeFolder(t)
	secret := filepath.Join(d, "secret")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		System{}.Probe(context.Background(), nobody(), []ProbeTarget{{Name: "secret", Path: secret}})
	}
	leaked := func() []string {
		var l []string
		ents, _ := os.ReadDir("/proc/self/task")
		for _, e := range ents {
			b, err := os.ReadFile("/proc/self/task/" + e.Name() + "/status")
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(b), "\n") {
				if f, ok := strings.CutPrefix(line, "Uid:"); ok {
					v := strings.Fields(f)
					if len(v) == 4 && v[3] != "0" {
						l = append(l, fmt.Sprintf("%s fsuid %s", e.Name(), v[3]))
					}
				}
			}
		}
		return l
	}
	deadline := time.Now().Add(5 * time.Second)
	var l []string
	for time.Now().Before(deadline) {
		if l = leaked(); len(l) == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(l) > 0 {
		t.Errorf("threads still the member's: %v", l)
	}
	// Goroutines on every thread the runtime has: all read the file.
	errs := make(chan error, 64)
	for i := 0; i < 64; i++ {
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			fd, err := unix.Open(secret, unix.O_RDONLY, 0)
			if err == nil {
				unix.Close(fd)
			}
			errs <- err
		}()
	}
	for i := 0; i < 64; i++ {
		if err := <-errs; err != nil {
			t.Errorf("a thread of this process can't open root's file: %v", err)
			break
		}
	}
}

// The elevated commands' ticket drop, on the real folder: root's file for
// the invoking account goes, a link in its place is removed as a link.
func TestRootDropTicketOnTheRealFolder(t *testing.T) {
	needRoot(t)
	name := "vttickettest"
	uid := testMember(t, name)
	var files []string
	for _, d := range []string{TicketDir, SudoRsTickets} {
		if _, err := os.Stat(d); err != nil {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
			dir := d
			t.Cleanup(func() { _ = os.Remove(dir) })
		}
	}
	// Sudo since 1.9.15 names its time stamp by the uid, older sudo by the
	// login name; sudo-rs by the uid.
	mine := []string{filepath.Join(TicketDir, name), filepath.Join(TicketDir, strconv.Itoa(int(uid))), filepath.Join(SudoRsTickets, strconv.Itoa(int(uid)))}
	other := []string{filepath.Join(TicketDir, "vt-other-keep"), filepath.Join(SudoRsTickets, "65001")}
	files = append(mine, other...)
	for _, p := range files {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		p := p
		t.Cleanup(func() { _ = os.Remove(p) })
	}
	t.Setenv("SUDO_UID", strconv.Itoa(int(uid)))
	if err := DropInvokerTicket(); err != nil {
		t.Fatal(err)
	}
	for _, p := range mine {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s is still there", p)
		}
	}
	for _, p := range other {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("another account's time stamp %s was removed", p)
		}
	}
}

// A time stamp made by the real sudo is removed by the drop: the member
// authenticates once against a throwaway rule (with a password set for the
// test account), the file appears in sudo's folder, and the drop removes
// it. Whatever way the installed sudo names it (by uid since 1.9.15, by the
// login name before, sudo-rs by uid), it is gone afterwards.
func TestRootDropTicketRemovesARealSudoTicket(t *testing.T) {
	needRoot(t)
	sudo, err := exec.LookPath("sudo")
	if err != nil {
		t.Skip("no sudo")
	}
	name := "vtrealticket"
	uid := testMember(t, name)
	rootCmd(t, "sh", "-c", "echo "+name+":vt-pass-1 | chpasswd")
	rule := "/etc/sudoers.d/90-vt-" + name
	t.Cleanup(func() { _ = os.Remove(rule) })
	if err := os.WriteFile(rule, []byte(name+" ALL=(root) /bin/true\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	list := func() []string {
		var out []string
		for _, d := range []string{TicketDir, SudoRsTickets} {
			ents, err := os.ReadDir(d)
			if err != nil {
				continue
			}
			for _, e := range ents {
				if e.Name() == name || e.Name() == strconv.Itoa(int(uid)) {
					out = append(out, filepath.Join(d, e.Name()))
				}
			}
		}
		return out
	}
	cmd := exec.Command(sudo, "-u", name, sudo, "-S", "true")
	cmd.Stdin = strings.NewReader("vt-pass-1\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the member's own sudo: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		for _, p := range list() {
			_ = os.Remove(p)
		}
	})
	if len(list()) == 0 {
		t.Fatal("sudo made no time stamp to remove")
	}
	t.Setenv("SUDO_UID", strconv.Itoa(int(uid)))
	if err := DropInvokerTicket(); err != nil {
		t.Fatal(err)
	}
	if left := list(); len(left) != 0 {
		t.Errorf("a real time stamp is left: %v", left)
	}
}
