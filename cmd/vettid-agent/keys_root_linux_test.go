//go:build linux

package main

// Root tests of the connector's data key (AGENT-PLAN A5.6, part 2;
// AGENT-LINUX-RUNTIME §5, §13), on the throwaway pairings of
// service_root_linux_test.go: the real units, with LoadCredentialEncrypted=
// loading a key sealed by systemd-creds; the elevated pair's and forget's
// key steps, with the real systemctl, the real lock and the real uid drop of
// state-wipe. The host-key tests run anywhere root tests run, CI included.
// The TPM tests need a TPM 2.0 and make their own with swtpm and the kernel's
// vtpm proxy (the Lima VM has both); they skip, saying why, where there is
// none, and never where a real TPM is there (they would clear it).

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/protect"
	"github.com/vettid/vettid-agent/internal/state"
	"github.com/vettid/vettid-agent/internal/syscred"
)

// TestRootHelperStateWipe is `state-wipe` as the elevated command starts
// it: as the connector's account, by the real uid drop.
func TestRootHelperStateWipe(t *testing.T) {
	if os.Getenv(rootRoleVar) != "statewipe" {
		t.Skip("a helper process of the root tests")
	}
	args := []string{"--name", os.Getenv("VETTID_TEST_NAME")}
	if os.Getenv("VETTID_TEST_CHECK") == "1" {
		args = append(args, "--check")
	}
	os.Exit(runStateWipe(args, os.Stdout, os.Stderr))
}

// TestRootHelperMakeState makes the pairing's state file as the connector's
// account, under the key in VETTID_TEST_KEYHEX (which it puts in a
// credentials folder of its own, as systemd would).
func TestRootHelperMakeState(t *testing.T) {
	if os.Getenv(rootRoleVar) != "makestate" {
		t.Skip("a helper process of the root tests")
	}
	n := os.Getenv("VETTID_TEST_NAME")
	key, err := hex.DecodeString(os.Getenv("VETTID_TEST_KEYHEX"))
	if err != nil || len(key) != 32 {
		fmt.Println("makestate: bad key")
		os.Exit(1)
	}
	cd, err := os.MkdirTemp("", "cred")
	if err != nil {
		fmt.Println("makestate:", err)
		os.Exit(1)
	}
	defer os.RemoveAll(cd)
	if err := os.WriteFile(filepath.Join(cd, protect.CredentialName(n)), key, 0o400); err != nil {
		fmt.Println("makestate:", err)
		os.Exit(1)
	}
	os.Setenv("CREDENTIALS_DIRECTORY", cd)
	st, err := state.Open(filepath.Join(stateRoot, n))
	if err != nil {
		fmt.Println("makestate:", err)
		os.Exit(1)
	}
	defer st.Close()
	raw, _ := (&pairing.Record{Phase: pairing.PhasePaired, Device: []byte(`{"name":"agent","vault_id":"v1","device_id":"d1"}`)}).Encode()
	if err := st.Create(protect.NewSystemdCred(n), raw); err != nil {
		fmt.Println("makestate:", err)
		os.Exit(1)
	}
	fmt.Println("makestate: ok")
}

// seal seals key (a fresh one if nil) as the pairing's credential.
func (e *svcEnv) seal(mode syscred.Mode) []byte {
	e.t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		e.t.Fatal(err)
	}
	e.sealKey(mode, key)
	return key
}

func (e *svcEnv) sealKey(mode syscred.Mode, key []byte) {
	e.t.Helper()
	warn, err := (&protect.CredSealer{Rand: func(b []byte) error { copy(b, key); return nil }}).SealNew(e.cfgDir, e.name, mode)
	if err != nil {
		e.t.Fatalf("seal: %v", err)
	}
	if warn != nil {
		e.t.Logf("seal: %v", warn)
	}
}

func (e *svcEnv) credPath() string { return filepath.Join(e.cfgDir, protect.SealedCredFile) }

// credKey is the key the sealed credential holds, as root unseals it.
func (e *svcEnv) credKey() []byte {
	e.t.Helper()
	out, err := exec.Command("/usr/bin/systemd-creds", "decrypt", "--name="+protect.CredentialName(e.name), e.credPath(), "-").Output()
	if err != nil {
		e.t.Fatalf("decrypt: %v", err)
	}
	return out
}

// makeState makes the pairing's state file under key, as the connector.
func (e *svcEnv) makeState(key []byte) {
	e.t.Helper()
	// The service holds the state folder's lock while it runs.
	_ = exec.Command("systemctl", "stop", e.service).Run()
	c := exec.Command(e.bin, "-test.run=^TestRootHelperMakeState$", "-test.count=1")
	c.Env = []string{"PATH=/usr/bin:/bin", rootRoleVar + "=makestate", "VETTID_TEST_NAME=" + e.name, "VETTID_TEST_KEYHEX=" + hex.EncodeToString(key)}
	c.Dir = "/"
	_, gid := idsOf(e.t, e.conn)
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: e.connUID, Gid: gid, Groups: []uint32{}}}
	out, err := c.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "makestate: ok") {
		e.t.Fatalf("make state: %v %s", err, out)
	}
}

func (e *svcEnv) statePath() string { return filepath.Join(e.stateDir, state.StateFileName) }

// keys is the elevated commands' steps as the binary runs them, with
// state-wipe started as the test binary.
func (e *svcEnv) keys() *keyOps {
	old := stateWipeCommand
	e.t.Cleanup(func() { stateWipeCommand = old })
	stateWipeCommand = func(n string, check bool) (string, []string, []string, error) {
		env := []string{"PATH=/usr/bin:/bin", rootRoleVar + "=statewipe", "VETTID_TEST_NAME=" + n}
		if check {
			env = append(env, "VETTID_TEST_CHECK=1")
		}
		return e.bin, []string{"-test.run=^TestRootHelperStateWipe$", "-test.count=1"}, env, nil
	}
	return newKeyOps()
}

// status is the service's status text as root gets it.
func (e *svcEnv) status() string { return dialOutcome(e.name, channel.OpStatus) }

// watchCred polls the sealed key's file and counts the times it was not
// there; stop returns the count.
func (e *svcEnv) watchCred() (stop func() int64) {
	var missing atomic.Int64
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for {
			select {
			case <-done:
				return
			default:
			}
			if _, err := os.Lstat(e.credPath()); err != nil {
				missing.Add(1)
			}
			time.Sleep(200 * time.Microsecond)
		}
	}()
	return func() int64 { close(done); <-finished; return missing.Load() }
}

func (e *svcEnv) active(unit string) bool {
	return strings.TrimSpace(e.cmdOut("systemctl", "is-active", unit)) == "active"
}

// mustRead returns the file's bytes.
func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// With the host key (--no-tpm): the unit loads the sealed key, the service
// reads its 32 bytes and opens the state; pair --restart replaces the key and
// the state; forget leaves a placeholder; the sealed file is never missing;
// the member can read neither the sealed key nor the state.
func TestRootKeyHostKeyPath(t *testing.T) {
	e := setupSvc(t)
	k := e.keys()
	// The service started with the credential (it refuses to run without
	// a 32-byte key) and says the keys are the host key's.
	got := e.status()
	if !strings.HasPrefix(got, "ok 0 Not paired.") || !strings.Contains(got, syscred.TextHostKeyStatus) || !strings.Contains(got, "stays on this computer until an administrator runs `vettid-agent forget") {
		t.Fatalf("status: %q", got)
	}
	// The key it was given is the one sealed: a state file made under that
	// key opens.
	e.makeState(e.credKey())
	e.restartService()
	got = e.status()
	if !strings.Contains(got, `Paired: yes, as "agent"`) || !strings.Contains(got, syscred.TextHostKeyStatus) {
		t.Fatalf("status with a state: %q", got)
	}
	// The unit's credentials folder, as the running service sees it: one
	// file, 32 bytes, in a folder only root and the service's account can
	// reach.
	pid := e.show("MainPID")
	env := mustRead(t, "/proc/"+pid+"/environ")
	var credDir string
	for _, kv := range bytes.Split(env, []byte{0}) {
		if v, ok := bytes.CutPrefix(kv, []byte("CREDENTIALS_DIRECTORY=")); ok {
			credDir = string(v)
		}
	}
	if credDir == "" {
		t.Fatal("the service has no CREDENTIALS_DIRECTORY")
	}
	if st, err := os.Stat(filepath.Join(credDir, protect.CredentialName(e.name))); err != nil || st.Size() != 32 {
		t.Errorf("the credential as the service sees it: %v %v", st, err)
	}
	if _, err := os.Stat(filepath.Join(credDir, protect.SealedCredFile)); err == nil {
		t.Error("the sealed file is in the credentials folder")
	}
	// The member can read neither.
	for _, p := range []string{e.credPath(), e.statePath(), filepath.Join(credDir, protect.CredentialName(e.name))} {
		c := exec.Command("/usr/bin/cat", p)
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: e.memberUID, Gid: e.memberUID, Groups: []uint32{}}}
		if out, err := c.CombinedOutput(); err == nil {
			t.Errorf("the member read %s: %q", filepath.Base(p), out)
		}
	}
	before := mustRead(t, e.credPath())
	// The old file held open from outside, to see its bytes after the
	// rename (a second name for it would make the overwrite skip it).
	old, err := os.Open(e.credPath())
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	oldKey := e.credKey()

	// pair --restart: the state and the key are replaced; the sealed file is
	// never missing; the service runs, with the new key and no pairing.
	stop := e.watchCred()
	var out bytes.Buffer
	if rc := k.pairDone(e.name, true, &out); rc != 0 {
		stop()
		t.Fatalf("pair --restart: %d %s", rc, out.String())
	}
	if n := stop(); n != 0 {
		t.Errorf("the sealed key was missing %d times during pair", n)
	}
	if _, err := os.Lstat(e.statePath()); !os.IsNotExist(err) {
		t.Error("the old state file is left")
	}
	after := mustRead(t, e.credPath())
	if bytes.Equal(before, after) || bytes.Equal(oldKey, e.credKey()) {
		t.Error("the key was not replaced")
	}
	if b, _ := io.ReadAll(old); len(b) == 0 || !bytes.Equal(b, make([]byte, len(b))) {
		t.Error("the old sealed bytes were not overwritten")
	}
	if !e.active(e.service) || !e.active(e.socket) {
		t.Errorf("after pair: service %q socket %q", e.show("ActiveState"), e.cmdOut("systemctl", "is-active", e.socket))
	}
	if got := e.status(); !strings.HasPrefix(got, "ok 0 Not paired.") {
		t.Errorf("status after pair: %q", got)
	}
	// Without --restart and with a pairing: refused before anything changes.
	e.makeState(e.credKey())
	e.restartService()
	_ = e.status() // starts the service
	before = mustRead(t, e.credPath())
	out.Reset()
	if rc := k.pairDone(e.name, false, &out); rc != 1 || !strings.Contains(out.String(), "--restart") {
		t.Fatalf("pair without --restart: %d %q", rc, out.String())
	}
	if !bytes.Equal(before, mustRead(t, e.credPath())) || !e.active(e.service) {
		t.Error("a refused pair changed the key or stopped the service")
	}
	if _, err := os.Lstat(e.statePath()); err != nil {
		t.Error("a refused pair removed the state")
	}

	// forget: the state is gone, a placeholder replaces the key, the socket
	// is up, the service is not started by it.
	stop = e.watchCred()
	out.Reset()
	var errOut bytes.Buffer
	if rc := k.forget(e.name, &out, &errOut); rc != 0 {
		stop()
		t.Fatalf("forget: %d %s %s", rc, out.String(), errOut.String())
	}
	if n := stop(); n != 0 {
		t.Errorf("the sealed key was missing %d times during forget", n)
	}
	if !strings.Contains(out.String(), "Forgotten") {
		t.Errorf("forget said %q", out.String())
	}
	if _, err := os.Lstat(e.statePath()); !os.IsNotExist(err) {
		t.Error("forget left the state file")
	}
	if bytes.Equal(before, mustRead(t, e.credPath())) {
		t.Error("forget kept the old sealed key")
	}
	if !e.active(e.socket) || e.active(e.service) {
		t.Errorf("after forget: socket %v service %q", e.active(e.socket), e.show("ActiveState"))
	}
	if got := e.status(); !strings.HasPrefix(got, "ok 0 Not paired.") {
		t.Errorf("status after forget: %q", got)
	}
}

// A seal that stops between its steps leaves the old sealed key in place and
// loadable, and no new file.
func TestRootKeyStoppedSealKeepsTheOldKey(t *testing.T) {
	e := setupSvc(t)
	before := mustRead(t, e.credPath())
	s := &protect.CredSealer{FS: failRename{}}
	if _, err := s.SealNew(e.cfgDir, e.name, syscred.ModeHost); err == nil {
		t.Fatal("the seal did not stop")
	}
	if !bytes.Equal(before, mustRead(t, e.credPath())) {
		t.Error("the old sealed key changed")
	}
	if _, err := os.Lstat(filepath.Join(e.cfgDir, protect.SealedCredNew)); !os.IsNotExist(err) {
		t.Error("data-key.cred.new is left")
	}
	e.restartService()
	if got := e.status(); !strings.HasPrefix(got, "ok 0 Not paired.") {
		t.Errorf("the unit does not start on the old key: %q", got)
	}
	// A leftover data-key.cred.new, even a link, is replaced by the next seal.
	if err := os.Symlink("/etc/passwd", filepath.Join(e.cfgDir, protect.SealedCredNew)); err != nil {
		t.Fatal(err)
	}
	e.seal(syscred.ModeHost)
	if b, _ := os.ReadFile("/etc/passwd"); bytes.Contains(mustRead(t, e.credPath()), b[:8]) {
		t.Error("the link was followed")
	}
	if _, err := os.Lstat(filepath.Join(e.cfgDir, protect.SealedCredNew)); !os.IsNotExist(err) {
		t.Error("data-key.cred.new is left after the next seal")
	}
}

// failRename is the real file steps with the rename failing: a stop between
// the tool and the rename.
type failRename struct{}

func (failRename) Remove(p string) error { return os.Remove(p) }
func (failRename) OpenOld(string) (protect.CredOld, error) {
	return nil, nil
}
func (failRename) CheckNew(string) error    { return nil }
func (failRename) Rename(_, _ string) error { return errors.New("stopped") }
func (failRename) SyncDir(string) error     { return nil }

// state-wipe, started by the elevated command as the connector's account,
// refuses a link, a FIFO, a file with two links and a file of another owner
// in the state folder; root follows none of them, and the elevated pair
// --restart stops with the service stopped and nothing sealed.
func TestRootKeyStateWipeRefusals(t *testing.T) {
	e := setupSvc(t)
	k := e.keys()
	_ = e.status() // the service makes the state folder
	canary := filepath.Join(t.TempDir(), "canary")
	if err := os.WriteFile(canary, []byte("outside the folder"), 0o644); err != nil {
		t.Fatal(err)
	}
	plant := map[string]func(p string) error{
		"a link":           func(p string) error { return os.Symlink(canary, p) },
		"a FIFO":           func(p string) error { return syscall.Mkfifo(p, 0o600) },
		"a file of root's": func(p string) error { return os.WriteFile(p, []byte("x"), 0o666) },
		"two links": func(p string) error {
			if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
				return err
			}
			if err := os.Chown(p, int(e.connUID), -1); err != nil {
				return err
			}
			return os.Link(p, filepath.Join(e.stateDir, "other"))
		},
	}
	for name, f := range plant {
		t.Run(name, func(t *testing.T) {
			p := e.statePath()
			os.Remove(p)
			os.Remove(filepath.Join(e.stateDir, "other"))
			if err := f(p); err != nil {
				t.Fatal(err)
			}
			defer os.Remove(filepath.Join(e.stateDir, "other"))
			defer os.Remove(p)
			before := mustRead(t, canary)
			for _, check := range []bool{true, false} {
				got, err := k.wipe(e.name, keyConfig{ConnectorUID: e.connUID}, check)
				if err == nil || !strings.Contains(err.Error(), "refused") {
					t.Fatalf("check=%v: %q %v", check, got, err)
				}
			}
			if !bytes.Equal(before, mustRead(t, canary)) {
				t.Error("the file the link names changed")
			}
			if _, err := os.Lstat(p); err != nil {
				t.Errorf("the planted file was removed: %v", err)
			}
			// pair --restart and forget stop at it, with nothing sealed.
			credBefore := mustRead(t, e.credPath())
			var out, errOut bytes.Buffer
			if rc := k.pairDone(e.name, true, &out); rc != 1 || !strings.Contains(out.String(), "refused") {
				t.Errorf("pair --restart: %d %q", rc, out.String())
			}
			if !bytes.Equal(credBefore, mustRead(t, e.credPath())) {
				t.Error("pair --restart replaced the key")
			}
			// forget cannot erase it, and still replaces the key (root owns
			// its folder), so that what is left can't be opened; the
			// connector stays stopped.
			if rc := k.forget(e.name, &out, &errOut); rc != 1 || !strings.Contains(errOut.String(), "refused") || !strings.Contains(errOut.String(), "key is replaced") {
				t.Errorf("forget: %d %q", rc, errOut.String())
			}
			if bytes.Equal(credBefore, mustRead(t, e.credPath())) {
				t.Error("forget did not replace the key")
			}
			if e.active(e.service) {
				t.Error("the service runs after a forget that could not erase the state")
			}
		})
	}
}

// The state-wipe the elevated command starts really is the connector's
// account: a member who runs it is refused, and so is root.
func TestRootKeyStateWipeNeedsTheConnectorAccount(t *testing.T) {
	e := setupSvc(t)
	for _, who := range []string{e.member, "root"} {
		c := exec.Command(e.bin, "-test.run=^TestRootHelperStateWipe$", "-test.count=1")
		c.Env = []string{"PATH=/usr/bin:/bin", rootRoleVar + "=statewipe", "VETTID_TEST_NAME=" + e.name}
		if who != "root" {
			c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: e.memberUID, Gid: e.memberUID, Groups: []uint32{}}}
		}
		out, err := c.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "not run as the pairing's connector account") {
			t.Errorf("%s: %v %q", who, err, out)
		}
	}
	// A configuration that names another uid than the account's.
	if _, err := e.keys().wipe(e.name, keyConfig{ConnectorUID: e.connUID + 1}, true); err == nil || !strings.Contains(err.Error(), "not the one its configuration names") {
		t.Errorf("another uid in the configuration: %v", err)
	}
	// With the connector's uid but a supplementary group held, refused.
	c := exec.Command(e.bin, "-test.run=^TestRootHelperStateWipe$", "-test.count=1")
	c.Env = []string{"PATH=/usr/bin:/bin", rootRoleVar + "=statewipe", "VETTID_TEST_NAME=" + e.name}
	_, gid := idsOf(t, e.conn)
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: e.connUID, Gid: gid, Groups: []uint32{gid}}}
	if out, err := c.CombinedOutput(); err == nil || !strings.Contains(string(out), "supplementary group") {
		t.Errorf("held group: %v %q", err, out)
	}
}

// A state file sealed under another key does not open; the credential's
// name binds it to the pairing (systemd refuses it under another name).
func TestRootKeyNameBindsTheCredential(t *testing.T) {
	a := setupSvc(t)
	b := setupSvc(t)
	// A's sealed key under B's path: B's unit fails to load it.
	if err := os.WriteFile(b.credPath(), mustRead(t, a.credPath()), 0o600); err != nil {
		t.Fatal(err)
	}
	b.restartService()
	b.poke()
	var re *serviceRefusedError
	waitFor(t, "systemd's record of the refusal", 20*time.Second, func() bool {
		return errors.As(serviceRefusal(b.name), &re) && re.code == codeCredentials
	})
	if !strings.Contains(re.Error(), "could not unseal its data key") {
		t.Errorf("text %q", re)
	}
	// And the stub shows it.
	if got := b.as(b.member, "stub", channel.OpStatus); !strings.Contains(got, "could not unseal its data key") {
		t.Errorf("the stub says %q", got)
	}
	// A's state under another key of A's: it does not open.
	_ = a.status() // the service makes the state folder
	a.makeState(a.credKey())
	a.sealKey(syscred.ModeHost, bytes.Repeat([]byte{7}, 32))
	a.restartService()
	got := a.status()
	if !strings.Contains(got, "cannot be read") || !strings.Contains(got, "pair --name <name> --restart") {
		t.Errorf("A's status under another key: %q", got)
	}
	// pair --restart works then, without a systemctl command by hand: b's
	// unit is failed and it is started again.
	k := b.keys()
	var out bytes.Buffer
	if rc := k.pairDone(b.name, true, &out); rc != 0 {
		t.Fatalf("pair --restart: %d %s", rc, out.String())
	}
	if got := b.status(); !strings.HasPrefix(got, "ok 0 Not paired.") {
		t.Errorf("B's status after pair --restart: %q", got)
	}
}

// ---- the TPM tests ----

// tpmEnv is a software TPM for the test, made with swtpm and the kernel's
// vtpm proxy; none of the tests that use it runs where it can't be made.
type tpmEnv struct {
	t     *testing.T
	state string
	cmd   *exec.Cmd
}

func realTPMPresent() bool {
	for _, p := range []string{"/dev/tpm0", "/dev/tpmrm0"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// newTPM starts a software TPM, or skips the test saying what is missing.
func newTPM(t *testing.T) *tpmEnv {
	t.Helper()
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
	if realTPMPresent() {
		t.Skip("a TPM device is already here: this test makes its own software TPM and would clear a real one, so it does not run on this computer")
	}
	if _, err := os.Stat("/usr/bin/swtpm"); err != nil {
		t.Skip("no TPM 2.0 test: swtpm is not installed (the Lima VM has it; CI has no TPM)")
	}
	if _, err := os.Stat("/dev/vtpmx"); err != nil {
		_ = exec.Command("modprobe", "tpm_vtpm_proxy").Run()
		if _, err := os.Stat("/dev/vtpmx"); err != nil {
			t.Skip("no TPM 2.0 test: the kernel has no vtpm proxy (tpm_vtpm_proxy), so a software TPM can't be made here (CI has no TPM)")
		}
	}
	if _, err := os.Stat("/usr/bin/tpm2_pcrextend"); err != nil {
		t.Skip("no TPM 2.0 test: tpm2-tools is not installed")
	}
	k := &tpmEnv{t: t}
	k.start(true)
	t.Cleanup(k.stop)
	return k
}

// start starts swtpm; fresh makes new TPM state (a cleared TPM, with new
// seeds).
func (k *tpmEnv) start(fresh bool) {
	k.t.Helper()
	if fresh {
		if k.state != "" {
			os.RemoveAll(k.state)
		}
		d, err := os.MkdirTemp("/tmp", "swtpm-state")
		if err != nil {
			k.t.Fatal(err)
		}
		k.state = d
	}
	// The state is under /tmp, where Ubuntu's AppArmor profile of swtpm
	// lets it write.
	c := exec.Command("/usr/bin/swtpm", "chardev", "--vtpm-proxy", "--tpm2", "--tpmstate", "dir="+k.state,
		"--flags", "not-need-init,startup-clear", "--runas", "0")
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	if err := c.Start(); err != nil {
		k.t.Fatal(err)
	}
	k.cmd = c
	waitFor(k.t, "the software TPM's device ("+out.String()+")", 20*time.Second, func() bool {
		_, err := os.Stat("/dev/tpmrm0")
		return err == nil
	})
	// systemd opens the device through its own udev rules and the tss group.
	time.Sleep(500 * time.Millisecond)
}

func (k *tpmEnv) stop() {
	if k.cmd != nil && k.cmd.Process != nil {
		_ = k.cmd.Process.Kill()
		_ = k.cmd.Wait()
		k.cmd = nil
		waitFor(k.t, "the device to go", 20*time.Second, func() bool {
			_, err := os.Stat("/dev/tpmrm0")
			return err != nil
		})
	}
}

// clear gives the TPM new state, as clearing or replacing it does.
func (k *tpmEnv) clear() {
	k.stop()
	k.start(true)
}

func (k *tpmEnv) extendPCR11() {
	k.t.Helper()
	out, err := exec.Command("/usr/bin/tpm2_pcrextend", "11:sha256="+strings.Repeat("ab", 32)).CombinedOutput()
	if err != nil {
		k.t.Fatalf("tpm2_pcrextend: %v %s", err, out)
	}
}

// Against the software TPM's real answers: has-tpm2 parses to what the
// decision needs, and the check says a TPM is there.
func TestRootKeyTPMHasTPM2Output(t *testing.T) {
	newTPM(t)
	var out []byte
	var exit int
	c := exec.Command("/usr/bin/systemd-creds", "has-tpm2")
	out, err := c.Output()
	if ee := (&exec.ExitError{}); errors.As(err, &ee) {
		exit = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	t.Logf("systemd-creds has-tpm2 (exit %d):\n%s", exit, out)
	kind := syscred.ClassifyHasTPM2(string(out), exit)
	if kind != syscred.TPMUsable && kind != syscred.TPMTrial {
		t.Fatalf("classified %v", kind)
	}
	k, err := (&protect.CredSealer{}).HasTPM2()
	if err != nil || k != kind {
		t.Errorf("the sealer's check: %v %v", k, err)
	}
	// install's decision: a TPM is used, and --no-tpm is refused.
	trial := func() error { return (&protect.CredSealer{}).Trial("work") }
	if v := syscred.DecideInstall(kind, false, trial); v.Stop != "" || v.Mode != syscred.ModeTPM {
		t.Errorf("install: %+v", v)
	}
	if v := syscred.DecideInstall(kind, true, trial); v.Stop != syscred.TextNoTPMWithTPM {
		t.Errorf("install --no-tpm: %+v", v)
	}
}

// The key is sealed to the host key and the TPM, the unit loads it, and it
// still opens after PCR 11 changes, with a signed-PCR public key on the
// system (which systemd would otherwise bind the key to PCR 11 with).
func TestRootKeyTPMSealSurvivesPCR11(t *testing.T) {
	tpm := newTPM(t)
	// A signed-PCR public key where systemd looks for one.
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	const pemPath = "/run/systemd/tpm2-pcr-public-key.pem"
	if _, err := os.Stat(pemPath); err == nil {
		t.Skip("a signed-PCR public key is already on this computer")
	}
	if err := os.WriteFile(pemPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(pemPath) })

	e := setupSvc(t)
	e.writeConfig(0o640, func(c map[string]any) { c["no_tpm"] = false })
	k := e.keys()
	var out bytes.Buffer
	if rc := k.pairDone(e.name, false, &out); rc != 0 {
		t.Fatalf("pair with a TPM: %d %s", rc, out.String())
	}
	e.makeState(e.credKey())
	e.restartService()
	got := e.status()
	if !strings.Contains(got, `Paired: yes, as "agent"`) || !strings.Contains(got, textKeysTPM) {
		t.Fatalf("status: %q", got)
	}
	// The credential is sealed to the TPM: it says so in its header.
	if b := mustRead(t, e.credPath()); len(b) < 200 {
		t.Errorf("a sealed key of %d bytes is not a TPM-sealed one", len(b))
	}
	tpm.extendPCR11()
	e.restartService()
	if got := e.status(); !strings.Contains(got, `Paired: yes, as "agent"`) {
		t.Errorf("after PCR 11 changed, status: %q", got)
	}
	// The control: a key sealed to PCR 11 does not open after it changes,
	// so the test could have failed.
	ctrl := filepath.Join(t.TempDir(), "ctrl.cred")
	c := exec.Command("/usr/bin/systemd-creds", "encrypt", "--name=ctrl", "--with-key=tpm2", "--tpm2-pcrs=11", "-", ctrl)
	c.Stdin = bytes.NewReader(bytes.Repeat([]byte{9}, 32))
	if o, err := c.CombinedOutput(); err != nil {
		t.Fatalf("control seal: %v %s", err, o)
	}
	tpm.extendPCR11()
	if o, err := exec.Command("/usr/bin/systemd-creds", "decrypt", "--name=ctrl", ctrl, "-").CombinedOutput(); err == nil {
		t.Errorf("the control still opens after PCR 11 changed: %q", o)
	}
}

// After the TPM is cleared the unit fails, the stub says the key can't be
// unsealed, and pair --restart pairs again with no systemctl command by hand;
// a pair that finds the TPM gone refuses and changes nothing.
func TestRootKeyTPMCleared(t *testing.T) {
	tpm := newTPM(t)
	e := setupSvc(t)
	e.writeConfig(0o640, func(c map[string]any) { c["no_tpm"] = false })
	k := e.keys()
	var out bytes.Buffer
	if rc := k.pairDone(e.name, false, &out); rc != 0 {
		t.Fatalf("pair: %d %s", rc, out.String())
	}
	e.makeState(e.credKey())
	e.restartService()
	if got := e.status(); !strings.Contains(got, `Paired: yes`) {
		t.Fatalf("status: %q", got)
	}
	tpm.clear()
	// Cleared: the unit can't load its key.
	e.restartService()
	e.poke()
	var re *serviceRefusedError
	waitFor(t, "systemd's record of the failed credential", 30*time.Second, func() bool {
		return errors.As(serviceRefusal(e.name), &re) && re.code == codeCredentials
	})
	if !strings.Contains(re.Error(), "could not unseal its data key") || !strings.Contains(re.Error(), "pair --name <name> --restart") {
		t.Errorf("text %q", re)
	}
	if got := e.as(e.member, "stub", channel.OpStatus); !strings.Contains(got, "could not unseal its data key") {
		t.Errorf("the stub says %q", got)
	}
	// pair without --restart: refused before a key is touched, though the key
	// no longer opens the state.
	before := mustRead(t, e.credPath())
	out.Reset()
	if rc := k.pairDone(e.name, false, &out); rc != 1 || !strings.Contains(out.String(), "--restart") || !bytes.Equal(before, mustRead(t, e.credPath())) {
		t.Fatalf("pair: %d %q", rc, out.String())
	}
	// pair --restart: a new key under the new TPM, the unit started.
	out.Reset()
	if rc := k.pairDone(e.name, true, &out); rc != 0 {
		t.Fatalf("pair --restart: %d %s", rc, out.String())
	}
	if got := e.status(); !strings.HasPrefix(got, "ok 0 Not paired.") || !strings.Contains(got, textKeysTPM) {
		t.Errorf("status after pair --restart: %q", got)
	}
	// With the TPM gone for good (the device removed) a pairing installed
	// with a TPM is not sealed to the host key.
	tpm.stop()
	before = mustRead(t, e.credPath())
	out.Reset()
	if rc := k.pairDone(e.name, true, &out); rc != 1 || !strings.Contains(out.String(), syscred.TextTPMGone) {
		t.Errorf("pair with the TPM gone: %d %q", rc, out.String())
	}
	if !bytes.Equal(before, mustRead(t, e.credPath())) {
		t.Error("the key changed")
	}
	// forget erases first, as AGENT-LINUX-RUNTIME §5 orders; with the TPM
	// gone it can't replace the key, says so, and leaves the units stopped.
	var errOut bytes.Buffer
	if rc := k.forget(e.name, &out, &errOut); rc != 1 || !strings.Contains(errOut.String(), "this computer has none that works now") ||
		!strings.Contains(errOut.String(), "key could not be replaced") {
		t.Errorf("forget with the TPM gone: %d %q", rc, errOut.String())
	}
	if e.active(e.service) {
		t.Error("the service runs after a forget that could not replace the key")
	}
}

// The elevated commands take the pairing's lock, root's, mode 0600: a second
// one is refused while the first holds it, and gets it after.
func TestRootKeyLockExcludes(t *testing.T) {
	e := setupSvc(t)
	k := e.keys()
	unlock, err := k.lock(e.name)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(filepath.Join(e.cfgDir, "lock"))
	if err != nil || st.Mode().Perm() != 0o600 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		t.Errorf("the lock file: %v %v", st, err)
	}
	if _, err := k.lock(e.name); err == nil || err.Error() != textKeyBusy {
		t.Errorf("a second lock: %v", err)
	}
	// pair and forget meet it too, and change nothing.
	before := mustRead(t, e.credPath())
	var out, errOut bytes.Buffer
	if rc := k.pairDone(e.name, true, &out); rc != 1 || !strings.Contains(out.String(), textKeyBusy) {
		t.Errorf("pair: %d %q", rc, out.String())
	}
	if rc := k.forget(e.name, &out, &errOut); rc != 1 || !strings.Contains(errOut.String(), textKeyBusy) {
		t.Errorf("forget: %d %q", rc, errOut.String())
	}
	if !bytes.Equal(before, mustRead(t, e.credPath())) {
		t.Error("the key changed under the lock")
	}
	unlock()
	u2, err := k.lock(e.name)
	if err != nil {
		t.Fatalf("after unlock: %v", err)
	}
	u2()
	// A link where the lock file is: refused, and followed by nothing.
	if err := os.Remove(filepath.Join(e.cfgDir, "lock")); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(e.cfgDir, "elsewhere")
	if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(e.cfgDir, "lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := k.lock(e.name); err == nil {
		t.Error("a linked lock file was taken")
	}
	if st, _ := os.Stat(target); st.Mode().Perm() != 0o644 {
		t.Error("the link's target was changed")
	}
	// A configuration folder other accounts can write to: refused.
	if err := os.Remove(filepath.Join(e.cfgDir, "lock")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(e.cfgDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := k.lock(e.name); err == nil {
		t.Error("a lock in a folder others can write to was taken")
	}
	if _, err := os.Lstat(filepath.Join(e.cfgDir, "lock")); err == nil {
		t.Error("the lock file was made there")
	}
}

// What a state-wipe run that fails means: a refusal that touched nothing is
// told apart from a partial or unknown erase, by exit code and not by text,
// and only for a wipe (a check changes nothing, whatever happened).
func TestRootKeyWipeOutcomes(t *testing.T) {
	e := setupSvc(t)
	k := e.keys()
	run := func(script string) func(string, bool) (string, []string, []string, error) {
		return func(string, bool) (string, []string, []string, error) {
			return "/bin/sh", []string{"-c", script}, []string{"PATH=/usr/bin:/bin"}, nil
		}
	}
	cfg := keyConfig{ConnectorUID: e.connUID}
	old := stateWipeCommand
	defer func() { stateWipeCommand = old }()
	for _, c := range []struct {
		name    string
		script  string
		check   bool
		partial bool
		ok      bool
		notDur  bool
	}{
		{"a refusal that touched nothing", "echo 'vettid-agent state-wipe: a link' >&2; exit 1", false, false, false, false},
		{"a partial erase", "echo 'vettid-agent state-wipe: PARTIAL: x' >&2; exit 3", false, true, false, false},
		{"files removed, folder sync failed", "echo 'vettid-agent state-wipe: PARTIAL: x' >&2; exit 4", false, true, false, true},
		{"killed", "kill -9 $$", false, true, false, false},
		{"an exit code of nobody's", "exit 7", false, true, false, false},
		{"no answer", "exit 0", false, true, false, false},
		{"present answered to a wipe", "echo 'state-wipe: present'", false, true, false, false},
		{"wiped", "echo 'state-wipe: wiped'", false, false, true, false},
		{"a check that failed in any way", "exit 3", true, false, false, false},
		{"a check killed", "kill -9 $$", true, false, false, false},
		{"wiped answered to a check", "echo 'state-wipe: wiped'", true, false, false, false},
		{"present", "echo 'state-wipe: present'", true, false, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			stateWipeCommand = run(c.script)
			got, err := k.wipe(e.name, cfg, c.check)
			var partial *wipePartialError
			if (err == nil) != c.ok || errors.As(err, &partial) != c.partial || (c.partial && partial.notDurable != c.notDur) {
				t.Errorf("%q %v (partial=%v)", got, err, errors.As(err, &partial))
			}
		})
	}
}

// TestRootHelperReadCred reads the data key through the protector, as the
// account it was started as, from the folder in VETTID_TEST_CREDDIR.
func TestRootHelperReadCred(t *testing.T) {
	if os.Getenv(rootRoleVar) != "readcred" {
		t.Skip("a helper process of the root tests")
	}
	os.Setenv("CREDENTIALS_DIRECTORY", os.Getenv("VETTID_TEST_CREDDIR"))
	key, err := protect.NewSystemdCred(os.Getenv("VETTID_TEST_NAME")).ReadKey()
	if err != nil {
		fmt.Println("readcred:", err)
		os.Exit(1)
	}
	clear(key)
	fmt.Println("readcred: ok")
}

// The protector's owner and group checks, with real accounts: the service's
// account reads the credential in the shapes systemd makes (a root-owned
// folder and file, with the connector's group or an ACL for its uid), and
// refuses another owner, a group it holds, and an ACL for another account.
func TestRootKeyCredentialOwnerAndGroupChecks(t *testing.T) {
	e := setupSvc(t)
	connUID, connGID := idsOf(t, e.conn)
	_, otherGID := idsOf(t, e.runners[0])
	base, err := os.MkdirTemp("/run", "vettid-credtest-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{9}, 32)
	type shape struct {
		name               string
		dirOwner, dirGID   uint32
		dirMode            os.FileMode
		fileOwner, fileGID uint32
		fileMode           os.FileMode
		holdGroup          uint32     // a supplementary group the account holds
		acls               [][]string // setfacl arguments for the folder, then the file
		want               string     // "" is read; else a part of the refusal
	}
	rx := func(uid uint32) string { return "u:" + strconv.Itoa(int(uid)) + ":r-x" }
	r := func(uid uint32) string { return "u:" + strconv.Itoa(int(uid)) + ":r--" }
	shapes := []shape{
		{name: "the connector's group", dirGID: connGID, dirMode: 0o550, fileGID: connGID, fileMode: 0o440},
		{name: "systemd's ACL for the connector's uid", dirMode: 0o500, fileMode: 0o400,
			acls: [][]string{{"-m", rx(connUID)}, {"-m", r(connUID)}}},
		{name: "the file owned by another account", dirGID: connGID, dirMode: 0o550, fileOwner: e.runnerUID[0], fileGID: connGID, fileMode: 0o440,
			want: "owned by another account"},
		{name: "the folder owned by another account", dirOwner: e.runnerUID[0], dirGID: connGID, dirMode: 0o550, fileGID: connGID, fileMode: 0o440,
			want: "owned by another account"},
		{name: "a file group the account holds, not its own", dirGID: connGID, dirMode: 0o550, fileGID: otherGID, fileMode: 0o440, holdGroup: otherGID,
			want: "read by other accounts"},
		{name: "a folder group the account holds, not its own", dirGID: otherGID, dirMode: 0o550, fileGID: connGID, fileMode: 0o440, holdGroup: otherGID,
			want: "changed by other accounts"},
		{name: "an ACL naming another account on the file", dirMode: 0o500, fileMode: 0o400,
			acls: [][]string{{"-m", rx(connUID)}, {"-m", r(connUID) + "," + r(e.runnerUID[0])}}, want: "gives another account access"},
		{name: "an ACL naming another account on the folder", dirMode: 0o500, fileMode: 0o400,
			acls: [][]string{{"-m", rx(connUID) + "," + rx(e.runnerUID[0])}, {"-m", r(connUID)}}, want: "gives another account access"},
		{name: "an ACL for a group", dirMode: 0o500, fileMode: 0o400,
			acls: [][]string{{"-m", rx(connUID)}, {"-m", r(connUID) + ",g:" + strconv.Itoa(int(otherGID)) + ":r--"}}, want: "named group"},
	}
	if _, err := exec.LookPath("setfacl"); err != nil {
		t.Log("setfacl is not installed: the ACL shapes are not tried")
	}
	for i, s := range shapes {
		t.Run(s.name, func(t *testing.T) {
			if s.acls != nil {
				if _, err := exec.LookPath("setfacl"); err != nil {
					t.Skip("setfacl is not installed")
				}
			}
			dir := filepath.Join(base, "d"+strconv.Itoa(i))
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(dir, protect.CredentialName(e.name))
			if err := os.WriteFile(file, key, 0o600); err != nil {
				t.Fatal(err)
			}
			for _, c := range []struct {
				p        string
				uid, gid uint32
				mode     os.FileMode
			}{{file, s.fileOwner, s.fileGID, s.fileMode}, {dir, s.dirOwner, s.dirGID, s.dirMode}} {
				if err := os.Chown(c.p, int(c.uid), int(c.gid)); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(c.p, c.mode); err != nil {
					t.Fatal(err)
				}
			}
			if s.acls != nil {
				for i, p := range []string{dir, file} {
					args := append(append([]string{}, s.acls[i]...), p)
					if out, err := exec.Command("setfacl", args...).CombinedOutput(); err != nil {
						t.Fatalf("setfacl %v: %v %s", args, err, out)
					}
				}
			}
			c := exec.Command(e.bin, "-test.run=^TestRootHelperReadCred$", "-test.count=1")
			c.Env = []string{"PATH=/usr/bin:/bin", rootRoleVar + "=readcred", "VETTID_TEST_NAME=" + e.name, "VETTID_TEST_CREDDIR=" + dir}
			groups := []uint32{}
			if s.holdGroup != 0 {
				groups = []uint32{s.holdGroup}
			}
			c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: connUID, Gid: connGID, Groups: groups}}
			out, err := c.CombinedOutput()
			switch {
			case s.want == "" && (err != nil || !strings.Contains(string(out), "readcred: ok")):
				t.Errorf("refused: %v %s", err, out)
			case s.want != "" && (err == nil || !strings.Contains(string(out), s.want)):
				t.Errorf("read, or another refusal: %v %s (want %q)", err, out, s.want)
			}
		})
	}
}

// An old sealed key that is not a root-owned regular file with one link is
// not written to; the new key is put in place all the same, and the note
// says the overwrite was not done.
func TestRootKeyOldFileOfAnotherOwnerIsNotOverwritten(t *testing.T) {
	e := setupSvc(t)
	k := e.keys()
	if err := os.Chown(e.credPath(), int(e.runnerUID[0]), 0); err != nil {
		t.Fatal(err)
	}
	old, err := os.Open(e.credPath())
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	before, _ := io.ReadAll(old)
	var out bytes.Buffer
	if rc := k.pairDone(e.name, true, &out); rc != 0 {
		t.Fatalf("pair --restart: %d %s", rc, out.String())
	}
	if !strings.Contains(out.String(), "not owned by root") {
		t.Errorf("no note about the overwrite: %q", out.String())
	}
	if after, _ := old.ReadAt(make([]byte, 1), 0); after < 0 {
		t.Fatal("unreadable")
	}
	b := make([]byte, len(before))
	old.ReadAt(b, 0)
	if !bytes.Equal(b, before) {
		t.Error("a file of another owner was overwritten")
	}
	if st, err := os.Stat(e.credPath()); err != nil || st.Sys().(*syscall.Stat_t).Uid != 0 {
		t.Errorf("the new file: %v %v", st, err)
	}
}
