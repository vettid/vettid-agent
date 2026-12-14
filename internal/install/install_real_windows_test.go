//go:build windows

package install

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runner"
)

func requireElevatedInstall(t *testing.T) {
	t.Helper()
	if os.Getenv(otherUserEnv) != "1" {
		t.Skipf("set %s=1 to install for real (CI only)", otherUserEnv)
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatalf("%s=1 needs an elevated (administrator) process", otherUserEnv)
	}
}

// A real install whose last change fails, after the service and its
// account's grant were made: everything it made is undone, and nothing
// is left (the service, its grant, the event source, the configuration,
// the program folder, the agent folder's entry). CI only.
func TestInstallRollbackReal(t *testing.T) {
	requireElevatedInstall(t)
	prog, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	n := "roll" + hex.EncodeToString(b)
	old := installSteps
	t.Cleanup(func() { installSteps = old })
	installSteps = func(o Options, in *Installed) ([]step, error) {
		steps, err := realSteps(o, in)
		if err != nil {
			return nil, err
		}
		// Fail after the LSA grant, before the service's handle is closed.
		last := len(steps) - 1
		fail := step{what: "a failing step", do: func() error { return errors.New("made to fail") }}
		return append(append(steps[:last:last], fail), steps[last]), nil
	}
	_, err = Install(Options{Name: n, Member: Member{Name: `PC\bob`, SID: "S-1-5-21-1-2-3-1001"}, Program: prog})
	if !errors.Is(err, ErrInstallFailed) || !strings.Contains(err.Error(), "a failing step: made to fail; what it had made was undone") {
		t.Fatalf("Install: %v", err)
	}
	name := channel.ServiceName(n)
	if exists, err := realServiceExists(name); err != nil || exists {
		t.Errorf("the service: exists %v, %v", exists, err)
	}
	if exists, err := realEventSourceExists(name); err != nil || exists {
		t.Errorf("the event source: exists %v, %v", exists, err)
	}
	sid, _ := windows.StringToSid(channel.ServiceSID(name))
	if rights, err := runner.Rights(sid); err != nil || len(rights) != 0 {
		t.Errorf("the service account's rights: %v, %v", rights, err)
	}
	cfg, _ := channel.ConfigPath(n)
	pf, _ := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	for _, p := range []string{cfg, filepath.Join(pf, "VettID", n)} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: %v", p, err)
		}
	}
	if sd, err := windows.GetNamedSecurityInfo(filepath.Dir(cfg), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION); err == nil &&
		strings.Contains(sd.String(), channel.ServiceSID(name)) {
		t.Errorf("the agent folder keeps the service's entry: %s", sd)
	}
}

// The install lock: a second taker waits until the first releases it.
// CI only (only an administrator may make the global lock).
func TestInstallLock(t *testing.T) {
	requireElevatedInstall(t)
	unlock, err := realInstallLock()
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan time.Time, 1)
	go func() {
		u2, err := realInstallLock()
		if err != nil {
			t.Errorf("the second taker: %v", err)
			got <- time.Time{}
			return
		}
		got <- time.Now()
		u2()
	}()
	select {
	case <-got:
		t.Fatal("the second taker got the lock while the first held it")
	case <-time.After(500 * time.Millisecond):
	}
	released := time.Now()
	unlock()
	select {
	case at := <-got:
		if at.Before(released) {
			t.Errorf("taken at %v, released at %v", at, released)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the second taker never got the lock")
	}
}
