//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/protect"
	"github.com/vettid/vettid-agent/internal/state"
	"github.com/vettid/vettid-agent/internal/syscred"
)

// credentialsFolder is a credentials folder as systemd makes it, holding
// pairing "work"'s key, and the environment that names it.
func credentialsFolder(t *testing.T, key []byte) string {
	t.Helper()
	d := tmp700(t)
	if err := os.WriteFile(filepath.Join(d, protect.CredentialName("work")), key, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", d)
	return d
}

func key32(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

// The production seam is the systemd credential and nothing else.
func TestProductionKeySeam(t *testing.T) {
	credentialsFolder(t, key32(1))
	k := serviceKey("work", channel.ServiceConfig{})
	if k.Resolve(protect.SystemdCredName) == nil {
		t.Fatal("the credential's protector was not resolved")
	}
	for _, other := range []string{"tpm", "passphrase", "dpapi", "keychain", "test-key", ""} {
		if p := k.Resolve(other); p != nil {
			t.Errorf("a state file of protector %q would be opened", other)
		}
	}
	if err := k.Check(); err != nil {
		t.Errorf("Check: %v", err)
	}
	p, notice, err := k.New()
	if err != nil || p.Name() != "systemd-cred" || !strings.Contains(notice, "TPM 2.0") {
		t.Errorf("New: %v %q %v", p, notice, err)
	}
	if k.Line != textKeysTPM {
		t.Errorf("line %q", k.Line)
	}
	h := serviceKey("work", channel.ServiceConfig{NoTPM: true})
	if h.Line != syscred.TextHostKeyStatus {
		t.Errorf("the host key's line is %q", h.Line)
	}
	if _, notice, _ := h.New(); !strings.Contains(notice, "host key") {
		t.Errorf("host notice %q", notice)
	}
}

func TestProductionKeySeamWithoutAGoodKey(t *testing.T) {
	for name, set := range map[string]func(t *testing.T){
		"no folder": func(t *testing.T) { t.Setenv("CREDENTIALS_DIRECTORY", "") },
		"31 bytes":  func(t *testing.T) { credentialsFolder(t, key32(1)[:31]) },
		"33 bytes":  func(t *testing.T) { credentialsFolder(t, append(key32(1), 1)) },
		"no file":   func(t *testing.T) { t.Setenv("CREDENTIALS_DIRECTORY", tmp700(t)) },
		"a link": func(t *testing.T) {
			d := tmp700(t)
			real := filepath.Join(tmp700(t), "k")
			os.WriteFile(real, key32(1), 0o400)
			os.Symlink(real, filepath.Join(d, protect.CredentialName("work")))
			t.Setenv("CREDENTIALS_DIRECTORY", d)
		},
	} {
		t.Run(name, func(t *testing.T) {
			set(t)
			k := serviceKey("work", channel.ServiceConfig{})
			if k.Check() == nil {
				t.Error("Check passed")
			}
			if _, _, err := k.New(); err == nil || err.Error() != textKeysGone {
				t.Errorf("New: %v", err)
			}
		})
	}
}

// A service whose key can't be read refuses to run, before it takes the
// channel or opens the state, with its own exit code.
func TestServeLinuxRefusesWithoutTheKey(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", tmp700(t))
	f := newLinuxFixture(t)
	f.parts.key = serviceKey
	if code := f.wait(f.run(context.Background())); code != int(codeKey) {
		t.Fatalf("exit %d, want %d", code, codeKey)
	}
	if f.listened != 0 {
		t.Error("the channel was taken")
	}
	if !strings.Contains(f.log.String(), "code=113") || strings.Contains(f.log.String(), tmp700(t)) {
		t.Errorf("log %q", f.log.String())
	}
}

// A credential or folder that is not as systemd makes it has its own exit
// code, apart from a missing or short one (a new key mends only that).
func TestServeLinuxExitCodeSaysWhichKeyProblem(t *testing.T) {
	for name, tc := range map[string]struct {
		set  func(t *testing.T)
		want uint32
	}{
		"missing":   {func(t *testing.T) { t.Setenv("CREDENTIALS_DIRECTORY", tmp700(t)) }, codeKey},
		"short":     {func(t *testing.T) { credentialsFolder(t, key32(1)[:31]) }, codeKey},
		"no folder": {func(t *testing.T) { t.Setenv("CREDENTIALS_DIRECTORY", "") }, codeKey},
		"a link": {func(t *testing.T) {
			d := tmp700(t)
			real := filepath.Join(tmp700(t), "k")
			os.WriteFile(real, key32(1), 0o400)
			os.Symlink(real, filepath.Join(d, protect.CredentialName("work")))
			t.Setenv("CREDENTIALS_DIRECTORY", d)
		}, codeKeyUnsafe},
		"readable by others": {func(t *testing.T) {
			d := credentialsFolder(t, key32(1))
			os.Chmod(filepath.Join(d, protect.CredentialName("work")), 0o644)
		}, codeKeyUnsafe},
	} {
		t.Run(name, func(t *testing.T) {
			tc.set(t)
			f := newLinuxFixture(t)
			f.parts.key = serviceKey
			if code := f.wait(f.run(context.Background())); code != int(tc.want) {
				t.Errorf("exit %d, want %d", code, tc.want)
			}
		})
	}
}

// The service opens a state file made under the credential's key, says
// where its key lives, and refuses one of another protector or another key.
func TestServeLinuxStatusWithTheCredential(t *testing.T) {
	for _, noTPM := range []bool{false, true} {
		name := "TPM"
		if noTPM {
			name = "host key"
		}
		t.Run(name, func(t *testing.T) {
			credentialsFolder(t, key32(2))
			f := newLinuxFixture(t)
			f.parts.key = serviceKey
			f.parts.readConfig = func(string) (channel.ServiceConfig, error) {
				return channel.ServiceConfig{MemberUID: 1001, ConnectorUID: 990, RunnerUIDs: []uint32{991, 992}, NoTPM: noTPM}, nil
			}
			store, err := state.Open(f.dir)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := (&pairing.Record{Phase: pairing.PhasePaired, Device: []byte(`{"name":"agent","vault_id":"v1","device_id":"d1"}`)}).Encode()
			if err := store.Create(protect.NewSystemdCred("work"), raw); err != nil {
				t.Fatal(err)
			}
			store.Close()
			out := f.statusText(t)
			want := textKeysTPM
			if noTPM {
				want = syscred.TextHostKeyStatus
			}
			if !strings.Contains(out, `Paired: yes, as "agent"`) || !strings.Contains(out, want) {
				t.Errorf("status %q, want %q", out, want)
			}
			if strings.Contains(out, "systemd-cred") {
				t.Errorf("status names the protector: %q", out)
			}
		})
	}
}

func (f *linuxFixture) statusText(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := f.run(ctx)
	st := f.connect(channel.OpStatus)
	if err := channel.SendRequest(st, channel.Request{}); err != nil {
		t.Fatal(err)
	}
	out, _ := consoleOf(t, st)
	cancel()
	f.wait(done)
	return out
}

func TestServeLinuxStatusRefusesAnotherKeyAndAnotherProtector(t *testing.T) {
	// Sealed under another key.
	credentialsFolder(t, key32(3))
	f := newLinuxFixture(t)
	f.parts.key = serviceKey
	store, _ := state.Open(f.dir)
	if err := store.Create(protect.NewSystemdCred("work"), []byte(`{"v":1}`)); err != nil {
		t.Fatal(err)
	}
	store.Close()
	credentialsFolder(t, key32(4)) // the credential was replaced
	out := f.statusText(t)
	if !strings.Contains(out, "cannot be read") || !strings.Contains(out, "pair --name <name> --restart") {
		t.Errorf("another key: %q", out)
	}
	// Another protector's state file.
	credentialsFolder(t, key32(5))
	g := newLinuxFixture(t)
	g.parts.key = serviceKey
	store, _ = state.Open(g.dir)
	if err := store.Create(cmdTestProtector{}, []byte(`{"v":1}`)); err != nil {
		t.Fatal(err)
	}
	store.Close()
	out = g.statusText(t)
	if !strings.Contains(out, "cannot be read") || !strings.Contains(out, "pair --name <name> --restart") {
		t.Errorf("another protector: %q", out)
	}
	// And not paired: the line about a key kept after an unlink.
	h := newLinuxFixture(t)
	h.parts.key = serviceKey
	out = h.statusText(t)
	if !strings.Contains(out, "Not paired.") || !strings.Contains(out, textKeptAfterUnlink) || !strings.Contains(out, textKeysTPM) {
		t.Errorf("not paired: %q", out)
	}
}

// The stub says why systemd refused the unit's credentials.
func TestParseRefusalCredentials(t *testing.T) {
	for code, want := range map[string]string{"243": "could not unseal", "113": "can't be read from the credential", "114": "not as expected"} {
		err := parseRefusal("ActiveState=failed\nSubState=failed\nResult=exit-code\nExecMainStatus=" + code + "\n")
		var re *serviceRefusedError
		if !errors.As(err, &re) || !strings.Contains(re.Error(), want) {
			t.Errorf("%s: %v", code, err)
		}
	}
	// Each says what to do, and the unsafe one never advises a new key.
	if t114 := serviceRefusalText(114); strings.Contains(strings.Replace(t114, "and not `pair --restart`", "", 1), "pair --restart") || !strings.Contains(t114, "not `pair --restart`") {
		t.Errorf("114: %q", t114)
	}
	if !strings.Contains(serviceRefusalText(113), "pair --name <name> --restart") {
		t.Error("113 does not advise a new key")
	}
	if parseRefusal("ActiveState=failed\nResult=exit-code\nExecMainStatus=1\n") != nil {
		t.Error("an exit code of no meaning")
	}
}

// tmp700 is a new folder only its owner can use, as systemd makes the
// credentials folder (a test's own folder may be group-writable under a
// umask of 002).
func tmp700(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}
