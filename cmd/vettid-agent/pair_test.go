package main

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/vettid/vettid-vault/vms/invite"

	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/pairing/pairtest"
	"github.com/vettid/vettid-agent/internal/state"
)

type cmdTestProtector struct{}

var cmdTestKey = make([]byte, 32)

func (cmdTestProtector) Name() string { return "test-key" }
func (cmdTestProtector) Wrap(k []byte) ([]byte, error) {
	a, _ := chacha20poly1305.NewX(cmdTestKey)
	n := make([]byte, a.NonceSize())
	return a.Seal(n, n, k, nil), nil
}
func (cmdTestProtector) Unwrap(w []byte) ([]byte, error) {
	a, _ := chacha20poly1305.NewX(cmdTestKey)
	if len(w) < a.NonceSize() {
		return nil, errors.New("short")
	}
	return a.Open(nil, w[:a.NonceSize()], w[a.NonceSize():], nil)
}
func (cmdTestProtector) Wipe() error { return nil }

// withTestPairing replaces the protector (the platform's is tested in
// internal/protect) and standard input for one test.
func withTestPairing(t *testing.T, v *pairtest.Vault, stdin string) {
	t.Helper()
	pairOptions = func(o *pairing.Options) {
		o.HTTP = v.HTTPClient()
		o.Protector = func() (state.Protector, string, error) { return cmdTestProtector{}, "", nil }
		o.Resolve = func(string) state.Protector { return cmdTestProtector{} }
		o.PollWait = 10 * time.Millisecond
	}
	oldIn, oldTerm := codeIn, codeInTerminal
	codeIn, codeInTerminal = strings.NewReader(stdin), func() bool { return false }
	t.Cleanup(func() { pairOptions, codeIn, codeInTerminal = nil, oldIn, oldTerm })
}

func newVault(t *testing.T) *pairtest.Vault {
	t.Helper()
	v, err := pairtest.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	return v
}

// TestPairCommand: `pair` with the code as an argument and on standard
// input pairs; standard output stays empty; standard error has the
// texts and never the code.
func TestPairCommand(t *testing.T) {
	for _, viaStdin := range []bool{false, true} {
		v := newVault(t)
		code, err := v.Code(invite.KindAgent, 10*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(t.TempDir(), "state")
		args := []string{"pair", "--state-dir", dir, "--label", "CI agent"}
		stdin := ""
		if viaStdin {
			stdin = "Pair with this: vettid://connect#" + code + "\n"
		} else {
			args = append(args, code)
		}
		withTestPairing(t, v, stdin)
		var out, errOut bytes.Buffer
		if rc := run(args, &out, &errOut); rc != 0 {
			t.Fatalf("stdin %v: exit %d\n%s", viaStdin, rc, errOut.String())
		}
		if out.Len() != 0 {
			t.Errorf("stdin %v: wrote to standard output: %q", viaStdin, out.String())
		}
		e := errOut.String()
		shown, _ := pairing.FormatSAS(v.SAS())
		for _, w := range []string{shown, pairing.TextWaiting, pairing.TextPaired} {
			if !strings.Contains(e, w) {
				t.Errorf("stdin %v: stderr lacks %q:\n%s", viaStdin, w, e)
			}
		}
		if viaStdin != strings.Contains(e, pairing.TextStartCode) {
			t.Errorf("stdin %v: start text shown %v", viaStdin, !viaStdin)
		}
		if strings.Contains(e, code) || strings.Contains(e, v.SAS()) {
			t.Errorf("stdin %v: stderr holds the code or the unformatted SAS", viaStdin)
		}
		if v.Name() != "CI agent" {
			t.Errorf("name %q", v.Name())
		}
		// Again: already paired.
		var errOut2 bytes.Buffer
		withTestPairing(t, v, "")
		if rc := run([]string{"pair", "--state-dir", dir, code}, &bytes.Buffer{}, &errOut2); rc != 1 || !strings.Contains(errOut2.String(), "already paired") {
			t.Errorf("second pair: exit %d: %s", rc, errOut2.String())
		}
	}
}

func TestPairUsage(t *testing.T) {
	for _, args := range [][]string{{"pair"}, {"pair", "--state-dir", t.TempDir(), "a", "b"}, {"pair", "--bogus"}} {
		var out, errOut bytes.Buffer
		if rc := run(args, &out, &errOut); rc != 2 || out.Len() != 0 {
			t.Errorf("%v: exit %d, stdout %q", args, rc, out.String())
		}
	}
	var errOut bytes.Buffer
	if rc := run([]string{"pair", "--state-dir", filepath.Join(t.TempDir(), "s"), "--label", " bad"}, &bytes.Buffer{}, &errOut); rc != 1 {
		t.Errorf("bad name: exit %d", rc)
	}
}

// TestPairShortCodeCommand: `pair --relay` with a short code typed on
// standard input pairs, shows the code's start text, and never writes
// the code; a --relay with no canonical form is refused before the code
// is read, with nothing sent.
func TestPairShortCodeCommand(t *testing.T) {
	v := newVault(t)
	code, err := v.ShortCode(10*time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "state")
	withTestPairing(t, v, code+"\n")
	inner := pairOptions
	pairOptions = func(o *pairing.Options) { inner(o); o.HTTP = v.HostClient() }
	var out, errOut bytes.Buffer
	if rc := run([]string{"pair", "--state-dir", dir, "--relay", "example.com"}, &out, &errOut); rc != 0 {
		t.Fatalf("exit %d\n%s", rc, errOut.String())
	}
	e := errOut.String()
	if out.Len() != 0 || !strings.Contains(e, pairing.TextStartCode) || !strings.Contains(e, pairing.TextPaired) {
		t.Fatalf("stdout %q, stderr:\n%s", out.String(), e)
	}
	if strings.Contains(e, code) || strings.Contains(e, strings.ReplaceAll(code, "-", "")) {
		t.Error("stderr holds the code")
	}

	v2 := newVault(t)
	withTestPairing(t, v2, "never read\n")
	errOut.Reset()
	if rc := run([]string{"pair", "--state-dir", filepath.Join(t.TempDir(), "state"), "--relay", "http://example.com"}, &out, &errOut); rc != 1 {
		t.Fatalf("bad --relay: exit %d", rc)
	}
	if !strings.Contains(errOut.String(), pairing.ErrRelayFlag.Error()) || strings.Contains(errOut.String(), pairing.TextStartCode) || len(v2.Requests()) != 0 {
		t.Fatalf("bad --relay: %v requests, stderr:\n%s", v2.Requests(), errOut.String())
	}
}

// The three operator texts as the owner approved them, copied here: a
// reworded one fails.
func TestPairOperatorTextsApproved(t *testing.T) {
	collapse := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	if got, want := pairing.ErrRelayFlag.Error(), "--relay must be the relay your phone shows under the code: a host name, with its port if the phone shows one (for example relay.example.org or relay.example.org:8443); an IP address, a path or a scheme other than https is refused"; got != want {
		t.Errorf("ErrRelayFlag %q, approved %q", got, want)
	}
	usage := `Pairs this connector with your vault as an agent. On your phone, open Devices & agents and choose Pair an agent, then give the code it shows (XXXX-XXXX), or the link it shows under "Show a link instead": as CODE, or typed or pasted when asked, or on standard input. If the phone shows a relay under the code, give it with --relay. A CODE on the command line can be seen by other users of this computer while the command runs; typing it when asked avoids that.`
	synopsis := "vettid-agent pair --name NAME [--label LABEL] [--relay HOST] [--restart] [CODE]"
	// Exactly: the second paragraph is the approved one, and the second
	// synopsis line is the approved one.
	paras := strings.Split(pairUsage, "\n\n")
	if len(paras) < 2 || collapse(paras[1]) != usage {
		t.Errorf("the usage paragraph is not exactly the approved one:\n%s", pairUsage)
	}
	if lines := strings.Split(paras[0], "\n"); len(lines) < 2 || strings.TrimSpace(lines[1]) != synopsis {
		t.Errorf("the synopsis is not exactly the approved one:\n%s", paras[0])
	}
	var out, errOut bytes.Buffer
	run([]string{"pair", "-h"}, &out, &errOut)
	help := "the relay HOST your phone shows under the code, if it shows one (default relay.vettid.org; a link ignores it)"
	lines := strings.Split(errOut.String(), "\n")
	found := false
	for i, l := range lines {
		if strings.TrimSpace(l) == "-relay HOST" && i+1 < len(lines) {
			found = strings.TrimSpace(lines[i+1]) == help
		}
	}
	if !found {
		t.Errorf("the --relay help is not exactly the approved one:\n%s", errOut.String())
	}
}
