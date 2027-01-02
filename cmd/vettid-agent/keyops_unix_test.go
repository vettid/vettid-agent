//go:build !windows

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/protect"
	"github.com/vettid/vettid-agent/internal/syscred"
)

// opsRig is keyOps with every system part replaced by one that records.
type opsRig struct {
	k       *keyOps
	log     []string
	state   string // what state-wipe answers to a check: none or present
	wipeErr map[bool]error
	sysErr  map[string]error // by the systemctl verb
	cfg     keyConfig
	tpm     string // has-tpm2's output
	tpmExit int
	sealErr error
	key     []byte // the key the tool was given
	tool    []string
	cfgErr  error
	made    [][]byte // every key the random source filled, to see it zeroed
	// appearOnStop: a pairing shows up in the state folder when the
	// connector is stopped (one that finished between the first look and
	// the stop).
	appearOnStop bool
	// wipeAnswer replaces state-wipe's answer to a wipe (not a check).
	wipeAnswer string
}

func newOpsRig(state string) *opsRig {
	r := &opsRig{state: state, wipeErr: map[bool]error{}, sysErr: map[string]error{},
		tpm: "yes\n+firmware\n+driver\n+system\n+subsystem\n+libraries\n"}
	r.k = &keyOps{
		readConfig: func(string) (keyConfig, error) {
			r.log = append(r.log, "read-config")
			return r.cfg, r.cfgErr
		},
		configDir: func(string) string { return "/etc/vettid-agent/work" },
		lock: func(string) (func(), error) {
			r.log = append(r.log, "lock")
			return func() { r.log = append(r.log, "unlock") }, nil
		},
		systemctl: func(args ...string) error {
			r.log = append(r.log, "systemctl "+strings.Join(args, " "))
			if args[0] == "stop" && r.appearOnStop {
				r.state = "present"
			}
			return r.sysErr[args[0]]
		},
		wipe: func(_ string, _ keyConfig, check bool) (string, error) {
			if check {
				r.log = append(r.log, "state-wipe --check")
				return map[string]string{"none": wipeNone, "present": wipePresent}[r.state], r.wipeErr[true]
			}
			r.log = append(r.log, "state-wipe")
			if r.wipeErr[false] != nil {
				return "", r.wipeErr[false]
			}
			if r.wipeAnswer != "" {
				return r.wipeAnswer, nil
			}
			if r.state == "present" {
				return wipeWiped, nil
			}
			return wipeNone, nil
		},
		sealer: &protect.CredSealer{
			Rand: func(b []byte) error {
				r.made = append(r.made, b)
				for i := range b {
					b[i] = 0x5A
				}
				return nil
			},
			Tool:    func() (string, error) { return "/usr/bin/systemd-creds", nil },
			Systemd: func() int { return 257 },
			Exec: func(_ context.Context, _ string, args, _ []string, stdin []byte) ([]byte, []byte, int, error) {
				if args[0] == "has-tpm2" {
					r.log = append(r.log, "has-tpm2")
					return []byte(r.tpm), nil, r.tpmExit, nil
				}
				r.log = append(r.log, "seal "+strings.TrimPrefix(args[2], "--with-key="))
				r.key, r.tool = append([]byte(nil), stdin...), args
				if r.sealErr != nil {
					return nil, []byte(r.sealErr.Error()), 1, nil
				}
				return nil, nil, 0, nil
			},
			FS: &rigFS{r: r},
		},
	}
	return r
}

// rigFS records the file steps and passes them.
type rigFS struct {
	r       *opsRig
	syncErr error
	// oldErr: the old sealed file is held and its overwrite fails.
	oldErr error
}

func (f *rigFS) Remove(string) error { return nil }
func (f *rigFS) OpenOld(string) (protect.CredOld, error) {
	f.r.log = append(f.r.log, "open-old")
	if f.oldErr != nil {
		return rigOld{f.oldErr}, nil
	}
	return nil, nil
}

type rigOld struct{ err error }

func (o rigOld) Overwrite() error      { return o.err }
func (o rigOld) Close() error          { return nil }
func (f *rigFS) CheckNew(string) error { return nil }
func (f *rigFS) Rename(string, string) error {
	f.r.log = append(f.r.log, "rename")
	return nil
}
func (f *rigFS) SyncDir(string) error { return f.syncErr }

func (r *opsRig) has(prefix string) bool {
	for _, l := range r.log {
		if strings.HasPrefix(l, prefix) {
			return true
		}
	}
	return false
}

func TestPairKeyStepsOrder(t *testing.T) {
	r := newOpsRig("present")
	var out bytes.Buffer
	if rc := r.k.pairDone("work", true, &out); rc != 0 {
		t.Fatalf("rc %d: %s", rc, out.String())
	}
	want := []string{"lock", "read-config", "state-wipe --check", "has-tpm2",
		"systemctl stop -- vettid-agent-work.socket vettid-agent-work.service",
		"state-wipe", "open-old", "seal host+tpm2", "rename",
		"systemctl reset-failed -- vettid-agent-work.socket vettid-agent-work.service",
		"systemctl restart -- vettid-agent-work.service", "unlock"}
	if !reflect.DeepEqual(r.log, want) {
		t.Errorf("steps:\n%q\nwant\n%q", r.log, want)
	}
	if !bytes.Equal(r.key, bytes.Repeat([]byte{0x5A}, 32)) {
		t.Error("the key was not on standard input")
	}
	if strings.Contains(strings.Join(r.tool, " "), "ZZZZ") {
		t.Error("the key is in an argument")
	}
}

func TestPairWithoutAPairingOrWithHostKey(t *testing.T) {
	r := newOpsRig("none")
	r.cfg.NoTPM = true
	var out bytes.Buffer
	if rc := r.k.pairDone("work", false, &out); rc != 0 {
		t.Fatalf("rc %d: %s", rc, out.String())
	}
	if r.has("state-wipe") && !r.has("state-wipe --check") {
		t.Error("a wipe with nothing to wipe")
	}
	for _, l := range r.log {
		if l == "state-wipe" || l == "has-tpm2" {
			t.Errorf("%q ran", l)
		}
	}
	if !r.has("seal host") || r.has("seal host+tpm2") {
		t.Errorf("not sealed to the host key: %q", r.log)
	}
}

// Without --restart an existing pairing is refused before any key is
// touched: nothing is stopped, wiped or sealed.
func TestPairRefusesAnExistingPairingFirst(t *testing.T) {
	r := newOpsRig("present")
	var out bytes.Buffer
	if rc := r.k.pairDone("work", false, &out); rc != 1 {
		t.Fatalf("rc %d", rc)
	}
	if !strings.Contains(out.String(), "pair --name work --restart") {
		t.Errorf("out %q", out.String())
	}
	for _, l := range r.log {
		if strings.HasPrefix(l, "systemctl") || strings.HasPrefix(l, "seal") || l == "state-wipe" || l == "has-tpm2" {
			t.Errorf("%q ran", l)
		}
	}
}

// The TPM check comes before anything changes; a TPM that is gone is refused
// for a pairing installed with one, and no key is sealed to the host key.
func TestPairRefusesWhenTheTPMIsGone(t *testing.T) {
	r := newOpsRig("present")
	r.tpm, r.tpmExit = "no\n-firmware\n-driver\n-system\n-subsystem\n-libraries\n", 3
	var out bytes.Buffer
	if rc := r.k.pairDone("work", true, &out); rc != 1 || !strings.Contains(out.String(), syscred.TextTPMGone) {
		t.Fatalf("rc %d: %q", rc, out.String())
	}
	for _, l := range r.log {
		if strings.HasPrefix(l, "systemctl") || strings.HasPrefix(l, "seal") || l == "state-wipe" {
			t.Errorf("%q ran", l)
		}
	}
}

func TestPairTPMTrialSeal(t *testing.T) {
	r := newOpsRig("none")
	r.tpm, r.tpmExit = "partial\n-firmware\n+driver\n+system\n+subsystem\n+libraries\n", 1
	var out bytes.Buffer
	if rc := r.k.pairDone("work", false, &out); rc != 0 {
		t.Fatalf("rc %d: %s", rc, out.String())
	}
	// A trial seal to standard output ("-"), then the real one.
	if !r.has("seal host+tpm2") {
		t.Errorf("%q", r.log)
	}
	r = newOpsRig("none")
	r.tpm, r.tpmExit = "partial\n-firmware\n+driver\n+system\n+subsystem\n+libraries\n", 1
	r.sealErr = errors.New("TPM said no")
	out.Reset()
	if rc := r.k.pairDone("work", false, &out); rc != 1 || !strings.Contains(out.String(), syscred.TextTPMGone) {
		t.Errorf("rc %d %q", rc, out.String())
	}
}

func TestPairSealFailureSaysSystemdsError(t *testing.T) {
	r := newOpsRig("none")
	r.sealErr = errors.New("TPM refused the key")
	var out bytes.Buffer
	if rc := r.k.pairDone("work", false, &out); rc != 1 || !strings.Contains(out.String(), "TPM refused the key") ||
		!strings.Contains(out.String(), "--no-tpm is not allowed") {
		t.Fatalf("rc %d %q", rc, out.String())
	}
	if r.has("systemctl restart") {
		t.Error("the service was restarted with no new key")
	}
}

func TestPairStopsWhenTheOldStateCannotBeRemoved(t *testing.T) {
	r := newOpsRig("present")
	r.wipeErr[false] = errors.New("the state file is a link: refused")
	var out bytes.Buffer
	if rc := r.k.pairDone("work", true, &out); rc != 1 || !strings.Contains(out.String(), "is a link") {
		t.Fatalf("rc %d %q", rc, out.String())
	}
	if r.has("seal") || r.has("systemctl restart") {
		t.Errorf("went on: %q", r.log)
	}
	// The check's own refusal stops it before anything.
	r = newOpsRig("present")
	r.wipeErr[true] = errors.New("a FIFO")
	out.Reset()
	if rc := r.k.pairDone("work", true, &out); rc != 1 || r.has("systemctl") {
		t.Errorf("rc %d %q", rc, r.log)
	}
}

func TestPairNeedsItsConfigurationAndTheLock(t *testing.T) {
	r := newOpsRig("none")
	r.cfgErr = errors.New("no")
	var out bytes.Buffer
	if rc := r.k.pairDone("work", false, &out); rc != 1 || !strings.Contains(out.String(), textNotInstalled) ||
		!reflect.DeepEqual(r.log, []string{"lock", "read-config", "unlock"}) {
		t.Errorf("rc %d %q %q", rc, out.String(), r.log)
	}
	r = newOpsRig("none")
	r.k.lock = func(string) (func(), error) { return nil, errors.New(textKeyBusy) }
	out.Reset()
	// The lock is taken before the configuration is read: a busy one stops
	// the command before it reads anything.
	if rc := r.k.pairDone("work", false, &out); rc != 1 || !strings.Contains(out.String(), textKeyBusy) || len(r.log) != 0 {
		t.Errorf("rc %d %q %q", rc, out.String(), r.log)
	}
}

func TestForgetSteps(t *testing.T) {
	r := newOpsRig("present")
	var out, errOut bytes.Buffer
	if rc := r.k.forget("work", &out, &errOut); rc != 0 {
		t.Fatalf("rc %d: %s", rc, errOut.String())
	}
	want := []string{"lock", "read-config", "systemctl stop -- vettid-agent-work.socket vettid-agent-work.service",
		"state-wipe", "has-tpm2", "open-old", "seal host+tpm2", "rename",
		"systemctl reset-failed -- vettid-agent-work.socket vettid-agent-work.service",
		"systemctl start -- vettid-agent-work.socket", "unlock"}
	if !reflect.DeepEqual(r.log, want) {
		t.Errorf("steps:\n%q\nwant\n%q", r.log, want)
	}
	if !strings.Contains(out.String(), "Forgotten") {
		t.Errorf("out %q", out.String())
	}
	// No pairing: the placeholder is still sealed.
	r = newOpsRig("none")
	out.Reset()
	if rc := r.k.forget("work", &out, &errOut); rc != 0 || !strings.Contains(out.String(), textNothingToForget) || !r.has("seal") {
		t.Errorf("rc %d %q %q", rc, out.String(), r.log)
	}
}

func TestForgetFailures(t *testing.T) {
	// A wipe that refused before it touched anything (a planted link): the
	// key is still replaced, the units stay stopped, and it says so plainly.
	r := newOpsRig("present")
	r.wipeErr[false] = errors.New("the state file is a link: refused, and nothing was changed")
	var out, errOut bytes.Buffer
	if rc := r.k.forget("work", &out, &errOut); rc != 1 || !r.has("seal") || r.has("systemctl start") || r.has("systemctl reset-failed") ||
		!strings.Contains(errOut.String(), "nothing of it was changed") || !strings.Contains(errOut.String(), "key is replaced") ||
		!strings.Contains(errOut.String(), "stays stopped") {
		t.Errorf("refusal: rc %d %q %q", rc, r.log, errOut.String())
	}
	// A partial erase: the same, and it says some of the state may be gone.
	r = newOpsRig("present")
	r.wipeErr[false] = &wipePartialError{err: errors.New("the state file could not be removed: EIO")}
	errOut.Reset()
	if rc := r.k.forget("work", &out, &errOut); rc != 1 || !r.has("seal") || r.has("systemctl start") ||
		!strings.Contains(errOut.String(), "partly erased") || !strings.Contains(errOut.String(), "key is replaced") {
		t.Errorf("partial: rc %d %q %q", rc, r.log, errOut.String())
	}
	// A retry after the cause is mended recovers: the state is wiped, a new
	// placeholder sealed and the socket started.
	r.wipeErr[false] = nil
	r.state = "present"
	out.Reset()
	errOut.Reset()
	if rc := r.k.forget("work", &out, &errOut); rc != 0 || !strings.Contains(out.String(), "Forgotten") || !r.has("systemctl start -- vettid-agent-work.socket") {
		t.Errorf("retry: rc %d %q %q", rc, r.log, errOut.String())
	}
	// A wipe whose end is not known (killed, timed out) is a partial one.
	r = newOpsRig("present")
	r.wipeErr[false] = &wipePartialError{err: errors.New("state-wipe did not end as it should (signal: killed)")}
	errOut.Reset()
	if rc := r.k.forget("work", &out, &errOut); rc != 1 || r.has("systemctl start") || !strings.Contains(errOut.String(), "partly erased") {
		t.Errorf("unknown: rc %d %q", rc, errOut.String())
	}
	// The TPM is gone: forget erases first, as AGENT-LINUX-RUNTIME §5 orders,
	// and then can't replace the key; the connector stays stopped.
	r = newOpsRig("present")
	r.tpm, r.tpmExit = "no\n-firmware\n-driver\n-system\n-subsystem\n-libraries\n", 3
	errOut.Reset()
	if rc := r.k.forget("work", &out, &errOut); rc != 1 || r.has("seal") || r.has("systemctl start") || !r.has("state-wipe") ||
		!strings.Contains(errOut.String(), "the state is deleted") || !strings.Contains(errOut.String(), "TPM 2.0") || strings.Contains(errOut.String(), "Nothing was changed") {
		t.Errorf("TPM gone: rc %d %q %q", rc, r.log, errOut.String())
	}
	// A TPM check that can't be read, or a wipe and a seal that both fail,
	// are told apart and keep the connector stopped.
	r = newOpsRig("present")
	r.tpm, r.tpmExit = "garbage", 1
	errOut.Reset()
	if rc := r.k.forget("work", &out, &errOut); rc != 1 || !r.has("state-wipe") || r.has("systemctl start") {
		t.Errorf("unreadable: rc %d %q", rc, r.log)
	}
	r = newOpsRig("present")
	r.wipeErr[false] = errors.New("a FIFO")
	r.sealErr = errors.New("no")
	errOut.Reset()
	if rc := r.k.forget("work", &out, &errOut); rc != 1 || r.has("systemctl start") || !strings.Contains(errOut.String(), "could not be replaced either") {
		t.Errorf("both: rc %d %q", rc, errOut.String())
	}
	// A wipe that answers "present" (a check's answer) is no wipe at all.
	r = newOpsRig("present")
	r.wipeAnswer = wipePresent
	errOut.Reset()
	if rc := r.k.forget("work", &out, &errOut); rc != 1 || r.has("systemctl start") || !strings.Contains(errOut.String(), "partly erased") {
		t.Errorf("present answer: rc %d %q %q", rc, r.log, errOut.String())
	}
	// Installed with --no-tpm the host key placeholder is sealed whatever the TPM says.
	r = newOpsRig("present")
	r.cfg.NoTPM = true
	r.tpm, r.tpmExit = "no\n-firmware\n-driver\n-system\n-subsystem\n-libraries\n", 3
	if rc := r.k.forget("work", &out, &errOut); rc != 0 || !r.has("seal host") || r.has("seal host+tpm2") {
		t.Errorf("rc %d %q", rc, r.log)
	}
	// The connector can't be stopped: nothing is changed and no key replaced.
	r = newOpsRig("present")
	r.sysErr["stop"] = errors.New("busy")
	errOut.Reset()
	if rc := r.k.forget("work", &out, &errOut); rc != 1 || r.has("state-wipe") || r.has("seal") || !strings.Contains(errOut.String(), "nothing was changed") {
		t.Errorf("stop failed: rc %d %q %q", rc, r.log, errOut.String())
	}
}

func TestBoundedText(t *testing.T) {
	if got := boundedText("a\x1b[31m\nb"); strings.ContainsAny(got, "\x1b\n") {
		t.Errorf("%q", got)
	}
	if got := boundedText(strings.Repeat("x", 1000)); len(got) > 310 {
		t.Errorf("%d", len(got))
	}
	if boundedText("") == "" {
		t.Error("empty")
	}
}

// The keys made for a seal, and for a trial seal, are zeroed in memory
// once the command is done with them.
func TestKeysAreZeroedAfterUse(t *testing.T) {
	for name, run := range map[string]func(r *opsRig){
		"pair":   func(r *opsRig) { r.k.pairDone("work", true, &bytes.Buffer{}) },
		"forget": func(r *opsRig) { r.k.forget("work", &bytes.Buffer{}, &bytes.Buffer{}) },
		"pair, trial seal": func(r *opsRig) {
			r.tpm, r.tpmExit = "partial\n-firmware\n+driver\n+system\n+subsystem\n+libraries\n", 1
			r.k.pairDone("work", true, &bytes.Buffer{})
		},
		"pair, failed seal": func(r *opsRig) { r.sealErr = errors.New("no"); r.k.pairDone("work", true, &bytes.Buffer{}) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newOpsRig("present")
			run(r)
			if len(r.made) == 0 {
				t.Fatal("no key was made")
			}
			for i, k := range r.made {
				if !bytes.Equal(k, make([]byte, len(k))) {
					t.Errorf("key %d is not zeroed", i)
				}
			}
		})
	}
}

// pairDone runs pair and gives its lock up at once, as a test with no
// console exchange does.
func (k *keyOps) pairDone(n string, restart bool, out io.Writer) int {
	rc, release := k.pair(n, restart, out)
	release()
	return rc
}

// Without --restart the state is looked at again once the connector is
// stopped: a pairing that finished between the first look and the stop is
// not replaced. The connector's channel is given back and no key sealed.
func TestPairRefusesAPairingThatAppearedBeforeTheStop(t *testing.T) {
	r := newOpsRig("none")
	r.appearOnStop = true
	var out bytes.Buffer
	if rc := r.k.pairDone("work", false, &out); rc != 1 || !strings.Contains(out.String(), "pair --name work --restart") {
		t.Fatalf("rc %d %q", rc, out.String())
	}
	want := []string{"lock", "read-config", "state-wipe --check", "has-tpm2",
		"systemctl stop -- vettid-agent-work.socket vettid-agent-work.service",
		"state-wipe --check", "systemctl start -- vettid-agent-work.socket", "unlock"}
	if !reflect.DeepEqual(r.log, want) {
		t.Errorf("steps:\n%q\nwant\n%q", r.log, want)
	}
	// With --restart the same pairing is wiped (the wipe always runs after
	// the stop) and the new key sealed.
	r = newOpsRig("none")
	r.appearOnStop = true
	out.Reset()
	if rc := r.k.pairDone("work", true, &out); rc != 0 {
		t.Fatalf("restart: rc %d %q", rc, out.String())
	}
	if !r.has("state-wipe") || r.has("systemctl start --") || !r.has("seal") {
		t.Errorf("restart: %q", r.log)
	}
	// And an unreadable second look stops it too, with the channel given back.
	r = newOpsRig("none")
	looks := 0
	r.k.wipe = func(_ string, _ keyConfig, check bool) (string, error) {
		r.log = append(r.log, "state-wipe")
		if looks++; looks > 1 {
			return "", errors.New("a FIFO")
		}
		return wipeNone, nil
	}
	out.Reset()
	if rc := r.k.pairDone("work", false, &out); rc != 1 || r.has("seal") || !r.has("systemctl start -- vettid-agent-work.socket") {
		t.Errorf("unreadable second look: rc %d %q", rc, r.log)
	}
}

// With --restart a wipe that answers "present" (a check's answer) is no
// wipe: the new key is not sealed.
func TestPairRestartNeedsAWipeAnswer(t *testing.T) {
	r := newOpsRig("present")
	r.wipeAnswer = wipePresent
	var out bytes.Buffer
	if rc := r.k.pairDone("work", true, &out); rc != 1 || r.has("seal") || r.has("systemctl restart") {
		t.Errorf("rc %d %q", rc, r.log)
	}
}

// The lock is held until the console exchange ends, on every path.
func TestPairKeepsTheLockThroughTheExchange(t *testing.T) {
	r := newOpsRig("none")
	oldStep, oldEx := pairKeyStep, pairExchange
	defer func() { pairKeyStep, pairExchange = oldStep, oldEx }()
	held := false
	r.k.lock = func(string) (func(), error) {
		if held {
			return nil, errors.New(textKeyBusy)
		}
		held = true
		r.log = append(r.log, "lock")
		return func() { held = false; r.log = append(r.log, "unlock") }, nil
	}
	pairKeyStep = func(n string, restart bool, out io.Writer) (bool, int, func()) {
		rc, release := r.k.pair(n, restart, out)
		return true, rc, release
	}
	var inner string
	pairExchange = func(cmd, name string, op channel.Op, req func() (channel.Request, error), out, stderr io.Writer) int {
		r.log = append(r.log, "exchange")
		// A second pair while the first is in its exchange.
		var o, e bytes.Buffer
		if rc := runPair([]string{"--name", "work", "ABCD-EFGH"}, &o, &e); rc != 1 {
			t.Errorf("the second pair: rc %d", rc)
		}
		inner = e.String()
		return 0
	}
	var o, e bytes.Buffer
	if rc := runPair([]string{"--name", "work", "ABCD-EFGH"}, &o, &e); rc != 0 {
		t.Fatalf("rc %d: %s", rc, e.String())
	}
	if !strings.Contains(inner, textKeyBusy) {
		t.Errorf("the second pair said %q", inner)
	}
	if held || r.log[len(r.log)-1] != "unlock" || r.log[len(r.log)-2] != "exchange" {
		t.Errorf("the lock was not held through the exchange: %q", r.log)
	}
	// The second pair touched nothing: its only steps are the failed lock.
	if n := strings.Count(strings.Join(r.log, ","), "systemctl stop"); n != 1 {
		t.Errorf("the second pair stopped the connector: %q", r.log)
	}
	// A failed exchange releases it too.
	r.log = nil
	pairExchange = func(string, string, channel.Op, func() (channel.Request, error), io.Writer, io.Writer) int { return 1 }
	if rc := runPair([]string{"--name", "work", "ABCD-EFGH"}, &o, &e); rc != 1 || held {
		t.Errorf("rc %d held %v", rc, held)
	}
	// A failed key step releases it (it never held it), and no exchange runs.
	exchanged := false
	pairExchange = func(string, string, channel.Op, func() (channel.Request, error), io.Writer, io.Writer) int {
		exchanged = true
		return 0
	}
	r.state = "present"
	if rc := runPair([]string{"--name", "work", "ABCD-EFGH"}, &o, &e); rc != 1 || held || exchanged {
		t.Errorf("rc %d held %v exchanged %v", rc, held, exchanged)
	}
}

// The branches where a step fails, one by one: what was changed, what was
// not, and what the text says.
func TestPairFailureBranches(t *testing.T) {
	t.Run("the stop fails: nothing was changed", func(t *testing.T) {
		r := newOpsRig("present")
		r.sysErr["stop"] = errors.New("busy")
		var out bytes.Buffer
		if rc := r.k.pairDone("work", true, &out); rc != 1 || !strings.Contains(out.String(), "nothing was changed") || r.has("state-wipe\"") || r.has("seal") {
			t.Errorf("rc %d %q %q", rc, r.log, out.String())
		}
		for _, l := range r.log {
			if l == "state-wipe" {
				t.Error("it wiped after a failed stop")
			}
		}
	})
	t.Run("a partial wipe keeps the units stopped", func(t *testing.T) {
		r := newOpsRig("present")
		r.wipeErr[false] = &wipePartialError{err: errors.New("could not be removed: EIO")}
		var out bytes.Buffer
		if rc := r.k.pairDone("work", true, &out); rc != 1 || !strings.Contains(out.String(), "partly erased") ||
			!strings.Contains(out.String(), "stays stopped") || r.has("systemctl start") || r.has("systemctl restart") || r.has("seal") {
			t.Errorf("rc %d %q %q", rc, r.log, out.String())
		}
	})
	t.Run("a refusal before anything was touched is said as that", func(t *testing.T) {
		r := newOpsRig("present")
		r.wipeErr[false] = errors.New("the state file is a link: refused, and nothing was changed")
		var out bytes.Buffer
		if rc := r.k.pairDone("work", true, &out); rc != 1 || !strings.Contains(out.String(), "nothing of it was changed") || strings.Contains(out.String(), "partly") {
			t.Errorf("rc %d %q", rc, out.String())
		}
	})
	t.Run("the seal fails after the wipe: the old pairing is gone, and it says so", func(t *testing.T) {
		r := newOpsRig("present")
		r.sealErr = errors.New("TPM refused")
		var out bytes.Buffer
		if rc := r.k.pairDone("work", true, &out); rc != 1 || !strings.Contains(out.String(), "The old pairing is deleted.") {
			t.Errorf("rc %d %q", rc, out.String())
		}
		// With no old pairing to delete, it does not claim one.
		r = newOpsRig("none")
		r.sealErr = errors.New("TPM refused")
		out.Reset()
		if rc := r.k.pairDone("work", false, &out); rc != 1 || strings.Contains(out.String(), "deleted") {
			t.Errorf("rc %d %q", rc, out.String())
		}
	})
	t.Run("the restart fails after the seal", func(t *testing.T) {
		r := newOpsRig("present")
		r.sysErr["restart"] = errors.New("no")
		var out bytes.Buffer
		if rc := r.k.pairDone("work", true, &out); rc != 1 || !strings.Contains(out.String(), "The old pairing is deleted.") ||
			!strings.Contains(out.String(), "new key is sealed, but the connector could not be started") {
			t.Errorf("rc %d %q", rc, out.String())
		}
	})
	t.Run("a failed reset-failed is a note, not a stop", func(t *testing.T) {
		r := newOpsRig("none")
		r.sysErr["reset-failed"] = errors.New("no")
		var out bytes.Buffer
		if rc := r.k.pairDone("work", false, &out); rc != 0 || !strings.Contains(out.String(), "failed state could not be cleared") {
			t.Errorf("rc %d %q", rc, out.String())
		}
	})
	t.Run("a folder that can't be synced is not 'could not be sealed'", func(t *testing.T) {
		r := newOpsRig("none")
		r.k.sealer.(*protect.CredSealer).FS = &rigFS{r: r, syncErr: errors.New("EIO")}
		var out bytes.Buffer
		if rc := r.k.pairDone("work", false, &out); rc != 1 || !strings.Contains(out.String(), "may not be durable") || strings.Contains(out.String(), "could not be sealed") {
			t.Errorf("rc %d %q", rc, out.String())
		}
	})
	t.Run("a TPM check that can't run stops, and is not taken for a failed seal", func(t *testing.T) {
		r := newOpsRig("none")
		r.tpm, r.tpmExit = "partial\n-firmware\n+driver\n+system\n+subsystem\n+libraries\n", 1
		r.k.sealer.(*protect.CredSealer).Exec = func(_ context.Context, _ string, args, _ []string, _ []byte) ([]byte, []byte, int, error) {
			if args[0] == "has-tpm2" {
				return []byte(r.tpm), nil, r.tpmExit, nil
			}
			return nil, nil, 0, errors.New("timed out") // the trial seal could not be run
		}
		var out bytes.Buffer
		if rc := r.k.pairDone("work", false, &out); rc != 1 || !strings.Contains(out.String(), syscred.TextUnreadable) || strings.Contains(out.String(), syscred.TextTPMGone) || r.has("systemctl") {
			t.Errorf("rc %d %q %q", rc, r.log, out.String())
		}
	})
	t.Run("the name must be valid, and no lock is taken for one that is not", func(t *testing.T) {
		r := newOpsRig("none")
		var out bytes.Buffer
		if rc := r.k.pairDone("../x", false, &out); rc != 1 || len(r.log) != 0 {
			t.Errorf("rc %d %q", rc, r.log)
		}
	})
}

// An old sealed key that was not overwritten: pair notes it and succeeds;
// forget finishes its steps and ends non-zero, naming the copy to remove.
func TestOldSealedKeyNotOverwritten(t *testing.T) {
	notDone := errors.New("the old file has more than one link")
	r := newOpsRig("none")
	r.k.sealer.(*protect.CredSealer).FS = &rigFS{r: r, oldErr: notDone}
	var out bytes.Buffer
	if rc := r.k.pairDone("work", false, &out); rc != 0 || !strings.Contains(out.String(), "more than one link") || !strings.Contains(out.String(), "Note:") {
		t.Errorf("pair: rc %d %q", rc, out.String())
	}
	r = newOpsRig("present")
	r.k.sealer.(*protect.CredSealer).FS = &rigFS{r: r, oldErr: notDone}
	var errOut bytes.Buffer
	out.Reset()
	if rc := r.k.forget("work", &out, &errOut); rc != 1 || strings.Contains(out.String(), "Forgotten") ||
		!strings.Contains(errOut.String(), "the state is deleted") || !strings.Contains(errOut.String(), "more than one link") ||
		!strings.Contains(errOut.String(), "/etc/vettid-agent/work/data-key.cred") || !strings.Contains(errOut.String(), "Remove any other copy") {
		t.Errorf("forget: rc %d %q %q", rc, out.String(), errOut.String())
	}
	// The steps were all done: the placeholder sealed, the channel started.
	if !r.has("rename") || !r.has("systemctl start -- vettid-agent-work.socket") {
		t.Errorf("steps: %q", r.log)
	}
}

// Each failure of a folder sync has its own sentence, and none says the key
// could and could not be replaced.
func TestForgetNotDurableTexts(t *testing.T) {
	// The wipe's sync fails: the files are removed, the key is replaced.
	r := newOpsRig("present")
	r.wipeErr[false] = &wipePartialError{err: errors.New("the state folder could not be synced: EIO"), notDurable: true}
	var out, errOut bytes.Buffer
	if rc := r.k.forget("work", &out, &errOut); rc != 1 || r.has("systemctl start") ||
		!strings.Contains(errOut.String(), "files are removed, but the folder could not be synced") || strings.Contains(errOut.String(), "partly") ||
		!strings.Contains(errOut.String(), "key is replaced") || strings.Contains(errOut.String(), "could not be replaced") {
		t.Errorf("wipe sync: rc %d %q", rc, errOut.String())
	}
	// The seal's sync fails: the new key is in place, said once.
	r = newOpsRig("present")
	r.k.sealer.(*protect.CredSealer).FS = &rigFS{r: r, syncErr: errors.New("EIO")}
	errOut.Reset()
	if rc := r.k.forget("work", &out, &errOut); rc != 1 || r.has("systemctl start") ||
		!strings.Contains(errOut.String(), "new key is in place, but its folder could not be synced") || strings.Contains(errOut.String(), "could not be replaced") {
		t.Errorf("seal sync: rc %d %q", rc, errOut.String())
	}
	// Both fail.
	r = newOpsRig("present")
	r.wipeErr[false] = &wipePartialError{err: errors.New("EIO"), notDurable: true}
	r.k.sealer.(*protect.CredSealer).FS = &rigFS{r: r, syncErr: errors.New("EIO")}
	errOut.Reset()
	if rc := r.k.forget("work", &out, &errOut); rc != 1 || strings.Contains(errOut.String(), "could not be replaced") || strings.Contains(errOut.String(), "key is replaced") {
		t.Errorf("both: rc %d %q", rc, errOut.String())
	}
	// pair --restart with the wipe's sync failing keeps the units stopped.
	r = newOpsRig("present")
	r.wipeErr[false] = &wipePartialError{err: errors.New("EIO"), notDurable: true}
	out.Reset()
	if rc := r.k.pairDone("work", true, &out); rc != 1 || !strings.Contains(out.String(), "may not be durable") || r.has("systemctl restart") || r.has("seal") {
		t.Errorf("pair: rc %d %q", rc, out.String())
	}
	// A TPM-gone text has no double space.
	r = newOpsRig("present")
	r.tpm, r.tpmExit = "no\n-firmware\n-driver\n-system\n-subsystem\n-libraries\n", 15
	errOut.Reset()
	r.k.forget("work", &out, &errOut)
	if strings.Contains(errOut.String(), "  ") || !strings.Contains(errOut.String(), "can't be sealed. To use this computer") {
		t.Errorf("spaces: %q", errOut.String())
	}
}

// pair --restart says the old pairing is deleted only when a wipe removed
// one: not when the wipe found nothing.
func TestPairRestartDeletedOnlyWhenSomethingWas(t *testing.T) {
	for _, c := range []struct {
		state string
		want  bool
	}{{"present", true}, {"none", false}} {
		r := newOpsRig(c.state)
		r.sealErr = errors.New("TPM refused")
		var out bytes.Buffer
		if rc := r.k.pairDone("work", true, &out); rc != 1 || strings.Contains(out.String(), "The old pairing is deleted.") != c.want {
			t.Errorf("state %s: rc %d %q", c.state, rc, out.String())
		}
	}
}

// The old-copy warning is in every ending of forget that follows a seal that
// could not overwrite the old key, and "can't be opened" is not said then.
func TestForgetOldCopyWarningOnEveryEnding(t *testing.T) {
	notDone := errors.New("the old file has more than one link")
	for _, withOld := range []bool{true, false} {
		for _, c := range []struct {
			name  string
			setup func(r *opsRig)
			want  string // in the text, besides the warning
		}{
			{"wipe failure", func(r *opsRig) { r.wipeErr[false] = &wipePartialError{err: errors.New("EIO")} }, "The key is replaced"},
			{"socket start failure", func(r *opsRig) { r.sysErr["start"] = errors.New("no") }, "channel could not be started"},
			{"seal folder sync failure", func(r *opsRig) {
				r.k.sealer.(*protect.CredSealer).FS = &rigFS{r: r, syncErr: errors.New("EIO"), oldErr: oldIf(withOld, notDone)}
			}, "folder could not be synced"},
		} {
			r := newOpsRig("present")
			r.k.sealer.(*protect.CredSealer).FS = &rigFS{r: r, oldErr: oldIf(withOld, notDone)}
			c.setup(r)
			var out, errOut bytes.Buffer
			rc := r.k.forget("work", &out, &errOut)
			text := errOut.String()
			named := "a copy of it may remain"
			if c.name == "seal folder sync failure" {
				// Its own sentence: the old file is unlinked, not linked twice.
				named = "may come back"
				if withOld && (!strings.Contains(text, "If another link or backup of the old credential exists, remove that copy too.") || strings.Count(text, "overwritten") > 1) {
					t.Errorf("%s, old held %v: no word on another link or backup, or \"overwritten\" twice: %q", c.name, withOld, text)
				}
			}
			remains := strings.Contains(text, named) && strings.Contains(text, "/etc/vettid-agent/work/data-key.cred")
			if rc != 1 || !strings.Contains(text, c.want) || remains != withOld {
				t.Errorf("%s, old held %v: rc %d %q", c.name, withOld, rc, text)
			}
			if c.name == "wipe failure" && strings.Contains(text, "can't be opened") == withOld {
				t.Errorf("%s, old held %v: the claim that it can't be opened: %q", c.name, withOld, text)
			}
		}
	}
}

// oldIf is the overwrite error of a held old file, or none (no old file).
func oldIf(held bool, err error) error {
	if held {
		return err
	}
	return nil
}

// pair, whose seal's sync failed, says to run the command again.
func TestPairNotDurableSaysRunAgain(t *testing.T) {
	r := newOpsRig("none")
	r.k.sealer.(*protect.CredSealer).FS = &rigFS{r: r, syncErr: errors.New("EIO")}
	var out bytes.Buffer
	if rc := r.k.pairDone("work", false, &out); rc != 1 || !strings.HasSuffix(strings.TrimSpace(out.String()), "may not be durable (EIO). Run the command again.") || r.has("systemctl restart") {
		t.Errorf("rc %d %q", rc, out.String())
	}
	// With an old file held, pair names it as not overwritten too.
	r = newOpsRig("none")
	r.k.sealer.(*protect.CredSealer).FS = &rigFS{r: r, syncErr: errors.New("EIO"), oldErr: errors.New("unused")}
	out.Reset()
	if rc := r.k.pairDone("work", false, &out); rc != 1 || !strings.Contains(out.String(), "/etc/vettid-agent/work/data-key.cred may come back") || !strings.HasSuffix(strings.TrimSpace(out.String()), "Run the command again.") || strings.Count(out.String(), "overwritten") != 1 {
		t.Errorf("old held: rc %d %q", rc, out.String())
	}
}
