//go:build !windows

package main

// The logic of the elevated pair's and forget's key steps (keysteps_linux.go
// has the system calls under it), apart from them so that tests run with
// the system's parts replaced.

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/vettid/vettid-agent/internal/install"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/protect"
	"github.com/vettid/vettid-agent/internal/syscred"
)

// Texts of the elevated steps. All are NEW (chosen; not in the spec).
const (
	textNotInstalled  = "This pairing is not installed on this computer: its configuration can't be read. Nothing was changed."
	textKeyBusy       = "Another elevated command is running for this pairing. Nothing was changed."
	textAlreadyPaired = "This connector is already paired with a vault (its state folder holds a pairing, finished or not). To pair it again, run `vettid-agent pair --name %s --restart`, and remove the old pairing on your phone. Nothing was changed."
	textForgotten     = "Forgotten: this connector's keys and state are deleted. Remove the agent on your phone too."
)

// keyConfig is what the steps read of the pairing's configuration.
type keyConfig struct {
	NoTPM        bool
	ConnectorUID uint32
}

// credSealer is what the steps use of internal/protect's sealer: it makes,
// seals and zeroes the key itself, so nothing here holds key bytes.
type credSealer interface {
	HasTPM2() (syscred.Kind, error)
	SealNew(dir, n string, mode syscred.Mode) (warn, err error)
	Trial(n string) error
}

// keyOps is what the elevated steps use; tests replace its parts.
type keyOps struct {
	readConfig func(n string) (keyConfig, error)
	configDir  func(n string) string
	lock       func(n string) (func(), error)
	systemctl  func(args ...string) error
	// wipe runs state-wipe as the connector's account and returns its
	// answer line.
	wipe   func(n string, cfg keyConfig, check bool) (string, error)
	sealer credSealer
}

// unitsOf are the connector's socket and service units of pairing n.
func unitsOf(n string) (socket, service string) {
	return install.ConnectorSocketUnit(n), install.ConnectorServiceUnit(n)
}

// pair is the elevated pair's key steps. With rc 0 the lock is still
// held, and release gives it up: the caller runs the console exchange with
// the service first, so a second elevated command can not stop the service
// or replace the key under it. On any failure the lock is already given up
// and release does nothing.
func (k *keyOps) pair(n string, restart bool, out io.Writer) (rc int, release func()) {
	cfg, err := k.readConfig(n)
	if err != nil {
		fmt.Fprintf(out, "vettid-agent pair: %s\n", textNotInstalled)
		return 1, func() {}
	}
	unlock, err := k.lock(n)
	if err != nil {
		fmt.Fprintf(out, "vettid-agent pair: %s\n", err)
		return 1, func() {}
	}
	if rc := k.pairLocked(n, cfg, restart, out); rc != 0 {
		unlock()
		return rc, func() {}
	}
	var once sync.Once
	return 0, func() { once.Do(unlock) }
}

func (k *keyOps) pairLocked(n string, cfg keyConfig, restart bool, out io.Writer) int {
	say := func(format string, a ...any) { fmt.Fprintf(out, format+"\n", a...) }
	fail := func(text string) int {
		say("vettid-agent pair: %s", text)
		return 1
	}
	// Is there a pairing? Asked of state-wipe --check, which sees the state
	// file and a leftover temporary one, as the connector's account, even
	// when the service is not running. (Chosen; not in the spec: §5 step 2
	// asks the running service. The service is often stopped or failed
	// here, which is when pair is run, and what it would say is not what
	// the folder holds.)
	res, err := k.wipe(n, cfg, true)
	if err != nil {
		return fail(fmt.Sprintf("the state folder could not be checked, so nothing was changed: %v", err))
	}
	if res != wipeNone && !restart {
		return fail(fmt.Sprintf(textAlreadyPaired, n))
	}
	// The TPM check, before anything is touched (chosen; not in the spec:
	// §5 puts it after the state is deleted, where a failure would have
	// discarded the pairing and made no new key).
	mode, text := k.mode(n, cfg)
	if text != "" {
		return fail(text)
	}
	socket, service := unitsOf(n)
	if err := k.systemctl("stop", "--", socket, service); err != nil {
		return fail(fmt.Sprintf("the connector could not be stopped, so nothing was changed: %v", err))
	}
	if restart {
		// Always, now that nothing runs: a pairing that appeared since the
		// check is wiped too, and none is harmless.
		if got, err := k.wipe(n, cfg, false); err != nil || (got != wipeWiped && got != wipeNone) {
			return fail(fmt.Sprintf("the old state could not be removed: %v. The connector is stopped; run the command again.", errOr(err, got)))
		}
	} else {
		// Looked at again with the connector stopped: a pairing finished
		// between the first look and the stop is not replaced without
		// --restart.
		again, err := k.wipe(n, cfg, true)
		if err != nil || again != wipeNone {
			// Nothing was changed but the stop: the channel is given back.
			_ = k.systemctl("start", "--", socket)
			if err != nil {
				return fail(fmt.Sprintf("the state folder could not be checked, so nothing was changed: %v", err))
			}
			return fail(fmt.Sprintf(textAlreadyPaired, n))
		}
	}
	if text := k.sealNew(n, mode, out); text != "" {
		return fail(text)
	}
	k.resetFailed(n, out)
	if err := k.systemctl("restart", "--", service); err != nil {
		return fail(fmt.Sprintf("the new key is sealed, but the connector could not be started: %v", err))
	}
	return 0
}

func errOr(err error, got string) error {
	if err != nil {
		return err
	}
	return fmt.Errorf("it answered %q", got)
}

func (k *keyOps) forget(n string, out, errOut io.Writer) int {
	say := func(format string, a ...any) { fmt.Fprintf(out, format+"\n", a...) }
	fail := func(text string) int {
		fmt.Fprintf(errOut, "vettid-agent forget: %s\n", text)
		return 1
	}
	cfg, err := k.readConfig(n)
	if err != nil {
		return fail(textNotInstalled)
	}
	unlock, err := k.lock(n)
	if err != nil {
		return fail(err.Error())
	}
	defer unlock()
	// The TPM check first, as pair does (chosen; not in the spec): with the
	// TPM gone nothing is stopped or deleted.
	mode, text := k.mode(n, cfg)
	if text != "" {
		return fail(text)
	}
	socket, service := unitsOf(n)
	if err := k.systemctl("stop", "--", socket, service); err != nil {
		return fail(fmt.Sprintf("the connector could not be stopped, so nothing was changed: %v", err))
	}
	res, err := k.wipe(n, cfg, false)
	if err == nil && res != wipeWiped && res != wipeNone {
		err = fmt.Errorf("it answered %q", res)
	}
	if err != nil {
		// Nothing was deleted: the pairing stays as it was and forget can
		// be tried again. The channel is given back.
		_ = k.systemctl("start", "--", socket)
		return fail(fmt.Sprintf("the pairing could not be forgotten, and is kept so that forget can be tried again: %v", err))
	}
	// The state is gone. The placeholder replaces the key.
	if text := k.sealNew(n, mode, out); text != "" {
		return fail("the state is deleted, but the key could not be replaced, and the connector stays stopped: " + text)
	}
	k.resetFailed(n, out)
	if err := k.systemctl("start", "--", socket); err != nil {
		return fail(fmt.Sprintf("the pairing is forgotten, but the connector's channel could not be started: %v", err))
	}
	if res == wipeNone {
		say("%s", textNothingToForget)
	} else {
		say("%s", textForgotten)
	}
	return 0
}

// mode decides what the key is sealed to (syscred.DecidePair), or the text
// that stops the command.
func (k *keyOps) mode(n string, cfg keyConfig) (syscred.Mode, string) {
	kind := syscred.TPMUnreadable
	if !cfg.NoTPM {
		var err error
		kind, err = k.sealer.HasTPM2()
		if err != nil {
			return 0, syscred.TextUnreadable
		}
	}
	v := syscred.DecidePair(cfg.NoTPM, kind, func() error { return k.sealer.Trial(n) })
	return v.Mode, v.Stop
}

// sealNew seals a new random key (the pairing's, or forget's placeholder);
// the sealer makes it and zeroes it. It returns the text that stops the
// command, or "".
func (k *keyOps) sealNew(n string, mode syscred.Mode, out io.Writer) string {
	warn, err := k.sealer.SealNew(k.configDir(n), n, mode)
	if err != nil {
		var se *protect.CredSealError
		if errors.As(err, &se) {
			if mode == syscred.ModeTPM {
				return syscred.TextSealFailed(se.Text)
			}
			return "systemd could not seal the connector's key: " + se.Text
		}
		return "the connector's key could not be sealed: " + err.Error()
	}
	if warn != nil {
		fmt.Fprintf(out, "Note: %v. The new key is in place.\n", warn)
	}
	return ""
}

// resetFailed clears a failed state on both units, so that the next start
// is not refused for the earlier ones (§4, "When the service can't
// start"). It is best effort: a unit that is not failed has nothing to
// clear.
func (k *keyOps) resetFailed(n string, out io.Writer) {
	socket, service := unitsOf(n)
	if err := k.systemctl("reset-failed", "--", socket, service); err != nil {
		fmt.Fprintf(out, "Note: the units' failed state could not be cleared: %v\n", err)
	}
}

// boundedText is a command's output on one line, without control
// characters, at most 300 bytes.
func boundedText(s string) string {
	s = strings.Join(strings.Fields(pairing.Sanitize(s)), " ")
	if len(s) > 300 {
		s = strings.ToValidUTF8(s[:300], "") + "..."
	}
	if s == "" {
		return "it gave no reason"
	}
	return s
}
