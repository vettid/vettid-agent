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

	"github.com/vettid/vettid-agent/internal/channel"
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
	textForgotten     = "Forgotten: this connector's keys and state are deleted (the old files' bytes are overwritten as far as the file system allows). Remove the agent on your phone too."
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

// open reads the configuration under the lock (chosen; not in the spec: the
// lock comes first, so what is read, the TPM mode and the connector's uid,
// can't change under the command). unlock is nil on a failure, which has
// said why.
func (k *keyOps) open(n string, say func(string)) (cfg keyConfig, unlock func(), ok bool) {
	if !channel.ValidName(n) {
		say(textNotInstalled)
		return cfg, nil, false
	}
	unlock, err := k.lock(n)
	if err != nil {
		say(err.Error())
		return cfg, nil, false
	}
	cfg, err = k.readConfig(n)
	if err != nil {
		unlock()
		say(textNotInstalled)
		return cfg, nil, false
	}
	return cfg, unlock, true
}

// pair is the elevated pair's key steps. With rc 0 the lock is still
// held, and release gives it up: the caller runs the console exchange with
// the service first, so a second elevated command can not stop the service
// or replace the key under it. On any failure the lock is already given up
// and release does nothing.
func (k *keyOps) pair(n string, restart bool, out io.Writer) (rc int, release func()) {
	cfg, unlock, ok := k.open(n, func(t string) { fmt.Fprintf(out, "vettid-agent pair: %s\n", t) })
	if !ok {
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
	wiped := false
	if restart {
		// Always, now that nothing runs: a pairing that appeared since the
		// check is wiped too, and none is harmless.
		got, err := k.wipe(n, cfg, false)
		var partial *wipePartialError
		switch {
		case errors.As(err, &partial):
			return fail(fmt.Sprintf(textWipePartial, err) + " The connector stays stopped; run the command again.")
		case err != nil:
			return fail(fmt.Sprintf("the old state could not be removed, and nothing of it was changed: %v. The connector is stopped; run the command again.", err))
		case got != wipeWiped && got != wipeNone:
			return fail(fmt.Sprintf(textWipePartial, fmt.Sprintf("state-wipe answered %q", got)) + " The connector stays stopped; run the command again.")
		}
		wiped = got == wipeWiped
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
	gone := ""
	if wiped {
		gone = "The old pairing is deleted. "
	}
	if text := k.sealNew(n, mode, out); text != "" {
		return fail(gone + text)
	}
	k.resetFailed(n, out)
	if err := k.systemctl("restart", "--", service); err != nil {
		return fail(fmt.Sprintf("%sThe new key is sealed, but the connector could not be started: %v", gone, err))
	}
	return 0
}

// textWipePartial begins what is said of an erase that may have changed
// some of the state: it says what may have happened, since a refusal that
// touched nothing says so differently.
const textWipePartial = "the old state may be partly erased: some of it may be gone and some may remain (%v)."

func (k *keyOps) forget(n string, out, errOut io.Writer) int {
	say := func(format string, a ...any) { fmt.Fprintf(out, format+"\n", a...) }
	fail := func(text string) int {
		fmt.Fprintf(errOut, "vettid-agent forget: %s\n", text)
		return 1
	}
	cfg, unlock, ok := k.open(n, func(t string) { fmt.Fprintf(errOut, "vettid-agent forget: %s\n", t) })
	if !ok {
		return 1
	}
	defer unlock()
	// The order of AGENT-LINUX-RUNTIME §5: stop, wipe the state, then replace
	// the key. The TPM check comes after the wipe, so that a TPM problem
	// does not keep the state: forget erases first.
	socket, service := unitsOf(n)
	if err := k.systemctl("stop", "--", socket, service); err != nil {
		return fail(fmt.Sprintf("the connector could not be stopped, so nothing was changed: %v", err))
	}
	res, werr := k.wipe(n, cfg, false)
	if werr == nil && res != wipeWiped && res != wipeNone {
		werr = &wipePartialError{fmt.Errorf("state-wipe answered %q", res)}
	}
	// The placeholder replaces the key, whether or not the state could be
	// erased: root owns the configuration folder, and with another key
	// whatever is left of the state can't be opened.
	var sealFailed string
	mode, text := k.mode(n, cfg)
	if text == "" {
		text = k.sealNew(n, mode, out)
	} else {
		// These texts end "Nothing was changed.", which is not true here.
		text = strings.TrimSpace(strings.ReplaceAll(text, "Nothing was changed.", ""))
	}
	sealFailed = text
	if werr != nil {
		var partial *wipePartialError
		var what string
		if errors.As(werr, &partial) {
			what = fmt.Sprintf(textWipePartial, werr)
		} else {
			what = fmt.Sprintf("the state could not be erased, and nothing of it was changed (%v).", werr)
		}
		if sealFailed != "" {
			return fail(what + " The key could not be replaced either: " + sealFailed + " The connector stays stopped. Remove what is named, and run forget again.")
		}
		return fail(what + " The key is replaced, so what is left of the state can't be opened. The connector stays stopped. Remove what is named, and run forget again.")
	}
	if sealFailed != "" {
		return fail("the state is deleted, but the key could not be replaced, and the connector stays stopped: " + sealFailed)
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
// that stops the command. Only a seal that systemd-creds ran and failed
// counts as the TPM not working; a tool that is missing or timed out says
// nothing, and stops.
func (k *keyOps) mode(n string, cfg keyConfig) (syscred.Mode, string) {
	kind := syscred.TPMUnreadable
	if !cfg.NoTPM {
		var err error
		kind, err = k.sealer.HasTPM2()
		if err != nil {
			return 0, syscred.TextUnreadable
		}
	}
	v := syscred.DecidePair(cfg.NoTPM, kind, func() error {
		err := k.sealer.Trial(n)
		var se *protect.CredSealError
		if errors.As(err, &se) {
			return fmt.Errorf("%w: %v", syscred.ErrTrialSealFailed, err)
		}
		return err
	})
	return v.Mode, v.Stop
}

// sealNew seals a new random key (the pairing's, or forget's placeholder);
// the sealer makes it and zeroes it. It returns the text that stops the
// command, or "".
func (k *keyOps) sealNew(n string, mode syscred.Mode, out io.Writer) string {
	warn, err := k.sealer.SealNew(k.configDir(n), n, mode)
	if err != nil {
		var nd *protect.CredNotDurableError
		var se *protect.CredSealError
		switch {
		case errors.As(err, &nd):
			return fmt.Sprintf("the new key is in place, but the folder could not be synced, so the write may not be durable (%v). Run the command again.", nd.Err)
		case errors.As(err, &se):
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
