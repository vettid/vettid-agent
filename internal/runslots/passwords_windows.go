//go:build windows

package runslots

import (
	"errors"
	"fmt"
	"os"

	"github.com/vettid/vettid-agent/internal/protect"
	"github.com/vettid/vettid-agent/internal/runfolders"
)

// Passwords keeps the pairing's runner passwords in the service's state
// (AGENT-PLAN A3.10c: "kept only under the connector's DPAPI, never shown
// or logged"): one file per slot, sealed by protect.SealRunnerPassword
// under the service's own account, in a folder only SYSTEM and the
// service reach (runfolders.OpenPrivateStore), and, for a slot whose
// stored password the runner account refused, a mark that keeps the
// slot unusable until a new password is stored. The mark is what stops
// a retry: the service tries a stored password's logon once, never
// again until it is replaced, so it never walks the account into its
// lockout.
type Passwords struct {
	store *runfolders.Store
}

// OpenPasswords opens the passwords' folder at dir (a clean absolute
// path on a drive), making it if it is missing, owned by the service SID
// service with runfolders.PrivateList; a folder there that is not so is
// refused.
func OpenPasswords(dir, service string) (*Passwords, error) {
	st, err := runfolders.OpenPrivateStore(dir, service)
	if err != nil {
		return nil, fmt.Errorf("the runner passwords' folder: %w", err)
	}
	return &Passwords{store: st}, nil
}

// Close releases the folder.
func (p *Passwords) Close() error { return p.store.Close() }

func passwordName(slot int) (string, error) {
	if slot < 1 || slot > Count {
		return "", fmt.Errorf("no runner slot %d", slot)
	}
	return fmt.Sprintf("slot%d.password", slot), nil
}

func refusedName(slot int) string { return fmt.Sprintf("slot%d.refused", slot) }

// Set seals pw and stores it as slot's runner password, then removes the
// slot's refusal mark: a new password is tried again. The caller clears
// pw.
func (p *Passwords) Set(slot int, pw []byte) error {
	n, err := passwordName(slot)
	if err != nil {
		return err
	}
	blob, err := protect.SealRunnerPassword(pw)
	if err != nil {
		return err
	}
	if err := p.store.Write(n, blob); err != nil {
		return fmt.Errorf("storing slot %d's runner password: %w", slot, err)
	}
	if err := p.store.Remove(refusedName(slot)); err != nil {
		return fmt.Errorf("clearing slot %d's refusal mark: %w", slot, err)
	}
	return nil
}

// Get opens slot's stored runner password; ok is false when none is
// stored. The caller clears the password.
func (p *Passwords) Get(slot int) (pw []byte, ok bool, err error) {
	n, err := passwordName(slot)
	if err != nil {
		return nil, false, err
	}
	blob, err := p.store.Read(n)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("reading slot %d's runner password: %w", slot, err)
	}
	pw, err = protect.OpenRunnerPassword(blob)
	if err != nil {
		return nil, false, fmt.Errorf("slot %d's runner password: %w", slot, err)
	}
	return pw, true, nil
}

// Refuse marks slot's stored password as refused by the runner account,
// with why (no secret in it).
func (p *Passwords) Refuse(slot int, why string) error {
	if _, err := passwordName(slot); err != nil {
		return err
	}
	if err := p.store.Write(refusedName(slot), []byte(why)); err != nil {
		return fmt.Errorf("marking slot %d's runner password refused: %w", slot, err)
	}
	return nil
}

// Refused says whether slot's stored password carries a refusal mark,
// and why. A mark that cannot be read counts as one.
func (p *Passwords) Refused(slot int) (why string, refused bool, err error) {
	if _, err := passwordName(slot); err != nil {
		return "", false, err
	}
	b, err := p.store.Read(refusedName(slot))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "", false, nil
	case err != nil:
		return "", true, fmt.Errorf("reading slot %d's refusal mark: %w", slot, err)
	}
	return string(b), true, nil
}
