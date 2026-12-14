//go:build windows

package runslots

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/vettid/vettid-agent/internal/protect"
	"github.com/vettid/vettid-agent/internal/runfolders"
)

// Passwords keeps the pairing's runner passwords in the service's state
// (AGENT-PLAN A3.10c: "kept only under the connector's DPAPI, never shown
// or logged"), in a folder only SYSTEM and the service reach
// (runfolders.OpenPrivateStore):
//
//   - one file, passwordsFile, holding both slots' passwords, each sealed
//     by protect.SealRunnerPassword under the service's own account, as
//     one generation with a random id: both are replaced together, in
//     one durable write, never one without the other;
//   - per slot and generation, an "attempt" mark written before the
//     service's logon with that password and removed after it, and a
//     "refused" mark for a password the runner account refused as wrong.
//
// A leftover attempt mark (a crash, or a mark that could not be removed)
// counts as refused: the service never tries a password a second time
// without knowing the first try's answer, so it never walks the account
// into its lockout. A new generation starts with no marks. One store
// call at a time.
type Passwords struct {
	mu    sync.Mutex
	store *runfolders.Store
}

// passwordsFile is the one file of both slots' sealed passwords.
const passwordsFile = "passwords"

// passwordsRecord is passwordsFile's form (chosen here).
type passwordsRecord struct {
	Generation string   `json:"generation"`
	Slots      [][]byte `json:"slots"`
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
func (p *Passwords) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.store.Close()
}

// Set seals pws (slot 1, then slot 2) and stores them as a new
// generation, in one durable write; the marks of the generation it
// replaces are removed. An error names the slot it is about. The caller
// clears pws.
func (p *Passwords) Set(pws [][]byte) error {
	if len(pws) != Count {
		return fmt.Errorf("%d runner passwords, not %d", len(pws), Count)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	old, _, _ := p.read()
	g := make([]byte, 8)
	if _, err := rand.Read(g); err != nil {
		return err
	}
	rec := passwordsRecord{Generation: hex.EncodeToString(g)}
	for i, pw := range pws {
		blob, err := protect.SealRunnerPassword(pw)
		if err != nil {
			return fmt.Errorf("slot %d's runner password: %w", i+1, err)
		}
		rec.Slots = append(rec.Slots, blob)
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if err := p.store.Write(passwordsFile, b); err != nil {
		return fmt.Errorf("storing the runner passwords: %w", err)
	}
	if old != nil {
		for slot := 1; slot <= Count; slot++ {
			_ = p.store.Remove(markName(old.Generation, slot, "attempt"))
			_ = p.store.Remove(markName(old.Generation, slot, "refused"))
		}
	}
	return nil
}

// Flush flushes the stored generation again (after a Set that returned
// runfolders.ErrNotDurable): nil once it is known to be durable.
func (p *Passwords) Flush() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.store.Flush(passwordsFile)
}

// read reads passwordsFile: nil when there is none. A file that is not
// byte for byte one this store writes is an error.
func (p *Passwords) read() (*passwordsRecord, bool, error) {
	b, err := p.store.Read(passwordsFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("reading the runner passwords: %w", err)
	}
	var rec passwordsRecord
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&rec); err != nil || len(rec.Slots) != Count || !validGeneration(rec.Generation) {
		return nil, false, errors.New("the runner passwords' file is not in the form this service writes")
	}
	if want, err := json.Marshal(rec); err != nil || !bytes.Equal(want, b) {
		return nil, false, errors.New("the runner passwords' file is not in the form this service writes")
	}
	return &rec, true, nil
}

func validGeneration(g string) bool {
	b, err := hex.DecodeString(g)
	return err == nil && len(b) == 8 && hex.EncodeToString(b) == g
}

// Sealed is one generation of the runner passwords, as read.
type Sealed struct {
	// Generation is the generation's id.
	Generation string
	slots      [][]byte
}

// Load reads the stored generation; ok is false when none is stored.
func (p *Passwords) Load() (*Sealed, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	rec, ok, err := p.read()
	if err != nil || !ok {
		return nil, ok, err
	}
	return &Sealed{Generation: rec.Generation, slots: rec.Slots}, true, nil
}

// Open opens slot's password of this generation. The caller clears it.
func (s *Sealed) Open(slot int) ([]byte, error) {
	if slot < 1 || slot > Count {
		return nil, ErrBadSlot
	}
	pw, err := protect.OpenRunnerPassword(s.slots[slot-1])
	if err != nil {
		return nil, fmt.Errorf("slot %d's runner password: %w", slot, err)
	}
	return pw, nil
}

// Mark is the state of a slot's password of one generation.
type Mark int

// The marks.
const (
	// NotTried: no mark; the service may try it.
	NotTried Mark = iota
	// Attempted: an attempt mark is left (a try whose answer is not
	// known); it counts as refused.
	Attempted
	// Refused: the runner account refused it as wrong.
	Refused
)

// taskHoldFile holds runs after one was refused because a run account
// was not denied scheduled tasks (AGENT-SEPARATE-ACCOUNT §3: "kept in the
// service's state until install --upgrade or the repair restores it").
const taskHoldFile = "taskhold"

// HoldTasks keeps runs held, with why (no secret in it), across
// restarts, until ClearTaskHold.
func (p *Passwords) HoldTasks(why string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.store.Write(taskHoldFile, []byte(why)); err != nil {
		return fmt.Errorf("keeping runs held: %w", err)
	}
	return nil
}

// TaskHold says whether runs are held (HoldTasks), and why. A hold that
// can't be read counts as held.
func (p *Passwords) TaskHold() (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	b, err := p.store.Read(taskHoldFile)
	switch {
	case err == nil:
		return string(b), true
	case errors.Is(err, os.ErrNotExist):
		return "", false
	}
	return "whether runs are held could not be read: " + err.Error(), true
}

// ClearTaskHold ends the hold: for install --upgrade or the repair,
// once the run accounts' scheduled-task entries are restored.
func (p *Passwords) ClearTaskHold() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.store.Remove(taskHoldFile)
}

func markName(gen string, slot int, kind string) string {
	return fmt.Sprintf("slot%d.%s.%s", slot, gen, kind)
}

// MarkOf is slot's mark for generation gen, with the refusal's reason. A
// mark that cannot be read counts as refused.
func (p *Passwords) MarkOf(gen string, slot int) (Mark, string, error) {
	if slot < 1 || slot > Count || !validGeneration(gen) {
		return Refused, "", ErrBadSlot
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	b, err := p.store.Read(markName(gen, slot, "refused"))
	switch {
	case err == nil:
		return Refused, string(b), nil
	case !errors.Is(err, os.ErrNotExist):
		return Refused, "", fmt.Errorf("reading slot %d's refusal mark: %w", slot, err)
	}
	_, err = p.store.Read(markName(gen, slot, "attempt"))
	switch {
	case err == nil:
		return Attempted, "", nil
	case !errors.Is(err, os.ErrNotExist):
		return Refused, "", fmt.Errorf("reading slot %d's attempt mark: %w", slot, err)
	}
	return NotTried, "", nil
}

// Begin writes slot's attempt mark for generation gen, durably, before
// the service's logon with that password: if it cannot be written, the
// logon is not made.
func (p *Passwords) Begin(gen string, slot int) error {
	if slot < 1 || slot > Count || !validGeneration(gen) {
		return ErrBadSlot
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.store.Write(markName(gen, slot, "attempt"), []byte("1")); err != nil {
		return fmt.Errorf("marking slot %d's logon attempt: %w", slot, err)
	}
	return nil
}

// End removes slot's attempt mark for generation gen once the logon's
// answer is known and kept (accepted, or Refuse already written).
func (p *Passwords) End(gen string, slot int) error {
	if slot < 1 || slot > Count || !validGeneration(gen) {
		return ErrBadSlot
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.store.Remove(markName(gen, slot, "attempt")); err != nil {
		return fmt.Errorf("clearing slot %d's attempt mark: %w", slot, err)
	}
	return nil
}

// Refuse marks slot's password of generation gen refused as wrong, with
// why (no secret in it), then removes its attempt mark.
func (p *Passwords) Refuse(gen string, slot int, why string) error {
	if slot < 1 || slot > Count || !validGeneration(gen) {
		return ErrBadSlot
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.store.Write(markName(gen, slot, "refused"), []byte(why)); err != nil {
		return fmt.Errorf("marking slot %d's runner password refused: %w", slot, err)
	}
	if err := p.store.Remove(markName(gen, slot, "attempt")); err != nil {
		return fmt.Errorf("clearing slot %d's attempt mark: %w", slot, err)
	}
	return nil
}
