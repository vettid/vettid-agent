//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/runslots"
)

// serviceSlots is the service's run slots and the runner passwords they
// need (AGENT-PLAN A3.10c): opened at the service's start, before any
// client is served.
type serviceSlots struct {
	n, dir, service string
	log             *slog.Logger
	// pws is the runner passwords' store; nil if it could not be opened
	// (why says so).
	pws *runslots.Passwords
	// slots is nil when the service holds no slots: a runner password is
	// missing, the store or the slots could not be opened (why says
	// which). The live query then answers an error, and no run starts.
	slots *runslots.Slots
	why   string
}

// checkLogon is runner.CheckLogon; a variable so a test can answer for
// the runner account.
var checkLogon = runner.CheckLogon

// openSlots opens pairing n's runner passwords and run slots in its
// state directory dir (service is the service's SID): passwords in
// dir\runners, records in dir\records (as the elevated sweep reads them),
// run folders in dir\runs (chosen; not in the spec). It needs both
// runner passwords. Each stored password is tried once by a batch logon,
// unless it already carries a refusal mark: a refused one is marked, and
// its slot is unusable until a new password is stored, so the service
// never retries it against the account's lockout. Opening the slots
// resolves any crash record and runs the start pass (runslots.Open).
func openSlots(n, dir, service string, log *slog.Logger) *serviceSlots {
	ss := &serviceSlots{n: n, dir: dir, service: service, log: log}
	pws, err := runslots.OpenPasswords(filepath.Join(dir, "runners"), service)
	if err != nil {
		ss.why = "the runner passwords' folder cannot be opened: " + err.Error()
		log.Warn("run slots not opened", "err", err)
		return ss
	}
	ss.pws = pws
	unusable := map[int]error{}
	for slot := 1; slot <= runner.Slots; slot++ {
		pw, ok, err := pws.Get(slot)
		if err != nil {
			unusable[slot] = err
			continue
		}
		if !ok {
			ss.why = "no runner passwords are stored yet"
			return ss
		}
		why, refused, err := pws.Refused(slot)
		switch {
		case err != nil:
			unusable[slot] = err
		case refused:
			unusable[slot] = errors.New(why)
		default:
			if err := checkLogon(n, slot, pw); err != nil {
				reason := strings.TrimSuffix(strings.TrimSpace(err.Error()), ".") + "; an administrator stores a new one"
				if merr := pws.Refuse(slot, reason); merr != nil {
					log.Warn("a refused runner password could not be marked", "slot", slot, "err", merr)
				}
				unusable[slot] = errors.New(reason)
				log.Warn("a runner password was refused", "slot", slot)
			}
		}
		clear(pw)
	}
	runs := filepath.Join(dir, "runs")
	if err := os.Mkdir(runs, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		ss.why = "the run folders' folder cannot be made: " + err.Error()
		return ss
	}
	s, err := runslots.Open(runslots.Config{RunsDir: runs, RecordsDir: filepath.Join(dir, "records"), ServiceSID: service})
	if err != nil {
		ss.why = "the run slots cannot be opened: " + err.Error()
		log.Warn("run slots not opened", "err", err)
		return ss
	}
	for slot, reason := range unusable {
		if err := s.Unusable(slot, reason); err != nil {
			log.Warn("a slot could not be kept out of use", "slot", slot, "err", err)
		}
	}
	ss.slots = s
	return ss
}

// Close releases the slots and the passwords' store.
func (ss *serviceSlots) Close() {
	if ss.slots != nil {
		ss.slots.Close()
	}
	if ss.pws != nil {
		ss.pws.Close()
	}
}

// setRunners stores the runners op's passwords (the host's SetRunners).
func (ss *serviceSlots) setRunners(pws [][]byte) error {
	if ss.pws == nil {
		return errors.New(ss.why)
	}
	if len(pws) != runner.Slots {
		return fmt.Errorf("%d passwords, not %d", len(pws), runner.Slots)
	}
	for i, pw := range pws {
		if err := ss.pws.Set(i+1, pw); err != nil {
			return err
		}
	}
	return nil
}

// lines is what status says of the run slots (the host's SlotLines):
// each slot's state after a Tidy, or why there are none (plain lines;
// chosen, not in the spec: the owner words the status texts).
func (ss *serviceSlots) lines() []string {
	if ss.slots == nil {
		return []string{"Runs: not set up: " + ss.why + "."}
	}
	var out []string
	for _, st := range ss.slots.Tidy() {
		switch st.State {
		case runslots.Free:
			out = append(out, fmt.Sprintf("Run slot %d: free.", st.Slot))
		case runslots.InUse:
			out = append(out, fmt.Sprintf("Run slot %d: in use.", st.Slot))
		default:
			out = append(out, fmt.Sprintf("Run slot %d: out of use: %s.", st.Slot, st.Reason))
		}
	}
	return out
}

// tidyEvery is how often the service retries what keeps a slot out of
// use, while one is (chosen).
const tidyEvery = time.Minute

// tidyWhileOutOfUse retries what keeps each out-of-use slot out of use,
// every tidyEvery while a slot is, until ctx ends.
func (ss *serviceSlots) tidyWhileOutOfUse(ctx context.Context, every time.Duration) {
	if ss.slots == nil {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for _, st := range ss.slots.Status() {
				if st.State == runslots.OutOfUse {
					ss.slots.Tidy()
					break
				}
			}
		}
	}
}
