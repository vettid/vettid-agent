//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/runslots"
	"github.com/vettid/vettid-agent/internal/sweep"
)

// slotsLive is the service's run slots as the live query reads them.
type slotsLive struct{ s *runslots.Slots }

func (l slotsLive) LiveJobs() (liveAnswer, error) {
	lv, err := l.s.Live()
	if err != nil {
		return liveAnswer{}, err
	}
	a := liveAnswer{Creating: lv.Creating}
	for _, j := range lv.Jobs {
		a.Jobs = append(a.Jobs, liveJob{PID: j.PID, Created: j.Created})
	}
	return a, nil
}

// recordsDir is pairing n's slot records folder, records\ in its state
// directory (chosen; not in the spec), which only administrators and the
// service can change.
func recordsDir(n string) (string, error) {
	dir, err := stateDir(n)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "records"), nil
}

// liveWait bounds the live query (chosen).
const liveWait = 10 * time.Second

// queryLive asks pairing n's service what is live (channel.OpLive). A
// service that is not running has nothing live; it is not started for
// this.
func queryLive(n string) (sweep.Live, error) {
	pipe, err := stubReadPipe(n)
	if errors.Is(err, channel.ErrNoService) {
		return sweep.Live{}, nil
	}
	if err != nil {
		return sweep.Live{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), liveWait)
	defer cancel()
	conn, err := stubDial(ctx, channel.DialConfig{Pipe: pipe, Service: stubService(n), Op: channel.OpLive, Version: readVersion().Version})
	if errors.Is(err, channel.ErrNoService) {
		return sweep.Live{}, nil
	}
	if err != nil {
		return sweep.Live{}, fmt.Errorf("asking the service: %w", err)
	}
	defer conn.Close()
	if err := channel.SendRequest(conn, channel.Request{}); err != nil {
		return sweep.Live{}, fmt.Errorf("asking the service: %w", err)
	}
	var out bytes.Buffer
	code, err := channel.Relay(io.LimitReader(conn, 1<<20), &out)
	if err != nil {
		return sweep.Live{}, fmt.Errorf("reading the service's answer: %w", err)
	}
	if code != 0 {
		return sweep.Live{}, fmt.Errorf("the service could not answer: %s", strings.TrimSpace(out.String()))
	}
	return parseLive(out.Bytes())
}

// parseLive reads the live query's answer: one JSON object, nothing else.
func parseLive(b []byte) (sweep.Live, error) {
	var a liveAnswer
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&a); err != nil {
		return sweep.Live{}, fmt.Errorf("the service's answer cannot be read: %w", err)
	}
	if d.More() {
		return sweep.Live{}, errors.New("the service's answer holds more than one answer")
	}
	lv := sweep.Live{Creating: a.Creating}
	for _, j := range a.Jobs {
		lv.Jobs = append(lv.Jobs, sweep.Job{PID: j.PID, Created: j.Created})
	}
	return lv, nil
}

// statusSweep is the elevated status's sweep of pairing n
// (AGENT-SEPARATE-ACCOUNT §3, the elevated status and repair sweep): run
// only from an elevated process, it ends the runner processes outside
// every live job and clears a crash's record, and reports it. It returns
// 1 when a slot stays out of use or the sweep could not run, 0 otherwise
// (also when not elevated: then it does nothing).
func statusSweep(n string, stdout, stderr io.Writer) int {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return 0
	}
	cfg := sweep.Config{
		Runners:     map[string]int{},
		Live:        func() (sweep.Live, error) { return queryLive(n) },
		CreateWait:  time.Second,
		CreateTries: 10,
	}
	for slot := 1; slot <= runslots.Count; slot++ {
		name, err := runner.Name(n, slot)
		if err != nil {
			fmt.Fprintf(stderr, "vettid-agent status: the runner of slot %d: %v\n", slot, err)
			return 1
		}
		sid, _, _, err := windows.LookupSID("", name)
		if errors.Is(err, windows.ERROR_NONE_MAPPED) {
			continue // not installed
		}
		if err != nil {
			fmt.Fprintf(stderr, "vettid-agent status: the runner of slot %d: %v\n", slot, err)
			return 1
		}
		cfg.Runners[sid.String()] = slot
	}
	if len(cfg.Runners) == 0 {
		return 0 // no runner accounts: the separate-account mode is not installed
	}
	dir, err := recordsDir(n)
	if err != nil {
		fmt.Fprintf(stderr, "vettid-agent status: the records' folder: %v\n", err)
		return 1
	}
	if _, err := os.Lstat(dir); err == nil {
		recs, err := runslots.NewRecords(dir, stubService(n))
		if err != nil {
			fmt.Fprintf(stderr, "vettid-agent status: the records' folder: %v\n", err)
			return 1
		}
		defer recs.Close()
		cfg.Records = recs
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stderr, "vettid-agent status: the records' folder: %v\n", err)
		return 1
	}
	rep, err := sweep.Sweep(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "vettid-agent status: the sweep: %v\n", err)
		return 1
	}
	writeSweep(stdout, rep)
	if rep.NoDebug || len(rep.Kept) > 0 {
		return 1
	}
	return 0
}

// writeSweep prints the sweep's report (plain lines; chosen, not in the
// spec: the owner words the status texts).
func writeSweep(w io.Writer, r sweep.Report) {
	fmt.Fprintln(w, "Runner processes (elevated sweep):")
	if r.NoDebug {
		fmt.Fprintln(w, "  SeDebugPrivilege could not be enabled, so no process was opened, ended or cleared.")
	}
	proc := func(f sweep.Found) string {
		s := fmt.Sprintf("process %d (%s, session %d", f.PID, f.Image, f.Session)
		if f.Slot != 0 {
			s += fmt.Sprintf(", slot %d", f.Slot)
		}
		return s + ")"
	}
	for _, f := range r.Ended {
		fmt.Fprintf(w, "  Ended %s: it was outside every live run's job.\n", proc(f))
	}
	for _, f := range r.NotEnded {
		fmt.Fprintf(w, "  Not ended %s: %s.\n", proc(f), f.Why)
	}
	for _, f := range r.Unsure {
		fmt.Fprintf(w, "  Left alone %s: %s.\n", proc(f), f.Why)
	}
	for _, f := range r.Unidentified {
		fmt.Fprintf(w, "  Left alone %s: %s.\n", proc(f), f.Why)
	}
	for _, s := range r.Cleared {
		fmt.Fprintf(w, "  Cleared slot %d's record of a launcher's create.\n", s)
	}
	var kept []int
	for s := range r.Kept {
		kept = append(kept, s)
	}
	sort.Ints(kept)
	for _, s := range kept {
		fmt.Fprintf(w, "  Slot %d stays out of use: %s.\n", s, r.Kept[s])
	}
	for _, s := range r.Marked {
		fmt.Fprintf(w, "  Slot %d's key folder was found a link or replaced; it stays out of use until it is repaired.\n", s)
	}
	if !r.NoDebug {
		fmt.Fprintf(w, "  Looked at %d processes; %d could not be identified.\n", r.Listed, len(r.Unidentified))
	}
}
