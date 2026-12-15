//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
	installer "github.com/vettid/vettid-agent/internal/install"
)

// runnersWait bounds the runners op, its dial and its exchange (chosen).
const runnersWait = 30 * time.Second

// sendRunners carries pairing n's two runner passwords (slot 1, then
// slot 2) to its running service by the runners op (channel.OpRunners,
// an elevated administrator only), which keeps them under its own DPAPI:
// the step the installer takes after making the runner accounts (A5.5).
// The service is never started for this. It returns the service's
// answer, which holds no password. The caller clears pws.
func sendRunners(n string, pws [][]byte) (string, error) {
	return sendRunnersRequest(n, channel.RunnersRequest{Runners: pws})
}

// sendRunnersRestored is sendRunners for an upgrade that has restored the
// run accounts' scheduled-task entries: the service also ends a hold on
// runs, once its own check of them passes. A hold it keeps is
// installer.ErrTasksStillHeld, the passwords stored.
func sendRunnersRestored(n string, pws [][]byte) (string, error) {
	return sendRunnersRequest(n, channel.RunnersRequest{Runners: pws, TasksRestored: true})
}

func sendRunnersRequest(n string, req channel.RunnersRequest) (string, error) {
	pipe, err := stubReadPipe(n)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), runnersWait)
	defer cancel()
	conn, err := stubDial(ctx, channel.DialConfig{Pipe: pipe, Service: stubService(n), Op: channel.OpRunners, Version: readVersion().Version})
	if err != nil {
		return "", fmt.Errorf("asking the service: %w", err)
	}
	defer conn.Close()
	d, ok := conn.(deadliner)
	if !ok {
		return "", errors.New("asking the service: the channel cannot bound its wait")
	}
	if err := d.SetDeadline(time.Now().Add(runnersWait)); err != nil {
		return "", fmt.Errorf("asking the service: %w", err)
	}
	// From the write on, the service may have the passwords: a failure
	// there is a lost answer, which the installer checks against the
	// store (AGENT-PLAN A5.5, 0.1.32), never "not stored".
	if err := channel.SendRunners(conn, req); err != nil {
		return "", fmt.Errorf("%w: sending them: %w", installer.ErrHandOverNoAnswer, err)
	}
	var out bytes.Buffer
	code, err := channel.Relay(io.LimitReader(conn, 64<<10), &out)
	if err != nil {
		return "", fmt.Errorf("%w: reading its answer: %w", installer.ErrHandOverNoAnswer, err)
	}
	answer := strings.TrimSpace(out.String())
	switch code {
	case 0:
		return answer, nil
	case runnersMaybe:
		// Written, durability unknown: asked again, as a lost answer is.
		return answer, fmt.Errorf("%w: %s", installer.ErrHandOverNoAnswer, answer)
	case runnersHeld:
		return answer, fmt.Errorf("%w: %s", installer.ErrTasksStillHeld, answer)
	}
	return answer, fmt.Errorf("the service refused the runner passwords: %s", answer)
}

// queryRunners asks pairing n's running service whether runner passwords
// are stored: the runners op with none (exit 0 stored, runnersAbsent
// none; anything else is an error).
func queryRunners(n string) (bool, error) {
	pipe, err := stubReadPipe(n)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), runnersWait)
	defer cancel()
	conn, err := stubDial(ctx, channel.DialConfig{Pipe: pipe, Service: stubService(n), Op: channel.OpRunners, Version: readVersion().Version})
	if err != nil {
		return false, fmt.Errorf("asking the service: %w", err)
	}
	defer conn.Close()
	d, ok := conn.(deadliner)
	if !ok {
		return false, errors.New("asking the service: the channel cannot bound its wait")
	}
	if err := d.SetDeadline(time.Now().Add(runnersWait)); err != nil {
		return false, fmt.Errorf("asking the service: %w", err)
	}
	if err := channel.SendRunners(conn, channel.RunnersRequest{}); err != nil {
		return false, fmt.Errorf("asking the service: %w", err)
	}
	var out bytes.Buffer
	code, err := channel.Relay(io.LimitReader(conn, 64<<10), &out)
	switch {
	case err != nil:
		return false, fmt.Errorf("reading the service's answer: %w", err)
	case code == 0:
		return true, nil
	case code == runnersAbsent:
		return false, nil
	}
	return false, fmt.Errorf("the service could not say: %s", strings.TrimSpace(out.String()))
}
