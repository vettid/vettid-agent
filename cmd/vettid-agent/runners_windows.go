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
	if err := channel.SendRunners(conn, channel.RunnersRequest{Runners: pws}); err != nil {
		return "", fmt.Errorf("asking the service: %w", err)
	}
	var out bytes.Buffer
	code, err := channel.Relay(io.LimitReader(conn, 64<<10), &out)
	if err != nil {
		return "", fmt.Errorf("reading the service's answer: %w", err)
	}
	answer := strings.TrimSpace(out.String())
	if code != 0 {
		return answer, fmt.Errorf("the service refused the runner passwords: %s", answer)
	}
	return answer, nil
}
