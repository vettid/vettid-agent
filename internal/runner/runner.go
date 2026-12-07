// Package runner manages the runner accounts of the separate-account mode
// (AGENT-PLAN AG14, A3.10c; AGENT-SEPARATE-ACCOUNT §3): on Windows, two
// local users per pairing, vtdr-<hash>-1 and vtdr-<hash>-2, as which the
// connector service runs programs. A run never runs as the connector's
// own account or as the member.
//
// This package makes, checks and removes those accounts. It needs an
// elevated administrator (the installer, A5.5, and the CI tests); the
// connector service itself never calls it. The password it makes is
// returned to the caller once, as bytes the caller wipes; this package
// never stores, logs or shows it.
package runner

import (
	"errors"
	"fmt"

	"github.com/vettid/vettid-agent/internal/channel"
)

// Slots is the number of runner accounts per pairing.
const Slots = 2

// ErrExists is returned when an account with a runner's name is already
// there. It is never adopted: an account the installer did not make
// could have a password someone else knows.
var ErrExists = errors.New("an account with the runner's name already exists")

// Name is the Windows user name of pairing n's runner in slot (1 or 2):
// vtdr-<the first 8 hexadecimal digits of the SHA-256 of n>-<slot>
// (AGENT-SEPARATE-ACCOUNT §3; the hash of A3.10a (8)). It is 15
// characters, within Windows' 20.
func Name(n string, slot int) (string, error) {
	if !channel.ValidName(n) {
		return "", fmt.Errorf("not a pairing name: %q", n)
	}
	if slot < 1 || slot > Slots {
		return "", fmt.Errorf("no runner slot %d", slot)
	}
	return fmt.Sprintf("vtdr-%s-%d", channel.AccountHash(n), slot), nil
}
