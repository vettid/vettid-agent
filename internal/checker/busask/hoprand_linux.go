//go:build linux

package busask

import (
	"crypto/rand"
	"encoding/hex"
)

// randHex is n random bytes as hex: the suffix of a unit's or a file's name,
// so that two passes at once (the policy-check oneshot and `install`) can't
// name the same unit (AGENT-LINUX-RUNTIME §11.4). It is not a secret: the
// waiting unit's id is in the hop's command line, which any process of the
// host can read, so a name is no protection against the member; what the
// checker trusts is the pid's cgroup, not the name's secrecy.
func randHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
