//go:build linux

package busask

import (
	"crypto/rand"
	"encoding/hex"
)

// randHex is n random bytes as hex: the suffix of a unit's or a file's name,
// so that two passes at once (the policy-check oneshot and `install`) can't
// name the same unit, and the member can't prepare for a name (AGENT-LINUX-RUNTIME
// §11.4).
func randHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
