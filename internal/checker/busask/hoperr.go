package busask

// The errors of the hop to the member's service manager (AGENT-LINUX-RUNTIME
// §11.4), in a file with no build constraint: the checker's logic (ask.go)
// names them, and the hop itself is Linux only.

import "errors"

// ErrNoManager: user@<uid>.service is not active, so there is no manager of
// the member's to hop to; it is never started for this.
var ErrNoManager = errors.New("the member's service manager is not running")

// HopError is a hop that could not be made: Code is the checker's reason
// code, and nothing else (no text from the bus or the hop) is kept.
type HopError struct{ Code string }

func (e *HopError) Error() string { return e.Code }

func hopErr(code string) error { return &HopError{code} }

// HopCode is the reason code of an error from Start; "" for ErrNoManager,
// which is not "could not check" but "not asked".
func HopCode(err error) string {
	var h *HopError
	if errors.As(err, &h) {
		return h.Code
	}
	return ""
}
