package share

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Display is s as display text: a control, format (Cf, which holds the
// bidirectional marks), line or paragraph separator character, or a byte
// that is not UTF-8, is shown as its code (\u{...}), so that a name a run
// or the agent chose can't change how the rest of the text reads on a
// console.
func Display(s string) string { return display(s, false) }

// DisplayLines is Display for text of several lines: a newline and a tab
// are kept as they are.
func DisplayLines(s string) string { return display(s, true) }

func display(s string, lines bool) string {
	var b strings.Builder
	for _, c := range s {
		if lines && (c == '\n' || c == '\t') {
			b.WriteRune(c)
			continue
		}
		if unicode.IsControl(c) || unicode.In(c, unicode.Cf, unicode.Zl, unicode.Zp) || c == utf8.RuneError {
			fmt.Fprintf(&b, "\\u{%x}", c)
			continue
		}
		b.WriteRune(c)
	}
	return b.String()
}

// DisplayWriter writes to w what is written to it as DisplayLines shows
// it. A character split between two writes is kept until its end comes.
// It is safe for use by several goroutines.
func DisplayWriter(w io.Writer) io.Writer { return &displayWriter{w: w} }

type displayWriter struct {
	mu   sync.Mutex
	w    io.Writer
	rest []byte
}

func (d *displayWriter) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b := append(d.rest, p...)
	cut := len(b)
	// An incomplete character at the end waits for the next write.
	for i := len(b) - 1; i >= 0 && i >= len(b)-utf8.UTFMax; i-- {
		if utf8.RuneStart(b[i]) {
			if !utf8.FullRune(b[i:]) {
				cut = i
			}
			break
		}
	}
	d.rest = append([]byte(nil), b[cut:]...)
	if _, err := io.WriteString(d.w, DisplayLines(string(b[:cut]))); err != nil {
		return 0, err
	}
	return len(p), nil
}
