package share

import (
	"bytes"
	"testing"
)

func TestDisplay(t *testing.T) {
	in := "C:\\a\u202eb\x07c\u2028d é\n\te\r\xff"
	if got, want := Display(in), `C:\a\u{202e}b\u{7}c\u{2028}d é\u{a}\u{9}e\u{d}\u{fffd}`; got != want {
		t.Errorf("Display: %q, want %q", got, want)
	}
	if got, want := DisplayLines(in), "C:\\a\\u{202e}b\\u{7}c\\u{2028}d é\n\te\\u{d}\\u{fffd}"; got != want {
		t.Errorf("DisplayLines: %q, want %q", got, want)
	}
	// Written a byte at a time, a character split between writes is
	// shown whole.
	var out bytes.Buffer
	w := DisplayWriter(&out)
	for _, c := range []byte("é\u202e\n") {
		if n, err := w.Write([]byte{c}); n != 1 || err != nil {
			t.Fatal(n, err)
		}
	}
	if got := out.String(); got != "é\\u{202e}\n" {
		t.Errorf("DisplayWriter: %q", got)
	}
}
