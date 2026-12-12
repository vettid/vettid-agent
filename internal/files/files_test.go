package files

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/redact"
)

// The flat-name rule, with VAULT-MESSAGING §10.11's test list of
// reserved names.
func TestValidName(t *testing.T) {
	for _, ok := range []string{"a", "report.txt", "a b.csv", "CONSOLE", "COM10", "LPT10.txt", "con1", "é.txt", ".hidden", "x.CON",
		strings.Repeat("a", 255)} {
		if err := ValidName(ok); err != nil {
			t.Errorf("ValidName(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"", strings.Repeat("a", 256), ".", "..", "a.", "a ", "a/b", `a\b`, "a:b", "a\x00b", "a\nb",
		"a​b", "a b", "a b", "\xff",
		"CON", "con", "Con.txt", "PRN", "AUX", "NUL", "COM1", "LPT9",
		"COM0", "LPT0", "COM¹", "COM²", "LPT³", "LPT³.txt", "CONIN$", "CONIN$.txt", "conout$", "CON .txt", "nul  .log"} {
		if err := ValidName(bad); !errors.Is(err, ErrName) {
			t.Errorf("ValidName(%q): %v, want refused", bad, err)
		}
	}
}

// The inputs' checks: the count, unique names (on the upper-cased key),
// each size and the total within the caps, and the received bytes
// exactly the approved size.
func TestCheckInputs(t *testing.T) {
	ok := []Input{{Name: "a.txt", Approved: 3, Data: []byte("abc")}, {Name: "b.txt", Approved: 0, Data: nil}}
	if err := CheckInputs(ok); err != nil {
		t.Fatalf("CheckInputs: %v", err)
	}
	many := make([]Input, MaxInputs+1)
	for i := range many {
		many[i] = Input{Name: "f" + strings.Repeat("x", i+1)}
	}
	big := make([]byte, MaxFileBytes+1)
	quarter := make([]byte, MaxFileBytes)
	for name, in := range map[string][]Input{
		"a 17th file":         many,
		"a bad name":          {{Name: "a/b", Approved: 0}},
		"the same name twice": {{Name: "a.txt"}, {Name: "A.TXT"}},
		"past the file cap":   {{Name: "a", Approved: int64(len(big)), Data: big}},
		"a negative size":     {{Name: "a", Approved: -1}},
		"bytes not approved":  {{Name: "a", Approved: 2, Data: []byte("abc")}},
		"short of approved":   {{Name: "a", Approved: 4, Data: []byte("abc")}},
		"past the total cap": {{Name: "a", Approved: MaxFileBytes, Data: quarter}, {Name: "b", Approved: MaxFileBytes, Data: quarter},
			{Name: "c", Approved: MaxFileBytes, Data: quarter}, {Name: "d", Approved: MaxFileBytes, Data: quarter}, {Name: "e", Approved: 1, Data: []byte("x")}},
	} {
		if err := CheckInputs(in); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if err := CheckInputPaths([]string{strings.Repeat("p", MaxInputPathBytes)}); err != nil {
		t.Errorf("paths at the cap: %v", err)
	}
	if err := CheckInputPaths([]string{strings.Repeat("p", MaxInputPathBytes), "q"}); err == nil {
		t.Error("paths past the cap: no error")
	}
}

// The output names: 1 to 16, each flat and unique.
func TestCheckOutputNames(t *testing.T) {
	if err := CheckOutputNames([]string{"out.txt", "report.csv"}); err != nil {
		t.Errorf("CheckOutputNames: %v", err)
	}
	many := make([]string, MaxOutputs+1)
	for i := range many {
		many[i] = "o" + strings.Repeat("x", i+1)
	}
	for name, n := range map[string][]string{"none": nil, "a 17th": many, "a reserved name": {"NUL.txt"}, "twice": {"a", "A"}} {
		if err := CheckOutputNames(n); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// A copied output holding the secret, also across a 64 KiB boundary of
// its bytes, is redacted and listed; one not copied (past a cap) holds no
// bytes; one without the secret is left as it was.
func TestRedactOutputs(t *testing.T) {
	const secret = "stand-in secret value"
	split := append(bytes.Repeat([]byte("a"), 65536-5), []byte(secret+" tail")...)
	out := []Output{
		{Name: "plain.txt", Copied: true, Data: []byte("nothing to hide"), Size: 15},
		{Name: "split.bin", Copied: true, Data: split, Size: int64(len(split))},
		{Name: "big.bin", Reason: ReasonSize, Size: MaxFileBytes + 1, Data: []byte(secret)},
	}
	RedactOutputs(out, redact.NewSet([]byte(secret)))
	if out[0].Redacted || string(out[0].Data) != "nothing to hide" || out[0].Size != 15 {
		t.Errorf("plain.txt: %+v", out[0])
	}
	if !out[1].Redacted || bytes.Contains(out[1].Data, []byte(secret)) || !bytes.HasSuffix(out[1].Data, []byte(redact.Mark+" tail")) ||
		out[1].Size != int64(len(out[1].Data)) {
		t.Errorf("split.bin: redacted %v, %d bytes", out[1].Redacted, out[1].Size)
	}
	if out[2].Data != nil || out[2].Copied || out[2].Redacted {
		t.Errorf("big.bin past a cap: %+v", out[2])
	}
}
