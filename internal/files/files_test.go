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
		"a\u200bb", "a\u2028b", "a\u2029b", "\xff",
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
	if out[2].Data != nil || out[2].Copied || out[2].Redacted || out[2].Size != 0 {
		t.Errorf("big.bin past a cap: %+v", out[2])
	}
}

// The uniqueness key is the spec's: NFC and NFD spellings, the Kelvin
// sign and K, the dotless i and I, and ß against its upper case form
// meet; distinct names do not.
func TestKey(t *testing.T) {
	for _, p := range [][2]string{{"\u00e9.txt", "e\u0301.txt"}, {"\u212a", "k"}, {"\u0131", "I"}, {"\u0131", "i"}, {"a.TXT", "A.txt"}, {"\u1fd3", "\u03b9\u0308\u0301"}, {"\u1e9e", "\u00df"}} {
		if Key(p[0]) != Key(p[1]) {
			t.Errorf("Key(%q) != Key(%q)", p[0], p[1])
		}
	}
	for _, p := range [][2]string{{"a", "b"}, {"e.txt", "\u00e9.txt"}} {
		if Key(p[0]) == Key(p[1]) {
			t.Errorf("Key(%q) == Key(%q)", p[0], p[1])
		}
	}
	if err := CheckOutputNames([]string{"\u00e9.txt", "e\u0301.txt"}); err == nil {
		t.Error("an NFC and an NFD spelling of one name: no error")
	}
}

// The caps apply again to the redacted bytes: an output a short value
// grows past the file cap is not copied; once the redacted total passes
// its cap, that output and every one after it are not copied; an output
// not copied holds no bytes and no size.
func TestRedactOutputsCaps(t *testing.T) {
	set := redact.NewSet([]byte("x"))
	grows := bytes.Repeat([]byte("x"), MaxFileBytes/2)
	full := make([]byte, MaxFileBytes)
	short := make([]byte, MaxFileBytes-10)
	// d leaves 10 bytes under the total, so e (a whole file) passes it,
	// and f (1 byte) would fit after: f is dropped all the same.
	out := []Output{
		{Name: "grows", Copied: true, Data: grows, Size: int64(len(grows))},
		{Name: "a", Copied: true, Data: full, Size: MaxFileBytes},
		{Name: "b", Copied: true, Data: full, Size: MaxFileBytes},
		{Name: "c", Copied: true, Data: full, Size: MaxFileBytes},
		{Name: "d", Copied: true, Data: short, Size: int64(len(short))},
		{Name: "e", Copied: true, Data: make([]byte, MaxFileBytes), Size: MaxFileBytes},
		{Name: "f", Copied: true, Data: []byte("2"), Size: 1},
	}
	RedactOutputs(out, set)
	for _, o := range out {
		wantCopied := o.Name >= "a" && o.Name <= "d"
		if o.Copied != wantCopied || (!wantCopied && (o.Reason != ReasonSize || o.Data != nil || o.Size != 0)) {
			t.Errorf("%s: copied %v, reason %q, %d bytes, size %d", o.Name, o.Copied, o.Reason, len(o.Data), o.Size)
		}
	}
}

// The bytes read are cleared once they are replaced by the redacted
// copy, and once an output is dropped.
func TestRedactOutputsClears(t *testing.T) {
	read := []byte("before secret after")
	dropped := bytes.Repeat([]byte("secret"), MaxFileBytes/6+1)
	out := []Output{{Name: "a", Copied: true, Data: read, Size: int64(len(read))},
		{Name: "b", Copied: true, Data: dropped, Size: int64(len(dropped))}}
	RedactOutputs(out, redact.NewSet([]byte("secret")))
	if !bytes.Equal(read, make([]byte, len(read))) {
		t.Errorf("the bytes read are not cleared: %q", read)
	}
	if string(out[0].Data) != "before "+redact.Mark+" after" {
		t.Errorf("the redacted copy: %q", out[0].Data)
	}
	if out[1].Copied || !bytes.Equal(dropped, make([]byte, len(dropped))) {
		t.Errorf("a dropped output: copied %v, cleared %v", out[1].Copied, bytes.Equal(dropped, make([]byte, len(dropped))))
	}
}

// Outputs exactly at the total cap are all copied; outputs under every
// cap as read, which redaction alone grows past the total, are dropped
// from the one that passes it.
func TestRedactOutputsTotal(t *testing.T) {
	var out []Output
	for _, n := range []string{"a", "b", "c", "d"} {
		out = append(out, Output{Name: n, Copied: true, Data: make([]byte, MaxFileBytes), Size: MaxFileBytes})
	}
	RedactOutputs(out, redact.NewSet([]byte("x")))
	for _, o := range out {
		if !o.Copied || o.Size != MaxFileBytes {
			t.Errorf("%s exactly at the total: copied %v, size %d", o.Name, o.Copied, o.Size)
		}
	}

	grows := func(n int) []byte { return bytes.Repeat([]byte("x"), n) }
	out = []Output{
		{Name: "a", Copied: true, Data: make([]byte, MaxFileBytes-1)},
		{Name: "b", Copied: true, Data: make([]byte, MaxFileBytes-1)},
		{Name: "c", Copied: true, Data: make([]byte, MaxFileBytes-1)},
		{Name: "d", Copied: true, Data: grows(1_000_000)}, // 10,000,000 bytes redacted
		{Name: "e", Copied: true, Data: grows(800_000)},   // 8,000,000 bytes redacted: past the total
	}
	var raw int
	for i := range out {
		out[i].Size = int64(len(out[i].Data))
		raw += len(out[i].Data)
	}
	if raw > MaxTotalBytes {
		t.Fatalf("the raw outputs are %d bytes, past the total", raw)
	}
	RedactOutputs(out, redact.NewSet([]byte("x")))
	for i, o := range out {
		if want := i < 4; o.Copied != want || (!want && (o.Reason != ReasonSize || o.Data != nil)) {
			t.Errorf("%s grown past the total: copied %v, reason %q", o.Name, o.Copied, o.Reason)
		}
		if o.Copied && o.Size > MaxFileBytes {
			t.Errorf("%s past the file cap: %d", o.Name, o.Size)
		}
	}
}
