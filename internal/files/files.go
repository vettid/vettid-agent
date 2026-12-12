// Package files is the platform-free part of the files a run is handed
// and hands back (AGENT-PLAN A3.10d; VAULT-MESSAGING §10.11 "Files handed
// in and out"; AGENT-SEPARATE-ACCOUNT §6): the flat-name rule and its
// reserved names, the caps, the check of the inputs' received bytes
// against their approved sizes, and the reasons an output is not copied
// back.
package files

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/vettid/vettid-agent/internal/redact"
)

// The caps (VAULT-MESSAGING §10.11).
const (
	// MaxInputs is the most inputs a run is handed, and MaxOutputs the
	// most outputs it names.
	MaxInputs  = 16
	MaxOutputs = 16
	// MaxFileBytes bounds each file, and MaxTotalBytes the files of one
	// direction together.
	MaxFileBytes  = 16 << 20
	MaxTotalBytes = 64 << 20
	// MaxInputPathBytes bounds the inputs' paths together (UTF-8).
	MaxInputPathBytes = 16 << 10
	// maxNameBytes bounds a flat name.
	maxNameBytes = 255
)

// The reasons an output is not copied back (VAULT-MESSAGING §10.11).
const (
	ReasonSize    = "size"    // past a cap
	ReasonLink    = "link"    // a link or reparse point, not a regular file, or a link count over 1; or work\out itself a reparse point
	ReasonOwner   = "owner"   // not owned by the slot's runner
	ReasonBinding = "binding" // the binding no longer allows the output folder
	ReasonMissing = "missing" // no such file in work\out
)

// ErrName: not a flat name.
var ErrName = errors.New("not a flat name")

// reserved are the reserved Windows names, upper-cased: Microsoft's, the
// superscript forms, and, deliberately wider than Microsoft's list,
// COM0, LPT0, CONIN$ and CONOUT$ (VAULT-MESSAGING §10.11).
var reserved = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM0": true, "COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true, "COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT0": true, "LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true, "LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
	"COM¹": true, "COM²": true, "COM³": true, "LPT¹": true, "LPT²": true, "LPT³": true,
	"CONIN$": true, "CONOUT$": true,
}

// ValidName checks name against the flat-name rule: 1 to 255 bytes of
// UTF-8, no control, Cf, Zl or Zp character, no `/`, `\` or `:`, not `.`
// or `..`, no trailing dot or space, and no reserved Windows name, in any
// case (compared upper-cased), with or without an extension: the name is
// judged up to its first dot with trailing spaces dropped.
func ValidName(name string) error {
	bad := func(why string) error { return fmt.Errorf("%w: %q %s", ErrName, name, why) }
	switch {
	case len(name) == 0 || len(name) > maxNameBytes:
		return bad("is not 1 to 255 bytes")
	case !utf8.ValidString(name):
		return bad("is not UTF-8")
	case name == "." || name == "..":
		return bad("is a dot name")
	case strings.HasSuffix(name, ".") || strings.HasSuffix(name, " "):
		return bad("ends in a dot or a space")
	}
	for _, r := range name {
		switch {
		case r == '/' || r == '\\' || r == ':':
			return bad("holds a separator or a colon")
		case unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp):
			return bad("holds a control or format character")
		}
	}
	base, _, _ := strings.Cut(name, ".")
	if reserved[strings.ToUpper(strings.TrimRight(base, " "))] {
		return bad("is a reserved Windows name")
	}
	return nil
}

// Key is the key two names are compared on for uniqueness, the key of
// VAULT-MESSAGING §10.11's "No entry may be equal to, under or above
// another" for one element: NFD(fold(upper(NFD(e)))), where upper is each
// rune's simple upper-case mapping (unicode.ToUpper) and fold maps each
// rune to the smallest rune of its unicode.SimpleFold orbit.
func Key(name string) string {
	d := []rune(norm.NFD.String(name))
	for i, r := range d {
		d[i] = smallestFold(unicode.ToUpper(r))
	}
	return norm.NFD.String(string(d))
}

// smallestFold is the smallest rune of r's unicode.SimpleFold orbit.
func smallestFold(r rune) rune {
	m := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		m = min(m, f)
	}
	return m
}

// Input is one file a run is handed: its flat name in work\in, the size
// the member approved, and the bytes the service received.
type Input struct {
	Name     string
	Approved int64
	Data     []byte
}

// CheckInputs checks the inputs the service received before any is
// written: at most MaxInputs, each name flat and unique, each within
// MaxFileBytes, all within MaxTotalBytes, and each one's received bytes
// exactly its approved size. Any failure stops the run before it starts.
func CheckInputs(in []Input) error {
	if len(in) > MaxInputs {
		return fmt.Errorf("%d inputs, more than %d", len(in), MaxInputs)
	}
	seen := map[string]bool{}
	var total int64
	for _, f := range in {
		if err := ValidName(f.Name); err != nil {
			return err
		}
		if seen[Key(f.Name)] {
			return fmt.Errorf("the input name %q twice", f.Name)
		}
		seen[Key(f.Name)] = true
		if f.Approved < 0 || f.Approved > MaxFileBytes {
			return fmt.Errorf("the input %q: an approved size of %d bytes, past the cap", f.Name, f.Approved)
		}
		if int64(len(f.Data)) != f.Approved {
			return fmt.Errorf("the input %q is %d bytes, not the %d approved", f.Name, len(f.Data), f.Approved)
		}
		total += f.Approved
	}
	if total > MaxTotalBytes {
		return fmt.Errorf("the inputs are %d bytes in all, past the cap", total)
	}
	return nil
}

// CheckInputPaths checks the inputs' paths together against
// MaxInputPathBytes (the stub's side, before it reads them).
func CheckInputPaths(paths []string) error {
	n := 0
	for _, p := range paths {
		n += len(p)
	}
	if n > MaxInputPathBytes {
		return fmt.Errorf("the inputs' paths are %d bytes in all, past the cap", n)
	}
	return nil
}

// CheckOutputNames checks the outputs a run names: 1 to MaxOutputs, each
// flat and unique.
func CheckOutputNames(names []string) error {
	if len(names) == 0 || len(names) > MaxOutputs {
		return fmt.Errorf("%d output names, not 1 to %d", len(names), MaxOutputs)
	}
	seen := map[string]bool{}
	for _, n := range names {
		if err := ValidName(n); err != nil {
			return err
		}
		if seen[Key(n)] {
			return fmt.Errorf("the output name %q twice", n)
		}
		seen[Key(n)] = true
	}
	return nil
}

// Output is what the copy-back made of one named output: copied, with
// its (redacted) bytes and size, or not copied, with its reason.
type Output struct {
	Name     string
	Copied   bool
	Reason   string
	Size     int64
	Redacted bool
	Data     []byte
}

// RedactOutputs redacts each copied output's bytes with set (AGENT-PLAN
// §4.9 "Redaction"), over the whole file, before they leave the service,
// then applies the caps again to the redacted bytes (a mark is longer than
// a short value): an output whose redacted bytes pass MaxFileBytes, and
// every output after the redacted total passes MaxTotalBytes, is not
// copied (ReasonSize; chosen, not in the spec). Redacted says an
// occurrence was replaced, and Size is the size of the bytes handed back
// (chosen; not in the spec). Bytes read and not handed back are cleared;
// an output not copied holds no bytes and has Size 0.
func RedactOutputs(out []Output, set redact.Set) {
	var total int64
	full := false
	for i := range out {
		o := &out[i]
		if o.Copied && !full {
			red, found, err := set.RedactMax(o.Data, MaxFileBytes)
			switch {
			case err != nil:
				o.Copied, o.Reason = false, ReasonSize
			case total+int64(len(red)) > MaxTotalBytes:
				o.Copied, o.Reason, full = false, ReasonSize, true
				if found {
					clear(red)
				}
			default:
				if found {
					clear(o.Data)
				}
				o.Data, o.Redacted, o.Size = red, found, int64(len(red))
				total += o.Size
				continue
			}
		} else if o.Copied {
			o.Copied, o.Reason = false, ReasonSize
		}
		clear(o.Data)
		o.Data, o.Redacted, o.Size = nil, false, 0
	}
}
