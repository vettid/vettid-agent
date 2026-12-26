//go:build devstack

package devstack

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/build"
	constantpkg "go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"maps"
	"math"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/redact"
)

// Every message these tests print goes through the helpers below: a
// test's failure, error, log and skip messages, and the package's notes
// on standard error. Each masks its arguments one by one (safeArg), then
// formats the message and masks it whole: every form of a fixture value
// or test credential (fixtureForms) becomes internal/redact's mark.
// Checks and matches still see the original values: only what is
// printed is masked. TestPrintsGoThroughReport fails if the package
// prints any other way.

func fatalf(t testing.TB, format string, args ...any) {
	t.Helper()
	t.Fatal(maskOut(fmt.Sprintf(format, safeArgs(args)...)))
}

func fatal(t testing.TB, args ...any) {
	t.Helper()
	t.Fatal(maskOut(sprintln(args)))
}

func errorf(t testing.TB, format string, args ...any) {
	t.Helper()
	t.Error(maskOut(fmt.Sprintf(format, safeArgs(args)...)))
}

func logf(t testing.TB, format string, args ...any) {
	t.Helper()
	t.Log(maskOut(fmt.Sprintf(format, safeArgs(args)...)))
}

func logln(t testing.TB, args ...any) {
	t.Helper()
	t.Log(maskOut(sprintln(args)))
}

func skip(t testing.TB, args ...any) {
	t.Helper()
	t.Skip(maskOut(sprintln(args)))
}

// stderrf writes a note on the dev stack to standard error.
func stderrf(format string, args ...any) {
	fmt.Fprint(os.Stderr, maskOut(fmt.Sprintf(format, safeArgs(args)...)))
}

// sprintln formats args as t.Log does, without the final newline.
func sprintln(args []any) string {
	return strings.TrimSuffix(fmt.Sprintln(safeArgs(args)...), "\n")
}

// maskOut replaces every form of a fixture value in s with the mark.
func maskOut(s string) string {
	out, _ := fixtureForms.Redact([]byte(s))
	return string(out)
}

func safeArgs(args []any) []any {
	out := make([]any, len(args))
	for i, a := range args {
		out[i] = safeArg(a)
	}
	return out
}

// safeArg returns a with every fixture value masked before fmt changes
// its representation (quoting or escaping it would hide it from the
// mask over the whole message):
//   - a string, []byte, error or fmt.Stringer becomes its text, masked
//     (an Error or String method that panics, as on a typed nil, gives
//     a placeholder);
//   - a map, slice, array, struct or pointer (an MCP result, a vault
//     body) becomes JSON built from its leaves (leaves), each masked
//     before it is encoded: a string; a byte field or byte array by its
//     bytes (JSON would write it in base64, which the mask over the
//     message does not see at every offset); an integer list as the
//     bytes or the characters it may spell; a number by its value,
//     written as its digits (fmt would print 13572468 decoded from JSON
//     as 1.3572468e+07); a value with no JSON gives a placeholder;
//   - a number stays a number, for %f, %d and %x, unless its value's
//     digits hold a fixture's (then the mark, so no hex or exponent form
//     of it is printed);
//   - anything else (booleans, durations, times) stays as it is, for the
//     mask over the message.
func safeArg(a any) (out any) {
	defer func() {
		if recover() != nil {
			out = fmt.Sprintf("(a %T that could not be printed)", a)
		}
	}()
	switch v := a.(type) {
	case nil, bool, time.Duration, time.Time:
		return a
	case string:
		return maskOut(v)
	case []byte:
		return maskOut(string(v))
	case json.RawMessage:
		return safeJSON(v, a)
	case json.Number:
		if numberHolds(string(v)) {
			return maskedNumber{}
		}
		return a
	case float64:
		return safeFloat(v)
	case float32:
		return safeFloat(float64(v))
	case error:
		return maskOut(v.Error())
	case fmt.Stringer:
		return maskOut(v.String())
	}
	rv := reflect.ValueOf(a)
	switch rv.Kind() {
	case reflect.Map, reflect.Slice, reflect.Array, reflect.Struct, reflect.Pointer, reflect.Interface:
		l, err := leaves(rv, 0)
		if err != nil {
			return fmt.Sprintf("(a %T with no JSON)", a)
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(l); err != nil {
			return fmt.Sprintf("(a %T with no JSON)", a)
		}
		return strings.TrimSuffix(buf.String(), "\n")
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if numberHolds(strconv.FormatInt(rv.Int(), 10)) {
			return maskedNumber{}
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		if numberHolds(strconv.FormatUint(rv.Uint(), 10)) {
			return maskedNumber{}
		}
	case reflect.Float32, reflect.Float64:
		if _, ok := safeFloat(rv.Float()).(maskedNumber); ok {
			return maskedNumber{}
		}
	case reflect.Complex64, reflect.Complex128:
		c := rv.Complex()
		for _, f := range []float64{real(c), imag(c)} {
			if _, ok := safeFloat(f).(maskedNumber); ok {
				return maskedNumber{}
			}
		}
	}
	return a
}

// maskedNumber is a masked number: the mark with every verb (%x would
// print the mark's own bytes in hex).
type maskedNumber struct{}

func (maskedNumber) Format(f fmt.State, _ rune) { io.WriteString(f, redact.Mark) }

var (
	jsonNumber    = reflect.TypeFor[json.Number]()
	jsonMarshaler = reflect.TypeFor[json.Marshaler]()
	errorType     = reflect.TypeFor[error]()
)

// leaves is v as plain JSON values (maps, lists, strings, numbers,
// booleans, nil), each leaf masked: what safeArg encodes. A value that
// marshals itself (json.RawMessage, time.Time) is marshalled and its
// leaves masked; an error is its masked text; a struct is its exported
// fields by their JSON names. A channel, function or complex number
// has no JSON, and an error is returned.
func leaves(v reflect.Value, depth int) (any, error) {
	if depth > 64 {
		return "(too deep)", nil
	}
	if !v.IsValid() {
		return nil, nil
	}
	if (v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface || v.Kind() == reflect.Map || v.Kind() == reflect.Slice) && v.IsNil() {
		return nil, nil
	}
	if v.Type() == jsonNumber {
		return maskNumber(v.String()), nil
	}
	if v.CanInterface() {
		if v.Type().Implements(errorType) {
			return maskOut(v.Interface().(error).Error()), nil
		}
		if v.Type().Implements(jsonMarshaler) {
			b, err := json.Marshal(v.Interface())
			if err != nil {
				return nil, err
			}
			dec := json.NewDecoder(bytes.NewReader(b))
			dec.UseNumber()
			var x any
			if err := dec.Decode(&x); err != nil {
				return nil, err
			}
			return maskLeaves(x), nil
		}
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		return leaves(v.Elem(), depth+1)
	case reflect.Bool:
		return v.Bool(), nil
	case reflect.String:
		return maskText(v.String()), nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return maskNumber(strconv.FormatInt(v.Int(), 10)), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return maskNumber(strconv.FormatUint(v.Uint(), 10)), nil
	case reflect.Float32, reflect.Float64:
		f := v.Float()
		if math.IsInf(f, 0) || math.IsNaN(f) {
			return nil, fmt.Errorf("%v has no JSON", f)
		}
		return maskNumber(strconv.FormatFloat(f, 'g', -1, 64)), nil
	case reflect.Slice, reflect.Array:
		n := v.Len()
		if v.Type().Elem().Kind() == reflect.Uint8 {
			b := make([]byte, n)
			for i := range n {
				b[i] = byte(v.Index(i).Uint())
			}
			if holdsForm(b, fixtureForms) {
				return redact.Mark, nil
			}
			if v.Kind() == reflect.Slice {
				return b, nil // base64, as JSON writes it
			}
		}
		if integerList(v) {
			return redact.Mark, nil
		}
		out := make([]any, n)
		for i := range n {
			e, err := leaves(v.Index(i), depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = e
		}
		return out, nil
	case reflect.Map:
		out := make(map[string]any, v.Len())
		it := v.MapRange()
		for it.Next() {
			e, err := leaves(it.Value(), depth+1)
			if err != nil {
				return nil, err
			}
			out[maskOut(fmt.Sprint(safeArg(it.Key().Interface())))] = e
		}
		return out, nil
	case reflect.Struct:
		out := map[string]any{}
		t := v.Type()
		for i := range t.NumField() {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "-" {
				continue
			}
			if name == "" {
				name = f.Name
			}
			e, err := leaves(v.Field(i), depth+1)
			if err != nil {
				return nil, err
			}
			out[maskOut(name)] = e
		}
		return out, nil
	}
	return nil, fmt.Errorf("a %s has no JSON", v.Kind())
}

// integerList says whether v, a list of integers, spells a fixture value:
// as bytes (each 0 to 255), or as characters (each a valid rune).
func integerList(v reflect.Value) bool {
	var ints []int64
	switch v.Type().Elem().Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		for i := range v.Len() {
			ints = append(ints, v.Index(i).Int())
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		for i := range v.Len() {
			u := v.Index(i).Uint()
			if u > math.MaxInt32 {
				return false
			}
			ints = append(ints, int64(u))
		}
	default:
		return false
	}
	bs, rs := make([]byte, 0, len(ints)), make([]rune, 0, len(ints))
	asBytes, asRunes := true, true
	for _, n := range ints {
		if n < 0 || n > 255 {
			asBytes = false
		} else {
			bs = append(bs, byte(n))
		}
		if n < 0 || n > utf8.MaxRune || !utf8.ValidRune(rune(n)) {
			asRunes = false
		} else {
			rs = append(rs, rune(n))
		}
	}
	return asBytes && len(bs) > 0 && holdsForm(bs, fixtureForms) ||
		asRunes && len(rs) > 0 && holdsForm([]byte(string(rs)), fixtureForms)
}

// numberHolds says whether a number, given in any form JSON or Go writes
// (digits, an exponent, a fraction), holds a fixture's form: as written,
// and by its value's digits when it is a whole number.
func numberHolds(s string) bool {
	if holdsForm([]byte(s), fixtureForms) {
		return true
	}
	f, _, err := big.ParseFloat(s, 10, 256, big.ToNearestEven)
	if err != nil || !f.IsInt() {
		return false
	}
	return holdsForm([]byte(f.Text('f', 0)), fixtureForms)
}

// maskNumber is a number's JSON value: its digits, or the mark.
func maskNumber(s string) any {
	if numberHolds(s) {
		return redact.Mark
	}
	return json.Number(s)
}

// safeFloat is f, or the mark if f is a whole number whose digits hold a
// form of a fixture value.
func safeFloat(f float64) any {
	if !math.IsInf(f, 0) && !math.IsNaN(f) && numberHolds(strconv.FormatFloat(f, 'g', -1, 64)) {
		return maskedNumber{}
	}
	return f
}

// safeJSON is b re-encoded with each string (keys too) and each number
// masked, or a placeholder if b is not JSON.
func safeJSON(b []byte, orig any) string {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return fmt.Sprintf("(a %T that is not JSON)", orig)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(maskLeaves(v)); err != nil {
		return fmt.Sprintf("(a %T that is not JSON)", orig)
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

// maskText is s masked, or the mark if s is base64 (in any of its four
// alphabets) whose bytes hold a fixture value at any offset: the mask
// over s finds the value's own base64 only where it starts on a
// three-byte boundary.
func maskText(s string) string {
	out := maskOut(s)
	if out != s || len(s) < 4 {
		return out
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && holdsForm(b, fixtureForms) {
			return redact.Mark
		}
	}
	return out
}

func maskLeaves(v any) any {
	switch v := v.(type) {
	case string:
		return maskText(v)
	case json.Number:
		return maskNumber(string(v))
	case []any:
		for i := range v {
			v[i] = maskLeaves(v[i])
		}
		return v
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, e := range v {
			out[maskOut(k)] = maskLeaves(e)
		}
		return out
	}
	return v
}

// captured records what the helpers pass to a testing.TB.
type captured struct {
	testing.TB
	out []string
}

func (c *captured) Helper()           {}
func (c *captured) Fatal(args ...any) { c.out = append(c.out, fmt.Sprint(args...)) }
func (c *captured) Error(args ...any) { c.out = append(c.out, fmt.Sprint(args...)) }
func (c *captured) Log(args ...any)   { c.out = append(c.out, fmt.Sprint(args...)) }
func (c *captured) Skip(args ...any)  { c.out = append(c.out, fmt.Sprint(args...)) }

// throughAll passes args to every helper and returns the six messages.
func throughAll(format string, args ...any) []string {
	c := &captured{}
	fatalf(c, format, args...)
	fatal(c, args...)
	errorf(c, format, args...)
	logf(c, format, args...)
	logln(c, args...)
	skip(c, args...)
	return c.out
}

// typedNil is a Stringer whose String panics on a nil pointer.
type typedNil struct{ s string }

func (n *typedNil) String() string { return n.s }

// TestReportMasks: each argument on its own, through every helper and
// with %v, %s and %q, comes out with its fixture value masked and the
// mark in its place: a fixture value in a string, a credential as
// []byte, the test PIN as a JSON number in an MCP result and as a bare
// one, a vault body as json.RawMessage, and maskedAny's text. A value
// with no JSON, a typed nil and a float for %f are printed safely. It
// needs no dev stack.
func TestReportMasks(t *testing.T) {
	var pin any
	if err := json.Unmarshal([]byte(testPIN), &pin); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		arg  any
	}{
		{"a string", "error " + askValue},
		{"[]byte", []byte(testPassword)},
		{"an MCP result", map[string]any{"value": proxyValue, "pin": pin, "note": "kept"}},
		{"a bare JSON number", pin},
		{"a vault body", json.RawMessage(`{"value":"` + hmacKey + `","pin":` + testPIN + `}`)},
		{"maskedAny", maskedAny(map[string]any{"pin": pin})},
	}
	bad := []string{askValue, proxyValue, hmacKey, testPassword, testPIN, "1.3572468e+07",
		fmt.Sprint([]byte(testPassword))[1:12]}
	for _, c := range cases {
		for _, verb := range []string{"%v", "%s", "%q"} {
			for i, s := range throughAll("a "+verb+" end", c.arg) {
				for _, b := range bad {
					if strings.Contains(s, b) {
						t.Errorf("%s, %s, message %d: prints a fixture value (%d bytes)", c.name, verb, i, len(b))
					}
				}
				if !strings.Contains(s, "REDACTED") {
					t.Errorf("%s, %s, message %d: no mark", c.name, verb, i)
				}
			}
		}
	}

	if s := throughAll("%v", struct {
		C chan int
		S string
	}{nil, askValue}); strings.Contains(s[0], askValue) || !strings.Contains(s[0], "with no JSON") {
		t.Errorf("a value with no JSON: %d bytes, the placeholder: %v", len(s[0]), strings.Contains(s[0], "with no JSON"))
	}
	var nilErr *request.Error
	var nilStr *typedNil
	for _, a := range []any{nilErr, nilStr} {
		if s := throughAll("%v", a); !strings.Contains(s[0], "could not be printed") {
			t.Errorf("a typed nil %T: %q", a, s[0])
		}
	}
	if s := throughAll("%.1f %d", 2.5, 3); s[0] != "2.5 3" {
		t.Errorf("a float with %%f and an int with %%d: %q", s[0])
	}
}

// TestReportMasksNested: a fixture value held in a byte field (at any
// offset, so its base64 is not the value's own), in a byte array, in a
// list of integers spelling it as bytes or as characters, nested in a
// struct, a slice or a map; the test PIN as a JSON number in another
// form (an exponent, a fraction) and as an integer printed with %x,
// %o, %e or %d. Each comes out with the mark and none of the value's
// forms. It needs no dev stack.
func TestReportMasksNested(t *testing.T) {
	pw := []byte(testPassword)
	pin, err := strconv.ParseInt(testPIN, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	var arr [len(testPassword)]byte
	copy(arr[:], pw)
	type inner struct {
		Key []byte `json:"key"`
	}
	type outer struct {
		Note  string
		Items []inner
		Arr   [len(testPassword)]byte
	}
	runes := []rune(testPassword)
	ints := make([]int, len(pw))
	for i, b := range pw {
		ints[i] = int(b)
	}
	cases := []struct {
		name string
		arg  any
	}{
		{"a byte field after one byte", inner{append([]byte("a"), pw...)}},
		{"a byte field after two bytes", &inner{append([]byte("ab"), pw...)}},
		{"a byte field in a slice in a struct", outer{Note: "kept", Items: []inner{{append([]byte("abcd"), pw...)}}}},
		{"a byte array in a struct", outer{Arr: arr}},
		{"a byte array", arr},
		{"a byte field in a map", map[string]any{"k": inner{append([]byte("a"), pw...)}}},
		{"integers as bytes", ints},
		{"characters", runes},
		{"characters in a map", map[string][]rune{"k": runes}},
		{"an exponent in a vault body", json.RawMessage(`{"pin":1.3572468e7}`)},
		{"a fraction in a vault body", json.RawMessage(`[13572468.0]`)},
		{"an exponent in an MCP result", map[string]any{"pin": json.Number("1.3572468E+7")}},
		{"a bare exponent", json.Number("1.3572468e7")},
		{"an integer", pin},
		{"an integer in a struct", struct{ PIN int64 }{pin}},
		{"an unsigned integer", uint32(pin)},
		{"a named float", namedFloat(pin)},
		{"a complex number", complex(float64(pin), 0)},
		{"a marshaler's bytes after one byte", selfMarshaled(append([]byte("x"), pw...))},
	}
	for _, c := range cases {
		bad := []string{testPassword, testPIN, strconv.FormatInt(pin, 16), strconv.FormatInt(pin, 8),
			"1.3572468e", "1.3572468E", fmt.Sprint(ints)[1:20], hex.EncodeToString(pw), hex.EncodeToString([]byte(testPIN))}
		if b, err := json.Marshal(c.arg); err == nil {
			// The JSON encoding's base64 of the byte field, as main
			// printed it, less its edges.
			var m any
			if json.Unmarshal(b, &m) == nil {
				for _, s := range stringsIn(m) {
					if len(s) > 12 {
						bad = append(bad, s[4:len(s)-4])
					}
				}
			}
		}
		for _, verb := range []string{"%v", "%x", "%o", "%e", "%d"} {
			for i, s := range throughAll("a "+verb+" end", c.arg) {
				for _, b := range bad {
					if b != "" && strings.Contains(s, b) {
						t.Errorf("%s, %s, message %d: prints a form of a fixture value (%d bytes)", c.name, verb, i, len(b))
					}
				}
				// %x writes a masked text, and its mark, in hex.
				if !strings.Contains(s, "REDACTED") && !(verb == "%x" && strings.Contains(s, hex.EncodeToString([]byte("REDACTED")))) {
					t.Errorf("%s, %s, message %d: no mark", c.name, verb, i)
				}
			}
		}
	}

	// What holds no fixture value is printed as before.
	if s := throughAll("%v %x", struct {
		B []byte
		N []int
	}{[]byte("hi"), []int{1, 2}}, 255); s[0] != `{"B":"aGk=","N":[1,2]} ff` {
		t.Errorf("a value with no fixture: %q", s[0])
	}
}

type namedFloat float64

// selfMarshaled marshals itself as {"K":<its bytes in base64>}.
type selfMarshaled []byte

func (s selfMarshaled) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct{ K []byte }{s})
}

// stringsIn is every string in a decoded JSON value that is not a key.
func stringsIn(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, e := range v {
			out = append(out, stringsIn(e)...)
		}
		return out
	case map[string]any:
		var out []string
		for _, e := range v {
			out = append(out, stringsIn(e)...)
		}
		return out
	}
	return nil
}

// TestReportMasksEscapes: a fixture holding a quote, a backslash and a
// control character (which %q writes as \x01, where JSON writes
// \u0001), printed with %q, %v and %s in a string, a map, a slice and a
// []byte, is masked before it is escaped. It needs no dev stack.
func TestReportMasksEscapes(t *testing.T) {
	const synth = "devstack-\"quoted\\-\x01value-Kq7"
	saved := fixtureForms
	fixtureForms = formsOf(append(slices.Clone(fixtureValues), synth))
	defer func() { fixtureForms = saved }()
	for _, a := range []any{synth, map[string]any{"v": synth}, []any{synth}, []byte(synth)} {
		for _, verb := range []string{"%q", "%v", "%s"} {
			for i, s := range throughAll(verb, a) {
				if strings.Contains(s, "quoted") || strings.Contains(s, "value-Kq7") || !strings.Contains(s, "REDACTED") {
					t.Errorf("%T, %s, message %d: %d bytes, the value's parts left: %v", a, verb, i, len(s),
						strings.Contains(s, "quoted") || strings.Contains(s, "value-Kq7"))
				}
			}
		}
	}
}

// TestPrintsGoThroughReport: no file of the package but this one prints
// other than through the helpers above. It type-checks the package
// (with the devstack tag) as built for each of guardSystems, its
// external test package (devstack_test) too, and fails on any use,
// called or not and on any receiver, of testing's print methods (Log,
// Logf, Error, Errorf, Fatal, Fatalf, Skip, Skipf), of Output and Attr,
// and of Run but in a call with a name that is a constant; on any use
// of package log or log/slog, of os.Stdout, os.Stderr and os.NewFile, of
// fmt.Print*, of syscall's and x/sys's writes, and of the print builtins;
// on a print method (a variadic one, Output or Attr) of a local
// interface or a type parameter; on a dot-import; on a constant naming
// the process's standard streams (/dev/stderr and the like); on panic
// with a value that is not a constant; and on fmt.Fprint* to anything
// but a *bytes.Buffer or *strings.Builder. Every .go file of the folder
// must be read for at least one system. It needs no dev stack, but runs
// `go list` for the export data of the package's imports, per system.
func TestPrintsGoThroughReport(t *testing.T) {
	uses, n, unread := guardPackage(t, ".", "report_test.go")
	if n < 5 {
		t.Fatalf("%d files read", n)
	}
	for _, u := range uses {
		t.Errorf("%s, not through report_test.go's helpers", u)
	}
	for _, name := range unread {
		t.Errorf("%s: read for none of %v", name, guardSystems)
	}
}

// TestPrintsGuardReadsAll: the check above reads the files built for
// each of guardSystems and an external test package, and names a file
// it reads for none. testdata/guard has a print in a file for each
// system and in one of package guard_test; every one is found, whatever
// system runs the test, and its file for plan9 is named. It needs no
// dev stack.
func TestPrintsGuardReadsAll(t *testing.T) {
	uses, _, unread := guardPackage(t, filepath.Join("testdata", "guard"), "")
	if !slices.Equal(unread, []string{"guard_plan9.go"}) {
		t.Errorf("files read for no system: %v, want guard_plan9.go", unread)
	}
	found := map[string]bool{}
	for _, u := range uses {
		found[strings.SplitN(u, ":", 2)[0]] = true
	}
	want := []string{"guard_darwin.go", "guard_linux.go", "guard_windows.go", "x_test.go"}
	for _, f := range want {
		if !found[f] {
			t.Errorf("%s: its print not found", f)
		}
	}
	if len(found) != len(want) {
		t.Errorf("prints found in %v, want only %v", slices.Sorted(maps.Keys(found)), want)
	}
	// The Windows file's system calls, whatever system runs the test.
	for _, what := range []string{"syscall.GetStdHandle", "a system call by its procedure (method syscall's Call)"} {
		if !slices.ContainsFunc(uses, func(u string) bool { return strings.HasPrefix(u, "guard_windows.go:") && strings.Contains(u, what) }) {
			t.Errorf("guard_windows.go: %s not found in %v", what, uses)
		}
	}
}

// guardPackage type-checks the package in dir (with the devstack tag) as
// built for each of guardSystems, and its external test package, and
// returns the prints printsOutside finds outside the file named skip,
// each once with the first system it was read for, how many files it
// read, and the .go files of dir it read for none of the systems.
func guardPackage(t *testing.T, dir, skip string) (uses []string, n int, unread []string) {
	t.Helper()
	read := map[string]bool{}
	seen := map[string]bool{}
	for _, goos := range guardSystems {
		ctx := build.Default
		ctx.GOOS = goos
		ctx.CgoEnabled = false
		ctx.BuildTags = append(ctx.BuildTags, "devstack")
		bp, err := ctx.ImportDir(dir, 0)
		if err != nil {
			t.Fatal(err)
		}
		fset := token.NewFileSet()
		parse := func(names []string) []*ast.File {
			var files []*ast.File
			for _, name := range names {
				f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
				if err != nil {
					t.Fatal(err)
				}
				files = append(files, f)
				read[name] = true
			}
			return files
		}
		imp := exportImporter(t, fset, goos, "./"+filepath.ToSlash(dir))
		files := parse(append(append([]string(nil), bp.GoFiles...), bp.TestGoFiles...))
		info := newInfo()
		if _, err := (&types.Config{Importer: imp}).Check(bp.ImportPath, fset, files, info); err != nil {
			t.Fatalf("%s: type-checking %s: %v", goos, dir, err)
		}
		found := printsOutside(fset, files, info, skip)
		if len(bp.XTestGoFiles) > 0 {
			xfiles := parse(bp.XTestGoFiles)
			xinfo := newInfo()
			if _, err := (&types.Config{Importer: imp}).Check(bp.ImportPath+"_test", fset, xfiles, xinfo); err != nil {
				t.Fatalf("%s: type-checking %s's external test package: %v", goos, dir, err)
			}
			found = append(found, printsOutside(fset, xfiles, xinfo, "")...)
		}
		for _, u := range found {
			if !seen[u.String()] {
				seen[u.String()] = true
				uses = append(uses, u.String()+" ("+goos+")")
			}
		}
	}
	all, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range all {
		if !read[filepath.Base(name)] {
			unread = append(unread, filepath.Base(name))
		}
	}
	return uses, len(read), unread
}

// guardSystems are the systems TestPrintsGoThroughReport reads the
// package for: each file's build constraint picks one or more of them.
var guardSystems = []string{"linux", "darwin", "windows"}

// TestPrintsGuardFinds: the check above finds each way of printing it is
// meant to refuse, and nothing in code that only formats. It needs no
// dev stack.
func TestPrintsGuardFinds(t *testing.T) {
	const src = `package probe

import (
	"bytes"
	"fmt"
	"log"
	"io"
	"log/slog"
	"os"
	"strings"
	"syscall"
	"testing"
	. "time"             // want
)

type printer interface{ Logf(string, ...any) }

type writerTo interface{ Output() *bytes.Buffer }

type named interface{ Name() string }

type runner interface{ Run(string, func(*testing.T)) bool }

type wrapP struct{ printer }

func viaRun[P interface{ Run(string, func(*testing.T)) bool }](p P, n string) {
	p.Run(n, nil)                // want
}

func viaParam[P interface{ Errorf(string, ...any) }](p P) {
	p.Errorf("x")                // want
}

func refused(t *testing.T, tb testing.TB, v any, name string, p printer) {
	r := t.Run                   // want
	r(name, nil)
	_ = (*testing.B).Run         // want
	slog.Info("x")               // want
	_ = slog.New(slog.NewTextHandler(os.Stdin, nil)) // want
	p.Logf("x")                  // want
	var w writerTo
	_ = w.Output                 // want
	_ = syscall.Write            // want
	f2, _ := os.OpenFile("/dev/stderr", os.O_WRONLY, 0) // want
	_ = f2
	const dir = "/dev/"
	_, _ = os.Create(dir + "stdout") // want
	_, _ = os.Create("conout$")  // want
	_, _ = os.Create("CON")      // want
	_, _ = os.Create("/proc/thread-self/fd/2") // want
	var rn runner = t
	rn.Run(name, nil)            // want
	g2 := rn.Run                 // want
	_ = g2
	wrapP{p}.Logf("x")           // want
	t.Run("13572468", nil)       // want
	_ = syscall.Syscall6         // want
	_ = Second
	if v == nil {
		panic(13572468)          // want
	}
	panic("development password") // want
	tb.Logf("x")                 // want
	f := t.Logf                  // want
	_ = f
	log.Printf("x")              // want
	fmt.Fprintf(t.Output(), "x") // want
	t.Run(name, nil)             // want
	t.Attr("k", name)            // want
	fmt.Fprintln(os.Stderr, "x") // want
	_ = os.NewFile(2, "e")       // want
	fmt.Println("x")             // want
	println("x")                 // want
	g := (*testing.T).Errorf     // want
	_ = g
	panic(v)                     // want
}

func allowed(t *testing.T, m *testing.M) {
	t.Helper()
	var buf bytes.Buffer
	var sb strings.Builder
	fmt.Fprintf(&buf, "x")
	fmt.Fprint(&sb, "x")
	_ = fmt.Sprintf("x %d", 1)
	t.Run("a constant name", func(*testing.T) {})
	_ = m.Run
	if t == nil {
		panic("a constant")
	}
	var n named
	_ = n.Name()
	_ = "/dev/null"
	_ = "console"
	var rn runner = t
	rn.Run("a constant name", nil)
	var l *slog.Logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	_ = l
}
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "probe.go", src, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	imp := exportImporter(t, fset, runtime.GOOS, "bytes", "fmt", "io", "log", "log/slog", "os", "strings", "syscall", "testing", "time")
	info := newInfo()
	if _, err := (&types.Config{Importer: imp}).Check("probe", fset, []*ast.File{f}, info); err != nil {
		t.Fatalf("type-checking the probe: %v", err)
	}
	found := map[int]bool{}
	for _, p := range printsOutside(fset, []*ast.File{f}, info, "") {
		found[p.line] = true
	}
	for i, line := range strings.Split(src, "\n") {
		want := strings.HasSuffix(line, "// want")
		if want != found[i+1] {
			t.Errorf("probe.go:%d: found %v, want %v: %s", i+1, found[i+1], want, strings.TrimSpace(line))
		}
	}
}

func newInfo() *types.Info {
	return &types.Info{
		Types:      map[ast.Expr]types.TypeAndValue{},
		Uses:       map[*ast.Ident]types.Object{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
	}
}

// exportImporter is an importer reading the export data `go list
// -export` gives for pkgs' imports, their tests' included, as built for
// goos. A package's test variant ("p [p.test]") stands for p, as the
// external test package sees it.
func exportImporter(t *testing.T, fset *token.FileSet, goos string, pkgs ...string) types.Importer {
	t.Helper()
	args := append([]string{"list", "-test", "-export", "-deps", "-tags", "devstack", "-f", "{{.ImportPath}}\t{{.Export}}"}, pkgs...)
	cmd := exec.Command("go", args...)
	cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list for %s: %v", goos, err)
	}
	exports := map[string]string{}
	variants := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if path, file, ok := strings.Cut(line, "\t"); ok && file != "" {
			if p, v, ok := strings.Cut(path, " ["); ok {
				if v == p+".test]" {
					variants[p] = file
				}
				continue
			}
			exports[path] = file
		}
	}
	for p, file := range variants {
		exports[p] = file
	}
	return importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		file, ok := exports[path]
		if !ok {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(file)
	})
}

type printUse struct {
	pos  string
	line int
	what string
}

func (p printUse) String() string { return p.pos + ": " + p.what }

// printsOutside lists the prints in files, but in the one named skip.
func printsOutside(fset *token.FileSet, files []*ast.File, info *types.Info, skip string) []printUse {
	testingPrints := map[string]bool{"Log": true, "Logf": true, "Error": true, "Errorf": true, "Fatal": true,
		"Fatalf": true, "Skip": true, "Skipf": true, "Output": true, "Attr": true}
	var out []printUse
	add := func(n ast.Node, what string) {
		p := fset.Position(n.Pos())
		out = append(out, printUse{fmt.Sprintf("%s:%d", filepath.Base(p.Filename), p.Line), p.Line, what})
	}
	// constant is a constant that holds no fixture value: a constant
	// test name or panic value is printed as it is.
	constant := func(e ast.Expr) bool {
		v := info.Types[e].Value
		switch {
		case v == nil:
			return false
		case v.Kind() == constantpkg.String:
			return !holdsForm([]byte(constantpkg.StringVal(v)), fixtureForms)
		}
		return !numberHolds(v.ExactString())
	}
	pkgFunc := func(e ast.Expr) (string, string) {
		var id *ast.Ident
		switch e := ast.Unparen(e).(type) {
		case *ast.Ident:
			id = e
		case *ast.SelectorExpr:
			id = e.Sel
		default:
			return "", ""
		}
		obj := info.Uses[id]
		if obj == nil {
			return "", ""
		}
		if _, ok := obj.(*types.Builtin); ok {
			return "builtin", obj.Name()
		}
		if obj.Pkg() == nil {
			return "", ""
		}
		if s, ok := e.(*ast.SelectorExpr); ok {
			if sel := info.Selections[s]; sel != nil {
				return "method " + obj.Pkg().Path(), obj.Name()
			}
		}
		return obj.Pkg().Path(), obj.Name()
	}
	// runCalls are the uses of Run allowed (testing's, or one of a local
	// interface or a type parameter): called, with a constant name. discards are slog's text and JSON handlers made to
	// write to io.Discard, the one use of log/slog allowed (with slog.New
	// and its type names): a logger the code under test needs.
	runCalls := map[*ast.SelectorExpr]bool{}
	discards := map[*ast.SelectorExpr]bool{}
	// streams are matched in any case (Windows' device names have none);
	// "CON" names the console only as the whole constant.
	streams := []string{"/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/fd/", "/proc/self/fd/", "/proc/thread-self/fd/",
		"conout$", "conerr$", `\\.\con`}
	for _, f := range files {
		if filepath.Base(fset.Position(f.Pos()).Filename) == skip {
			continue
		}
		for _, im := range f.Imports {
			if im.Name != nil && im.Name.Name == "." {
				add(im, "a dot-import of "+im.Path.Value)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok {
				if s, ok := ast.Unparen(c.Fun).(*ast.SelectorExpr); ok && len(c.Args) == 2 && constant(c.Args[0]) {
					if pkg, name := pkgFunc(s); strings.HasPrefix(pkg, "method ") && name == "Run" {
						runCalls[s] = true
					}
				}
				if s, ok := ast.Unparen(c.Fun).(*ast.SelectorExpr); ok && len(c.Args) == 2 {
					pkg, name := pkgFunc(s)
					wpkg, wname := pkgFunc(c.Args[0])
					if pkg == "log/slog" && (name == "NewTextHandler" || name == "NewJSONHandler") && wpkg == "io" && wname == "Discard" {
						discards[s] = true
					}
				}
			}
			if e, ok := n.(ast.Expr); ok {
				// Each constant expression is checked whole, so one built
				// from parts ("/dev/" + "stderr") is found too.
				if v := info.Types[e].Value; v != nil && v.Kind() == constantpkg.String {
					str := strings.ToLower(constantpkg.StringVal(v))
					if str == "con" {
						add(e, "a constant naming con")
					}
					for _, w := range streams {
						if strings.Contains(str, w) {
							add(e, "a constant naming "+w)
							break
						}
					}
				}
			}
			switch n := n.(type) {
			case *ast.SelectorExpr:
				switch pkg, name := pkgFunc(n); {
				case pkg == "method testing" && testingPrints[name]:
					add(n, "testing's "+name)
				case pkg == "method testing" && name == "Run" && !runCalls[n] && testingRunner(info, n):
					add(n, "testing's Run, not called with a constant name")
				case strings.HasPrefix(pkg, "method ") && name == "Run" && !runCalls[n] && onInterface(info, n):
					add(n, "Run of an interface or a type parameter, not called with a constant name")
				case pkg == "log/slog" && (name == "New" || discards[n] || isTypeName(info, n)):
				case pkg == "log" || pkg == "log/slog" || pkg == "method log" || pkg == "method log/slog":
					add(n, pkg+"."+name)
				case (pkg == "syscall" || pkg == "golang.org/x/sys/unix" || pkg == "golang.org/x/sys/windows") &&
					(strings.HasPrefix(name, "Write") || strings.HasPrefix(name, "Pwrite") || strings.HasPrefix(name, "Syscall") ||
						strings.HasPrefix(name, "RawSyscall") || name == "GetStdHandle"):
					add(n, pkg+"."+name)
				case (pkg == "method syscall" || pkg == "method golang.org/x/sys/windows") && name == "Call":
					add(n, "a system call by its procedure ("+pkg+"'s Call)")
				case strings.HasPrefix(pkg, "method ") && localPrint(info, n):
					add(n, "the print method "+name+" of an interface or a type parameter")
				case pkg == "os" && (name == "Stdout" || name == "Stderr" || name == "NewFile"):
					add(n, "os."+name)
				case pkg == "fmt" && strings.HasPrefix(name, "Print"):
					add(n, "fmt."+name)
				case pkg == "testing" && testingPrints[name]:
					add(n, "testing's "+name+" as a method expression")
				}
			case *ast.CallExpr:
				pkg, name := pkgFunc(n.Fun)
				switch {
				case pkg == "builtin" && (name == "print" || name == "println"):
					add(n, name)
				case pkg == "builtin" && name == "panic" && len(n.Args) == 1 && !constant(n.Args[0]):
					add(n, "panic with a value that is not a constant")
				case pkg == "fmt" && strings.HasPrefix(name, "Fprint") && len(n.Args) > 0:
					if w := types.TypeString(info.Types[n.Args[0]].Type, nil); w != "*bytes.Buffer" && w != "*strings.Builder" {
						add(n, "fmt."+name+" to a "+w)
					}
				}
			}
			return true
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].pos < out[j].pos })
	return slices.CompactFunc(out, func(a, b printUse) bool { return a == b })
}

// isTypeName says whether n names a type.
func isTypeName(info *types.Info, n *ast.SelectorExpr) bool {
	_, ok := info.Uses[n.Sel].(*types.TypeName)
	return ok
}

// testingRunner says whether n selects Run on a T, B or F (testing.M's
// Run starts the tests and names none).
func testingRunner(info *types.Info, n *ast.SelectorExpr) bool {
	sel := info.Selections[n]
	if sel == nil {
		return true
	}
	recv := sel.Recv()
	if p, ok := recv.(*types.Pointer); ok {
		recv = p.Elem()
	}
	if named, ok := recv.(*types.Named); ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "testing" {
		return named.Obj().Name() != "M"
	}
	return true
}

// onInterface says whether n selects a method of an interface or a type
// parameter: by the value's type, or by the method's own receiver (a
// struct embedding an interface promotes the interface's method).
func onInterface(info *types.Info, n *ast.SelectorExpr) bool {
	sel := info.Selections[n]
	if sel == nil {
		return false
	}
	recv := sel.Recv()
	if p, ok := recv.(*types.Pointer); ok {
		recv = p.Elem()
	}
	if _, ok := recv.(*types.TypeParam); ok || types.IsInterface(recv) {
		return true
	}
	if f, ok := sel.Obj().(*types.Func); ok {
		if r := f.Type().(*types.Signature).Recv(); r != nil {
			if _, ok := r.Type().(*types.TypeParam); ok || types.IsInterface(r.Type()) {
				return true
			}
		}
	}
	return false
}

// localPrint says whether n selects, on an interface or a type
// parameter (onInterface), a method that prints as testing's do: a
// variadic one ending in ...any, Output or Attr.
func localPrint(info *types.Info, n *ast.SelectorExpr) bool {
	sel := info.Selections[n]
	if sel == nil || !onInterface(info, n) {
		return false
	}
	if name := sel.Obj().Name(); name == "Output" || name == "Attr" {
		return true
	}
	sig, ok := sel.Obj().Type().(*types.Signature)
	if !ok || !sig.Variadic() {
		return false
	}
	last := sig.Params().At(sig.Params().Len() - 1).Type().(*types.Slice).Elem()
	return types.IsInterface(last) && last.Underlying().(*types.Interface).Empty()
}
