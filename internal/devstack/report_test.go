//go:build devstack

package devstack

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Every message these tests print goes through the helpers below: a
// test's failure, error, log and skip messages, and the package's notes
// on standard error. Each formats its message, with values other than
// strings, numbers of integer types, booleans, durations and times
// printed as JSON (so a number decoded from JSON prints as its digits,
// as the vault sent it), and replaces every form of a fixture value or
// test credential (fixtureForms) with internal/redact's mark before the
// message is printed. Checks and matches still see the original values:
// only what is printed is masked. TestPrintsGoThroughReport fails if
// the package prints any other way.

func fatalf(t testing.TB, format string, args ...any) {
	t.Helper()
	t.Fatal(maskOut(fmt.Sprintf(format, asJSON(args)...)))
}

func fatal(t testing.TB, args ...any) {
	t.Helper()
	t.Fatal(maskOut(sprintln(args)))
}

func errorf(t testing.TB, format string, args ...any) {
	t.Helper()
	t.Error(maskOut(fmt.Sprintf(format, asJSON(args)...)))
}

func logf(t testing.TB, format string, args ...any) {
	t.Helper()
	t.Log(maskOut(fmt.Sprintf(format, asJSON(args)...)))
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
	fmt.Fprint(os.Stderr, maskOut(fmt.Sprintf(format, asJSON(args)...)))
}

// sprintln formats args as t.Log does, without the final newline.
func sprintln(args []any) string {
	return strings.TrimSuffix(fmt.Sprintln(asJSON(args)...), "\n")
}

// maskOut replaces every form of a fixture value in s with the mark.
func maskOut(s string) string {
	out, _ := fixtureForms.Redact([]byte(s))
	return string(out)
}

// asJSON returns args with each value that is not printed as itself
// replaced with its JSON: a map, slice, array, struct or pointer (an
// MCP result, a vault body), and a floating-point number, which fmt
// prints in exponent form (13572468 as 1.3572468e+07). An error and a
// fmt.Stringer give their text; []byte stays as it is.
func asJSON(args []any) []any {
	out := make([]any, len(args))
	for i, a := range args {
		out[i] = a
		switch v := a.(type) {
		case nil, string, []byte, bool, time.Duration, time.Time, json.RawMessage:
			continue
		case error:
			out[i] = v.Error()
			continue
		case fmt.Stringer:
			out[i] = v.String()
			continue
		}
		switch reflect.ValueOf(a).Kind() {
		case reflect.Map, reflect.Slice, reflect.Array, reflect.Struct, reflect.Pointer, reflect.Interface,
			reflect.Float32, reflect.Float64:
			var b bytes.Buffer
			enc := json.NewEncoder(&b)
			enc.SetEscapeHTML(false)
			if enc.Encode(a) == nil {
				out[i] = strings.TrimSuffix(b.String(), "\n")
			}
		}
	}
	return out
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

// TestReportMasks: a fixture value, a test credential, and the test PIN
// as a JSON number (as an MCP result decodes it) come out masked through
// every helper, inside a string, a map and a []byte; the rest of the
// message is kept. It needs no dev stack.
func TestReportMasks(t *testing.T) {
	var pin any
	if err := json.Unmarshal([]byte(testPIN), &pin); err != nil {
		t.Fatal(err)
	}
	result := map[string]any{"value": proxyValue, "pin": pin, "note": "kept"}
	args := []any{"error " + askValue, result, []byte(testPassword), pin}
	c := &captured{}
	fatalf(c, "a %s, %v, %s, %v", args...)
	fatal(c, args...)
	errorf(c, "a %s, %v, %s, %v", args...)
	logf(c, "a %s, %v, %s, %v", args...)
	logln(c, args...)
	skip(c, args...)
	if len(c.out) != 6 {
		t.Fatalf("%d messages, want 6", len(c.out))
	}
	for i, s := range c.out {
		for _, v := range []string{askValue, proxyValue, testPassword, testPIN, "1.3572468e+07"} {
			if strings.Contains(s, v) {
				t.Errorf("message %d prints a fixture value (%d bytes)", i, len(v))
			}
		}
		if !strings.Contains(s, "kept") || !strings.Contains(s, "[REDACTED]") {
			t.Errorf("message %d: %d bytes, the rest kept: %v, a mark: %v", i, len(s),
				strings.Contains(s, "kept"), strings.Contains(s, "[REDACTED]"))
		}
	}
}

// TestPrintsGoThroughReport: no file of the package but this one calls
// a testing.TB's print methods, or writes to standard output or error,
// directly. It needs no dev stack.
func TestPrintsGoThroughReport(t *testing.T) {
	// t's print methods (m.t's and a.t's too, not fmt.Errorf), standard
	// output and error, and the print builtins.
	direct := regexp.MustCompile(`(^|[^A-Za-z0-9_])t\.(Fatal|Fatalf|Error|Errorf|Log|Logf|Skip|Skipf)\(|` +
		`os\.Std(err|out)|fmt\.Print|(^|[^A-Za-z0-9_.])print(ln)?\(`)
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range files {
		name := f.Name()
		if !strings.HasSuffix(name, ".go") || name == "report_test.go" {
			continue
		}
		n++
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(src), "\n") {
			if d := direct.FindString(line); d != "" {
				t.Errorf("%s:%d: %s directly, not through report_test.go's helpers", name, i+1, strings.TrimSpace(d))
			}
		}
	}
	if n == 0 {
		t.Fatal("no Go files read")
	}
}
