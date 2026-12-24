//go:build devstack

package devstack

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/build"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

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
//     body) becomes its JSON with each string and number masked, a
//     number written as its digits (fmt would print 13572468 decoded
//     from JSON as 1.3572468e+07); a value with no JSON gives a
//     placeholder;
//   - a floating-point number stays a number, for %f and %d, unless its
//     digits are a fixture's;
//   - anything else (integers, booleans, durations, times) stays as it
//     is, for the mask over the message.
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
	case float64:
		return safeFloat(v)
	case float32:
		return safeFloat(float64(v))
	case error:
		return maskOut(v.Error())
	case fmt.Stringer:
		return maskOut(v.String())
	}
	switch reflect.ValueOf(a).Kind() {
	case reflect.Map, reflect.Slice, reflect.Array, reflect.Struct, reflect.Pointer, reflect.Interface:
		b, err := json.Marshal(a)
		if err != nil {
			return fmt.Sprintf("(a %T with no JSON)", a)
		}
		return safeJSON(b, a)
	}
	return a
}

// safeFloat is f, or the mark if f is a whole number whose digits hold a
// form of a fixture value.
func safeFloat(f float64) any {
	if f == math.Trunc(f) && math.Abs(f) < 1e18 && holdsForm([]byte(strconv.FormatFloat(f, 'f', -1, 64)), fixtureForms) {
		return redact.Mark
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

func maskLeaves(v any) any {
	switch v := v.(type) {
	case string:
		return maskOut(v)
	case json.Number:
		if holdsForm([]byte(v), fixtureForms) {
			return redact.Mark
		}
		return v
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
// (with the devstack tag) and fails on any use, called or not and on any
// receiver, of testing's print methods (Log, Logf, Error, Errorf, Fatal,
// Fatalf, Skip, Skipf), of Output and Attr, and of Run with a name that
// is not a constant; on any use of package log, of os.Stdout, os.Stderr
// and os.NewFile, of fmt.Print*, and of the print builtins; on panic with
// a value that is not a constant; and on fmt.Fprint* to anything but a
// *bytes.Buffer or *strings.Builder. It needs no dev stack, but runs `go
// list` for the export data of the package's imports.
func TestPrintsGoThroughReport(t *testing.T) {
	ctx := build.Default
	ctx.BuildTags = append(ctx.BuildTags, "devstack")
	bp, err := ctx.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, name := range append(append([]string(nil), bp.GoFiles...), bp.TestGoFiles...) {
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	imp := exportImporter(t, fset, ".")
	info := newInfo()
	if _, err := (&types.Config{Importer: imp}).Check(bp.ImportPath, fset, files, info); err != nil {
		t.Fatalf("type-checking the package: %v", err)
	}
	if len(files) < 5 {
		t.Fatalf("%d files read", len(files))
	}
	for _, f := range printsOutside(fset, files, info, "report_test.go") {
		t.Errorf("%s, not through report_test.go's helpers", f)
	}
}

// TestPrintsGuardFinds: the check above finds each way of printing it is
// meant to refuse, and nothing in code that only formats. It needs no
// dev stack.
func TestPrintsGuardFinds(t *testing.T) {
	const src = `package probe

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"strings"
	"testing"
)

func refused(t *testing.T, tb testing.TB, v any, name string) {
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
}
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "probe.go", src, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	imp := exportImporter(t, fset, "bytes", "fmt", "log", "os", "strings", "testing")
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
// -export` gives for pkgs' imports, their tests' included.
func exportImporter(t *testing.T, fset *token.FileSet, pkgs ...string) types.Importer {
	t.Helper()
	args := append([]string{"list", "-test", "-export", "-deps", "-tags", "devstack", "-f", "{{.ImportPath}}\t{{.Export}}"}, pkgs...)
	out, err := exec.Command("go", args...).Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	exports := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if path, file, ok := strings.Cut(line, "\t"); ok && file != "" {
			exports[path] = file
		}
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
	constant := func(e ast.Expr) bool { return info.Types[e].Value != nil }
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
	for _, f := range files {
		if filepath.Base(fset.Position(f.Pos()).Filename) == skip {
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				switch pkg, name := pkgFunc(n); {
				case pkg == "method testing" && testingPrints[name]:
					add(n, "testing's "+name)
				case pkg == "log":
					add(n, "log."+name)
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
				case pkg == "method testing" && name == "Run" && len(n.Args) == 2 && !constant(n.Args[0]):
					add(n, "testing's Run with a name that is not a constant")
				}
			}
			return true
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].pos < out[j].pos })
	return out
}
