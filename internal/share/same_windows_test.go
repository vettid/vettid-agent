//go:build windows

package share

import (
	"errors"
	"testing"
)

// A folder's record is found with case kept, the drive letter aside: a
// share of PROJ after proj is a record of its own, read-only as asked,
// and proj's keeps its write; nesting is still judged without case.
func TestBeginCaseKept(t *testing.T) {
	dir := t.TempDir()
	if _, err := Begin(dir, `C:\m\proj`, true, false); err != nil {
		t.Fatal(err)
	}
	if err := Finish(dir, `C:\m\proj`, true, false); err != nil {
		t.Fatal(err)
	}
	prior, err := Begin(dir, `C:\m\PROJ`, false, false)
	if err != nil || prior.State != "" {
		t.Fatalf("PROJ after proj: %+v %v, want no prior record", prior, err)
	}
	if err := Finish(dir, `C:\m\PROJ`, false, false); err != nil {
		t.Fatal(err)
	}
	rs := mustLoad(t, dir)
	if len(rs) != 2 || rs[0].Folder != `C:\m\proj` || !rs[0].Write || rs[1].Folder != `C:\m\PROJ` || rs[1].Write || rs[1].State != Final {
		t.Fatalf("records: %+v", rs)
	}
	// The drive letter's case doesn't matter.
	if prior, err := Begin(dir, `c:\m\proj`, false, false); err != nil || prior.Folder != `C:\m\proj` {
		t.Errorf("c:\\m\\proj: %+v %v, want proj's record", prior, err)
	}
	if len(mustLoad(t, dir)) != 2 {
		t.Errorf("records: %+v", mustLoad(t, dir))
	}
	// Nesting, without case.
	var ne *NestedError
	if _, err := Begin(dir, `C:\M\Proj\sub`, false, false); !errors.As(err, &ne) || !ne.Inside {
		t.Errorf("inside, another case: %v", err)
	}
	if _, err := Begin(dir, `C:\M`, false, false); !errors.As(err, &ne) || ne.Inside {
		t.Errorf("holding, another case: %v", err)
	}
	// A record read back holds both; a record naming one folder twice,
	// but for its drive letter's case, is not of its form.
	if _, err := Parse([]byte(`{"shares":[{"folder":"C:\\a","write":true,"state":"final"},{"folder":"C:\\A","write":false,"state":"final"}]}`)); err != nil {
		t.Errorf("two folders by case: %v", err)
	}
	if _, err := Parse([]byte(`{"shares":[{"folder":"C:\\a","write":true,"state":"final"},{"folder":"c:\\a","write":false,"state":"final"}]}`)); !errors.Is(err, ErrBadRecord) {
		t.Errorf("one folder twice: %v", err)
	}
}

func TestSameFolder(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{`C:\a\b`, `C:\a\b`, true},
		{`C:\a\b`, `c:\a\b`, true},
		{`C:\a\b`, `C:\A\b`, false},
		{`C:\a\b`, `C:\a\B`, false},
		{`C:\a`, `D:\a`, false},
		{`\\s\x\a`, `\\s\x\a`, true},
		{`\\s\x\a`, `\\S\x\a`, false},
		{``, ``, true},
		{`C`, `c`, false},
	} {
		if got := SameFolder(c.a, c.b); got != c.want {
			t.Errorf("SameFolder(%q, %q) = %v", c.a, c.b, got)
		}
	}
}
