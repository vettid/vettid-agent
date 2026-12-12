package files

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Each file is new: a name taken gets a numbered suffix and nothing is
// overwritten; a bad name or a relative folder is refused.
func TestWriteNew(t *testing.T) {
	dir := realDir(t)
	if err := os.WriteFile(filepath.Join(dir, "report.txt"), []byte("the member's own"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"report (1).txt", "report (2).txt"} {
		n, err := WriteNew(dir, "report.txt", []byte{byte('a' + i)})
		if err != nil || n != want {
			t.Fatalf("WriteNew: %q, %v; want %q", n, err, want)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "report.txt")); string(b) != "the member's own" {
		t.Errorf("the member's file was overwritten: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "report (2).txt")); string(b) != "b" {
		t.Errorf("report (2).txt: %q", b)
	}
	for in, want := range map[string]string{"noext": "noext (1)", ".hidden": ".hidden (1)", "a.tar.gz": "a.tar (1).gz"} {
		if got := suffixed(in, 1); got != want {
			t.Errorf("suffixed(%q): %q, want %q", in, got, want)
		}
	}
	if _, err := WriteNew(dir, "CON.txt", nil); !errors.Is(err, ErrName) {
		t.Errorf("a reserved name: %v", err)
	}
	if _, err := WriteNew("relative", "a.txt", nil); err == nil {
		t.Error("a relative folder: no error")
	}
}

// A name taken by a symbolic link (to a file elsewhere) is not written
// through: the link's target is unchanged and the file gets a suffix.
// A folder that is, or lies under, a link is refused.
func TestWriteNewLinks(t *testing.T) {
	dir := realDir(t)
	target := filepath.Join(realDir(t), "target")
	if err := os.WriteFile(target, []byte("elsewhere"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "out.txt")); err != nil {
		t.Skipf("symbolic links cannot be made here: %v", err)
	}
	n, err := WriteNew(dir, "out.txt", []byte("result"))
	if err != nil || n != "out (1).txt" {
		t.Errorf("a name taken by a link: %q, %v", n, err)
	}
	if b, _ := os.ReadFile(target); string(b) != "elsewhere" {
		t.Errorf("written through the link: %q", b)
	}
	link := filepath.Join(dir, "linkdir")
	if err := os.Symlink(realDir(t), link); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteNew(link, "a.txt", nil); !errors.Is(err, ErrLinkInPath) {
		t.Errorf("a folder that is a link: %v", err)
	}
	sub := filepath.Join(link, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteNew(sub, "a.txt", nil); !errors.Is(err, ErrLinkInPath) {
		t.Errorf("a folder under a link: %v", err)
	}
}

// realDir is a new temporary folder with any link in its path resolved
// (macOS's /var, a Windows short name).
func realDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// A folder that is not clean, or a file, is refused; when every numbered
// name is taken, or a numbered name is no longer a flat name (past 255
// bytes), nothing is written; a write that fails leaves no file.
func TestWriteNewRefusals(t *testing.T) {
	dir := realDir(t)
	if _, err := WriteNew(dir+string(filepath.Separator)+"x"+string(filepath.Separator)+"..", "a.txt", nil); err == nil {
		t.Error("a folder that is not clean: no error")
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteNew(file, "a.txt", nil); err == nil {
		t.Error("a file as the folder: no error")
	}

	full := realDir(t)
	for i := 0; i <= maxSuffix; i++ {
		if err := os.WriteFile(filepath.Join(full, suffixed("r.txt", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := WriteNew(full, "r.txt", []byte("x")); err == nil {
		t.Errorf("every numbered name taken: wrote %q", n)
	}
	if es, _ := os.ReadDir(full); len(es) != maxSuffix+1 {
		t.Errorf("%d files after the refusal, want %d", len(es), maxSuffix+1)
	}

	clean := realDir(t)
	failWrite = func() error { return errors.New("a test failure") }
	t.Cleanup(func() { failWrite = nil })
	if _, err := WriteNew(clean, "c.txt", []byte("part")); err == nil {
		t.Error("a failed write: no error")
	}
	failWrite = nil
	if es, _ := os.ReadDir(clean); len(es) != 0 {
		t.Errorf("a failed write left %d files", len(es))
	}

	long := strings.Repeat("n", 255)
	if err := os.WriteFile(filepath.Join(dir, long), nil, 0o600); err != nil {
		t.Skipf("a 255-byte name cannot be made here: %v", err)
	}
	if n, err := WriteNew(dir, long, nil); err == nil || !strings.Contains(err.Error(), "no free name") {
		t.Errorf("a numbered name past 255 bytes: %q, %v", n, err)
	}
}

// A relative folder that exists, and an existing folder written with a
// `..`, are refused as not clean absolute paths, and nothing is written.
func TestWriteNewNotCleanAbsolute(t *testing.T) {
	dir := realDir(t)
	t.Chdir(dir)
	if err := os.Mkdir("rel", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	sep := string(filepath.Separator)
	for _, f := range []string{"rel", dir + sep + "x" + sep + "..", dir + sep + "." + sep + "x"} {
		if _, err := WriteNew(f, "a.txt", []byte("a")); err == nil || !strings.Contains(err.Error(), "not a clean absolute path") {
			t.Errorf("%q: %v", f, err)
		}
	}
	for _, d := range []string{dir, filepath.Join(dir, "rel"), filepath.Join(dir, "x")} {
		if _, err := os.Stat(filepath.Join(d, "a.txt")); err == nil {
			t.Errorf("written into %s", d)
		}
	}
}

// The last numbered name is used when every other is taken.
func TestWriteNewLastSuffix(t *testing.T) {
	dir := realDir(t)
	for i := 0; i < maxSuffix; i++ {
		if err := os.WriteFile(filepath.Join(dir, suffixed("r.txt", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := WriteNew(dir, "r.txt", []byte("x")); err != nil || n != "r (99).txt" {
		t.Errorf("WriteNew: %q, %v", n, err)
	}
}
