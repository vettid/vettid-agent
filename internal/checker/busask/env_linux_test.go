//go:build linux

package busask

// Test helpers for the pass: folders, a clock that moves only when a pass
// waits, requests and results (as the checker package's own tests have).

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/checker"
	"github.com/vettid/vettid-agent/internal/polkitscan"
)

// fakeClock is CLOCK_BOOTTIME that moves only when a pass waits.
type fakeClock struct {
	ns     int64
	sleeps []int64
}

func (c *fakeClock) Now() (int64, error) { return c.ns, nil }
func (c *fakeClock) n() int64            { return c.ns }
func (c *fakeClock) Sleep(n int64)       { c.sleeps = append(c.sleeps, n); c.ns += n }
func (c *fakeClock) slept() (t int64) {
	for _, s := range c.sleeps {
		t += s
	}
	return
}

type env struct {
	t     *testing.T
	root  string
	chain checker.Chain
	polk  string
	clock *fakeClock
	cfg   checker.Config
	// sub is the folder below root that holds tmp, req, res and state ("x"
	// if empty).
	sub string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	root := t.TempDir()
	// Explicit modes: the account's umask may leave group write on them.
	for _, d := range []string{"", "x", "x/tmp", "x/req", "x/res", "x/state", "x/state/quarantine", "polk"} {
		p := filepath.Join(root, d)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ch := checker.Chain{Start: root, Rel: []string{"x"}, Owner: uint32(os.Geteuid())}
	e := &env{t: t, root: root, chain: ch, polk: filepath.Join(root, "polk"), clock: &fakeClock{ns: 1e12}}
	e.cfg = checker.Config{
		Chain:  ch,
		Member: func() (uint32, error) { return 1001, nil },
		Boot:   func() (string, error) { return "boot-1", nil },
		Clock:  e.clock,
		Wall:   time.Now,
		Inputs: checker.InputsUnder(e.polk),
		Groups: groupsClean{},
		// the scan of polkit's rules reads files of the test's own account
		RulesSource: &fileSource{},
	}
	return e
}

func (e *env) dir(name string) string {
	sub := e.sub
	if sub == "" {
		sub = "x"
	}
	return filepath.Join(e.root, sub, name)
}

func (e *env) fd(name string) int {
	e.t.Helper()
	fd, err := e.chain.Open(name)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { unix.Close(fd) })
	return fd
}

// request writes a request as the helper does: tmp, then rename.
func (e *env) request() string {
	e.t.Helper()
	id, _ := checker.NewID()
	if err := checker.WriteFileAt(e.fd("tmp"), "req-"+id, e.fd("req"), id, checker.RequestBody(id)); err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *env) result(id string) (checker.Result, bool) {
	e.t.Helper()
	b, err := os.ReadFile(filepath.Join(e.dir("res"), id))
	if err != nil {
		return checker.Result{}, false
	}
	r, err := checker.ParseResult(b)
	if err != nil {
		e.t.Fatalf("%s: %v", b, err)
	}
	return r, true
}

func (e *env) names(dir string) []string {
	ents, _ := os.ReadDir(e.dir(dir))
	var out []string
	for _, x := range ents {
		out = append(out, x.Name())
	}
	return out
}

func (e *env) rule(name, content string) string {
	e.t.Helper()
	p := filepath.Join(e.polk, "etc", "polkit-1", "rules.d", name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		e.t.Fatal(err)
	}
	return p
}

// fileSource reads the folders as they are, whoever owns the files (the
// tests don't run as root).
type fileSource struct{}

type fileFolder struct{ dir string }

func (s *fileSource) OpenDir(dir string) (polkitscan.Folder, error) {
	if _, err := os.Stat(dir); err != nil {
		return nil, polkitscan.ErrAbsent
	}
	return fileFolder{dir}, nil
}

func (f fileFolder) Names() ([]string, error) {
	ents, err := os.ReadDir(f.dir)
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out, err
}

func (f fileFolder) ReadFile(name string, max int) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(f.dir, name))
	if err != nil {
		return nil, errors.Join(polkitscan.ErrAbsent, err)
	}
	return asRules(b), nil
}

// asRules is what the scan reads of a file the tests wrote: a text that holds
// no rule stands for a rules file that only changes the digests, and is read as
// a comment, which the strict grammar passes.
func asRules(b []byte) []byte {
	if bytes.Contains(b, []byte("polkit.")) {
		return b
	}
	return []byte("// " + strings.ReplaceAll(string(b), "\n", " ") + "\n")
}

func (f fileFolder) Check() error { return nil }
func (f fileFolder) Close() error { return nil }

// settled keeps the record of a pass that long ago saw polkit's inputs as
// they are now, so the next pass need not wait.
func (e *env) settle() {
	e.t.Helper()
	e.cfg.Asker = checker.NoBusAsker{}
	checker.Run(e.cfg)
	e.clock.ns += 10e9
}

func rootTest(t *testing.T) {
	t.Helper()
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
}

// rootTempBase makes a temporary folder under /usr/local/libexec, when that
// folder is already root's and closed to group and others (the chain walk
// needs every level so); otherwise the test is skipped. No system folder is
// changed.
func rootTempBase(t *testing.T) string {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat("/usr/local/libexec", &st); err != nil || st.Uid != 0 || st.Mode&0o022 != 0 {
		t.Skip("/usr/local/libexec is not a root-only folder here")
	}
	base, err := os.MkdirTemp("/usr/local/libexec", "vettid-test-")
	if err != nil {
		t.Fatal(err)
	}
	return base
}

// rootEnv is an env whose folders are root's, walked from "/" as in
// production (every level above them is root's too).
func rootEnv(t *testing.T) *env {
	t.Helper()
	base := rootTempBase(t)
	t.Cleanup(func() { os.RemoveAll(base) })
	for _, d := range []string{"", "x", "x/tmp", "x/req", "x/res", "x/state", "x/state/quarantine", "polk"} {
		p := filepath.Join(base, d)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(p, 0o700)
	}
	e := &env{t: t, root: base, polk: filepath.Join(base, "polk"), clock: &fakeClock{ns: 1e12}}
	rel := strings.Split(strings.TrimPrefix(base, "/"), "/")
	e.chain = checker.Chain{Start: "/", Rel: append(rel, "x"), Owner: 0}
	e.cfg = checker.Config{
		Chain: e.chain, Member: func() (uint32, error) { return 1001, nil }, Boot: func() (string, error) { return "boot-1", nil },
		Clock: e.clock, Wall: time.Now, Inputs: checker.InputsUnder(e.polk), Groups: groupsClean{},
	}
	return e
}

// groupsClean is the scan of the groups the member holds, finding nothing:
// these tests are of the questions to logind and polkitd, and the scan has
// tests of its own (internal/checker).
type groupsClean struct{}

func (groupsClean) Scan(context.Context, uint32) (string, string) { return "", "" }
