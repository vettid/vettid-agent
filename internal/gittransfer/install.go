package gittransfer

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/vettid/vettid-agent/internal/run"
)

// ErrNotProtected is git_not_protected: git's installation, or a part of
// it, is one an account other than an administrator's can change, or its
// layout is not one this check knows. Nothing is sent.
var ErrNotProtected = errors.New("git_not_protected")

// Root is git's installation root for the program a git entry pins:
// the launcher <root>\cmd\git.exe of Git for Windows, and nothing else
// (AGENT-PLAN §4.9 "Which git"). Any other place is refused, so that a
// root too small for the installation is never checked in its stead.
// program must be a clean absolute path.
func Root(program string) (string, error) {
	if !filepath.IsAbs(program) || filepath.Clean(program) != program {
		return "", fmt.Errorf("%w: %q is not a clean absolute path", ErrNotProtected, program)
	}
	dir := filepath.Dir(program)
	if !asciiEqualFold(filepath.Base(program), "git.exe") || !asciiEqualFold(filepath.Base(dir), "cmd") {
		return "", fmt.Errorf("%w: %s is not Git for Windows' launcher, <root>\\cmd\\git.exe", ErrNotProtected, program)
	}
	return filepath.Dir(dir), nil
}

// asciiEqualFold compares a and b with ASCII letters without case and no
// other folding: the long s and the Kelvin sign are not s and k.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// CheckInstallation applies the separate-account mode's admin-only rule
// to git's whole installation, with no exception for a pinned path: the
// root and every folder and file below it, and each folder above the
// root (AGENT-PLAN §4.9 "Git transfers", "Which git"). A git in the
// member's profile, or anywhere the member can write, is refused. It
// runs before the vault is asked and again when the run starts. ctx's
// end stops the check, with ctx's error: never a pass, and not
// ErrNotProtected.
func CheckInstallation(ctx context.Context, program string) error {
	root, err := Root(program)
	if err != nil {
		return err
	}
	if err := adminOnlyTree(ctx, root, installerFile); err != nil {
		if ctx.Err() != nil {
			return err
		}
		var te *run.TreeError
		if !errors.As(err, &te) {
			return fmt.Errorf("%w: git's installation at %s: %w", ErrNotProtected, root, err)
		}
		// The entries refused are named, the first in the message and the
		// rest in the error (te) for the connector's log. A file owned by
		// the account that installed git is refused like any other: its
		// owner can change its access without elevation. The command is
		// for one entry, with /L so that a link itself is changed and
		// never what it points to (chosen; not in the spec).
		first := te.Refused[0]
		return &treeRefused{te: te, msg: fmt.Sprintf("%v: %d entries of git's installation at %s can be changed by an account other than an administrator's; the first is %s, which %v. Only if such an entry is one of the installation's own files, owned by the account that installed git, an administrator can give it to Administrators, one entry at a time: icacls \"%s\" /setowner *S-1-5-32-544 /L",
			ErrNotProtected, te.Count, root, first.Path, first.Err, first.Path)}
	}
	return nil
}

// treeRefused is git_not_protected for refused entries: its text names
// the first and the fix, and it wraps the tree's error, whose Refused
// lists them for the connector's log.
type treeRefused struct {
	te  *run.TreeError
	msg string
}

func (e *treeRefused) Error() string   { return e.msg }
func (e *treeRefused) Unwrap() []error { return []error{ErrNotProtected, e.te} }

// installerFiles are the five files the Git for Windows installer
// leaves under etc with the installing account as owner; git doesn't
// read them, so an entry of one of these names without the directory
// attribute is passed by, never opened (AGENT-PLAN 0.1.48 §4.9 "Which
// git"; the attribute is run.AdminOnlyTree's). Exact paths under the
// root, ASCII letters compared without case.
var installerFiles = []string{`etc\hosts`, `etc\mtab`, `etc\networks`, `etc\protocols`, `etc\services`}

func installerFile(rel string) bool {
	for _, f := range installerFiles {
		if asciiEqualFold(rel, filepath.FromSlash(strings.ReplaceAll(f, `\`, "/"))) {
			return true
		}
	}
	return false
}

// adminOnlyTree is run.AdminOnlyTree, replaced by tests.
var adminOnlyTree = run.AdminOnlyTree
