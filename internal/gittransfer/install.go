package gittransfer

import (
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

// layoutDirs are the folders of a Git for Windows installation that hold
// git.exe itself under its root: the 64-bit, 32-bit and ARM64 builds.
var layoutDirs = []string{"ucrt64", "mingw64", "clangarm64"}

// Root is git's installation root for the program a git entry pins. On
// Git for Windows the pinned program is a launcher at the root's cmd or
// bin folder (<root>\cmd\git.exe, <root>\bin\git.exe), or git.exe itself
// at <root>\<ucrt64, mingw64 or clangarm64>\bin\git.exe. Any other place
// is not a layout this check knows, and is refused (chosen; not in the
// spec). program must be a clean absolute path.
func Root(program string) (string, error) {
	if !filepath.IsAbs(program) || filepath.Clean(program) != program {
		return "", fmt.Errorf("%w: %q is not a clean absolute path", ErrNotProtected, program)
	}
	if !strings.EqualFold(filepath.Base(program), "git.exe") {
		return "", fmt.Errorf("%w: %s is not git.exe", ErrNotProtected, program)
	}
	dir := filepath.Dir(program)
	up := filepath.Dir(dir)
	switch name := strings.ToLower(filepath.Base(dir)); {
	case name == "cmd":
		return up, nil
	case name == "bin":
		for _, l := range layoutDirs {
			if strings.EqualFold(filepath.Base(up), l) {
				return filepath.Dir(up), nil
			}
		}
		return up, nil
	}
	return "", fmt.Errorf("%w: %s is not in a Git for Windows layout (<root>\\cmd, <root>\\bin or <root>\\%s\\bin)", ErrNotProtected, program, strings.Join(layoutDirs, "|"))
}

// CheckInstallation applies the separate-account mode's admin-only rule
// to git's whole installation, with no exception for a pinned path: the
// root and every folder and file below it, and each folder above the
// root (AGENT-PLAN §4.9 "Git transfers", "Which git"). A git in the
// member's profile, or anywhere the member can write, is refused. It
// runs before the vault is asked and again when the run starts.
func CheckInstallation(program string) error {
	root, err := Root(program)
	if err != nil {
		return err
	}
	if err := adminOnlyTree(root, installerFile); err != nil {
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
		return &treeRefused{te: te, msg: fmt.Sprintf("%v: %d entries of git's installation at %s can be changed by an account other than an administrator's; the first is %s, which %v. If such an entry is owned by the account that installed git, an administrator can give it to Administrators, one entry at a time: icacls \"%s\" /setowner *S-1-5-32-544 /L",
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
// read them, so they are not checked (AGENT-PLAN 0.1.48 §4.9 "Which
// git"). Exact paths under the root, compared without case.
var installerFiles = []string{`etc\hosts`, `etc\mtab`, `etc\networks`, `etc\protocols`, `etc\services`}

func installerFile(rel string) bool {
	for _, f := range installerFiles {
		if strings.EqualFold(rel, filepath.FromSlash(strings.ReplaceAll(f, `\`, "/"))) {
			return true
		}
	}
	return false
}

// adminOnlyTree is run.AdminOnlyTree, replaced by tests.
var adminOnlyTree = run.AdminOnlyTree
