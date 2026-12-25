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
	if err := adminOnlyTree(root); err != nil {
		// A file owned by the account that installed git is refused too:
		// its owner can change its access without elevation. An
		// administrator fixes that once (chosen; not in the spec).
		return fmt.Errorf("%w: git's installation at %s: %w. An administrator can make Administrators the owner of the whole installation with: icacls \"%s\" /setowner *S-1-5-32-544 /T",
			ErrNotProtected, root, err, root)
	}
	return nil
}

// adminOnlyTree is run.AdminOnlyTree, replaced by tests.
var adminOnlyTree = run.AdminOnlyTree
