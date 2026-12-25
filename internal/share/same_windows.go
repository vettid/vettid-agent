//go:build windows

package share

import "strings"

// SameFolder reports whether a and b name one share's folder: compared
// with case kept, the drive letter aside, as a run's cwd is judged
// against them (AGENT-PLAN §4.9 "A run in a member folder, Windows"): a
// folder that differs only in case is another folder in a folder that
// keeps case, and has its own record (chosen; not in the spec).
func SameFolder(a, b string) bool {
	if len(a) >= 2 && len(b) >= 2 && a[1] == ':' && b[1] == ':' {
		return strings.EqualFold(a[:1], b[:1]) && a[1:] == b[1:]
	}
	return a == b
}

// under reports whether child is a folder inside parent, at any depth,
// without regard to case: a share's walk reaches a folder inside it
// whatever its case.
func under(child, parent string) bool {
	p := strings.TrimSuffix(parent, `\`) + `\`
	return len(child) > len(p) && strings.EqualFold(child[:len(p)], p)
}
