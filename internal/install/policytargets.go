package install

// The drop-in of vettid-policycheck.path that watches the resolved targets of
// the linked `.policy` files (AGENT-LINUX-RUNTIME §2, "The policy check").
// The allowed helper programs are a fixed list and are in the unit itself
// (PolicyCheckWatchText); the targets are found by the package check, so the
// set changes, and the drop-in is rewritten, then systemd reloaded, when it
// does (chosen; not in the spec: the spec names what is watched and not how
// the unit follows a set that changes).

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const (
	// PolicyCheckPathDropInDir is the drop-in folder of vettid-policycheck.path
	// and PolicyCheckTargetsFile the file in it.
	PolicyCheckPathDropInDir = PolicyCheckPathUnit + ".d"
	PolicyCheckTargetsFile   = "targets.conf"

	// maxPolicyTargets bounds the watches of the drop-in: more than the
	// package check records for a pairing (chosen; not in the spec).
	maxPolicyTargets = 2048
)

// unitPathValue is p as the value of PathChanged= in a unit file, and false
// for a path the unit file can't hold. Measured on systemd 255 to 259: the
// value is the rest of the line, so a space is plain; `%` is a specifier and
// is written `%%`; a backslash is plain, except as the last character of the
// line, which continues the line, so a path ending in one can't be written;
// leading or trailing white space is cut off, so a path with it can't be
// written either; a quote is plain text, not quoting.
func unitPathValue(p string) (string, bool) {
	if !path.IsAbs(p) || path.Clean(p) != p || p == "/" || strings.HasSuffix(p, `\`) || strings.TrimSpace(p) != p {
		return "", false
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}
	return strings.ReplaceAll(p, "%", "%%"), true
}

// PolicyCheckTargetsText is the drop-in's text for targets: one PathChanged=
// for each path the unit file can hold, in sorted order, once. The paths
// that can't be held are in skipped (they are not watched; chosen). With no
// target the text is "" and there is no drop-in.
func PolicyCheckTargetsText(targets []string) (text string, kept, skipped []string) {
	set := map[string]bool{}
	for _, t := range targets {
		if set[t] {
			continue
		}
		set[t] = true
		if _, ok := unitPathValue(t); ok && len(kept) < maxPolicyTargets {
			kept = append(kept, t)
		} else {
			skipped = append(skipped, t)
		}
	}
	sort.Strings(kept)
	sort.Strings(skipped)
	if len(kept) == 0 {
		return "", nil, skipped
	}
	var b strings.Builder
	b.WriteString("# Written by vettid-agent: the resolved targets of the linked .policy files.\n[Path]\n")
	for _, t := range kept {
		v, _ := unitPathValue(t)
		fmt.Fprintf(&b, "PathChanged=%s\n", v)
	}
	return b.String(), kept, skipped
}

// SyncPolicyTargets makes the drop-in say targets: a temporary file and a
// rename (root's, 0644), only if the text differs from the file that is
// there, and systemd is reloaded only then. With no target to watch the
// drop-in and its folder are removed. It says whether anything changed.
func (h Host) SyncPolicyTargets(targets []string) (changed bool, skipped []string, err error) {
	text, _, skipped := PolicyCheckTargetsText(targets)
	dir, file := UnitDir+"/"+PolicyCheckPathDropInDir, PolicyCheckTargetsFile
	cur, rerr := h.readRegular(filepath.Join(h.path(dir), file))
	switch {
	case errors.Is(rerr, fs.ErrNotExist):
		cur = nil
	case rerr != nil:
		return false, skipped, rerr
	}
	if text == "" {
		if cur == nil {
			return false, skipped, nil
		}
		if err := h.remove(dir, file); err != nil {
			return false, skipped, err
		}
		if err := os.Remove(h.path(dir)); err != nil && !errors.Is(err, fs.ErrNotExist) && !isNotEmpty(err) {
			return false, skipped, err
		}
		return true, skipped, h.run("systemctl", "daemon-reload")
	}
	if cur != nil && bytes.Equal(cur, []byte(text)) {
		return false, skipped, nil
	}
	if _, err := h.writeFile(dir, file, text); err != nil {
		return false, skipped, err
	}
	return true, skipped, h.run("systemctl", "daemon-reload")
}

// readRegular reads a regular file of at most 1 MiB; a link or another kind
// of file is an error (never followed).
func (h Host) readRegular(p string) ([]byte, error) {
	st, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return []byte("\x00not a regular file"), nil // differs from any text: rewritten
	}
	if st.Size() > 1<<20 {
		return []byte("\x00too large"), nil
	}
	return os.ReadFile(p)
}

func isNotEmpty(err error) bool {
	var pe *fs.PathError
	return errors.As(err, &pe) && strings.Contains(pe.Err.Error(), "not empty")
}
