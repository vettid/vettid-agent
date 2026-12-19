package install

// Writing and removing the checker's units and tmpfiles.d files
// (AGENT-LINUX-CHECKER §2, §9 "Uninstall"). The caller holds the
// installer's own lock: two installs or uninstalls at once are not
// guarded here.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/checker"
)

// Host is the computer the files are written to. The zero value is the
// real one; tests give a Root and a Run.
type Host struct {
	// Root is put in front of every folder (UnitDir, TmpfilesDir and the
	// /run folders); "" is the real root. The text of the units and files
	// is not changed by it.
	Root string
	// Run runs a command (systemctl or systemd-tmpfiles) and gives its
	// error; nil runs the real one, found in a fixed list of folders.
	Run func(name string, args ...string) error
}

func (h Host) path(p string) string { return filepath.Join(h.Root, p) }

func (h Host) run(name string, args ...string) error {
	if h.Run != nil {
		return h.Run(name, args...)
	}
	for _, d := range []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"} {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			// A clean environment: the command is root's, its input is no
			// one else's.
			c := exec.Command(p, args...)
			c.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
			if out, err := c.CombinedOutput(); err != nil {
				return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
			}
			return nil
		}
	}
	return fmt.Errorf("%s not found", name)
}

// writeFile writes a root-readable file through a temporary file and a
// rename, so a reader never sees half of it.
func (h Host) writeFile(dir, name, text string) error {
	d := h.path(dir)
	if err := os.MkdirAll(d, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(d, "."+name+".tmp-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if _, err := f.WriteString(text); err != nil {
		return err
	}
	if err := f.Chmod(0o644); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(d, name)); err != nil {
		return err
	}
	ok = true
	return nil
}

func (h Host) exists(dir, name string) bool {
	_, err := os.Lstat(filepath.Join(h.path(dir), name))
	return err == nil
}

// AddChecker writes pairing n's checker units and tmpfiles.d file, and the
// shared policy-check ones (the same text each time, so the first install
// adds them and the others leave them as they are), makes the /run folders
// with systemd-tmpfiles, and then enables the path units and starts them
// (§2: "install runs systemd-tmpfiles --create on its own file once", and
// the folders exist before the path units start).
//
// vettid-agent-polkitcheck.service, which the policy-check path unit
// starts, is the policy-check oneshot's (not written here); until it is
// there that path unit is enabled and not started (chosen; not in the
// spec: a path unit whose target is missing fails to start). A failure
// leaves what was written; RemoveChecker takes it away.
func AddChecker(h Host, n string) error {
	if !channel.ValidName(n) {
		return errors.New("not a valid pairing name")
	}
	for _, f := range []struct{ dir, name, text string }{
		{TmpfilesDir, CheckerSharedTmpfiles, CheckerSharedTmpfilesText()},
		{TmpfilesDir, PolicyCheckTmpfiles, PolicyCheckTmpfilesText()},
		{TmpfilesDir, CheckerTmpfiles(n), CheckerTmpfilesText(n)},
		{UnitDir, CheckerServiceUnit(n), CheckerServiceText(n)},
		{UnitDir, CheckerPathUnit(n), CheckerPathText(n)},
		{UnitDir, PolicyCheckReqPathUnit, PolicyCheckReqPathText()},
	} {
		if err := h.writeFile(f.dir, f.name, f.text); err != nil {
			return fmt.Errorf("writing %s: %w", f.name, err)
		}
	}
	// The shared file first: the parent of the pairing's folders.
	if err := h.run("systemd-tmpfiles", "--create", "--",
		filepath.Join(TmpfilesDir, CheckerSharedTmpfiles), filepath.Join(TmpfilesDir, PolicyCheckTmpfiles), filepath.Join(TmpfilesDir, CheckerTmpfiles(n))); err != nil {
		return fmt.Errorf("making the folders: %w", err)
	}
	if err := h.run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := h.run("systemctl", "enable", "--", CheckerPathUnit(n), PolicyCheckReqPathUnit); err != nil {
		return err
	}
	start := []string{CheckerPathUnit(n)}
	if h.exists(UnitDir, PolicyCheckServiceUnit) {
		start = append(start, PolicyCheckReqPathUnit)
	}
	return h.run("systemctl", append([]string{"start", "--"}, start...)...)
}

// pairingsLeft says whether a pairing other than n has checker files: a
// unit or a tmpfiles.d file named vettid-checker-<m>.(service|path|conf).
func (h Host) pairingsLeft(n string) (bool, error) {
	for _, dir := range []string{UnitDir, TmpfilesDir} {
		ents, err := os.ReadDir(h.path(dir))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		for _, e := range ents {
			name := e.Name()
			rest, ok := strings.CutPrefix(name, "vettid-checker-")
			if !ok {
				continue
			}
			m := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(rest, ".service"), ".path"), ".conf")
			if m != rest && m != "" && m != n {
				return true, nil
			}
		}
	}
	return false, nil
}

// stopAndDisable stops and disables a unit if its file is there.
func (h Host) stopAndDisable(units ...string) error {
	var have []string
	for _, u := range units {
		if h.exists(UnitDir, u) {
			have = append(have, u)
		}
	}
	if len(have) == 0 {
		return nil
	}
	// Stopped before the files go: a unit left running with no file would
	// keep serving.
	if err := h.run("systemctl", append([]string{"stop", "--"}, have...)...); err != nil {
		return err
	}
	for _, u := range have {
		if strings.HasSuffix(u, ".path") {
			if err := h.run("systemctl", "disable", "--", u); err != nil {
				return err
			}
		}
	}
	return nil
}

func (h Host) remove(dir, name string) error {
	if err := os.Remove(filepath.Join(h.path(dir), name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// RemoveChecker removes pairing n's checker units, tmpfiles.d file and
// /run folder, and, when no other pairing has checker files, the shared
// policy-check units, files and folders and the parent /run/vettid-checker
// (§2, §9 "Uninstall"). It is safe to run again after a failure. A unit
// that can't be stopped stops it before anything of that unit is removed.
func RemoveChecker(h Host, n string) error {
	if !channel.ValidName(n) {
		return errors.New("not a valid pairing name")
	}
	if err := h.stopAndDisable(CheckerPathUnit(n), CheckerServiceUnit(n)); err != nil {
		return err
	}
	for _, f := range []struct{ dir, name string }{
		{UnitDir, CheckerPathUnit(n)}, {UnitDir, CheckerServiceUnit(n)}, {TmpfilesDir, CheckerTmpfiles(n)},
	} {
		if err := h.remove(f.dir, f.name); err != nil {
			return err
		}
	}
	if err := os.RemoveAll(h.path(checker.Dir(n))); err != nil {
		return err
	}
	last, err := h.pairingsLeft(n)
	if err != nil {
		return err
	}
	if !last {
		if err := h.stopAndDisable(PolicyCheckReqPathUnit); err != nil {
			return err
		}
		for _, f := range []struct{ dir, name string }{
			{UnitDir, PolicyCheckReqPathUnit}, {TmpfilesDir, PolicyCheckTmpfiles}, {TmpfilesDir, CheckerSharedTmpfiles},
		} {
			if err := h.remove(f.dir, f.name); err != nil {
				return err
			}
		}
		if err := os.RemoveAll(h.path(PolicyCheckDir)); err != nil {
			return err
		}
		// Only when empty: a folder of a pairing left with no files stays.
		if ents, err := os.ReadDir(h.path(checker.BaseDir)); err == nil && len(ents) == 0 {
			if err := os.Remove(h.path(checker.BaseDir)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return h.run("systemctl", "daemon-reload")
}
