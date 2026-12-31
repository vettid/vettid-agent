package install

// Writing and removing the checker's units and tmpfiles.d files
// (AGENT-LINUX-CHECKER §2, §9 "Uninstall"). These are library functions for
// the Linux installer, which does not call them yet.
//
// The caller must hold the installer's lock, around every add and every
// remove: nothing here guards two at once, and an add for one pairing
// racing the last remove of another would drop the shared files the added
// pairing needs.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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
	// Out runs a command and gives its output; nil runs the real one where
	// Run is nil, and gives no output where Run is a test's.
	Out func(name string, args ...string) ([]byte, error)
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

// output is the standard output of a command.
func (h Host) output(name string, args ...string) ([]byte, error) {
	if h.Out != nil {
		return h.Out(name, args...)
	}
	if h.Run != nil {
		return nil, nil
	}
	for _, d := range []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"} {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			c := exec.Command(p, args...)
			c.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
			out, err := c.Output()
			if err != nil {
				return nil, fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
			}
			return out, nil
		}
	}
	return nil, fmt.Errorf("%s not found", name)
}

// loadedWatchUnits are the instances of the watch template that systemd has
// loaded, whether enabled or not, listed or not: an instance started by hand
// is neither in a .wants folder nor in this build's list, and runs.
func (h Host) loadedWatchUnits() ([]string, error) {
	out, err := h.output("systemctl", "list-units", "--all", "--plain", "--no-legend", "--no-pager", PolicyCheckWatchPrefix+"*")
	if err != nil {
		return nil, err
	}
	var units []string
	for _, ln := range strings.Split(string(out), "\n") {
		f := strings.Fields(ln)
		if len(f) > 0 && strings.HasPrefix(f[0], PolicyCheckWatchPrefix) && strings.HasSuffix(f[0], ".path") {
			units = append(units, f[0])
		}
	}
	return units, nil
}

// writeFile writes a root-readable file through a temporary file and a
// rename, so a reader never sees half of it, and a link at the destination
// is replaced, never followed. It says whether the destination was a link
// (a unit masked with a link to /dev/null, say): the file of the spec's
// text takes its place, since a foreign unit file is never kept (chosen;
// not in the spec).
func (h Host) writeFile(dir, name, text string) (wasLink bool, err error) {
	d := h.path(dir)
	if err := os.MkdirAll(d, 0o755); err != nil {
		return false, err
	}
	if st, err := os.Lstat(filepath.Join(d, name)); err == nil {
		wasLink = st.Mode()&fs.ModeSymlink != 0
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	f, err := os.CreateTemp(d, "."+name+".tmp-")
	if err != nil {
		return false, err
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
		return false, err
	}
	if err := f.Chmod(0o644); err != nil {
		return false, err
	}
	if err := f.Sync(); err != nil {
		return false, err
	}
	if err := f.Close(); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, filepath.Join(d, name)); err != nil {
		return false, err
	}
	ok = true
	// The rename is made durable: a crash after it can't bring the old file
	// back beside a newer one. The file is in place by now, so a failure here
	// still says whether a link was replaced.
	df, err := os.Open(d)
	if err != nil {
		return wasLink, err
	}
	err = df.Sync()
	df.Close()
	if err != nil {
		return wasLink, err
	}
	return wasLink, nil
}

// AddChecker writes pairing n's checker units and tmpfiles.d file, and the
// shared files: the tmpfiles.d files and the policy-check units (the same
// text each time, so the first install adds them and the others leave them
// as they are). It makes the /run folders with systemd-tmpfiles, and then
// enables the request watches, the instances of the policy-check watch
// template and the timer, starts the watches (§2: "install runs
// systemd-tmpfiles --create on its own file once", and the folders exist
// before the path units start), takes away the single path unit of earlier
// builds and any instance this build's list does not have, stops a pass of an
// earlier build that is running, starts one pass of the policy-check service
// without waiting for it, and then starts the timer. A failure leaves what was written;
// RemoveChecker takes it away.
//
// A destination that is a link (an administrator's mask of a unit, a link
// to /dev/null) is replaced by the file of the spec's text, and its path is
// in replaced, for the installer to tell the administrator (chosen; not in
// the spec: a foreign unit file is never kept, and refusing would leave the
// pairing without its check).
func AddChecker(h Host, n string) (replaced []string, err error) {
	if !channel.ValidName(n) {
		return nil, errors.New("not a valid pairing name")
	}
	watches, err := PolicyCheckWatchUnits()
	if err != nil {
		return nil, err
	}
	for _, f := range []struct{ dir, name, text string }{
		{TmpfilesDir, CheckerSharedTmpfiles, CheckerSharedTmpfilesText()},
		{TmpfilesDir, PolicyCheckTmpfiles, PolicyCheckTmpfilesText()},
		{TmpfilesDir, CheckerTmpfiles(n), CheckerTmpfilesText(n)},
		{UnitDir, CheckerServiceUnit(n), CheckerServiceText(n)},
		{UnitDir, CheckerPathUnit(n), CheckerPathText(n)},
		{UnitDir, PolicyCheckServiceUnit, PolicyCheckServiceText()},
		{UnitDir, PolicyCheckWatchTemplate, PolicyCheckWatchText()},
		{UnitDir, PolicyCheckReqPathUnit, PolicyCheckReqPathText()},
		{UnitDir, PolicyCheckTimerUnit, PolicyCheckTimerText()},
	} {
		link, err := h.writeFile(f.dir, f.name, f.text)
		if link {
			replaced = append(replaced, filepath.Join(f.dir, f.name))
		}
		if err != nil {
			return replaced, fmt.Errorf("writing %s: %w", f.name, err)
		}
	}
	// The shared file first: the parent of the pairing's folders.
	if err := h.run("systemd-tmpfiles", "--create", "--",
		filepath.Join(TmpfilesDir, CheckerSharedTmpfiles), filepath.Join(TmpfilesDir, PolicyCheckTmpfiles), filepath.Join(TmpfilesDir, CheckerTmpfiles(n))); err != nil {
		return replaced, fmt.Errorf("making the folders: %w", err)
	}
	if err := h.run("systemctl", "daemon-reload"); err != nil {
		return replaced, err
	}
	// A host that ran an earlier build has the service in multi-user.target.wants;
	// the service is started by the timer and the paths, never enabled.
	if err := h.disablePath(PolicyCheckServiceUnit, "multi-user.target"); err != nil {
		return replaced, err
	}
	if err := h.run("systemctl", "enable", "--", CheckerPathUnit(n)); err != nil {
		return replaced, err
	}
	// The watches are enabled and started before the single unit of earlier
	// builds goes (an upgrade), and the pass is started after it, so that no
	// change falls between them (RUNTIME §2; CHECKER §3.6).
	if err := h.run("systemctl", append([]string{"enable", "--", PolicyCheckTimerUnit, PolicyCheckReqPathUnit}, watches...)...); err != nil {
		return replaced, err
	}
	if err := h.run("systemctl", "start", "--", CheckerPathUnit(n)); err != nil {
		return replaced, err
	}
	if err := h.run("systemctl", append([]string{"start", "--", PolicyCheckReqPathUnit}, watches...)...); err != nil {
		return replaced, err
	}
	if err := h.removeLegacyWatch(); err != nil {
		return replaced, err
	}
	// The instances of an earlier build's list that this build has not are
	// taken away now that the new ones run (chosen; not in the spec).
	if err := h.removeObsoleteWatches(watches); err != nil {
		return replaced, err
	}
	// A pass of an earlier build that is still running is stopped first:
	// starting a unit that is activating joins the old process, with the old
	// binary and the old list (chosen; not in the spec). The pass is then
	// started by install without waiting for it (CHECKER §3.6), and then the
	// timer, which repeats it after 24 hours of running time.
	if err := h.stopUnit(PolicyCheckServiceUnit); err != nil {
		return replaced, err
	}
	if err := h.run("systemctl", "start", "--no-block", "--", PolicyCheckServiceUnit); err != nil {
		return replaced, err
	}
	return replaced, h.run("systemctl", "start", "--", PolicyCheckTimerUnit)
}

// removeLegacyWatch stops and removes vettid-policycheck.path, the one path
// unit of builds up to 0.1.20 (an upgrade's), whatever its state: stopped and
// disabled, then its file removed, with a daemon-reload after. Nothing is done
// where no such unit or link is there.
func (h Host) removeLegacyWatch() error {
	_, err := os.Lstat(filepath.Join(h.path(UnitDir), PolicyCheckPathUnit))
	_, werr := os.Lstat(filepath.Join(h.path(UnitDir), "paths.target.wants", PolicyCheckPathUnit))
	if errors.Is(err, fs.ErrNotExist) && errors.Is(werr, fs.ErrNotExist) {
		return nil
	}
	if err := h.stopUnit(PolicyCheckPathUnit); err != nil {
		return err
	}
	if err := h.disablePath(PolicyCheckPathUnit, "paths.target"); err != nil {
		return err
	}
	if err := h.remove(UnitDir, PolicyCheckPathUnit); err != nil {
		return err
	}
	return h.run("systemctl", "daemon-reload")
}

// removeObsoleteWatches stops and disables the enabled instances of the watch
// template that are not in keep, this build's list.
func (h Host) removeObsoleteWatches(keep []string) error {
	on, err := h.watchUnitsOnDisk()
	if err != nil {
		return err
	}
	for _, u := range on {
		if slices.Contains(keep, u) {
			continue
		}
		if err := h.stopUnit(u); err != nil {
			return err
		}
		if err := h.disablePath(u, "paths.target"); err != nil {
			return err
		}
	}
	return nil
}

// watchUnitsOnDisk are the instances of the watch template that are enabled
// (a link in paths.target.wants), whether or not this build's list has them:
// an uninstall stops and disables those too.
func (h Host) watchUnitsOnDisk() ([]string, error) {
	ents, err := os.ReadDir(filepath.Join(h.path(UnitDir), "paths.target.wants"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if n := e.Name(); strings.HasPrefix(n, PolicyCheckWatchPrefix) && strings.HasSuffix(n, ".path") {
			out = append(out, n)
		}
	}
	return out, nil
}

// allWatchUnits is this build's instances and any other enabled ones.
func (h Host) allWatchUnits() ([]string, error) {
	units, err := PolicyCheckWatchUnits()
	if err != nil {
		return nil, err
	}
	more, err := h.watchUnitsOnDisk()
	if err != nil {
		return nil, err
	}
	loaded, err := h.loadedWatchUnits()
	if err != nil {
		return nil, err
	}
	for _, u := range append(more, loaded...) {
		if !slices.Contains(units, u) {
			units = append(units, u)
		}
	}
	return units, nil
}

// policyWatchAll is every unit of the policy check's watching: each instance
// of PolicyCheckWatchTemplate for this build's list, the request watch and the
// timer. A name that can't be made is an error, and the others are still
// returned, so that one lookup that fails does not silence the rest.
func policyWatchAll() ([]string, error) {
	units, err := PolicyCheckWatchUnits()
	return append(units, PolicyCheckReqPathUnit, PolicyCheckTimerUnit), err
}

// PolicyWatchInactive names the watch units that are not active (see
// policyWatchAll). The elevated status reports them (CHECKER §3.6). Where
// the list of instances can't be made, the error comes with the units of the
// others.
func PolicyWatchInactive(h Host) ([]string, error) {
	all, err := policyWatchAll()
	var out []string
	for _, u := range all {
		if h.run("systemctl", "is-active", "--quiet", "--", u) != nil {
			out = append(out, u)
		}
	}
	return out, err
}

// PolicyWatchNotEnabled names the watch units that are not enabled (so that
// they would not come up at boot, or with paths.target). A unit may be
// active and not enabled, or enabled and not active; the elevated status
// says each (chosen; not in the spec).
func PolicyWatchNotEnabled(h Host) ([]string, error) {
	all, err := policyWatchAll()
	var out []string
	for _, u := range all {
		if h.run("systemctl", "is-enabled", "--quiet", "--", u) != nil {
			out = append(out, u)
		}
	}
	return out, err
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

// stopUnit stops a unit; one that is not loaded is stopped already.
func (h Host) stopUnit(u string) error {
	if err := h.run("systemctl", "stop", "--", u); err != nil && !strings.Contains(err.Error(), "not loaded") {
		return err
	}
	return nil
}

// disablePath disables a unit, or, when its file is gone, takes away the
// link that enabling made, in wants (the .wants folder of the target that
// wants it); systemctl can't disable a unit with no file.
func (h Host) disablePath(u, wants string) error {
	_, err := os.Lstat(filepath.Join(h.path(UnitDir), u))
	switch {
	case err == nil:
		return h.run("systemctl", "disable", "--", u)
	case errors.Is(err, fs.ErrNotExist):
		return h.remove(UnitDir+"/"+wants+".wants", u)
	default:
		return err
	}
}

// stopAndDisable stops the pairing's two units, always (a unit whose file
// is gone may still be running), and disables its path unit.
func (h Host) stopAndDisable(n string) error {
	// The path unit first, so it starts nothing while the service stops.
	for _, u := range []string{CheckerPathUnit(n), CheckerServiceUnit(n)} {
		if err := h.stopUnit(u); err != nil {
			return err
		}
	}
	return h.disablePath(CheckerPathUnit(n), "paths.target")
}

// stopAndDisablePolicyCheck is the same for the shared policy-check units:
// both path units, then the service, then the disabling of all three.
func (h Host) stopAndDisablePolicyCheck() error {
	watches, err := h.allWatchUnits()
	if err != nil {
		return err
	}
	stop := append([]string{PolicyCheckTimerUnit, PolicyCheckReqPathUnit, PolicyCheckPathUnit}, watches...)
	for _, u := range append(stop, PolicyCheckServiceUnit) {
		if err := h.stopUnit(u); err != nil {
			return err
		}
	}
	// A pass that ended failed (systemd's kill at 720 seconds, or a program
	// that could not start) leaves the unit "failed", which outlives its file;
	// a unit that is not loaded has nothing to reset.
	if err := h.run("systemctl", "reset-failed", "--", PolicyCheckServiceUnit); err != nil && !strings.Contains(err.Error(), "not loaded") {
		return err
	}
	for _, u := range []struct{ name, wants string }{
		{PolicyCheckTimerUnit, "timers.target"}, {PolicyCheckReqPathUnit, "paths.target"}, {PolicyCheckPathUnit, "paths.target"},
		{PolicyCheckServiceUnit, "multi-user.target"}, // an earlier build enabled the service
	} {
		if err := h.disablePath(u.name, u.wants); err != nil {
			return err
		}
	}
	// The instances: disabled by name while the template's file is still
	// there, and any link left in paths.target.wants taken away by hand.
	if _, err := os.Lstat(filepath.Join(h.path(UnitDir), PolicyCheckWatchTemplate)); err == nil {
		if err := h.run("systemctl", append([]string{"disable", "--"}, watches...)...); err != nil {
			return err
		}
	}
	for _, u := range watches {
		if err := h.remove(UnitDir+"/paths.target.wants", u); err != nil {
			return err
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
// policy-check units, tmpfiles.d files and folders and the parent /run/vettid-checker
// (§2, §9 "Uninstall"). It is safe to run again after a failure. A unit
// that can't be stopped ends the removal before any of its files are removed.
func RemoveChecker(h Host, n string) error {
	if !channel.ValidName(n) {
		return errors.New("not a valid pairing name")
	}
	others, err := h.pairingsLeft(n)
	if err != nil {
		return err
	}
	if err := h.stopAndDisable(n); err != nil {
		return err
	}
	// With the last pairing the shared units are stopped before any file is
	// removed, so a unit that can't be stopped keeps the files for another try.
	if !others {
		if err := h.stopAndDisablePolicyCheck(); err != nil {
			return err
		}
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
	// The pass's marker for this pairing goes with it (CHECKER §2): the
	// shared state folder stays while another pairing is left.
	if err := h.remove(PolicyCheckStateDir, checker.PendingPrefix+n); err != nil {
		return err
	}
	if !others {
		for _, f := range []struct{ dir, name string }{
			{UnitDir, PolicyCheckTimerUnit}, {UnitDir, PolicyCheckReqPathUnit}, {UnitDir, PolicyCheckPathUnit}, {UnitDir, PolicyCheckWatchTemplate}, {UnitDir, PolicyCheckServiceUnit},
			{TmpfilesDir, PolicyCheckTmpfiles}, {TmpfilesDir, CheckerSharedTmpfiles},
		} {
			if err := h.remove(f.dir, f.name); err != nil {
				return err
			}
		}
		for _, d := range []string{PolicyCheckDir, PolicyCheckStateDir} { // the record and markers go with the last pairing
			if err := os.RemoveAll(h.path(d)); err != nil {
				return err
			}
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
