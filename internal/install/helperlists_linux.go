//go:build linux

package install

// Writing the run helper's lists of Varlink sockets (AGENT-LINUX-CHECKER §8,
// "install writes the lists"; AGENT-LINUX-RUNTIME §6 on `install
// --upgrade`): varlink.json, the sockets judged, the kept and the hidden, and
// the helper unit's InaccessiblePaths= lines for the hidden ones, made from
// the same judging. These are library functions for the Linux installer,
// which does not call them yet. The caller holds the installer's lock.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runhelper"
)

// JudgeFunc judges the sockets under /run/systemd and gives the lists. A nil
// one in WriteHelperLists is runhelper.JudgeVarlink on /run/systemd with the
// helper's second for each socket.
type JudgeFunc func() (runhelper.VarlinkFile, error)

// WriteHelperLists judges the Varlink sockets, writes varlink.json to
// /etc/vettid-agent/<n>/varlink.json (root, 0644, through a temporary file
// and a rename) and writes pairing n's helper service unit with the kept
// sockets bound back (the unit's tmpfs over /run/systemd holds nothing else of
// the folder, so a socket that is not kept needs no line), then reloads systemd. `install` calls it
// the first time and `install --upgrade` again, which rewrites both lists
// from a new judging; the caller restarts the helper, whose lists are those
// of its start.
//
// It writes nothing, and gives an error, when the sockets could not all be
// judged (a walk that is not whole, or a socket name that is not valid UTF-8),
// when the file would not be one the helper accepts or would say other than
// what was judged, or when a kept socket's path can't be written into a
// unit: a list made from part of the folder, or one that leaves a socket
// out, would be taken for the whole. opt.KeptSockets is replaced by the judged ones.
// The configuration folder must be there already, as a folder and not a link;
// the installer makes and checks it.
//
// The unit's list is made from the bytes written (parsed again), so the two
// can't name different paths.
//
// The file is written before the unit. A stop between the two leaves a file
// and a unit that disagree, and the helper then refuses runs rather than
// allow one: a socket the file lists as hidden but the unit binds shows
// through the helper's identity check, and one the unit does not bind but the
// file does not list is not there for the helper at all, so it is only missing
// from the file's list.
//
// The installer must write the helper unit only through this function.
// Writing it with RunHelperServiceText directly leaves no varlink.json, and
// every run would then be refused with hidden:varlink_none (§8).
func WriteHelperLists(h Host, n string, opt HelperOptions, judge JudgeFunc) (replaced []string, err error) {
	if !channel.ValidName(n) {
		return nil, errors.New("not a valid pairing name")
	}
	if judge == nil {
		judge = func() (runhelper.VarlinkFile, error) {
			return runhelper.JudgeVarlink(runhelper.VarlinkSystemd, nil, time.Second)
		}
	}
	vf, err := judge()
	if err != nil {
		return nil, fmt.Errorf("judging the sockets under %s: %w", runhelper.VarlinkSystemd, err)
	}
	b, err := vf.Marshal()
	if err != nil {
		return nil, fmt.Errorf("making varlink.json%s: %w", socketNamed(vf), err)
	}
	// The file is no larger than the helper reads: one it would refuse is
	// never written, and the old pair is kept.
	if len(b) > runhelper.VarlinkFileMax {
		return nil, fmt.Errorf("varlink.json would be %d bytes, over the %d the run helper reads", len(b), runhelper.VarlinkFileMax)
	}
	// Only bytes the helper accepts are written, and the unit is made from
	// what they say, not from vf.
	pf, err := runhelper.ParseVarlinkFile(b)
	if err != nil {
		return nil, fmt.Errorf("the judged lists are not a varlink.json the helper accepts%s: %w", socketNamed(vf), err)
	}
	// What the helper will read is what was judged: a path JSON changed (one
	// that is not UTF-8, from a judging that doesn't refuse it) is an error.
	if !sameLists(vf, pf) {
		return nil, fmt.Errorf("the judged lists are not what varlink.json says%s: a socket name is not valid UTF-8", socketNamed(vf))
	}
	opt.KeptSockets = nil
	for _, k := range pf.Kept {
		opt.KeptSockets = append(opt.KeptSockets, k.Path)
	}
	text, err := RunHelperServiceText(n, opt)
	if err != nil {
		return nil, err
	}
	cfg := channel.ConfigDir(n)
	if st, err := os.Lstat(h.path(cfg)); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("the configuration folder %s is not there", cfg)
	}
	for _, f := range []struct{ dir, name, text string }{
		{cfg, runhelper.VarlinkFileName, string(b)},
		{UnitDir, RunHelperServiceUnit(n), text},
	} {
		link, err := h.writeFile(f.dir, f.name, f.text)
		if link {
			replaced = append(replaced, filepath.Join(f.dir, f.name))
		}
		if err != nil {
			return replaced, fmt.Errorf("writing %s: %w", filepath.Join(f.dir, f.name), err)
		}
	}
	return replaced, h.run("systemctl", "daemon-reload")
}

// socketNamed is " (socket <path>)" for the first socket of vf the helper
// would not accept, or nothing when it is not one socket's fault.
func socketNamed(vf runhelper.VarlinkFile) string {
	if p := vf.BadPath(); p != "" {
		return fmt.Sprintf(" (socket %q)", p)
	}
	return ""
}

// sameLists says whether the file as parsed has the lists as judged (a list
// that is nil and one that is empty are the same).
func sameLists(a, b runhelper.VarlinkFile) bool {
	if a.V != b.V || len(a.Kept) != len(b.Kept) || len(a.Hidden) != len(b.Hidden) {
		return false
	}
	for i := range a.Kept {
		if a.Kept[i].Path != b.Kept[i].Path || !slices.Equal(a.Kept[i].Interfaces, b.Kept[i].Interfaces) {
			return false
		}
	}
	return slices.Equal(a.Hidden, b.Hidden)
}

// VarlinkFilePath is where WriteHelperLists puts the file, under h's root.
func (h Host) VarlinkFilePath(n string) string {
	return filepath.Join(h.path(channel.ConfigDir(n)), runhelper.VarlinkFileName)
}
